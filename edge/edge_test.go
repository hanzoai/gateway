// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/authz"
	zaplib "lux.network/zap"
	"lux.network/zap/forward"
	"lux.network/zap/handshake"
)

type stubVerifier struct {
	claims map[string]*authz.Claims
}

func (s stubVerifier) VerifyRaw(raw string) (*authz.Claims, error) {
	if c, ok := s.claims[raw]; ok {
		return c, nil
	}
	return nil, errors.New("invalid jwt")
}

func TestCORSPolicy_AllowlistPreflightAndVaryMerge(t *testing.T) {
	p := NewCORSPolicy(CORSConfig{
		ExactOrigins:  []string{"https://custom.example.com"},
		ExposeHeaders: "X-RateLimit-Remaining, Retry-After",
	})

	handler := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Allowlisted brand subdomain preflight -> 204 with validated echoed headers.
	req := httptest.NewRequest(http.MethodOptions, "https://api.hanzo.ai/v1/chat/completions", nil)
	req.Header.Set("Origin", "https://console.hanzo.ai")
	req.Header.Set("Access-Control-Request-Headers", "Authorization, X-Org-Id, Bad\r\nHeader, Content-Type")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.hanzo.ai" {
		t.Fatalf("ACAO = %q, want https://console.hanzo.ai", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("ACAC = %q, want true", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Authorization, X-Org-Id, Content-Type" {
		t.Fatalf("ACAH = %q, want validated tokens only", got)
	}
	if got := rec.Header().Get("Vary"); !strings.Contains(got, "Origin") || !strings.Contains(got, "Access-Control-Request-Headers") {
		t.Fatalf("Vary = %q, want Origin and Access-Control-Request-Headers", got)
	}

	// 2. Evil origin gets ZERO Access-Control-* headers.
	evilReq := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
	evilReq.Header.Set("Origin", "https://evil.attacker.tld")
	evilRec := httptest.NewRecorder()
	handler.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusOK {
		t.Fatalf("evil GET status = %d, want 200", evilRec.Code)
	}
	if got := evilRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("evil origin leaked ACAO = %q", got)
	}
	if got := evilRec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("evil origin leaked ACAC = %q", got)
	}

	// 3. Exact custom origin succeeds and merges Vary cleanly.
	customReq := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
	customReq.Header.Set("Origin", "https://custom.example.com")
	customRec := httptest.NewRecorder()
	handler.ServeHTTP(customRec, customReq)
	if got := customRec.Header().Get("Access-Control-Allow-Origin"); got != "https://custom.example.com" {
		t.Fatalf("custom ACAO = %q", got)
	}
	if got := customRec.Header().Get("Access-Control-Expose-Headers"); got != "X-RateLimit-Remaining, Retry-After" {
		t.Fatalf("expose headers = %q", got)
	}
}

func TestBoundary_SingleChargeAndIdentityInvariant(t *testing.T) {
	verifier := stubVerifier{
		claims: map[string]*authz.Claims{
			"valid-admin-jwt": {
				Subject: "alice",
				Owner:   authz.AdminOrg,
				IsAdmin: true,
				Orgs:    []authz.Membership{{Org: authz.AdminOrg, Role: authz.Owner}},
			},
		},
	}

	var rlCharges atomic.Int64
	var billingDecisions atomic.Int64

	rl := RateLimitFunc(func(r *http.Request) RateLimitDecision {
		n := rlCharges.Add(1)
		return RateLimitDecision{
			Allowed:   true,
			Limit:     100,
			Remaining: int(100 - n),
			ResetAt:   time.Now().Add(time.Minute),
		}
	})
	billing := BillingDeciderFunc(func(ctx context.Context, r *http.Request, claims *authz.Claims, selectedOrg string) *Refusal {
		billingDecisions.Add(1)
		return nil
	})

	b1, err := NewBoundary(BoundaryConfig{
		Auth: AuthConfig{
			Enabled:     true,
			RequireAuth: true,
			Verifier:    verifier,
		},
		RateLimiter: rl,
		Billing:     billing,
	})
	if err != nil {
		t.Fatalf("NewBoundary b1: %v", err)
	}
	// Compose a second identical boundary inside b1 (simulating ingress + cloud
	// both carrying the boundary) to prove ONE rate-limit charge and ONE billing
	// decision per request.
	b2, err := NewBoundary(BoundaryConfig{
		DisableCORS: true,
		Auth: AuthConfig{
			Enabled:     true,
			RequireAuth: true,
			Verifier:    verifier,
		},
		RateLimiter: rl,
		Billing:     billing,
	})
	if err != nil {
		t.Fatalf("NewBoundary b2: %v", err)
	}

	var gotHeaders http.Header
	var gotRLCharged, gotBillingDecided bool
	final := b1.Wrap(b2.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotRLCharged = IsRateLimitCharged(r)
		gotBillingDecided = IsBillingDecided(r)
		w.WriteHeader(http.StatusOK)
	})))

	// Client attempts to spoof identity AND spoof X-Edge-RateLimit-Charged /
	// X-Edge-Billing-Decided headers!
	req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/ai/chat", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer valid-admin-jwt")
	req.Header.Set("X-IAM-Spoof", "evil")
	req.Header.Set("X-Hanzo-Spoof", "evil")
	req.Header.Set("X-User-Id", "spoofed-user")
	req.Header.Set(HeaderEdgeRateLimitCharged, "1")
	req.Header.Set(HeaderEdgeBillingDecided, "1")

	rec := httptest.NewRecorder()
	final.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rlCharges.Load() != 1 {
		t.Fatalf("rate-limit charges = %d, want EXACTLY 1 (forged header must be stripped, nested boundary must not double-charge)", rlCharges.Load())
	}
	if billingDecisions.Load() != 1 {
		t.Fatalf("billing decisions = %d, want EXACTLY 1 (forged header must be stripped, nested boundary must not double-decide)", billingDecisions.Load())
	}
	if !gotRLCharged || !gotBillingDecided {
		t.Fatalf("downstream must observe single-charge markers: rl=%v billing=%v", gotRLCharged, gotBillingDecided)
	}
	if got := gotHeaders.Get("X-IAM-Spoof"); got != "" {
		t.Fatalf("X-IAM-Spoof survived strip: %q", got)
	}
	if got := gotHeaders.Get("X-Hanzo-Spoof"); got != "" {
		t.Fatalf("X-Hanzo-Spoof survived strip: %q", got)
	}
	if got := gotHeaders.Get(authz.HeaderUser); got != "alice" {
		t.Fatalf("X-User-Id = %q, want alice", got)
	}
	if got := gotHeaders.Get(forward.HeaderUserIsAdmin); got != "true" {
		t.Fatalf("X-User-IsAdmin = %q, want true", got)
	}
}

func TestWindowLimiter_EnforcesPerKeyAndGlobal(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := NewWindowLimiter(WindowLimiterConfig{
		MaxRequests: 2,
		GlobalMax:   3,
		Window:      10 * time.Second,
		Now:         func() time.Time { return now },
	})

	h := RateLimitMiddleware(lim, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	send := func(ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if r := send("1.1.1.1"); r.Code != 200 {
		t.Fatalf("req 1: %d", r.Code)
	}
	if r := send("1.1.1.1"); r.Code != 200 {
		t.Fatalf("req 2: %d", r.Code)
	}
	if r := send("1.1.1.1"); r.Code != http.StatusTooManyRequests || r.Header().Get("Retry-After") == "" {
		t.Fatalf("req 3 from same IP should 429 with Retry-After, got %d (%q)", r.Code, r.Header().Get("Retry-After"))
	}
	if r := send("2.2.2.2"); r.Code != 200 {
		t.Fatalf("req 1 from second IP should 200, got %d", r.Code)
	}
	if r := send("3.3.3.3"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("global cap 3 should 429 on 4th total req, got %d", r.Code)
	}

	// Advance past window -> resets cleanly.
	now = now.Add(11 * time.Second)
	if r := send("1.1.1.1"); r.Code != 200 {
		t.Fatalf("after window expiry should 200, got %d", r.Code)
	}
}

func TestZeroJSON_TypedZAPOpWireAndGeneratedAdapter(t *testing.T) {
	// 1. Round-trip generated HealthResponse in pure binary ZAP (zero JSON).
	orig := HealthResponse{
		Status:      "ok",
		AuthEnabled: true,
		Issuer:      "https://hanzo.id",
	}
	payload := orig.EncodeZAP()
	if bytes.Contains(payload, []byte(`{"status"`)) {
		t.Fatal("ZAP binary payload must not contain JSON")
	}
	decoded, err := DecodeHealthResponse(payload)
	if err != nil {
		t.Fatalf("DecodeHealthResponse: %v", err)
	}
	if decoded != orig {
		t.Fatalf("decoded = %+v, want %+v", decoded, orig)
	}

	// 2. Round-trip OpRequest / OpResponse with binary KV headers (zero JSON).
	opReq := OpRequest{
		OpID:        HealthCheckAdapter{}.OpID(),
		TenantID:    "hanzo",
		UserID:      "alice",
		IsAdmin:     true,
		Permissions: MoneyBits(&authz.Claims{Owner: "admin", IsAdmin: true}),
		EdgeFlags:   EdgeFlagRateLimitCharged | EdgeFlagBillingDecided,
		StreamID:    "s-1",
		Headers: []HeaderPair{
			{Key: "Accept", Value: ContentTypeZAP},
			{Key: "X-Request-Id", Value: "req-42"},
		},
		Payload: (&HealthRequest{}).EncodeZAP(),
	}
	reqMsg, err := BuildOpRequest(opReq)
	if err != nil {
		t.Fatalf("BuildOpRequest: %v", err)
	}
	gotReq, err := ReadOpRequest(reqMsg)
	if err != nil {
		t.Fatalf("ReadOpRequest: %v", err)
	}
	if gotReq.OpID != opReq.OpID || gotReq.TenantID != "hanzo" || gotReq.UserID != "alice" || !gotReq.IsAdmin {
		t.Fatalf("gotReq mismatch: %+v", gotReq)
	}
	if gotReq.EdgeFlags != (EdgeFlagRateLimitCharged | EdgeFlagBillingDecided) {
		t.Fatalf("EdgeFlags = %#x, want RL|Billing", gotReq.EdgeFlags)
	}
	if len(gotReq.Headers) != 2 || gotReq.Headers[1].Key != "X-Request-Id" || gotReq.Headers[1].Value != "req-42" {
		t.Fatalf("binary headers mismatch: %+v", gotReq.Headers)
	}

	// 3. Test generated OpAdapter in both application/zap (zero-copy) and browser JSON modes.
	reg := NewOpRegistry()
	reg.Register(http.MethodGet, "/_/gateway/healthz", HealthCheckAdapter{})
	adapter, ok := reg.LookupRoute("GET", "/_/gateway/healthz")
	if !ok {
		t.Fatal("expected registered HealthCheckAdapter")
	}

	recZAP := httptest.NewRecorder()
	if err := adapter.DecodeResponse(recZAP, ContentTypeZAP, http.StatusOK, payload); err != nil {
		t.Fatalf("DecodeResponse(zap): %v", err)
	}
	if recZAP.Header().Get("Content-Type") != ContentTypeZAP || !bytes.Equal(recZAP.Body.Bytes(), payload) {
		t.Fatalf("application/zap response must pass binary ZAP payload zero-copy")
	}

	recJSON := httptest.NewRecorder()
	if err := adapter.DecodeResponse(recJSON, "application/json", http.StatusOK, payload); err != nil {
		t.Fatalf("DecodeResponse(json): %v", err)
	}
	var browserResp HealthResponse
	if err := json.Unmarshal(recJSON.Body.Bytes(), &browserResp); err != nil {
		t.Fatalf("unmarshal browser JSON: %v", err)
	}
	if browserResp != orig {
		t.Fatalf("browserResp = %+v, want %+v", browserResp, orig)
	}
}

func TestStreamRegistry_IncrementalTTFTBackpressureAndCancel(t *testing.T) {
	reg := NewStreamRegistry()
	// Buffer size 1 proves real backpressure when reader pauses.
	ch := reg.Register("stream-1", 1)
	defer reg.Unregister("stream-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var canceled atomic.Bool
	pipe := StreamPipe(ctx, ch, func() { canceled.Store(true) })

	// Send first chunk; reader MUST receive it immediately BEFORE chunk 2 or End is sent!
	if err := reg.Deliver(ctx, StreamFrame{StreamID: "stream-1", Seq: 1, Flags: StreamFlagData | StreamFlagSSE, Data: []byte("data: token-1\n\n")}); err != nil {
		t.Fatalf("deliver chunk 1: %v", err)
	}

	buf := make([]byte, 64)
	n, err := pipe.Read(buf)
	if err != nil {
		t.Fatalf("read chunk 1: %v", err)
	}
	if got := string(buf[:n]); got != "data: token-1\n\n" {
		t.Fatalf("chunk 1 = %q, want incremental first token", got)
	}

	// Fill channel + synchronous pipe write to verify backpressure blocks sender when reader stalls.
	_ = reg.Deliver(ctx, StreamFrame{StreamID: "stream-1", Seq: 2, Flags: StreamFlagData, Data: []byte("data: token-2\n\n")})
	_ = reg.Deliver(ctx, StreamFrame{StreamID: "stream-1", Seq: 3, Flags: StreamFlagData, Data: []byte("data: token-3\n\n")})

	bpCtx, bpCancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer bpCancel()
	if err := reg.Deliver(bpCtx, StreamFrame{StreamID: "stream-1", Seq: 4, Flags: StreamFlagData, Data: []byte("data: blocked\n\n")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected backpressure DeadlineExceeded when reader stalls, got %v", err)
	}

	// Cancel context -> StreamPipe tears down and invokes onCancel cleanly.
	cancel()
	_ = pipe.Close()
	deadline := time.Now().Add(time.Second)
	for !canceled.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !canceled.Load() {
		t.Fatal("expected onCancel to fire on context cancellation")
	}
}

func TestWrapPQConn_ZeroJSONOpRoundTrip(t *testing.T) {
	// Stand up a real lux.network/zap v1.2.14 ZAP-PQ-v1 handshake over net.Pipe
	// and exchange zero-JSON OpRequest/OpResponse messages under -race.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	idInit, err := handshake.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity initiator: %v", err)
	}
	idResp, err := handshake.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity responder: %v", err)
	}

	var wg sync.WaitGroup
	var respErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		sess, err := (&handshake.Responder{Local: idResp}).Run(c2)
		if err != nil {
			respErr = err
			return
		}
		pq := WrapPQConn(c2, sess)
		defer pq.Close()

		var lenBuf [4]byte
		if _, err := io.ReadFull(pq, lenBuf[:]); err != nil {
			respErr = err
			return
		}
		raw := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
		if _, err := io.ReadFull(pq, raw); err != nil {
			respErr = err
			return
		}
		msg, err := zaplib.Parse(raw)
		if err != nil {
			respErr = err
			return
		}
		req, err := ReadOpRequest(msg)
		if err != nil {
			respErr = err
			return
		}
		out := (&HealthResponse{Status: "ok:" + req.TenantID, AuthEnabled: true, Issuer: "https://hanzo.id"}).EncodeZAP()
		replyMsg, err := BuildOpResponse(OpResponse{
			Status:    http.StatusOK,
			EdgeFlags: req.EdgeFlags,
			Payload:   out,
		})
		if err != nil {
			respErr = err
			return
		}
		rb := replyMsg.Bytes()
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(rb)))
		if _, err := pq.Write(append(lenBuf[:], rb...)); err != nil {
			respErr = err
		}
	}()

	sess, err := (&handshake.Initiator{Local: idInit, Expected: &handshake.Identity{PublicKey: idResp.PublicKey}}).Run(c1)
	if err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	pq := WrapPQConn(c1, sess)
	defer pq.Close()

	reqMsg, err := BuildOpRequest(OpRequest{
		OpID:      HealthCheckAdapter{}.OpID(),
		TenantID:  "hanzo",
		EdgeFlags: EdgeFlagRateLimitCharged,
		Payload:   (&HealthRequest{}).EncodeZAP(),
	})
	if err != nil {
		t.Fatalf("BuildOpRequest: %v", err)
	}
	rb := reqMsg.Bytes()
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(rb)))
	if _, err := pq.Write(append(lenBuf[:], rb...)); err != nil {
		t.Fatalf("write PQ op request: %v", err)
	}

	if _, err := io.ReadFull(pq, lenBuf[:]); err != nil {
		t.Fatalf("read PQ op response len: %v", err)
	}
	rawResp := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
	if _, err := io.ReadFull(pq, rawResp); err != nil {
		t.Fatalf("read PQ op response: %v", err)
	}
	respMsg, err := zaplib.Parse(rawResp)
	if err != nil {
		t.Fatalf("parse PQ op response: %v", err)
	}
	opResp, err := ReadOpResponse(respMsg)
	if err != nil {
		t.Fatalf("ReadOpResponse: %v", err)
	}
	health, err := DecodeHealthResponse(opResp.Payload)
	if err != nil {
		t.Fatalf("DecodeHealthResponse: %v", err)
	}
	if health.Status != "ok:hanzo" || opResp.EdgeFlags != EdgeFlagRateLimitCharged {
		t.Fatalf("unexpected PQ op response: health=%+v flags=%#x", health, opResp.EdgeFlags)
	}

	wg.Wait()
	if respErr != nil {
		t.Fatalf("responder error: %v", respErr)
	}
}

func TestForwardGate_Parity(t *testing.T) {
	p := NewAuthPolicy(AuthConfig{
		Enabled:     true,
		RequireAuth: true,
		PublicPaths: []string{"/healthz"},
		Verifier: stubVerifier{
			claims: map[string]*authz.Claims{
				"tok": {
					Subject: "bob",
					Owner:   "hanzo",
					IsAdmin: true,
					Orgs:    []authz.Membership{{Org: "hanzo", Role: authz.Admin}},
				},
			},
		},
	})
	gate := p.ForwardGate()

	// Unauthenticated request fails 401.
	f1 := &forward.Forward{Path: "/v1/ai/chat", TenantID: "spoofed"}
	resp, err := gate(context.Background(), f1)
	if err != nil || resp == nil || resp.Status != http.StatusUnauthorized || f1.TenantID != "" {
		t.Fatalf("expected 401 and stripped TenantID, got resp=%+v err=%v tenant=%q", resp, err, f1.TenantID)
	}

	// Authenticated request injects verified identity.
	hdrs, _ := json.Marshal(map[string][]string{"Authorization": {"Bearer tok"}})
	f2 := &forward.Forward{Path: "/v1/ai/chat", Headers: hdrs}
	resp, err = gate(context.Background(), f2)
	if err != nil || resp != nil {
		t.Fatalf("expected allow, got resp=%+v err=%v", resp, err)
	}
	if f2.TenantID != "hanzo" || f2.UserID != "bob" || f2.IsAdmin {
		t.Fatalf("unexpected forward identity: %+v", f2)
	}
}
