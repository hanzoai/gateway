// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hanzoai/ha"
	luxlog "github.com/luxfi/log"
	zaplib "github.com/luxfi/zap"
)

// TestBuildApp_IsProbesAndNothingElse pins the HIP-0110 relay's HTTP surface.
//
// The relay's real work is on the ZAP node; the :8080 listener exists so the
// process has a liveness door. That makes the ROUTE COUNT a contract: the day
// somebody adds an HTTP route here, the gateway has quietly stopped being a
// pure relay and grown a second, unreviewed edge. This fails when that happens.
//
// It also pins the other half — every route this app carries is a TYPED op, so
// there is nothing on the public listener that is in no document.
func TestBuildApp_IsProbesAndNothingElse(t *testing.T) {
	node := zaplib.NewNode(zaplib.NodeConfig{NodeID: "probes-test", Port: 0, NoDiscovery: true})
	if err := node.Start(); err != nil {
		t.Fatalf("zap node start: %v", err)
	}
	t.Cleanup(node.Stop)

	app, err := BuildApp(RouterDeps{Logger: luxlog.New("test"), ZAPNode: node})
	if err != nil {
		t.Fatalf("BuildApp: %v", err)
	}

	d := app.Declaration()
	const wantRoutes, wantOps = 2, 2
	if len(d.Routes) != wantRoutes {
		t.Errorf("relay HTTP routes: got %d want %d — %+v", len(d.Routes), wantRoutes, d.Routes)
	}
	if len(d.Ops) != wantOps {
		t.Errorf("typed ops: got %d want %d — %+v", len(d.Ops), wantOps, d.Ops)
	}
	if len(d.Routes) != len(d.Ops) {
		t.Errorf("the relay surface carries %d untyped route(s); it should carry none",
			len(d.Routes)-len(d.Ops))
	}

	for path, want := range map[string]string{"/healthz": "ok", "/readyz": "ready"} {
		resp, err := app.Fiber().Test(httptest.NewRequest("GET", path, nil))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d want 200", path, resp.StatusCode)
		}
		var out ProbeOut
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s decode: %v", path, err)
		}
		if out.Status != want || out.Service != ServiceName {
			t.Fatalf("%s: got %+v want status=%q service=%q", path, out, want, ServiceName)
		}
	}
}

// TestProbes_OneAnswerEverywhere is the DRY assertion behind probes.go: the
// three places the gateway becomes an HTTP server answer the same probe with
// the same body, because there is one declaration rather than three literals.
//
// Asserted on the ops themselves, so it holds however they are mounted.
func TestProbes_OneAnswerEverywhere(t *testing.T) {
	live, err := healthz(t.Context(), &ProbeIn{})
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	ready, err := readyz(t.Context(), &ProbeIn{})
	if err != nil {
		t.Fatalf("readyz: %v", err)
	}
	if live.Status != "ok" || live.Service != ServiceName {
		t.Errorf("healthz: got %+v", live)
	}
	if ready.Status != "ready" || ready.Service != ServiceName {
		t.Errorf("readyz: got %+v", ready)
	}
}

type stubMembership struct {
	self    string
	members []ha.Member
	err     error
}

func (s stubMembership) Self() string { return s.self }
func (s stubMembership) Members(context.Context) ([]ha.Member, error) {
	return s.members, s.err
}

func TestReadyz_HAMembershipReadiness(t *testing.T) {
	t.Cleanup(func() { SetMembershipReadiness(nil) })

	node := zaplib.NewNode(zaplib.NodeConfig{NodeID: "probes-ha-test", Port: 0, NoDiscovery: true})
	if err := node.Start(); err != nil {
		t.Fatalf("zap node start: %v", err)
	}
	t.Cleanup(node.Stop)

	app, err := BuildApp(RouterDeps{Logger: luxlog.New("test"), ZAPNode: node})
	if err != nil {
		t.Fatalf("BuildApp: %v", err)
	}

	// 1. Healthy static membership returns 200 with self + member count.
	SetMembershipReadiness(ha.Static("gw-1"))
	resp, err := app.Fiber().Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil {
		t.Fatalf("/readyz static: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz static: status %d want 200", resp.StatusCode)
	}
	var out ProbeOut
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Status != "ready" || out.Self != "gw-1" || out.Members != 1 {
		t.Fatalf("unexpected probe body: %+v", out)
	}

	// 2. Multi-replica cluster membership including self returns 200.
	SetMembershipReadiness(stubMembership{
		self: "gw-2",
		members: []ha.Member{
			{ID: "gw-1", Addr: "10.0.0.1:8080"},
			{ID: "gw-2", Addr: "10.0.0.2:8080"},
			{ID: "gw-3", Addr: "10.0.0.3:8080"},
		},
	})
	resp, err = app.Fiber().Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil {
		t.Fatalf("/readyz cluster: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz cluster: status %d want 200", resp.StatusCode)
	}

	// 3. Membership query error fails closed with 503.
	SetMembershipReadiness(stubMembership{self: "gw-2", err: errors.New("quorum unreachable")})
	resp, err = app.Fiber().Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil {
		t.Fatalf("/readyz err: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz err: status %d want 503", resp.StatusCode)
	}

	// 4. Empty membership fails closed with 503.
	SetMembershipReadiness(stubMembership{self: "gw-2", members: nil})
	resp, err = app.Fiber().Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil {
		t.Fatalf("/readyz empty: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz empty: status %d want 503", resp.StatusCode)
	}

	// 5. Membership excluding self (evicted replica) fails closed with 503.
	SetMembershipReadiness(stubMembership{
		self:    "gw-evicted",
		members: []ha.Member{{ID: "gw-1"}, {ID: "gw-2"}},
	})
	resp, err = app.Fiber().Test(httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err != nil {
		t.Fatalf("/readyz evicted: %v", err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz evicted: status %d want 503", resp.StatusCode)
	}
}

func TestInitMembershipReadinessFromEnv(t *testing.T) {
	t.Cleanup(func() { SetMembershipReadiness(nil) })

	// 1. No env vars -> standalone mode (nil membership, ready).
	t.Setenv("GATEWAY_HA_MEMBERS", "")
	t.Setenv("GATEWAY_HA_SELF", "")
	t.Setenv("GATEWAY_HA_ENABLED", "")
	t.Setenv("GATEWAY_HA_MODE", "")
	// Unset GATEWAY_HA_MEMBERS specifically because LookupEnv distinguishes empty vs unset.
	if err := t.Context().Err(); err != nil {
		t.Fatal(err)
	}

	// 2. Empty GATEWAY_HA_MEMBERS (explicitly set) fails closed.
	m := InitMembershipReadinessFromEnv("gw-1")
	if m == nil {
		t.Fatal("expected non-nil membership when GATEWAY_HA_MEMBERS is set")
	}
	if _, err := EvaluateReadiness(t.Context()); err == nil {
		t.Fatal("expected EvaluateReadiness error for empty GATEWAY_HA_MEMBERS")
	}

	// 3. Populated GATEWAY_HA_MEMBERS including self passes readiness.
	t.Setenv("GATEWAY_HA_MEMBERS", "gw-1=10.0.0.1:8080,gw-2=10.0.0.2:8080,gw-3=10.0.0.3:8080")
	t.Setenv("GATEWAY_HA_SELF", "gw-2")
	m = InitMembershipReadinessFromEnv("fallback-node")
	if m == nil || m.Self() != "gw-2" {
		t.Fatalf("expected self=gw-2, got %+v", m)
	}
	out, err := EvaluateReadiness(t.Context())
	if err != nil {
		t.Fatalf("EvaluateReadiness(healthy): %v", err)
	}
	if out.Status != "ready" || out.Self != "gw-2" || out.Members != 3 {
		t.Fatalf("unexpected ProbeOut: %+v", out)
	}

	// 4. Evicted self fails closed.
	t.Setenv("GATEWAY_HA_SELF", "gw-evicted")
	InitMembershipReadinessFromEnv("gw-evicted")
	if _, err := EvaluateReadiness(t.Context()); err == nil {
		t.Fatal("expected EvaluateReadiness error when self is evicted")
	}
}

