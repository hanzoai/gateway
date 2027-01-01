// Copyright © 2026 Hanzo AI. MIT License.

package gateway

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hanzoai/gateway/v2/edge"
	"google.golang.org/grpc/test/bufconn"
)

// streamTransport runs an HTTP server over memory-backed sockets. Exercise
// real HTTP framing, flushing and upgrade semantics without a free TCP port.
func streamTransport(t *testing.T, handler http.Handler) *http.Transport {
	t.Helper()
	ln := bufconn.Listen(65536)
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(ln) }()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return ln.DialContext(ctx) }}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		_ = server.Close()
	})
	return tr
}

func streamClient(t *testing.T, backend http.Handler) *http.Client {
	t.Helper()
	proxy := newPassthroughProxy(&url.URL{Scheme: "http", Host: "cloud.internal"})
	proxy.Transport = streamTransport(t, backend)
	handler := edge.NewCORSPolicy(edge.CORSConfig{}).Middleware(edge.NewAuthPolicy(edge.AuthConfig{}).Middleware(proxy))
	return &http.Client{Transport: streamTransport(t, handler)}
}

func TestCloudStreamsForwardFirstFrame(t *testing.T) {
	for _, tc := range []struct {
		method, path, media string
		request, response   []byte
	}{
		{"POST", "/v1/zap", "application/zap", []byte{0, 0xff, 0x80, 10, 13}, []byte{4, 0, 0, 0, 0xff, 0, 10, 10}},
		{"GET", "/v1/sse?topic=leaderboard.feed", "text/event-stream", nil, []byte("id: 42\ndata: hello\n\n")},
	} {
		t.Run(tc.media, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			release := make(chan struct{})
			var releaseOnce sync.Once
			finish := func() { releaseOnce.Do(func() { close(release) }) }
			defer finish()
			client := streamClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, tc.request) || r.Method != tc.method || r.URL.RequestURI() != tc.path || r.Host != "api.hanzo.ai" || r.Header.Get("Accept") != tc.media || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("X-User-Id") != "" {
					http.Error(w, "stream request changed", 400)
					return
				}
				if tc.method == "GET" && r.Header.Get("Last-Event-ID") != "41" || tc.method == "POST" && r.Header.Get("Content-Type") != tc.media {
					http.Error(w, "missing stream metadata", 400)
					return
				}
				w.Header().Set("Content-Type", tc.media)
				w.Header().Set("Access-Control-Allow-Origin", "https://unrelated.invalid")
				_, _ = w.Write(tc.response)
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-ctx.Done():
				}
			}))
			req, err := http.NewRequestWithContext(ctx, tc.method, "http://api.hanzo.ai"+tc.path, bytes.NewReader(tc.request))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept", tc.media)
			req.Header.Set("Origin", "https://hanzo.ai")
			req.Header.Set("X-User-Id", "unverified")
			req.Header.Set("Accept-Encoding", "gzip, br")
			req.Header.Set("Authorization", "Bearer fixture")
			if tc.method == "GET" {
				req.Header.Set("Last-Event-ID", "41")
			} else {
				req.Header.Set("Content-Type", tc.media)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != 200 || res.Header.Get("Content-Type") != tc.media || res.Header.Get("Access-Control-Allow-Origin") != "https://hanzo.ai" {
				t.Fatalf("unexpected stream headers: %d %v", res.StatusCode, res.Header)
			}
			got := make([]byte, len(tc.response))
			if _, err = io.ReadFull(res.Body, got); err != nil || !bytes.Equal(got, tc.response) {
				t.Fatalf("first frame before release: %x, %v", got, err)
			}
			finish()
			if extra, err := io.ReadAll(res.Body); err != nil || len(extra) != 0 {
				t.Fatalf("stream EOF: %x, %v", extra, err)
			}
		})
	}
}

func TestCloudWebSocketCarriesBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := streamClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ws" || r.Host != "api.hanzo.ai" {
			http.NotFound(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		typ, data, err := conn.Read(ctx)
		if err == nil && typ == websocket.MessageBinary {
			_ = conn.Write(ctx, typ, data)
		}
	}))
	conn, _, err := websocket.Dial(ctx, "ws://api.hanzo.ai/v1/ws", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	want := []byte{0, 0x80, 0xff, 10, 10, 0}
	if err = conn.Write(ctx, websocket.MessageBinary, want); err != nil {
		t.Fatal(err)
	}
	typ, got, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || !bytes.Equal(got, want) {
		t.Fatalf("binary echo: %x %v %v", got, typ, err)
	}
}

func TestCloudZapPreflight(t *testing.T) {
	client := streamClient(t, http.NotFoundHandler())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, "http://api.hanzo.ai/v1/zap", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://hanzo.ai")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type, authorization")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "https://hanzo.ai" || res.Header.Get("Access-Control-Allow-Headers") != "content-type, authorization" {
		t.Fatalf("unexpected preflight: %d %v", res.StatusCode, res.Header)
	}
}
