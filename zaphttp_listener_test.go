//go:build legacy
// +build legacy

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/hanzoai/gateway/v2/internal/lura/logging"
)

// freePort grabs an ephemeral port and returns it as a "127.0.0.1:NNNN" string.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	return fmt.Sprintf("127.0.0.1:%d", addr.Port)
}

// waitForTCP blocks until a TCP dial to addr succeeds or the deadline passes.
func waitForTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("waitForTCP: %s not reachable within %s", addr, timeout)
}

// TestZapHTTPListenAddr verifies the env-knob parsing contract.
func TestZapHTTPListenAddr(t *testing.T) {
	t.Setenv(envZapHTTPListen, "")
	tests := []struct {
		name string
		set  bool
		val  string
		want string
	}{
		{"unset → default", false, "", defaultZapHTTPAddr},
		{"empty → disabled", true, "", ""},
		{"off → disabled", true, "off", ""},
		{"OFF → disabled", true, "OFF", ""},
		{"false → disabled", true, "false", ""},
		{"0 → disabled", true, "0", ""},
		{"loopback ip → honored", true, "127.0.0.1:9998", "127.0.0.1:9998"},
		{"localhost → honored", true, "localhost:9998", "localhost:9998"},
		{"ipv6 loopback → honored", true, "[::1]:9998", "[::1]:9998"},
		{"wildcard → refused", true, ":12345", ""},
		{"routable host → refused", true, "10.0.0.5:9998", ""},
		{"public port on loopback → honored", true, "127.0.0.1:9999", "127.0.0.1:9999"},
		{"not host:port → refused", true, "9998", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.set {
				t.Setenv(envZapHTTPListen, tt.val)
			} else {
				os.Unsetenv(envZapHTTPListen)
			}
			got := zapHTTPListenAddr()
			if got != tt.want {
				t.Errorf("zapHTTPListenAddr()=%q want %q", got, tt.want)
			}
		})
	}
}

// TestZapHTTPListener_ServesSameHandler boots the native binary ZAP listener
// against a fake handler, fires a native 0x82 OpRequest frame, and verifies the
// 0x83 OpResponse body and headers match what the handler produces on HTTP.
func TestZapHTTPListener_ServesSameHandler(t *testing.T) {
	resetZapHTTPListenerForTest()
	defer resetZapHTTPListenerForTest()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo-Method", r.Method)
		w.Header().Set("X-Echo-Path", r.URL.Path)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "method=%s path=%s auth=%s body=%s",
			r.Method, r.URL.Path, r.Header.Get("Authorization"), string(body))
	})

	addr := freePort(t)
	t.Setenv(envZapHTTPListen, addr)
	startZapHTTPListenerOnce(logging.NoOp, handler)
	waitForTCP(t, addr, 2*time.Second)

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	hdr := http.Header{"Authorization": []string{"Bearer eyJhbGciOi..."}}
	reqFrame := encodeNativeZAPOpRequest(http.MethodPost, "/v1/iam/whoami", hdr, []byte(`{"hello":"world"}`))
	if err := writeNativeZAPFrame(conn, reqFrame); err != nil {
		t.Fatalf("writeNativeZAPFrame: %v", err)
	}
	respFrame, err := readNativeZAPFrame(bufio.NewReader(conn))
	if err != nil {
		t.Fatalf("readNativeZAPFrame: %v", err)
	}
	status, respHeader, got, err := decodeNativeZAPOpResponse(respFrame)
	if err != nil {
		t.Fatalf("decodeNativeZAPOpResponse: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("status=%d want 200", status)
	}
	want := `method=POST path=/v1/iam/whoami auth=Bearer eyJhbGciOi... body={"hello":"world"}`
	if string(got) != want {
		t.Errorf("body=%q\nwant=%q", string(got), want)
	}
	if m := respHeader.Get("X-Echo-Method"); m != http.MethodPost {
		t.Errorf("X-Echo-Method=%q want POST", m)
	}
	if p := respHeader.Get("X-Echo-Path"); p != "/v1/iam/whoami" {
		t.Errorf("X-Echo-Path=%q want /v1/iam/whoami", p)
	}
}

// TestZapHTTPListener_DisabledByEnv verifies that GATEWAY_ZAP_LISTEN=off
// is a hard kill switch — no listener is bound, no port is consumed.
func TestZapHTTPListener_DisabledByEnv(t *testing.T) {
	resetZapHTTPListenerForTest()
	defer resetZapHTTPListenerForTest()

	t.Setenv(envZapHTTPListen, "off")
	startZapHTTPListenerOnce(logging.NoOp, http.NotFoundHandler())

	if defaultZapHTTPState.server.Load() != nil {
		t.Fatal("server should not have been created when GATEWAY_ZAP_LISTEN=off")
	}
}
