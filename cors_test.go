// Copyright © 2026 Hanzo AI. MIT License.

// Untagged on purpose: [corsAllowHeaders] is a framework-free value, so it is
// exercised under BOTH builds. The transport suites around it are tagged because
// each drives one edge.

package gateway

import (
	"net/http"
	"testing"
)

// TestCORSAllowHeaders_AnswersTheAsk is the regression for the defect a literal
// allow-headers list guarantees: a client attaches a header nobody added, the
// preflight does not name it, and the browser kills the request with an opaque
// "TypeError: Failed to fetch" that never reaches a log.
//
// This copy had drifted four names behind cloud's, which is what a second literal
// list of the same thing always does. The names below are the ones it was missing
// — the console's four, and the X-Idempotency-Key the billing checkout stamps on
// POST /v1/billing/subscribe/card. Any header must work; that is the point.
func TestCORSAllowHeaders_AnswersTheAsk(t *testing.T) {
	for _, ask := range []string{
		"content-type, x-idempotency-key",
		"x-actor-id, x-act-as-project, x-act-as-org, x-csrf-token",
		"x-something-nobody-has-added-yet",
	} {
		if got := corsAllowHeaders(ask); got != ask {
			t.Errorf("corsAllowHeaders(%q) = %q — the browser could not send what it asked about", ask, got)
		}
	}
}

// TestCORSAllowHeaders_EchoesTokensOnly: the echo is a header VALUE, so a
// hand-written ask must not be able to fold anything into the response.
func TestCORSAllowHeaders_EchoesTokensOnly(t *testing.T) {
	cases := []struct{ ask, want string }{
		{"", ""},
		{"Content-Type", "Content-Type"},
		{" x-a , x-b ", "x-a, x-b"},
		{"x-a,,x-b", "x-a, x-b"},                 // an empty name is not a name
		{"x-ok\r\nX-Injected: 1", ""},            // CRLF makes the WHOLE name malformed
		{"x-ok, x-bad\r\nX-Injected: 1", "x-ok"}, // …and only the malformed one is dropped
		{"x-ok, bad header", "x-ok"},             // a space is not a tchar
		{"x-ok, \"quoted\"", "x-ok"},             // nor is a quote
	}
	for _, tc := range cases {
		if got := corsAllowHeaders(tc.ask); got != tc.want {
			t.Errorf("corsAllowHeaders(%q) = %q, want %q", tc.ask, got, tc.want)
		}
	}
}

func TestMergeVary(t *testing.T) {
	cases := []struct {
		name     string
		existing string
		tokens   []string
		want     string
	}{
		{
			name:     "empty_existing",
			existing: "",
			tokens:   []string{"Origin"},
			want:     "Origin",
		},
		{
			name:     "commerce_cdn_vary_preserved",
			existing: "Host, x-publishable-api-key, Authorization, Accept-Encoding, Accept-Language, Accept",
			tokens:   []string{"Origin"},
			want:     "Host, x-publishable-api-key, Authorization, Accept-Encoding, Accept-Language, Accept, Origin",
		},
		{
			name:     "case_insensitive_dedup",
			existing: "origin, Accept",
			tokens:   []string{"Origin"},
			want:     "origin, Accept",
		},
		{
			name:     "preflight_negotiation_merge",
			existing: "Accept-Encoding, Origin",
			tokens:   []string{"Origin", "Access-Control-Request-Headers"},
			want:     "Accept-Encoding, Origin, Access-Control-Request-Headers",
		},
		{
			name:     "multi_line_joined_dedup",
			existing: "Origin, Host, Origin, Accept",
			tokens:   []string{"Origin"},
			want:     "Origin, Host, Accept",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mergeVary(tc.existing, tc.tokens...); got != tc.want {
				t.Errorf("mergeVary(%q, %v) = %q, want %q", tc.existing, tc.tokens, got, tc.want)
			}
		})
	}
}

func TestStripBackendCORS_WildcardAndCredentialed(t *testing.T) {
	t.Run("preserves_public_wildcard_acao", func(t *testing.T) {
		resp := &http.Response{Header: make(http.Header)}
		resp.Header.Set("Access-Control-Allow-Origin", "*")
		resp.Header.Set("Access-Control-Expose-Headers", "X-Custom")
		if err := stripBackendCORS(resp); err != nil {
			t.Fatalf("stripBackendCORS: %v", err)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("ACAO = %q, want %q", got, "*")
		}
		if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "" {
			t.Errorf("ACAC = %q, want empty", got)
		}
		if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "" {
			t.Errorf("ACEH = %q, want empty", got)
		}
	})

	t.Run("strips_wildcard_if_credentialed", func(t *testing.T) {
		resp := &http.Response{Header: make(http.Header)}
		resp.Header.Set("Access-Control-Allow-Origin", "*")
		resp.Header.Set("Access-Control-Allow-Credentials", "true")
		if err := stripBackendCORS(resp); err != nil {
			t.Fatalf("stripBackendCORS: %v", err)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("ACAO = %q, want empty", got)
		}
	})

	t.Run("strips_reflected_origin", func(t *testing.T) {
		resp := &http.Response{Header: make(http.Header)}
		resp.Header.Set("Access-Control-Allow-Origin", "https://example.com")
		resp.Header.Set("Access-Control-Allow-Credentials", "true")
		if err := stripBackendCORS(resp); err != nil {
			t.Fatalf("stripBackendCORS: %v", err)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("ACAO = %q, want empty", got)
		}
	})
}

func TestIsCloudFallbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"hanzo.ai", true},
		{"HANZO.AI", true},
		{"hanzo.app", true},
		{"carbon.hanzo.app", true},
		{"solar.hanzo.app", true},
		{"carbon-admin.hanzo.app", true},
		{".hanzo.app", false},
		{"evilhanzo.app", false},
		{"example.com", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isCloudFallbackHost(tc.host); got != tc.want {
			t.Errorf("isCloudFallbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}
