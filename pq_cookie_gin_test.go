// Copyright © 2026 Hanzo AI. MIT License.

//go:build legacy

package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"hanzo.ai/authz"
)

// The gin edge reads the session cookie through the same authpolicy.go as the zip
// boundary; a token delivered as cookie pieces is admitted there too.
func TestGinBoundaryAdmitsASessionInCookiePieces(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tj := newTestJWKS(t)
	jwks := tj.serveJWKS(t)
	defer jwks.Close()
	header, pieces := cookiePieces(t, bigToken(t, tj))

	r := gin.New()
	r.Use(NewAuthMiddleware(edgeAuthConfig(jwks.URL)))
	var user string
	r.GET("/x", func(c *gin.Context) {
		user = c.Request.Header.Get(authz.HeaderUser)
		c.Status(http.StatusOK)
	})
	get := func(cookie string) int {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Host = "api.hanzo.ai"
		req.Header.Set("Cookie", cookie)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if got := get(header); got != http.StatusOK || user == "" {
		t.Fatalf("session in cookie pieces at the gin boundary: status=%d user=%q", got, user)
	}
	if got := get(pieces[0]); got != http.StatusUnauthorized {
		t.Errorf("a session missing its second cookie piece got %d at the gin boundary, want 401", got)
	}
}
