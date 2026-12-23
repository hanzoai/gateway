package token

// The edge verifies the tokens IAM signs, ML-DSA-65 under both of its spellings and
// nothing else. The registered JOSE form (alg
// "ML-DSA-65", an AKP JWK, a 3309-byte signature over the JWS signing input with
// an empty context). These tests drive it through NewValidator, the one place the
// gateway builds a verifier, against a JWKS served over HTTP.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
)

const (
	pqIssuer   = "https://hanzo.id"
	pqAudience = "hanzo-console"
	pqKid      = "pq-kid"
)

var b64 = base64.RawURLEncoding

func pqClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": pqIssuer, "sub": "uuid-alice", "aud": []string{pqAudience},
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"owner": "hanzo", "preferred_username": "alice",
	}
}

// publish serves body as the JWKS and returns a validator reading it.
func publish(t *testing.T, body []byte) interface {
	VerifyRaw(string) (*authz.Claims, error)
} {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(srv.Close)
	return NewValidator(Config{JWKSURL: srv.URL, Issuers: []string{pqIssuer}, Audiences: []string{pqAudience}})
}

func akpSet(t *testing.T, key *mldsa.PrivateKey) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": []authz.JWK{authz.PublicJWK(pqKid, key.PublicKey())}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func newKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signPQ(t *testing.T, key *mldsa.PrivateKey, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, pqClaims())
	if kid != "" {
		tok.Header["kid"] = kid
	}
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// forge builds a JWS by hand: header and claims as given, the signature over the
// signing input as produced by sign (nil leaves it empty).
func forge(t *testing.T, header map[string]any, sign func(input []byte) []byte) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(pqClaims())
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	var sig []byte
	if sign != nil {
		sig = sign([]byte(input))
	}
	return input + "." + b64.EncodeToString(sig)
}

func signWith(t *testing.T, key *mldsa.PrivateKey, ctx string) func([]byte) []byte {
	return func(input []byte) []byte {
		sig, err := key.Sign(nil, input, &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func TestPQTokenIsAccepted(t *testing.T) {
	key := newKey(t)
	v := publish(t, akpSet(t, key))
	raw := signPQ(t, key, pqKid)
	if n := len(strings.Split(raw, ".")[2]); n != 4412 {
		t.Fatalf("signature segment is %d chars, want 4412 (3309 bytes)", n)
	}
	claims, err := v.VerifyRaw(raw)
	if err != nil {
		t.Fatalf("ML-DSA-65 token refused: %v", err)
	}
	if claims.Subject != "uuid-alice" || claims.Owner != "hanzo" {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestPQTokenRefusals(t *testing.T) {
	key, other := newKey(t), newKey(t)
	v := publish(t, akpSet(t, key))
	good := signPQ(t, key, pqKid)
	parts := strings.Split(good, ".")

	// A payload edited after signing: same header, same signature.
	var edited map[string]any
	payload, _ := b64.DecodeString(parts[1])
	_ = json.Unmarshal(payload, &edited)
	edited["owner"] = "admin"
	ep, _ := json.Marshal(edited)
	tampered := parts[0] + "." + b64.EncodeToString(ep) + "." + parts[2]

	sig, _ := b64.DecodeString(parts[2])
	short := parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig[:len(sig)-1])
	long := parts[0] + "." + parts[1] + "." + b64.EncodeToString(append(append([]byte(nil), sig...), 0))

	hdr := func(alg string) map[string]any { return map[string]any{"alg": alg, "kid": pqKid, "typ": "JWT"} }
	cases := map[string]string{
		"wrong key":                  signPQ(t, other, pqKid),
		"tampered payload":           tampered,
		"signature too short":        short,
		"signature too long":         long,
		"no kid":                     signPQ(t, key, ""),
		"unknown kid":                signPQ(t, key, "someone-else"),
		"retired alg, wrong key":     forge(t, hdr("MLDSA65"), signWith(t, other, "")),
		"retired alg, context-bound": forge(t, hdr("MLDSA65"), signWith(t, key, "iam")),
		"retired alg, no kid":        forge(t, map[string]any{"alg": "MLDSA65", "typ": "JWT"}, signWith(t, key, "")),
		"alg none":                   forge(t, hdr("none"), nil),
		"HS256":                      forge(t, hdr("HS256"), func([]byte) []byte { return make([]byte, 32) }),
		"context-bound sig":          forge(t, hdr("ML-DSA-65"), signWith(t, key, "iam")),
	}
	for name, raw := range cases {
		if _, err := v.VerifyRaw(raw); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
}

// A JWKS entry that is neither an AKP ML-DSA-65 key nor the first MLDSA form
// resolves to NO key. It must not fail the set: the valid key beside it still
// verifies.
func TestRetiredAndMalformedJWKsResolveNoKey(t *testing.T) {
	key := newKey(t)
	good := authz.PublicJWK(pqKid, key.PublicKey())
	// RSA, EC and OKP members of the set: the refusal is the key type's.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaN := b64.EncodeToString(rsaKey.N.Bytes())
	ecXY := b64.EncodeToString(ecKey.X.FillBytes(make([]byte, 32)))
	bad := []map[string]any{
		{"kty": "MLDSA", "kid": pqKid, "use": "sig", "alg": "MLDSA65", "x": good.Pub[:len(good.Pub)-4]},
		{"kty": "MLDSA", "kid": pqKid, "use": "sig", "alg": "ML-DSA-65", "x": good.Pub},
		{"kty": "AKP", "kid": pqKid, "use": "sig", "alg": "MLDSA65", "pub": good.Pub},
		{"kty": "AKP", "kid": pqKid, "use": "sig", "pub": good.Pub},
		{"kty": "AKP", "kid": pqKid, "use": "enc", "alg": "ML-DSA-65", "pub": good.Pub},
		{"kty": "AKP", "kid": pqKid, "use": "sig", "alg": "ML-DSA-65", "pub": good.Pub[:len(good.Pub)-4]},
		{"kty": "AKP", "kid": pqKid, "use": "sig", "alg": "ML-DSA-65", "pub": good.Pub + "="},
		{"kty": "RSA", "kid": pqKid, "use": "sig", "alg": "RS256", "n": rsaN, "e": "AQAB"},
		{"kty": "EC", "kid": pqKid, "use": "sig", "alg": "ES256", "crv": "P-256", "x": ecXY, "y": ecXY},
		{"kty": "OKP", "kid": pqKid, "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": ecXY},
	}
	raw := signPQ(t, key, pqKid)
	for i, jwk := range bad {
		body, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
		if _, err := publish(t, body).VerifyRaw(raw); err == nil {
			t.Errorf("bad jwk %d (%v) verified a token", i, jwk)
		}
	}
	both, _ := json.Marshal(map[string]any{"keys": []any{bad[0], authz.PublicJWK("other", key.PublicKey())}})
	if _, err := publish(t, both).VerifyRaw(signPQ(t, key, "other")); err != nil {
		t.Errorf("a retired entry in the set denied the valid key beside it: %v", err)
	}
}

// The classical algorithms are not read at all: a token signed with one is refused
// even when its matching public key is published, in the JWK form that algorithm
// has always had. The key set must not matter, so each case publishes one.
func TestClassicalTokensAreRefused(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		method jwt.SigningMethod
		key    any
		jwk    map[string]any
	}{
		{"RS256", jwt.SigningMethodRS256, rsaKey, map[string]any{
			"kty": "RSA", "alg": "RS256",
			"n": b64.EncodeToString(rsaKey.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
		}},
		{"ES256", jwt.SigningMethodES256, ecKey, map[string]any{
			"kty": "EC", "alg": "ES256", "crv": "P-256",
			"x": b64.EncodeToString(ecKey.X.FillBytes(make([]byte, 32))),
			"y": b64.EncodeToString(ecKey.Y.FillBytes(make([]byte, 32))),
		}},
		{"EdDSA", jwt.SigningMethodEdDSA, edKey, map[string]any{
			"kty": "OKP", "alg": "EdDSA", "crv": "Ed25519", "x": b64.EncodeToString(edPub),
		}},
	}
	for _, c := range cases {
		tok := jwt.NewWithClaims(c.method, pqClaims())
		tok.Header["kid"] = pqKid
		raw, err := tok.SignedString(c.key)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		c.jwk["kid"], c.jwk["use"] = pqKid, "sig"
		body, _ := json.Marshal(map[string]any{"keys": []any{c.jwk}})
		if _, err := publish(t, body).VerifyRaw(raw); err == nil {
			t.Errorf("%s token accepted", c.name)
		}
	}
}

// The first spelling IAM issued is read until its tokens have expired everywhere:
// header alg "MLDSA65", the key published as kty "MLDSA" with the raw public key in
// x. Every token IAM signs has this shape today.
func TestRetiredSpellingIsAccepted(t *testing.T) {
	key, other := newKey(t), newKey(t)
	set := func(k *mldsa.PrivateKey) []byte {
		body, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
			"kty": "MLDSA", "kid": pqKid, "use": "sig", "alg": "MLDSA65", "x": b64.EncodeToString(k.PublicKey().Bytes()),
		}}})
		return body
	}
	retired := forge(t, map[string]any{"alg": "MLDSA65", "kid": pqKid, "typ": "JWT"}, signWith(t, key, ""))

	claims, err := publish(t, set(key)).VerifyRaw(retired)
	if err != nil {
		t.Fatalf("retired-spelling token refused: %v", err)
	}
	if claims.Subject != "uuid-alice" {
		t.Fatalf("claims = %+v", claims)
	}
	// A retired-form key still verifies a token in the registered form, and the
	// retired label verifies against a key published in the registered form.
	if _, err := publish(t, set(key)).VerifyRaw(signPQ(t, key, pqKid)); err != nil {
		t.Errorf("registered-form token refused under a retired-form key: %v", err)
	}
	if _, err := publish(t, akpSet(t, key)).VerifyRaw(retired); err != nil {
		t.Errorf("retired-label token refused under a registered-form key: %v", err)
	}
	if _, err := publish(t, set(other)).VerifyRaw(retired); err == nil {
		t.Error("retired-spelling token accepted under another key")
	}
}

// Whoever can answer a plain http fetch chooses the keys the edge trusts.
func TestKeysURLRefusesPlainHTTP(t *testing.T) {
	const dflt = "https://hanzo.id/v1/iam/.well-known/jwks"
	t.Setenv("AUTH_JWKS_URL", "")
	if got := KeysURL("AUTH_JWKS_URL", dflt); got != dflt {
		t.Fatalf("KeysURL = %q, want the default", got)
	}
	for _, bad := range []string{"http://iam.hanzo.svc/v1/iam/.well-known/jwks", "https:///jwks", "hanzo.id/jwks"} {
		t.Setenv("AUTH_JWKS_URL", bad)
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was accepted", bad)
				}
			}()
			ConfigFromEnv()
		}()
	}
}
