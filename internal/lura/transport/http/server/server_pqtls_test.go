package server

import (
	"crypto/tls"
	"slices"
	"testing"

	"github.com/hanzoai/gateway/v2/internal/lura/config"
)

func TestParseTLSConfigEnforcesStrictPQTLS13(t *testing.T) {
	wantCurves := []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}

	srvCfg := ParseTLSConfig(&config.TLS{
		MinVersion:       "TLS12",
		MaxVersion:       "TLS12",
		CurvePreferences: []uint16{uint16(tls.CurveP256), uint16(tls.X25519)},
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	if srvCfg == nil {
		t.Fatal("expected non-nil server TLS config")
	}
	if srvCfg.MinVersion != tls.VersionTLS13 || srvCfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 only, got min=%#x max=%#x", srvCfg.MinVersion, srvCfg.MaxVersion)
	}
	if !slices.Equal(srvCfg.CurvePreferences, wantCurves) {
		t.Fatalf("expected PQ curves %v, got %v", wantCurves, srvCfg.CurvePreferences)
	}
	if len(srvCfg.CipherSuites) != 0 {
		t.Fatalf("expected no TLS 1.2 cipher suites, got %v", srvCfg.CipherSuites)
	}

	cliCfg := ParseClientTLSConfigWithLogger(&config.ClientTLS{
		MinVersion:       "TLS10",
		MaxVersion:       "TLS12",
		CurvePreferences: []uint16{uint16(tls.CurveP384), uint16(tls.X25519MLKEM768)},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, nil)
	if cliCfg == nil {
		t.Fatal("expected non-nil client TLS config")
	}
	if cliCfg.MinVersion != tls.VersionTLS13 || cliCfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("expected client TLS 1.3 only, got min=%#x max=%#x", cliCfg.MinVersion, cliCfg.MaxVersion)
	}
	if !slices.Equal(cliCfg.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Fatalf("expected filtered PQ curves [X25519MLKEM768], got %v", cliCfg.CurvePreferences)
	}
	if len(cliCfg.CipherSuites) != 0 {
		t.Fatalf("expected no client TLS 1.2 cipher suites, got %v", cliCfg.CipherSuites)
	}
}
