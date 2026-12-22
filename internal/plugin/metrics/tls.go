//go:build go1.14

package metrics

import "crypto/tls"

var (
	tlsVersion = map[uint16]string{
		tls.VersionTLS13: "VersionTLS13",
	}

	tlsCipherSuite = map[uint16]string{
		tls.TLS_AES_128_GCM_SHA256:       "TLS_AES_128_GCM_SHA256",
		tls.TLS_AES_256_GCM_SHA384:       "TLS_AES_256_GCM_SHA384",
		tls.TLS_CHACHA20_POLY1305_SHA256: "TLS_CHACHA20_POLY1305_SHA256",
	}
)
