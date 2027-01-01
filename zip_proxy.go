// Copyright © 2026 Hanzo AI. MIT License.

// zip_proxy.go is the native zip (fasthttp) transport of the gateway's shared
// host/path routing table (routes.go). It shares [routeTable.resolve] with the
// legacy gin edge ([hostProxyMiddleware] in legacy_transports.go) while adding
// zero gin or Lura dependencies to the default build.
//
// Unlike bridging through fiber's net/http adaptor (which cannot hijack a
// socket and buffers streaming bodies), this transport speaks fasthttp
// natively:
//   - Protocol upgrades (WebSocket 101 Switching Protocols on /v1/realtime and
//     /v1/voice) dial upstream over TCP/TLS, forward the HTTP/1.1 upgrade
//     request with path, query string, Sec-WebSocket-*, and OpenAI-Beta headers
//     unchanged, hijack the downstream fasthttp connection with
//     HijackSetNoResponse(true), and splice bytes full-duplex with zero body
//     buffering or rewriting.
//   - HTTP and binary/SSE streaming responses (POST /v1/audio/speech audio/pcm
//     and audio/wav, text/event-stream, etc.) enable ImmediateHeaderFlush and
//     stream directly through fasthttp's chunked body writer, which flushes
//     after every read from upstream.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
	"github.com/zap-proto/zip"
)

const upgradeDialTimeout = 10 * time.Second

// backendCORSHeaders mirrors stripBackendCORS in routes.go so both edges strip
// the exact same set of upstream CORS headers.
var backendCORSHeaders = []string{
	"Access-Control-Allow-Origin",
	"Access-Control-Allow-Methods",
	"Access-Control-Allow-Headers",
	"Access-Control-Allow-Credentials",
	"Access-Control-Max-Age",
	"Access-Control-Expose-Headers",
}

// hopByHopHeaders lists RFC 7230 / RFC 2616 hop-by-hop headers removed when
// forwarding ordinary (non-upgrade) HTTP requests and responses.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// zipHostProxy returns a native zip handler backed by the shared routing table
// in routes.go. Requests matching no route fall through via c.Continue().
func zipHostProxy() zip.Handler {
	cloudAPITarget := cloudAPIURL()
	return func(c *zip.Ctx) error {
		rc := c.Fiber().RequestCtx()
		m, ok := routes.resolve(c.Host(), c.Path(), cloudAPITarget, nil)
		if !ok {
			return c.Continue()
		}
		if m.redirect != "" {
			return c.Fiber().Redirect().Status(http.StatusMovedPermanently).To(m.redirect)
		}
		if isFastHTTPUpgrade(&rc.Request) {
			return relayFastHTTPUpgrade(rc, m)
		}
		return proxyFastHTTPRequest(rc, m)
	}
}

// isFastHTTPUpgrade reports whether req is a protocol-upgrade handshake such as
// WebSocket (Upgrade header present and Connection contains token "upgrade").
func isFastHTTPUpgrade(req *fasthttp.Request) bool {
	return len(req.Header.Peek(fasthttp.HeaderUpgrade)) > 0 &&
		headerContainsToken(req.Header.Peek(fasthttp.HeaderConnection), "upgrade")
}

// headerContainsToken checks whether a comma-separated HTTP header value
// contains token (case-insensitive).
func headerContainsToken(raw []byte, token string) bool {
	for part := range strings.SplitSeq(string(raw), ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// joinUpstreamPath combines target.Path with reqPath (after optional prefix
// rewrite) using single-joining-slash semantics matching ReverseProxy.
func joinUpstreamPath(target *url.URL, reqPath, prefix, rewrite string) string {
	p := reqPath
	if rewrite != "" && strings.HasPrefix(p, prefix) {
		p = rewrite + p[len(prefix):]
	}
	if target.Path == "" || target.Path == "/" {
		return p
	}
	aSlash := strings.HasSuffix(target.Path, "/")
	bSlash := strings.HasPrefix(p, "/")
	switch {
	case aSlash && bSlash:
		return target.Path + p[1:]
	case !aSlash && !bSlash:
		return target.Path + "/" + p
	default:
		return target.Path + p
	}
}

// upstreamDialAddr returns host:port for dialing u, filling the scheme's
// default port when omitted.
func upstreamDialAddr(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return net.JoinHostPort(u.Hostname(), "443")
	default:
		return net.JoinHostPort(u.Hostname(), "80")
	}
}

// dialUpstream opens a raw TCP (or TLS for https/wss) connection to u.
func dialUpstream(u *url.URL) (net.Conn, error) {
	addr := upstreamDialAddr(u)
	dialer := &net.Dialer{Timeout: upgradeDialTimeout}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: u.Hostname(),
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
		})
	default:
		return dialer.Dial("tcp", addr)
	}
}

// relayFastHTTPUpgrade proxies an HTTP/1.1 protocol upgrade (WebSocket 101
// Switching Protocols) natively on fasthttp without buffering or rewriting.
func relayFastHTTPUpgrade(rc *fasthttp.RequestCtx, m routeMatch) error {
	up, err := dialUpstream(m.target)
	if err != nil {
		rc.SetStatusCode(http.StatusBadGateway)
		return nil
	}

	// Build outbound HTTP/1.1 upgrade request on a copy so rc.Request is not
	// mutated. Preserve raw path, raw query string (?model=...&voice=...),
	// Upgrade, Connection, Sec-WebSocket-*, OpenAI-Beta, Authorization, and
	// gateway-minted identity headers verbatim.
	var out fasthttp.Request
	rc.Request.CopyTo(&out)

	rawPath := string(rc.URI().PathOriginal())
	if rawPath == "" {
		rawPath = string(rc.URI().Path())
	}
	upPath := joinUpstreamPath(m.target, rawPath, m.prefix, m.rewrite)
	rawQuery := joinRawQuery(m.target.RawQuery, string(rc.URI().QueryString()))
	reqURI := upPath
	if rawQuery != "" {
		reqURI += "?" + rawQuery
	}
	// Reset parsedURI via SetRequestURI + UseHostHeader so out.Write(bw) does
	// not overwrite the target Host or rewritten RequestURI from the copied URI.
	out.SetRequestURI(reqURI)
	out.Header.SetHost(m.target.Host)
	out.UseHostHeader = true

	bw := bufio.NewWriter(up)
	if err := out.Write(bw); err == nil {
		err = bw.Flush()
	}
	if err != nil {
		_ = up.Close()
		rc.SetStatusCode(http.StatusBadGateway)
		return nil
	}

	br := bufio.NewReader(up)
	var head fasthttp.ResponseHeader
	if err := head.Read(br); err != nil {
		_ = up.Close()
		rc.SetStatusCode(http.StatusBadGateway)
		return nil
	}
	stripFastHTTPCORS(&head)

	if head.StatusCode() != fasthttp.StatusSwitchingProtocols {
		defer func() { _ = up.Close() }()
		copyFastHTTPResponseHeaders(&rc.Response.Header, &head)
		body, err := readUpgradeFallbackBody(br, &head)
		if err != nil {
			rc.SetStatusCode(http.StatusBadGateway)
			return nil
		}
		rc.Response.SetBody(body)
		return nil
	}

	// Preserve gateway-set CORS headers already on rc.Response.Header (from
	// zipCORS) without adding unrelated HTTP posture headers or overwriting
	// the backend's 101 Switching Protocols headers.
	for _, k := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Vary"} {
		if v := rc.Response.Header.Peek(k); len(v) > 0 && len(head.Peek(k)) == 0 {
			head.SetBytesV(k, v)
		}
	}
	switched := append([]byte(nil), head.Header()...)

	rc.HijackSetNoResponse(true)
	rc.Hijack(func(down net.Conn) {
		defer func() { _ = up.Close() }()
		defer func() { _ = down.Close() }()

		if _, err := down.Write(switched); err != nil {
			return
		}

		errc := make(chan error, 2)
		go func() {
			_, copyErr := io.Copy(up, down)
			if copyErr == nil {
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}
			errc <- copyErr
		}()
		go func() {
			_, copyErr := io.Copy(down, br)
			if copyErr == nil {
				if cw, ok := down.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}
			errc <- copyErr
		}()

		if firstErr := <-errc; firstErr == nil {
			<-errc
		}
	})
	return nil
}

// proxyFastHTTPRequest proxies a non-upgrade HTTP request to m.target with
// immediate chunked flushing for streaming media (audio/pcm, audio/wav, SSE).
func proxyFastHTTPRequest(rc *fasthttp.RequestCtx, m routeMatch) error {
	decodedPath := string(rc.URI().Path())
	upPath := joinUpstreamPath(m.target, decodedPath, m.prefix, m.rewrite)
	rawQuery := joinRawQuery(m.target.RawQuery, string(rc.URI().QueryString()))

	targetURL := &url.URL{
		Scheme:   m.target.Scheme,
		Host:     m.target.Host,
		Path:     upPath,
		RawQuery: rawQuery,
	}
	if m.rewrite == "" {
		if rawPath := string(rc.URI().PathOriginal()); rawPath != "" && rawPath != decodedPath {
			targetURL.RawPath = joinUpstreamPath(m.target, rawPath, m.prefix, "")
		}
	}

	var bodyReader io.Reader
	reqBody := rc.Request.Body()
	if len(reqBody) > 0 {
		// Copy out of fasthttp's pooled RequestCtx buffer before handing to
		// net/http.Transport so concurrent writeLoop cleanup can never race
		// with fasthttp Request.Reset().
		bodyCopy := append([]byte(nil), reqBody...)
		bodyReader = bytes.NewReader(bodyCopy)
	}

	// Never pass the pooled *fasthttp.RequestCtx as a context.Context to
	// net/http.Transport: Transport's persistConn.readLoop inspects the
	// request context asynchronously after fasthttp may already have Reset()
	// the RequestCtx. Bind an independent cancellable context to res.Body's
	// lifecycle instead.
	ctx, cancel := context.WithCancel(context.Background())
	outreq, err := http.NewRequestWithContext(ctx, string(rc.Method()), targetURL.String(), bodyReader)
	if err != nil {
		cancel()
		rc.SetStatusCode(http.StatusBadGateway)
		return nil
	}
	outreq.Host = m.target.Host
	outreq.ContentLength = int64(len(reqBody))

	// Copy inbound request headers verbatim, then strip RFC 7230 hop-by-hop
	// headers while preserving OpenAI-Beta, Authorization, and X-* headers.
	for k, v := range rc.Request.Header.All() {
		key := string(k)
		if strings.EqualFold(key, "Host") {
			continue
		}
		outreq.Header.Add(key, string(v))
	}
	stripHopByHop(outreq.Header)
	if _, ok := outreq.Header["User-Agent"]; !ok {
		outreq.Header.Set("User-Agent", "")
	}
	if remoteIP := rc.RemoteIP(); remoteIP != nil {
		clientIP := remoteIP.String()
		if prior := outreq.Header.Values("X-Forwarded-For"); len(prior) > 0 {
			clientIP = strings.Join(prior, ", ") + ", " + clientIP
		}
		outreq.Header.Set("X-Forwarded-For", clientIP)
	}

	res, err := http.DefaultTransport.RoundTrip(outreq)
	if err != nil {
		cancel()
		rc.SetStatusCode(http.StatusBadGateway)
		return nil
	}

	stripHopByHop(res.Header)
	_ = stripBackendCORS(res)

	rc.Response.SetStatusCode(res.StatusCode)
	for k, vs := range res.Header {
		for _, v := range vs {
			rc.Response.Header.Add(k, v)
		}
	}
	rc.Response.ImmediateHeaderFlush = true

	streamBody := &cancelOnCloseReadCloser{ReadCloser: res.Body, cancel: cancel}

	// Stream raw binary audio (audio/pcm, audio/wav), SSE, or unknown-length
	// bodies through fasthttp's chunked writer so every Read flushes
	// immediately onto the wire without waiting for EOF.
	if res.ContentLength < 0 || isStreamingContentType(res.Header.Get("Content-Type")) {
		rc.Response.Header.Del("Content-Length")
		rc.Response.SetBodyStream(streamBody, -1)
		return nil
	}
	rc.Response.SetBodyStream(streamBody, int(res.ContentLength))
	return nil
}

// cancelOnCloseReadCloser ties the upstream request context lifetime to the
// response body stream so cancelling/closing the fasthttp response stream
// cleanly releases upstream resources without referencing fasthttp.RequestCtx.
type cancelOnCloseReadCloser struct {
	io.ReadCloser
	once   sync.Once
	cancel context.CancelFunc
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(c.cancel)
	return err
}

func joinRawQuery(targetQuery, reqQuery string) string {
	switch {
	case targetQuery == "":
		return reqQuery
	case reqQuery == "":
		return targetQuery
	default:
		return targetQuery + "&" + reqQuery
	}
}

func stripFastHTTPCORS(h *fasthttp.ResponseHeader) {
	for _, name := range backendCORSHeaders {
		h.Del(name)
	}
}

func copyFastHTTPResponseHeaders(dst, src *fasthttp.ResponseHeader) {
	dst.SetStatusCode(src.StatusCode())
	for k, v := range src.All() {
		dst.AddBytesKV(k, v)
	}
}

func stripHopByHop(h http.Header) {
	for _, f := range h["Connection"] {
		for sf := range strings.SplitSeq(f, ",") {
			if sf = textproto.TrimString(sf); sf != "" {
				h.Del(sf)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func readUpgradeFallbackBody(br *bufio.Reader, head *fasthttp.ResponseHeader) ([]byte, error) {
	if headerContainsToken(head.Peek(fasthttp.HeaderTransferEncoding), "chunked") {
		return io.ReadAll(httputil.NewChunkedReader(br))
	}
	n := head.ContentLength()
	if n == 0 {
		return nil, nil
	}
	if n < 0 {
		return io.ReadAll(br)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
