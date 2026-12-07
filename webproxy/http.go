// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/net/http/httpauth"
	"cloudeng.io/net/netutil"
	"cloudeng.io/sync/errgroup"
)

type httpHandler struct {
	policy    *PolicyStore
	dialer    *PolicyDialer
	transport *http.Transport
	mitm      *mitmManager
	auth      httpauth.Authenticator
	metrics   proxyMetrics
}

func newHTTPHandler(store *PolicyStore, dialer *PolicyDialer, auth httpauth.Authenticator, mitmCfg *MITMConfig, metrics proxyMetrics) *httpHandler {
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		Proxy:                 nil, // prevent recursive proxy loops
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	if mitmCfg != nil && mitmCfg.UpstreamTLSConfig != nil {
		tr.TLSClientConfig = mitmCfg.UpstreamTLSConfig.Clone()
	}
	return &httpHandler{
		policy:    store,
		dialer:    dialer,
		transport: tr,
		auth:      auth,
		metrics:   metrics,
	}
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var ok bool
	if r, ok = h.checkAuth(w, r); !ok {
		return
	}
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handleHTTP(w, r)
}

func (h *httpHandler) checkAuth(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if h.auth == nil {
		return r, true
	}
	// Requests arriving over an already-authenticated MITM CONNECT tunnel do not
	// repeat outer proxy authentication (whereas direct TLS/mTLS proxy requests
	// have targetHostFromContext == "" and are authenticated here).
	if r.TLS != nil && targetHostFromContext(r.Context()) != "" {
		return r, true
	}
	authReq, wrote, err := httpauth.AuthenticateRequest(w, r, h.auth)
	if err != nil {
		h.metrics.denied(r.Context())
		ctxlog.Warn(r.Context(), "webproxy: proxy authentication failed", "method", r.Method, "error", err)
		if !wrote {
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		}
		return r, false
	}
	return authReq, true
}

func (h *httpHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	host, port, err := netutil.SplitHostPortDefault(r.Host, "443")
	if err != nil {
		h.metrics.denied(ctx)
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}

	p := h.policy.Get()
	if err := p.CheckTarget(host, port); err != nil {
		h.denyRequest(w, r, host, err)
		return
	}
	// Resolve and validate IPs before establishing the CONNECT tunnel so
	// SSRF / denied-IP targets are rejected with 403 immediately.
	addrs, err := h.dialer.resolveCheckedIPs(ctx, p, "tcp", host)
	if err != nil {
		h.denyOrGatewayError(w, r, host, err)
		return
	}

	if h.mitm != nil {
		h.handleMITMConnect(w, r, host)
		return
	}

	upstream, err := h.dialer.dialValidatedAddrs(ctx, "tcp", addrs, port)
	if err != nil {
		h.metrics.errors(ctx)
		ctxlog.Error(ctx, "webproxy: CONNECT upstream dial failed", "host", host, "port", port, "error", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	clientConn, err := hijackConnect(w)
	if err != nil {
		_ = upstream.Close()
		h.metrics.errors(ctx)
		return
	}

	h.metrics.allowed(ctx)
	ctxlog.Info(ctx, "webproxy: CONNECT allowed", "host", host, "port", port)
	tunnelBidirectional(clientConn, upstream)
}

func (h *httpHandler) handleMITMConnect(w http.ResponseWriter, r *http.Request, host string) {
	ctx := r.Context()
	clientConn, err := hijackConnect(w)
	if err != nil {
		h.metrics.errors(ctx)
		return
	}
	if err := h.mitm.listener.enqueue(&mitmConn{Conn: clientConn, targetHost: host}); err != nil {
		_ = clientConn.Close()
		h.metrics.errors(ctx)
		return
	}
	h.metrics.allowed(ctx)
	ctxlog.Info(ctx, "webproxy: MITM CONNECT established", "host", host)
}

func hijackConnect(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return nil, err
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if buf != nil && buf.Reader.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: buf.Reader}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func tunnelBidirectional(a, b net.Conn) {
	defer func() {
		_ = a.Close()
		_ = b.Close()
	}()
	var g errgroup.T
	g.Go(func() error {
		_, err := io.Copy(a, b)
		closeWrite(a)
		return err
	})
	g.Go(func() error {
		_, err := io.Copy(b, a)
		closeWrite(b)
		return err
	})
	_ = g.Wait()
}

func closeWrite(c net.Conn) {
	type writeCloser interface {
		CloseWrite() error
	}
	if wc, ok := c.(writeCloser); ok {
		_ = wc.CloseWrite()
	}
}

func (h *httpHandler) handleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	outReq, effURL, host, port, err := prepareOutgoingRequest(r)
	if err != nil {
		h.metrics.denied(ctx)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	p := h.policy.Get()
	if err := p.CheckTarget(host, port); err != nil {
		h.denyRequest(w, r, effURL, err)
		return
	}
	if err := p.CheckURL(effURL); err != nil {
		h.denyRequest(w, r, effURL, err)
		return
	}

	resp, err := h.transport.RoundTrip(outReq) //nolint:gosec // G704: outbound target was checked by Policy and PolicyDialer.
	if err != nil {
		h.denyOrGatewayError(w, r, effURL, err)
		return
	}
	defer resp.Body.Close()

	if err := h.writeFilteredResponse(w, r, p, effURL, resp); err != nil {
		ctxlog.Debug(ctx, "webproxy: response error", "url", effURL, "error", err)
	}
}

func prepareOutgoingRequest(r *http.Request) (outReq *http.Request, effURL, host string, port int, err error) {
	scheme := r.URL.Scheme
	hostPort := r.URL.Host
	if r.TLS != nil {
		if scheme == "" {
			scheme = "https"
		}
		if hostPort == "" {
			hostPort = r.Host
		}
		if hostPort == "" {
			hostPort = targetHostFromContext(r.Context())
		}
	} else {
		if scheme != "http" && scheme != "https" {
			return nil, "", "", 0, fmt.Errorf("unsupported or non-proxy request scheme %q", scheme)
		}
		if hostPort == "" {
			return nil, "", "", 0, errors.New("missing proxy target host")
		}
		if r.Host != "" && !strings.EqualFold(r.Host, hostPort) {
			return nil, "", "", 0, errors.New("mismatched Host header and request URL host")
		}
	}

	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	host, port, err = netutil.SplitHostPortDefault(hostPort, defaultPort)
	if err != nil {
		return nil, "", "", 0, fmt.Errorf("%w: %v", ErrDenied, err)
	}

	out := r.Clone(r.Context())
	out.URL.Scheme = scheme
	out.URL.Host = hostPort
	out.Host = hostPort
	out.RequestURI = ""
	stripHopByHopHeaders(out.Header)
	return out, out.URL.String(), host, port, nil
}

func (h *httpHandler) writeFilteredResponse(w http.ResponseWriter, r *http.Request, p *Policy, effURL string, resp *http.Response) error {
	ctx := r.Context()
	if err := p.CheckResponseHeaders(resp); err != nil {
		h.denyRequest(w, r, effURL, err)
		return err
	}

	if p.needsBodyBuffering() || (p.maxResponseBytes > 0 && resp.ContentLength < 0 && p.maxResponseBytes <= p.maxInspectBytes) {
		return h.writeBufferedResponse(w, r, p, effURL, resp)
	}
	if p.needsPrefixSniff() || (p.hasContentTypeRules() && resp.Header.Get("Content-Type") == "") {
		return h.writeSniffedResponse(w, r, p, effURL, resp)
	}

	h.metrics.allowed(ctx)
	ctxlog.Info(ctx, "webproxy: request allowed", "method", r.Method, "url", effURL, "status", resp.StatusCode)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	return copyWithMaxBytes(w, resp.Body, p.maxResponseBytes)
}

func copyWithMaxBytes(w http.ResponseWriter, body io.Reader, maxBytes int64) error {
	if maxBytes <= 0 {
		_, err := io.Copy(w, body)
		return err
	}
	n, err := io.Copy(w, io.LimitReader(body, maxBytes+1))
	if err != nil {
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("%w: streamed response exceeded max %d bytes", ErrDenied, maxBytes)
	}
	return nil
}

func (h *httpHandler) writeBufferedResponse(w http.ResponseWriter, r *http.Request, p *Policy, effURL string, resp *http.Response) error {
	ctx := r.Context()
	limit := p.maxInspectBytes
	if p.maxResponseBytes > 0 && p.maxResponseBytes < limit {
		limit = p.maxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		h.metrics.errors(ctx)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return err
	}
	if int64(len(data)) > limit {
		denial := fmt.Errorf("%w: response body exceeds inspection/size limit %d", ErrDenied, limit)
		h.denyRequest(w, r, effURL, denial)
		return denial
	}
	if err := p.InspectBodyPrefix(resp.Header.Get("Content-Type"), data); err != nil {
		h.denyRequest(w, r, effURL, err)
		return err
	}
	if err := p.InspectBody(data); err != nil {
		h.denyRequest(w, r, effURL, err)
		return err
	}

	h.metrics.allowed(ctx)
	ctxlog.Info(ctx, "webproxy: request allowed", "method", r.Method, "url", effURL, "status", resp.StatusCode)
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(resp.StatusCode)
	_, err = io.Copy(w, bytes.NewReader(data))
	return err
}

func (h *httpHandler) writeSniffedResponse(w http.ResponseWriter, r *http.Request, p *Policy, effURL string, resp *http.Response) error {
	ctx := r.Context()
	var prefix [512]byte
	n, err := io.ReadFull(resp.Body, prefix[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		h.metrics.errors(ctx)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return err
	}
	head := prefix[:n]
	if p.maxResponseBytes > 0 && int64(n) > p.maxResponseBytes {
		denial := fmt.Errorf("%w: response size exceeds max %d", ErrDenied, p.maxResponseBytes)
		h.denyRequest(w, r, effURL, denial)
		return denial
	}
	if err := p.InspectBodyPrefix(resp.Header.Get("Content-Type"), head); err != nil {
		h.denyRequest(w, r, effURL, err)
		return err
	}

	h.metrics.allowed(ctx)
	ctxlog.Info(ctx, "webproxy: request allowed", "method", r.Method, "url", effURL, "status", resp.StatusCode)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if len(head) > 0 {
		if _, err := w.Write(head); err != nil { //nolint:gosec // G705: proxying validated upstream bytes to client.
			return err
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	var remaining int64
	if p.maxResponseBytes > 0 {
		remaining = p.maxResponseBytes - int64(len(head))
	}
	return copyWithMaxBytes(w, resp.Body, remaining)
}

func (h *httpHandler) denyRequest(w http.ResponseWriter, r *http.Request, target string, err error) {
	ctx := r.Context()
	h.metrics.denied(ctx)
	ctxlog.Warn(ctx, "webproxy: request blocked", "method", r.Method, "target", target, "error", err)
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (h *httpHandler) denyOrGatewayError(w http.ResponseWriter, r *http.Request, target string, err error) {
	if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotAllowed) {
		h.denyRequest(w, r, target, err)
		return
	}
	ctx := r.Context()
	h.metrics.errors(ctx)
	ctxlog.Error(ctx, "webproxy: upstream request failed", "method", r.Method, "target", target, "error", err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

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

func stripHopByHopHeaders(hdr http.Header) {
	for _, connVal := range hdr.Values("Connection") {
		for field := range strings.SplitSeq(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				hdr.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		hdr.Del(k)
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	stripHopByHopHeaders(dst)
}
