// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/net/http/httpauth"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webproxy"
	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/proxy"
)

func basicHTTPAuth(wantUser, wantPass string) httpauth.Authenticator {
	return httpauth.AuthenticatorFunc(func(w http.ResponseWriter, r *http.Request) (context.Context, error) {
		hdr := r.Header.Get("Proxy-Authorization")
		if hdr != "" {
			tmp := &http.Request{Header: http.Header{"Authorization": []string{hdr}}}
			if u, p, ok := tmp.BasicAuth(); ok && u == wantUser && p == wantPass {
				return r.Context(), nil
			}
		}
		w.Header().Set("Proxy-Authenticate", `Basic realm="webproxy"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return nil, errors.New("invalid basic proxy credentials")
	})
}

func bearerHTTPAuth(wantToken string) httpauth.Authenticator {
	return httpauth.AuthenticatorFunc(func(w http.ResponseWriter, r *http.Request) (context.Context, error) {
		const prefix = "Bearer "
		hdr := r.Header.Get("Proxy-Authorization")
		if strings.HasPrefix(hdr, prefix) && hdr[len(prefix):] == wantToken {
			return r.Context(), nil
		}
		w.Header().Set("Proxy-Authenticate", "Bearer")
		return nil, errors.New("missing or invalid bearer token")
	})
}

type tokenSOCKS5Auth struct {
	wantToken string
}

func (a tokenSOCKS5Auth) GetCode() uint8 { return 0x80 }

func (a tokenSOCKS5Auth) Authenticate(reader io.Reader, writer io.Writer, _ string) (*socks5.AuthContext, error) {
	// Per go-socks5 Authenticator contract, select the method first before
	// reading method-specific negotiation bytes.
	if _, err := writer.Write([]byte{statute.VersionSocks5, a.GetCode()}); err != nil {
		return nil, err
	}
	// Protocol: [ver=1][len][token bytes...] -> [ver=1][status: 0=ok, 1=fail]
	var hdr [2]byte
	if _, err := io.ReadFull(reader, hdr[:]); err != nil {
		return nil, err
	}
	tok := make([]byte, hdr[1])
	if _, err := io.ReadFull(reader, tok); err != nil {
		return nil, err
	}
	if hdr[0] != 1 || string(tok) != a.wantToken {
		_, _ = writer.Write([]byte{1, 1})
		return nil, errors.New("invalid socks5 token")
	}
	if _, err := writer.Write([]byte{1, 0}); err != nil {
		return nil, err
	}
	return &socks5.AuthContext{Method: 0x80, Payload: map[string]string{"token": "verified"}}, nil
}

func startProxyServer(t *testing.T, cfg webproxy.PolicyConfig, opts ...webproxy.Option) (srv *webproxy.Server, httpURL, socksAddr string) {
	t.Helper()
	var err error
	srv, err = webproxy.NewServer(t.Context(), cfg, opts...)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpLn.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, httpLn, socksLn)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Serve: %v", err)
		}
	})

	return srv, "http://" + httpLn.Addr().String(), socksLn.Addr().String()
}

func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, body)
	_ = body.Close()
}

func envProxyClient(t *testing.T, tlsCfg *tls.Config) *http.Client {
	t.Helper()
	proxyFunc := httpproxy.FromEnvironment().ProxyFunc()
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			return proxyFunc(req.URL)
		},
		TLSClientConfig: tlsCfg,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func loopbackLookup(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch host {
	case "allowed.example":
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	case "rebind.example":
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("169.254.169.254"),
		}, nil
	default:
		return nil, fmt.Errorf("no such host %q", host)
	}
}

func newTestHTTPUpstream(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/secret":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"leak":"TOP_SECRET"}`))
		case "/spoof":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>spoofed</body></html>"))
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
		case "/admin":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"admin":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	return upstream, u.Port()
}

func TestHTTPProxyAllowDenyAndContent(t *testing.T) {
	_, port := newTestHTTPUpstream(t)

	var allowed, denied atomic.Int64
	srv, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowIPs:          []string{"127.0.0.1"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		DenyBodyRegexps:   []string{`TOP_SECRET`},
		SniffContentType:  true,
		MaxResponseBytes:  1024,
		MaxInspectBytes:   1024,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithMetrics(
			func(context.Context) { allowed.Add(1) },
			func(context.Context) { denied.Add(1) },
			nil,
		),
	)

	t.Setenv("HTTP_PROXY", proxyURL)
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("NO_PROXY", "")
	client := envProxyClient(t, nil)
	baseURL := "http://allowed.example:" + port

	resp, err := client.Get(baseURL + "/ok")
	if err != nil {
		t.Fatalf("GET /ok: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"status":"ok"}` {
		t.Fatalf("GET /ok: status=%d body=%q", resp.StatusCode, body)
	}

	for _, target := range []string{
		baseURL + "/admin",
		baseURL + "/secret",
		baseURL + "/spoof",
		baseURL + "/big",
		"http://blocked.example:" + port + "/ok",
	} {
		r, err := client.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		drainAndClose(r.Body)
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s: status=%d, want 403", target, r.StatusCode)
		}
	}

	if allowed.Load() != 1 || denied.Load() != 5 {
		t.Errorf("metrics: allowed=%d denied=%d, want 1 and 5", allowed.Load(), denied.Load())
	}

	if err := srv.ReloadPolicy(webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}
	resp, err = client.Get(baseURL + "/admin")
	if err != nil {
		t.Fatalf("GET /admin after reload: %v", err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /admin after reload: status=%d, want 200", resp.StatusCode)
	}
}

func startHTTPSUpstream(t *testing.T) (port string, roots *x509.CertPool) {
	t.Helper()
	serverTLS, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "",
		webapp.WithSelfSignedHosts("allowed.example"),
	)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("hello https"))
		case "/forbidden":
			_, _ = w.Write([]byte("forbidden path"))
		case "/leak":
			_, _ = w.Write([]byte("contains FORBIDDEN_TOKEN"))
		}
	}))
	upstream.TLS = serverTLS
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	u, _ := url.Parse(upstream.URL)
	roots = x509.NewCertPool()
	roots.AddCert(serverTLS.Certificates[0].Leaf)
	return u.Port(), roots
}

func TestHTTPSConnectTunnel(t *testing.T) {
	port, upstreamRoots := startHTTPSUpstream(t)
	_, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
		AllowPorts:      []int{mustPort(t, port)},
	}, webproxy.WithLookupFunc(loopbackLookup))

	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("NO_PROXY", "")

	client := envProxyClient(t, &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS13})
	resp, err := client.Get("https://allowed.example:" + port + "/ok")
	if err != nil {
		t.Fatalf("CONNECT allowed failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello https" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}

	if _, err := client.Get("https://denied.example:" + port + "/ok"); err == nil {
		t.Fatal("expected CONNECT to denied.example to fail")
	}
}

func TestHTTPSConnectMITM(t *testing.T) {
	port, upstreamRoots := startHTTPSUpstream(t)
	caCert, err := webproxy.NewMITMCA()
	if err != nil {
		t.Fatal(err)
	}
	mitmRoots := x509.NewCertPool()
	mitmRoots.AddCert(caCert.Leaf)

	_, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
		DenyURLRegexps:  []string{`/forbidden`},
		DenyBodyRegexps: []string{`FORBIDDEN_TOKEN`},
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithMITM(webproxy.MITMConfig{
			CACert:            caCert,
			UpstreamTLSConfig: &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS13},
		}),
	)

	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("NO_PROXY", "")

	client := envProxyClient(t, &tls.Config{RootCAs: mitmRoots, MinVersion: tls.VersionTLS13})
	base := "https://allowed.example:" + port

	resp, err := client.Get(base + "/ok")
	if err != nil {
		t.Fatalf("MITM GET /ok: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello https" {
		t.Fatalf("MITM GET /ok: %d %q", resp.StatusCode, body)
	}

	for _, blockedPath := range []string{"/forbidden", "/leak"} {
		resp, err := client.Get(base + blockedPath)
		if err != nil {
			t.Fatalf("MITM GET %s: %v", blockedPath, err)
		}
		drainAndClose(resp.Body)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("MITM GET %s: status=%d, want 403", blockedPath, resp.StatusCode)
		}
	}
}

func TestSOCKS5AndEnvAllProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("via socks5"))
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	_, _, socksAddr := startProxyServer(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
		AllowPorts:      []int{mustPort(t, u.Port())},
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithSOCKS5Authenticators(socks5.UserPassAuthenticator{
			Credentials: socks5.StaticCredentials{"alice": "secret"},
		}),
	)

	t.Setenv("ALL_PROXY", fmt.Sprintf("socks5h://alice:secret@%s", socksAddr))
	t.Setenv("NO_PROXY", "")

	allProxyURL, err := url.Parse(os.Getenv("ALL_PROXY"))
	if err != nil {
		t.Fatalf("parse ALL_PROXY: %v", err)
	}
	dialer, err := proxy.FromURL(allProxyURL, proxy.Direct)
	if err != nil {
		t.Fatalf("proxy.FromURL: %v", err)
	}
	ctxDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		t.Fatalf("expected proxy.ContextDialer, got %T", dialer)
	}
	socksTr := &http.Transport{
		DialContext: ctxDialer.DialContext,
	}
	t.Cleanup(socksTr.CloseIdleConnections)
	client := &http.Client{Transport: socksTr}

	resp, err := client.Get("http://allowed.example:" + u.Port() + "/")
	if err != nil {
		t.Fatalf("SOCKS5 GET allowed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via socks5" {
		t.Fatalf("got %q, want %q", body, "via socks5")
	}

	if _, err := client.Get("http://blocked.example:" + u.Port() + "/"); err == nil {
		t.Fatal("expected SOCKS5 request to blocked.example to fail")
	}
}

func TestHTTPProxyAuthAndAntiSmuggling(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			t.Errorf("hop-by-hop proxy headers leaked upstream: %v", r.Header)
		}
		_, _ = w.Write([]byte("authed"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	_, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithHTTPAuthenticator(basicHTTPAuth("bob", "hunter2")))

	pURL, _ := url.Parse(proxyURL)
	noAuthTr := &http.Transport{Proxy: http.ProxyURL(pURL)}
	t.Cleanup(noAuthTr.CloseIdleConnections)
	noAuthClient := &http.Client{Transport: noAuthTr}
	resp, err := noAuthClient.Get("http://127.0.0.1:" + u.Port() + "/")
	if err != nil {
		t.Fatalf("GET without auth: %v", err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status=%d, want 407", resp.StatusCode)
	}

	pURL.User = url.UserPassword("bob", "hunter2")
	authTr := &http.Transport{Proxy: http.ProxyURL(pURL)}
	t.Cleanup(authTr.CloseIdleConnections)
	authClient := &http.Client{Transport: authTr}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+u.Port()+"/", nil)
	req.Header.Set("Proxy-Connection", "keep-alive")
	resp, err = authClient.Do(req)
	if err != nil {
		t.Fatalf("GET with auth: %v", err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}

	srv, err := webproxy.NewServer(t.Context(), webproxy.PolicyConfig{AllowAll: true, AllowPrivateIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	badReq := httptest.NewRequest(http.MethodGet, "http://allowed.example/path", nil)
	badReq.Host = "other.example"
	rec := httptest.NewRecorder()
	srv.HTTPHandler().ServeHTTP(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched host status=%d, want 400", rec.Code)
	}
}

func TestPolicyDialerSSRFAndRebind(t *testing.T) {
	var dialedAddr string
	var lookupCount atomic.Int32
	srv, err := webproxy.NewServer(t.Context(), webproxy.PolicyConfig{
		AllowDomains: []string{"public.example", "rebind.example"},
		AllowIPs:     []string{"93.184.216.34"},
	},
		webproxy.WithLookupFunc(func(ctx context.Context, netw, host string) ([]netip.Addr, error) {
			lookupCount.Add(1)
			if host == "public.example" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return loopbackLookup(ctx, netw, host)
		}),
		webproxy.WithDialFunc(func(_ context.Context, _, addr string) (net.Conn, error) {
			dialedAddr = addr
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Denied domain must fail before DNS/dialing.
	if _, err := srv.DialContext(t.Context(), "tcp", "blocked.example:443"); !errors.Is(err, webproxy.ErrNotAllowed) {
		t.Fatalf("expected ErrNotAllowed, got %v", err)
	}
	if lookupCount.Load() != 0 || dialedAddr != "" {
		t.Fatalf("denied domain triggered lookup=%d or dial=%q", lookupCount.Load(), dialedAddr)
	}

	// Domain resolving to one public IP + one metadata IP must be blocked.
	if _, err := srv.DialContext(t.Context(), "tcp", "rebind.example:443"); !errors.Is(err, webproxy.ErrDenied) {
		t.Fatalf("expected ErrDenied for rebind/metadata IP, got %v", err)
	}
	if dialedAddr != "" {
		t.Fatalf("rebind target was dialed: %q", dialedAddr)
	}

	// Allowed domain dials the validated IP directly.
	conn, err := srv.DialContext(t.Context(), "tcp", "public.example:443")
	if err != nil {
		t.Fatalf("DialContext public.example: %v", err)
	}
	_ = conn.Close()
	if dialedAddr != "93.184.216.34:443" {
		t.Fatalf("dialedAddr = %q, want 93.184.216.34:443", dialedAddr)
	}
}

func TestHTTPProxySniffStreamingOnly(t *testing.T) {
	_, port := newTestHTTPUpstream(t)
	_, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowIPs:          []string{"127.0.0.1"},
		AllowPrivateIPs:   true,
		AllowContentTypes: []string{"application/json"},
		SniffContentType:  true,
		MaxResponseBytes:  1024,
	}, webproxy.WithLookupFunc(loopbackLookup))

	t.Setenv("HTTP_PROXY", proxyURL)
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("NO_PROXY", "")
	client := envProxyClient(t, nil)
	baseURL := "http://allowed.example:" + port

	resp, err := client.Get(baseURL + "/ok")
	if err != nil {
		t.Fatalf("GET /ok: %v", err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ok: status=%d, want 200", resp.StatusCode)
	}

	for _, path := range []string{"/spoof", "/big"} {
		resp, err := client.Get(baseURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		drainAndClose(resp.Body)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s: status=%d, want 403", path, resp.StatusCode)
		}
	}
}

func TestHTTPProxyBearerAuth(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked upstream: %v", r.Header)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	_, proxyURL, _ := startProxyServer(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithHTTPAuthenticator(bearerHTTPAuth("tok-123")))

	pURL, _ := url.Parse(proxyURL)
	tr := &http.Transport{Proxy: http.ProxyURL(pURL)}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	resp, err := client.Get("http://127.0.0.1:" + u.Port() + "/")
	if err != nil {
		t.Fatal(err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != "Bearer" {
		t.Fatalf("missing bearer challenge: status=%d auth=%q", resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
	}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+u.Port()+"/", nil)
	req.Header.Set("Proxy-Authorization", "Bearer tok-123")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer auth status=%d, want 200", resp.StatusCode)
	}
}

func newSelfSignedClientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func TestHTTPProxyMTLSAuth(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	proxyTLS, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "",
		webapp.WithSelfSignedHosts("127.0.0.1"),
	)
	if err != nil {
		t.Fatal(err)
	}
	clientCert := newSelfSignedClientCert(t, "proxy-client")
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientCert.Leaf)
	proxyTLS.ClientAuth = tls.RequireAndVerifyClientCert
	proxyTLS.ClientCAs = clientRoots

	proxyRoots := x509.NewCertPool()
	proxyRoots.AddCert(proxyTLS.Certificates[0].Leaf)

	srv, err := webproxy.NewServer(t.Context(), webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithHTTPAuthenticator(httpauth.AuthenticatorFunc(func(_ http.ResponseWriter, r *http.Request) (context.Context, error) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			return nil, errors.New("missing verified client cert")
		}
		return r.Context(), nil
	})))
	if err != nil {
		t.Fatal(err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, proxyTLS)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, tlsLn, nil)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Serve: %v", err)
		}
	})

	pURL, _ := url.Parse("https://" + rawLn.Addr().String())
	tr := &http.Transport{
		Proxy: http.ProxyURL(pURL),
		TLSClientConfig: &tls.Config{
			RootCAs:      proxyRoots,
			Certificates: []tls.Certificate{clientCert},
			MinVersion:   tls.VersionTLS13,
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	resp, err := (&http.Client{Transport: tr}).Get("http://127.0.0.1:" + u.Port() + "/")
	if err != nil {
		t.Fatalf("mTLS proxy request failed: %v", err)
	}
	drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS proxy status=%d, want 200", resp.StatusCode)
	}
}

func TestSOCKS5CustomAuthMethod(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("custom socks5"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	_, _, socksAddr := startProxyServer(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithSOCKS5Authenticators(tokenSOCKS5Auth{wantToken: "s3cr3t"}))

	conn, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Offer custom method 0x80 and complete custom token exchange.
	if _, err := conn.Write([]byte{5, 1, 0x80}); err != nil {
		t.Fatal(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		t.Fatal(err)
	}
	if sel != [2]byte{5, 0x80} {
		t.Fatalf("selected method=%v, want [5 0x80]", sel)
	}
	tok := []byte("s3cr3t")
	msg := append([]byte{1, byte(len(tok))}, tok...)
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil {
		t.Fatal(err)
	}
	if authRep != [2]byte{1, 0} {
		t.Fatalf("custom auth reply=%v, want [1 0]", authRep)
	}

	// Send CONNECT 127.0.0.1:<port>.
	port := mustPort(t, u.Port())
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0 {
		t.Fatalf("SOCKS5 CONNECT reply=%d, want 0", rep[1])
	}
}

func mustPort(t *testing.T, portStr string) int {
	t.Helper()
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}
