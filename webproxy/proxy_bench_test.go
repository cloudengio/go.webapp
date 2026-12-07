// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webproxy"
	"golang.org/x/net/proxy"
)

type benchUpstream struct {
	httpPort  string
	httpsPort string
	roots     *x509.CertPool
}

func startBenchUpstreams(b *testing.B, payload []byte) benchUpstream {
	b.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/payload":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	httpSrv := httptest.NewServer(handler)
	b.Cleanup(httpSrv.Close)
	hu, err := url.Parse(httpSrv.URL)
	if err != nil {
		b.Fatal(err)
	}

	serverTLS, err := webapp.TLSConfigUsingSelfSignedCert(b.Context(), nil, "",
		webapp.WithSelfSignedHosts("allowed.example", "127.0.0.1"),
	)
	if err != nil {
		b.Fatal(err)
	}
	httpsSrv := httptest.NewUnstartedServer(handler)
	httpsSrv.TLS = serverTLS
	httpsSrv.StartTLS()
	b.Cleanup(httpsSrv.Close)
	hsu, err := url.Parse(httpsSrv.URL)
	if err != nil {
		b.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(serverTLS.Certificates[0].Leaf)
	return benchUpstream{
		httpPort:  hu.Port(),
		httpsPort: hsu.Port(),
		roots:     roots,
	}
}

func startBenchProxy(b *testing.B, cfg webproxy.PolicyConfig, opts ...webproxy.Option) (httpURL, socksAddr string) {
	b.Helper()
	srv, err := webproxy.NewServer(b.Context(), cfg, opts...)
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpLn.Close()
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(b.Context())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, httpLn, socksLn)
	}()
	b.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			b.Errorf("Serve: %v", err)
		}
	})
	return "http://" + httpLn.Addr().String(), socksLn.Addr().String()
}

type benchMode struct {
	name      string
	client    *http.Client
	targetURL string
}

func setupBenchModes(b *testing.B, up benchUpstream, disableKeepAlives bool, payloadSize int) []benchMode {
	b.Helper()
	maxResp := int64(payloadSize + 1024)
	inspectLimit := int64(2 << 20)
	if maxResp > inspectLimit {
		inspectLimit = maxResp
	}

	// 1. Direct HTTP baseline (no proxy).
	directTr := &http.Transport{
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(directTr.CloseIdleConnections)

	// 1b. Direct HTTPS baseline (no proxy, TLS 1.3 to upstream).
	directHTTPSTr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: up.roots, MinVersion: tls.VersionTLS13},
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(directHTTPSTr.CloseIdleConnections)

	// 2. HTTP passthrough proxy (allow-all domain/IP check, direct streaming).
	passURL, _ := startBenchProxy(b, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithLookupFunc(loopbackLookup))
	passParsed, _ := url.Parse(passURL)
	passTr := &http.Transport{
		Proxy:               http.ProxyURL(passParsed),
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(passTr.CloseIdleConnections)

	// 3. HTTP filtered proxy (domain + URL + MIME + sniff + body regex).
	filtURL, _ := startBenchProxy(b, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		DenyBodyRegexps:   []string{`TOP_SECRET`},
		SniffContentType:  true,
		MaxResponseBytes:  maxResp,
		MaxInspectBytes:   inspectLimit,
	}, webproxy.WithLookupFunc(loopbackLookup))
	filtParsed, _ := url.Parse(filtURL)
	filtTr := &http.Transport{
		Proxy:               http.ProxyURL(filtParsed),
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(filtTr.CloseIdleConnections)

	// 3b. HTTP streaming sniff proxy (domain + URL + MIME + 512B prefix sniff, no body buffering).
	sniffURL, _ := startBenchProxy(b, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		SniffContentType:  true,
		MaxResponseBytes:  maxResp,
	}, webproxy.WithLookupFunc(loopbackLookup))
	sniffParsed, _ := url.Parse(sniffURL)
	sniffTr := &http.Transport{
		Proxy:               http.ProxyURL(sniffParsed),
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(sniffTr.CloseIdleConnections)

	// 4. HTTPS CONNECT tunnel passthrough.
	tunURL, _ := startBenchProxy(b, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
	}, webproxy.WithLookupFunc(loopbackLookup))
	tunParsed, _ := url.Parse(tunURL)
	tunTr := &http.Transport{
		Proxy:               http.ProxyURL(tunParsed),
		TLSClientConfig:     &tls.Config{RootCAs: up.roots, MinVersion: tls.VersionTLS13},
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(tunTr.CloseIdleConnections)

	// 5. HTTPS CONNECT MITM with policy inspection.
	caCert, err := webproxy.NewMITMCA()
	if err != nil {
		b.Fatal(err)
	}
	mitmRoots := x509.NewCertPool()
	mitmRoots.AddCert(caCert.Leaf)
	mitmURL, _ := startBenchProxy(b, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		DenyBodyRegexps:   []string{`TOP_SECRET`},
		SniffContentType:  true,
		MaxResponseBytes:  maxResp,
		MaxInspectBytes:   inspectLimit,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithMITM(webproxy.MITMConfig{
			CACert:            caCert,
			UpstreamTLSConfig: &tls.Config{RootCAs: up.roots, MinVersion: tls.VersionTLS13},
		}),
	)
	mitmParsed, _ := url.Parse(mitmURL)
	mitmTr := &http.Transport{
		Proxy:               http.ProxyURL(mitmParsed),
		TLSClientConfig:     &tls.Config{RootCAs: mitmRoots, MinVersion: tls.VersionTLS13},
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(mitmTr.CloseIdleConnections)

	// 6. SOCKS5 (socks5h remote DNS).
	_, socksAddr := startBenchProxy(b, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
	}, webproxy.WithLookupFunc(loopbackLookup))
	socksURL, _ := url.Parse("socks5h://" + socksAddr)
	dialer, err := proxy.FromURL(socksURL, proxy.Direct)
	if err != nil {
		b.Fatal(err)
	}
	ctxDialer := dialer.(proxy.ContextDialer)
	socksTr := &http.Transport{
		DialContext:         ctxDialer.DialContext,
		DisableKeepAlives:   disableKeepAlives,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
	}
	b.Cleanup(socksTr.CloseIdleConnections)

	return []benchMode{
		{
			name:      "http-direct",
			client:    &http.Client{Transport: directTr},
			targetURL: "http://127.0.0.1:" + up.httpPort + "/payload",
		},
		{
			name:      "https-direct",
			client:    &http.Client{Transport: directHTTPSTr},
			targetURL: "https://127.0.0.1:" + up.httpsPort + "/payload",
		},
		{
			name:      "http-passthrough",
			client:    &http.Client{Transport: passTr},
			targetURL: "http://allowed.example:" + up.httpPort + "/payload",
		},
		{
			name:      "http-sniff",
			client:    &http.Client{Transport: sniffTr},
			targetURL: "http://allowed.example:" + up.httpPort + "/payload",
		},
		{
			name:      "http-filtered",
			client:    &http.Client{Transport: filtTr},
			targetURL: "http://allowed.example:" + up.httpPort + "/payload",
		},
		{
			name:      "https-tunnel",
			client:    &http.Client{Transport: tunTr},
			targetURL: "https://allowed.example:" + up.httpsPort + "/payload",
		},
		{
			name:      "https-mitm",
			client:    &http.Client{Transport: mitmTr},
			targetURL: "https://allowed.example:" + up.httpsPort + "/payload",
		},
		{
			name:      "socks5",
			client:    &http.Client{Transport: socksTr},
			targetURL: "http://allowed.example:" + up.httpPort + "/payload",
		},
	}
}

func makeJSONPayload(n int) []byte {
	const prefix = `{"data":"`
	const suffix = `"}`
	if n <= len(prefix)+len(suffix) {
		return []byte(`{"status":"ok"}`)
	}
	buf := make([]byte, n)
	copy(buf, prefix)
	copy(buf[len(prefix):n-len(suffix)], bytes.Repeat([]byte("a"), n-len(prefix)-len(suffix)))
	copy(buf[n-len(suffix):], suffix)
	return buf
}

func doBenchGet(b *testing.B, client *http.Client, targetURL string, wantLen int) {
	b.Helper()
	resp, err := client.Get(targetURL)
	if err != nil {
		b.Fatalf("GET %s: %v", targetURL, err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		b.Fatalf("read body %s: %v", targetURL, err)
	}
	if resp.StatusCode != http.StatusOK || int(n) != wantLen {
		b.Fatalf("GET %s: status=%d len=%d, want 200/%d", targetURL, resp.StatusCode, n, wantLen)
	}
}

// BenchmarkProxyLatency measures per-request round-trip latency across direct
// baseline and all proxy modes on reused keep-alive connections and fresh
// per-request connections (capture with -count=10 and compare against
// mode=direct using benchstat to observe additional proxy latency).
func BenchmarkProxyLatency(b *testing.B) {
	payload := makeJSONPayload(64)
	up := startBenchUpstreams(b, payload)

	for _, connMode := range []struct {
		name              string
		disableKeepAlives bool
	}{
		{"keepalive", false},
		{"newconn", true},
	} {
		b.Run(connMode.name, func(b *testing.B) {
			modes := setupBenchModes(b, up, connMode.disableKeepAlives, len(payload))
			for _, m := range modes {
				b.Run("mode="+m.name, func(b *testing.B) {
					// Warm up the connection/tunnel (and MITM leaf cache) outside timing.
					doBenchGet(b, m.client, m.targetURL, len(payload))
					b.ReportAllocs()
					b.SetBytes(int64(len(payload)))
					for b.Loop() {
						doBenchGet(b, m.client, m.targetURL, len(payload))
					}
				})
			}
		})
	}
}

// BenchmarkProxyThroughput measures sustained byte throughput (MB/s via
// SetBytes) sequentially and concurrently across direct baseline and proxy modes
// for larger payloads.
func BenchmarkProxyThroughput(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20} {
		payload := makeJSONPayload(size)
		up := startBenchUpstreams(b, payload)
		modes := setupBenchModes(b, up, false, len(payload))

		for _, m := range modes {
			b.Run(fmt.Sprintf("seq/size=%d/mode=%s", size, m.name), func(b *testing.B) {
				doBenchGet(b, m.client, m.targetURL, len(payload))
				b.ReportAllocs()
				b.SetBytes(int64(len(payload)))
				for b.Loop() {
					doBenchGet(b, m.client, m.targetURL, len(payload))
				}
			})

			b.Run(fmt.Sprintf("parallel/size=%d/mode=%s", size, m.name), func(b *testing.B) {
				doBenchGet(b, m.client, m.targetURL, len(payload))
				b.ReportAllocs()
				b.SetBytes(int64(len(payload)))
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						doBenchGet(b, m.client, m.targetURL, len(payload))
					}
				})
			})
		}
	}
}
