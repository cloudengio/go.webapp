// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/webapp/webproxy"
)

func curlStatusAndBody(t *testing.T, extraEnv []string, extraArgs ...string) (status, body string) {
	t.Helper()
	bodyFile := filepath.Join(t.TempDir(), "body.out")
	args := []string{"-sS", "--max-time", "10", "-o", bodyFile, "-w", "%{http_code}"}
	args = append(args, extraArgs...)
	out, stderr, err := runCmd(t, extraEnv, "curl", args...)
	if err != nil {
		t.Fatalf("curl %s failed: %v\nstdout: %s\nstderr: %s",
			strings.Join(args, " "), err, out, stderr)
	}
	return strings.TrimSpace(out), readFileString(t, bodyFile)
}

func TestCurlHTTPProxyAndNoProxy(t *testing.T) {
	requireTools(t, "curl")
	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowIPs:          []string{"127.0.0.1"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		DenyBodyRegexps:   []string{`TOP_SECRET`},
		SniffContentType:  true,
		MaxResponseBytes:  1024,
		MaxInspectBytes:   1024,
	}, webproxy.WithLookupFunc(loopbackLookup))

	env := []string{"http_proxy=" + p.httpURL, "NO_PROXY="}
	base := "http://allowed.example:" + up.port

	status, body := curlStatusAndBody(t, env, base+"/ok")
	if status != "200" || body != `{"status":"ok"}` {
		t.Fatalf("GET /ok: status=%s body=%q", status, body)
	}

	for _, tc := range []struct {
		name string
		url  string
	}{
		{"deny-url", base + "/admin"},
		{"deny-body", base + "/secret"},
		{"sniff-spoof", base + "/spoof"},
		{"max-bytes", base + "/big"},
		{"deny-content-type", base + "/text"},
		{"deny-domain", "http://blocked.example:" + up.port + "/ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := curlStatusAndBody(t, env, tc.url)
			if st != "403" {
				t.Errorf("GET %s: status=%s, want 403", tc.url, st)
			}
		})
	}

	// Verify NO_PROXY bypasses the proxy while non-matching hosts stay filtered.
	noProxyEnv := []string{"http_proxy=" + p.httpURL, "NO_PROXY=127.0.0.1"}
	stDirect, bodyDirect := curlStatusAndBody(t, noProxyEnv, "http://127.0.0.1:"+up.port+"/admin")
	if stDirect != "200" || bodyDirect != `{"admin":true}` {
		t.Fatalf("NO_PROXY bypass failed: status=%s body=%q", stDirect, bodyDirect)
	}
	stProxied, _ := curlStatusAndBody(t, noProxyEnv, base+"/admin")
	if stProxied != "403" {
		t.Fatalf("proxied /admin with NO_PROXY=127.0.0.1: status=%s, want 403", stProxied)
	}

	// Verify parallel requests through libcurl succeed under load.
	pArgs := []string{
		"-sS", "--parallel", "--parallel-max", "4", "--max-time", "10",
		base + "/ok", base + "/ok", base + "/ok", base + "/ok",
	}
	out, _ := mustRunCmd(t, env, "curl", pArgs...)
	if got := strings.Count(out, `{"status":"ok"}`); got != 4 {
		t.Fatalf("curl --parallel returned %d ok bodies, want 4: %q", got, out)
	}
}

func TestCurlSSRFAndRebind(t *testing.T) {
	requireTools(t, "curl")
	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: false,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithDialFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("unexpected dial in SSRF test")
		}),
	)

	env := []string{"http_proxy=" + p.httpURL, "NO_PROXY="}
	for _, target := range []string{
		"http://127.0.0.1:" + up.port + "/ok",
		"http://[::1]:" + up.port + "/ok",
		"http://169.254.169.254/latest/meta-data/",
		"http://rebind.example:" + up.port + "/ok",
		"http://v6local.example:" + up.port + "/ok",
	} {
		st, _ := curlStatusAndBody(t, env, target)
		if st != "403" {
			t.Errorf("SSRF target %s: status=%s, want 403", target, st)
		}
	}
}

func TestCurlProxyAuthAndHeaderStripping(t *testing.T) {
	requireTools(t, "curl")
	up := startHTTPUpstream(t)
	t.Run("basic-auth", func(t *testing.T) {
		p := startProxy(t, webproxy.PolicyConfig{
			AllowAll:        true,
			AllowPrivateIPs: true,
		}, webproxy.WithHTTPAuthenticator(basicHTTPAuth("bob", "hunter2")))

		env := []string{"http_proxy=" + p.httpURL, "NO_PROXY="}
		target := "http://127.0.0.1:" + up.port + "/echo-headers"

		if st, _ := curlStatusAndBody(t, env, target); st != "407" {
			t.Fatalf("unauthenticated request: status=%s, want 407", st)
		}
		if st, _ := curlStatusAndBody(t, env, "--proxy-user", "bob:wrong", target); st != "407" {
			t.Fatalf("wrong password: status=%s, want 407", st)
		}
		st, body := curlStatusAndBody(t, env,
			"--proxy-user", "bob:hunter2",
			"-H", "Proxy-Connection: keep-alive",
			target,
		)
		if st != "200" || !strings.Contains(body, `"proxy_auth":""`) {
			t.Fatalf("authenticated request: status=%s body=%q", st, body)
		}
	})

	t.Run("bearer-auth", func(t *testing.T) {
		p := startProxy(t, webproxy.PolicyConfig{
			AllowAll:        true,
			AllowPrivateIPs: true,
		}, webproxy.WithHTTPAuthenticator(bearerHTTPAuth("secret-token")))

		env := []string{"http_proxy=" + p.httpURL, "NO_PROXY="}
		target := "http://127.0.0.1:" + up.port + "/echo-headers"

		if st, _ := curlStatusAndBody(t, env, target); st != "407" {
			t.Fatalf("missing bearer token: status=%s, want 407", st)
		}
		st, body := curlStatusAndBody(t, env,
			"--proxy-header", "Proxy-Authorization: Bearer secret-token",
			target,
		)
		if st != "200" || !strings.Contains(body, `"proxy_auth":""`) {
			t.Fatalf("bearer authenticated request: status=%s body=%q", st, body)
		}
	})
}

func TestCurlHTTPSConnectAndMITM(t *testing.T) {
	requireTools(t, "curl")
	up := startHTTPSUpstream(t)

	t.Run("passthrough-connect", func(t *testing.T) {
		p := startProxy(t, webproxy.PolicyConfig{
			AllowDomains:    []string{"allowed.example"},
			AllowPrivateIPs: true,
			AllowPorts:      []int{mustPort(t, up.port)},
		}, webproxy.WithLookupFunc(loopbackLookup))

		env := []string{"HTTPS_PROXY=" + p.httpURL, "NO_PROXY="}
		st, body := curlStatusAndBody(t, env, "--cacert", up.caFile,
			"https://allowed.example:"+up.port+"/ok")
		if st != "200" || body != `{"status":"ok"}` {
			t.Fatalf("CONNECT allowed: status=%s body=%q", st, body)
		}

		_, stderr, err := runCmd(t, env, "curl", "-sS", "--max-time", "10", "--cacert", up.caFile,
			"https://blocked.example:"+up.port+"/ok")
		if err == nil {
			t.Fatal("expected CONNECT to blocked.example to fail")
		}
		if !strings.Contains(stderr, "403") {
			t.Logf("curl stderr on denied CONNECT: %s", stderr)
		}
	})

	t.Run("mitm-inspection", func(t *testing.T) {
		caCert, err := webproxy.NewMITMCA()
		if err != nil {
			t.Fatal(err)
		}
		mitmCAFile := writeCertPEMFile(t, "mitm-ca.pem", caCert.Leaf)
		p := startProxy(t, webproxy.PolicyConfig{
			AllowDomains:    []string{"allowed.example"},
			AllowPrivateIPs: true,
			DenyURLRegexps:  []string{`/admin`},
			DenyBodyRegexps: []string{`TOP_SECRET`},
		},
			webproxy.WithLookupFunc(loopbackLookup),
			webproxy.WithMITM(webproxy.MITMConfig{
				CACert:            caCert,
				UpstreamTLSConfig: up.tlsConfig,
			}),
		)

		env := []string{"HTTPS_PROXY=" + p.httpURL, "NO_PROXY="}
		base := "https://allowed.example:" + up.port

		st, body := curlStatusAndBody(t, env, "--cacert", mitmCAFile, base+"/ok")
		if st != "200" || body != `{"status":"ok"}` {
			t.Fatalf("MITM GET /ok: status=%s body=%q", st, body)
		}
		for _, blocked := range []string{"/admin", "/secret"} {
			st, _ := curlStatusAndBody(t, env, "--cacert", mitmCAFile, base+blocked)
			if st != "403" {
				t.Errorf("MITM GET %s: status=%s, want 403", blocked, st)
			}
		}
	})
}

func TestCurlSOCKS5(t *testing.T) {
	requireTools(t, "curl")
	httpUp := startHTTPUpstream(t)
	httpsUp := startHTTPSUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithSOCKS5Authenticators(socksUserPassAuth("alice", "secret")),
	)

	goodEnv := []string{"ALL_PROXY=socks5h://alice:secret@" + p.socks, "NO_PROXY="}
	st, body := curlStatusAndBody(t, goodEnv, "http://allowed.example:"+httpUp.port+"/ok")
	if st != "200" || body != `{"status":"ok"}` {
		t.Fatalf("SOCKS5 HTTP allowed: status=%s body=%q", st, body)
	}

	st, body = curlStatusAndBody(t, goodEnv, "--cacert", httpsUp.caFile,
		"https://allowed.example:"+httpsUp.port+"/ok")
	if st != "200" || body != `{"status":"ok"}` {
		t.Fatalf("SOCKS5 HTTPS allowed: status=%s body=%q", st, body)
	}

	for _, tc := range []struct {
		name string
		env  []string
		url  string
	}{
		{"wrong-auth", []string{"ALL_PROXY=socks5h://alice:wrong@" + p.socks}, "http://allowed.example:" + httpUp.port + "/ok"},
		{"no-auth", []string{"ALL_PROXY=socks5h://" + p.socks}, "http://allowed.example:" + httpUp.port + "/ok"},
		{"denied-domain", goodEnv, "http://blocked.example:" + httpUp.port + "/ok"},
		{"rebind-ssrf", goodEnv, "http://rebind.example:" + httpUp.port + "/ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := runCmd(t, tc.env, "curl", "-sS", "--max-time", "10", tc.url); err == nil {
				t.Fatalf("expected curl failure for %s", tc.name)
			}
		})
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := readFileBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
