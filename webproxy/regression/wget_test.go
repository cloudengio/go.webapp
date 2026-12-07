// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/webapp/webproxy"
)

func readFileBytes(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // G304: reads test-created output file inside t.TempDir.
}

func TestWgetHTTPAndHTTPSProxy(t *testing.T) {
	requireTools(t, "wget")
	httpUp := startHTTPUpstream(t)
	httpsUp := startHTTPSUpstream(t)
	caCert, err := webproxy.NewMITMCA()
	if err != nil {
		t.Fatal(err)
	}
	mitmCAFile := writeCertPEMFile(t, "wget-mitm-ca.pem", caCert.Leaf)

	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowIPs:          []string{"127.0.0.1"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		DenyBodyRegexps:   []string{`TOP_SECRET`},
		SniffContentType:  true,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithMITM(webproxy.MITMConfig{
			CACert:            caCert,
			UpstreamTLSConfig: httpsUp.tlsConfig,
		}),
	)

	env := []string{
		"http_proxy=" + p.httpURL,
		"https_proxy=" + p.httpURL,
		"no_proxy=",
	}
	outFile := filepath.Join(t.TempDir(), "out.json")
	mustRunCmd(t, env, "wget", "-q", "-T", "10", "-t", "1", "-O", outFile,
		"http://allowed.example:"+httpUp.port+"/ok")
	if got := readFileString(t, outFile); got != `{"status":"ok"}` {
		t.Fatalf("wget HTTP /ok body=%q", got)
	}

	// Verify HTTP denials return 403 Forbidden.
	for _, blocked := range []string{"/admin", "/secret", "/spoof", "/text"} {
		_, stderr, err := runCmd(t, env, "wget", "-T", "10", "-t", "1", "-O", os.DevNull,
			"http://allowed.example:"+httpUp.port+blocked)
		if err == nil {
			t.Fatalf("expected wget failure on %s", blocked)
		}
		if !strings.Contains(stderr, "403") {
			t.Errorf("wget %s stderr missing 403:\n%s", blocked, stderr)
		}
	}

	// Verify no_proxy bypasses the proxy directly to upstream.
	bypassFile := filepath.Join(t.TempDir(), "bypass.json")
	mustRunCmd(t, []string{
		"http_proxy=" + p.httpURL,
		"no_proxy=127.0.0.1",
	}, "wget", "-q", "-T", "10", "-t", "1", "-O", bypassFile,
		"http://127.0.0.1:"+httpUp.port+"/admin")
	if got := readFileString(t, bypassFile); got != `{"admin":true}` {
		t.Fatalf("wget no_proxy bypass body=%q", got)
	}

	// Verify HTTPS MITM with CA trust via wget.
	mitmFile := filepath.Join(t.TempDir(), "mitm.json")
	mustRunCmd(t, env, "wget", "-q", "-T", "10", "-t", "1",
		"--ca-certificate="+mitmCAFile, "-O", mitmFile,
		"https://allowed.example:"+httpsUp.port+"/ok")
	if got := readFileString(t, mitmFile); got != `{"status":"ok"}` {
		t.Fatalf("wget HTTPS MITM /ok body=%q", got)
	}

	_, stderr, err := runCmd(t, env, "wget", "-T", "10", "-t", "1",
		"--ca-certificate="+mitmCAFile, "-O", os.DevNull,
		"https://allowed.example:"+httpsUp.port+"/secret")
	if err == nil || !strings.Contains(stderr, "403") {
		t.Fatalf("wget MITM /secret: err=%v stderr=%s", err, stderr)
	}
}

func TestWgetProxyAuth(t *testing.T) {
	requireTools(t, "wget")
	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: true,
	}, webproxy.WithHTTPAuthenticator(basicHTTPAuth("bob", "hunter2")))

	env := []string{"http_proxy=" + p.httpURL, "no_proxy="}
	target := "http://127.0.0.1:" + up.port + "/echo-headers"

	_, stderr, err := runCmd(t, env, "wget", "-T", "10", "-t", "1", "-O", os.DevNull, target)
	if err == nil || !strings.Contains(stderr, "407") {
		t.Fatalf("expected 407 without credentials: err=%v stderr=%s", err, stderr)
	}

	outFile := filepath.Join(t.TempDir(), "auth.json")
	mustRunCmd(t, env, "wget", "-q", "-T", "10", "-t", "1",
		"--proxy-user=bob", "--proxy-password=hunter2",
		"-O", outFile, target)
	if got := readFileString(t, outFile); !strings.Contains(got, `"proxy_auth":""`) {
		t.Fatalf("unexpected echo-headers body: %q", got)
	}
}
