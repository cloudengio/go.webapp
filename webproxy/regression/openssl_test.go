// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"cloudeng.io/webapp/webproxy"
)

func runCmdWithInput(t *testing.T, extraEnv []string, stdin string, name string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: regression suite executes curated tools.
	cmd.Env = mergedEnv(extraEnv)
	cmd.Stdin = strings.NewReader(stdin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func TestOpenSSLProxyConnectAndMITM(t *testing.T) {
	requireTools(t, "openssl")
	up := startHTTPSUpstream(t)

	t.Run("passthrough-connect", func(t *testing.T) {
		p := startProxy(t, webproxy.PolicyConfig{
			AllowDomains:    []string{"allowed.example"},
			AllowPrivateIPs: true,
			AllowPorts:      []int{mustPort(t, up.port)},
		}, webproxy.WithLookupFunc(loopbackLookup))

		req := "GET /ok HTTP/1.1\r\nHost: allowed.example:" + up.port + "\r\nConnection: close\r\n\r\n"
		stdout, stderr, err := runCmdWithInput(t, nil, req, "openssl",
			"s_client",
			"-proxy", p.httpAddr,
			"-connect", "allowed.example:"+up.port,
			"-servername", "allowed.example",
			"-CAfile", up.caFile,
			"-verify_return_error",
			"-quiet",
		)
		if err != nil {
			t.Fatalf("openssl passthrough CONNECT failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, `{"status":"ok"}`) {
			t.Fatalf("expected upstream payload in stdout, got:\n%s", stdout)
		}

		// Denied host must be rejected during CONNECT tunnel setup.
		blockedOut, blockedErr, err := runCmdWithInput(t, nil, req, "openssl",
			"s_client",
			"-proxy", p.httpAddr,
			"-connect", "blocked.example:"+up.port,
			"-servername", "blocked.example",
			"-CAfile", up.caFile,
			"-verify_return_error",
		)
		if err == nil {
			t.Fatalf("expected openssl CONNECT to blocked.example to fail; stdout:\n%s\nstderr:\n%s", blockedOut, blockedErr)
		}
	})

	t.Run("mitm-certificate-and-filtering", func(t *testing.T) {
		caCert, err := webproxy.NewMITMCA()
		if err != nil {
			t.Fatal(err)
		}
		mitmCAFile := writeCertPEMFile(t, "openssl-mitm-ca.pem", caCert.Leaf)
		p := startProxy(t, webproxy.PolicyConfig{
			AllowDomains:    []string{"allowed.example"},
			AllowPrivateIPs: true,
			DenyURLRegexps:  []string{`/admin`},
		},
			webproxy.WithLookupFunc(loopbackLookup),
			webproxy.WithMITM(webproxy.MITMConfig{
				CACert:            caCert,
				UpstreamTLSConfig: up.tlsConfig,
			}),
		)

		okReq := "GET /ok HTTP/1.1\r\nHost: allowed.example:" + up.port + "\r\nConnection: close\r\n\r\n"
		stdout, stderr, err := runCmdWithInput(t, nil, okReq, "openssl",
			"s_client",
			"-proxy", p.httpAddr,
			"-connect", "allowed.example:"+up.port,
			"-servername", "allowed.example",
			"-CAfile", mitmCAFile,
			"-verify_return_error",
			"-ign_eof",
		)
		if err != nil {
			t.Fatalf("openssl MITM CONNECT failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "Verify return code: 0 (ok)") {
			t.Errorf("expected verified MITM cert chain, got:\n%s", stdout)
		}
		if !strings.Contains(stdout, "CN=allowed.example") && !strings.Contains(stdout, "CN = allowed.example") {
			t.Errorf("expected dynamically minted CN=allowed.example in certificate output:\n%s", stdout)
		}
		if !strings.Contains(stdout, `{"status":"ok"}`) {
			t.Errorf("expected /ok body in MITM response:\n%s", stdout)
		}

		// Blocked URL inside MITM must return 403 over the MITM TLS session.
		adminReq := "GET /admin HTTP/1.1\r\nHost: allowed.example:" + up.port + "\r\nConnection: close\r\n\r\n"
		adminOut, adminErr, err := runCmdWithInput(t, nil, adminReq, "openssl",
			"s_client",
			"-proxy", p.httpAddr,
			"-connect", "allowed.example:"+up.port,
			"-servername", "allowed.example",
			"-CAfile", mitmCAFile,
			"-verify_return_error",
			"-ign_eof",
			"-quiet",
		)
		if err != nil {
			t.Fatalf("openssl MITM /admin failed: %v\nstdout:\n%s\nstderr:\n%s", err, adminOut, adminErr)
		}
		if !strings.Contains(adminOut, "403 Forbidden") {
			t.Fatalf("expected 403 Forbidden inside MITM tunnel, got:\n%s", adminOut)
		}
	})
}
