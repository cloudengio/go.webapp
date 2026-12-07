// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudeng.io/net/http/httpauth"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webproxy"
	"github.com/things-go/go-socks5"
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

func socksUserPassAuth(wantUser, wantPass string) webproxy.SOCKS5Authenticator {
	return socks5.UserPassAuthenticator{
		Credentials: socks5.StaticCredentials{wantUser: wantPass},
	}
}

const (
	// envMode, when set to "require", fails instead of skipping if a tool is
	// missing or lacks required flags (for example LibreSSL openssl without -proxy).
	envMode = "WEBPROXY_REGRESSION"
	// envPrefix optionally points to a prefix directory whose bin subdirectory
	// is prepended to PATH. When set and envMode is empty, tools are required.
	envPrefix = "WEBPROXY_REGRESSION_PREFIX"
)

func TestMain(m *testing.M) {
	if prefix := os.Getenv(envPrefix); prefix != "" {
		bin := filepath.Join(prefix, "bin")
		if err := os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

type toolSpec struct {
	versionArgs []string
	check       func(path string) string
}

var toolSpecs = map[string]toolSpec{
	"curl":         {versionArgs: []string{"--version"}},
	"wget":         {versionArgs: []string{"--version"}, check: checkWget},
	"openssl":      {versionArgs: []string{"version"}, check: checkOpenSSL},
	"proxychains4": {check: checkProxychains},
	"python3":      {versionArgs: []string{"--version"}},
}

var toolChecks sync.Map // name -> problem string

func checkWget(path string) string {
	out, err := exec.Command(path, "--version").CombinedOutput() //nolint:gosec // G204: fixed version probe on discovered binary.
	if err != nil {
		return fmt.Sprintf("%s --version failed: %v", path, err)
	}
	if !bytes.Contains(out, []byte("GNU Wget")) {
		return fmt.Sprintf("%s is not GNU Wget (%s)", path, firstLine(out))
	}
	return ""
}

func checkOpenSSL(path string) string {
	out, _ := exec.Command(path, "s_client", "-help").CombinedOutput() //nolint:gosec // G204: fixed help probe on discovered binary.
	if !bytes.Contains(out, []byte("-proxy")) {
		return path + " does not support s_client -proxy (OpenSSL 1.1.1+/3+ required; LibreSSL is unsupported)"
	}
	return ""
}

func checkProxychains(path string) string {
	// proxychains4 exits non-zero with usage text when invoked without args,
	// so verify the binary exists and is executable.
	info, err := os.Stat(path)
	if err != nil {
		return err.Error()
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return path + " is not executable"
	}
	return ""
}

func firstLine(b []byte) string {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return strings.TrimSpace(string(line))
}

func checkTool(name string) string {
	if v, ok := toolChecks.Load(name); ok {
		return v.(string)
	}
	problem := func() string {
		path, err := exec.LookPath(name)
		if err != nil {
			return name + " not found in PATH"
		}
		spec, ok := toolSpecs[name]
		if !ok {
			return name + " has no entry in toolSpecs"
		}
		if spec.check != nil {
			if p := spec.check(path); p != "" {
				return p
			}
		}
		return ""
	}()
	toolChecks.Store(name, problem)
	return problem
}

func toolsRequired() bool {
	switch os.Getenv(envMode) {
	case "require":
		return true
	case "":
		return os.Getenv(envPrefix) != ""
	default:
		return false
	}
}

func requireTools(t *testing.T, names ...string) {
	t.Helper()
	if testing.Short() {
		t.Skip("regression tests are skipped in -short mode")
	}
	var problems []string
	for _, name := range names {
		if p := checkTool(name); p != "" {
			problems = append(problems, p)
		}
	}
	if len(problems) == 0 {
		return
	}
	msg := "proxy regression tools unavailable: " + strings.Join(problems, "; ") +
		" (set " + envMode + "=require on CI runners where tools are installed)"
	if toolsRequired() {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

func runCmd(t *testing.T, extraEnv []string, name string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: regression suite executes curated tools.
	cmd.Env = mergedEnv(extraEnv)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func mustRunCmd(t *testing.T, extraEnv []string, name string, args ...string) (stdout, stderr string) {
	t.Helper()
	stdout, stderr, err := runCmd(t, extraEnv, name, args...)
	if err != nil {
		t.Fatalf("%s %s failed: %v\nstdout:\n%s\nstderr:\n%s",
			name, strings.Join(args, " "), err, stdout, stderr)
	}
	return stdout, stderr
}

func cleanProxyEnv(extra []string) []string {
	strip := map[string]bool{
		"HTTP_PROXY": true, "http_proxy": true,
		"HTTPS_PROXY": true, "https_proxy": true,
		"ALL_PROXY": true, "all_proxy": true,
		"NO_PROXY": true, "no_proxy": true,
	}
	out := make([]string, 0, len(os.Environ())+len(extra))
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strip[k] {
			continue
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func mergedEnv(extra []string) []string {
	return cleanProxyEnv(extra)
}

func TestReferenceTools(t *testing.T) {
	names := make([]string, 0, len(toolSpecs))
	for k := range toolSpecs {
		names = append(names, k)
	}
	slices.Sort(names)
	requireTools(t, names...)
	for _, name := range names {
		path, _ := exec.LookPath(name)
		ver := "(no version flag)"
		if args := toolSpecs[name].versionArgs; len(args) > 0 {
			out, _ := exec.Command(path, args...).CombinedOutput() //nolint:gosec // G204: version probe on discovered binary.
			ver = firstLine(out)
		}
		t.Logf("%-14s %s (%s)", name, path, ver)
	}
}

type testUpstream struct {
	server    *httptest.Server
	port      string
	caFile    string
	tlsConfig *tls.Config
}

func loopbackLookup(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch strings.ToLower(host) {
	case "allowed.example", "alt.example", "direct.example":
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	case "rebind.example":
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("169.254.169.254"),
		}, nil
	case "v6local.example":
		return []netip.Addr{netip.MustParseAddr("::1")}, nil
	default:
		return nil, fmt.Errorf("no such host %q", host)
	}
}

func writeCertPEMFile(t *testing.T, name string, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newUpstreamHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			http.Error(w, "hop-by-hop proxy header leaked upstream", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/echo-headers":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"host":%q,"proxy_auth":%q}`, r.Host, r.Header.Get("Proxy-Authorization")) //nolint:gosec // G705: test JSON echo handler.
		case "/admin":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"admin":true}`))
		case "/secret":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"leak":"TOP_SECRET"}`))
		case "/spoof":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>spoofed</body></html>"))
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
		case "/chunked-big":
			w.Header().Set("Content-Type", "application/json")
			flusher, _ := w.(http.Flusher)
			chunk := []byte(strings.Repeat("a", 512))
			for range 6 {
				_, _ = w.Write(chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case "/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain text"))
		default:
			http.NotFound(w, r)
		}
	})
}

func startHTTPUpstream(t *testing.T) *testUpstream {
	t.Helper()
	srv := httptest.NewServer(newUpstreamHandler())
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &testUpstream{server: srv, port: u.Port()}
}

func startHTTPSUpstream(t *testing.T) *testUpstream {
	t.Helper()
	serverTLS, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "",
		webapp.WithSelfSignedHosts("allowed.example", "alt.example", "127.0.0.1"),
	)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(newUpstreamHandler())
	srv.TLS = serverTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	leaf := serverTLS.Certificates[0].Leaf
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &testUpstream{
		server:    srv,
		port:      u.Port(),
		caFile:    writeCertPEMFile(t, "upstream-ca.pem", leaf),
		tlsConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}
}

type runningProxy struct {
	srv      *webproxy.Server
	httpAddr string
	httpURL  string
	socks    string
}

func startProxy(t *testing.T, cfg webproxy.PolicyConfig, opts ...webproxy.Option) *runningProxy {
	t.Helper()
	srv, err := webproxy.NewServer(t.Context(), cfg, opts...)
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
			t.Errorf("proxy Serve: %v", err)
		}
	})
	return &runningProxy{
		srv:      srv,
		httpAddr: httpLn.Addr().String(),
		httpURL:  "http://" + httpLn.Addr().String(),
		socks:    socksLn.Addr().String(),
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
