// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file/localfs"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/cookies"
	"cloudeng.io/webapp/webappcmd"
	"cloudeng.io/webapp/webauth/jwtutil"
	"cloudeng.io/webapp/webauth/jwtutil/jwtcmd"
)

func TestAlgorithm(t *testing.T) {
	for in, want := range map[string]jwtcmd.Algorithm{
		"": jwtcmd.MLDSA44, "mldsa44": jwtcmd.MLDSA44, "ML-DSA-44": jwtcmd.MLDSA44,
		"ed25519": jwtcmd.Ed25519, "EdDSA": jwtcmd.Ed25519,
	} {
		got, err := jwtcmd.Algorithm(in).Normalize()
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v, want %v", in, got, err, want)
		}
		var a jwtcmd.Algorithm
		if err := a.Set(in); err != nil || a != want {
			t.Errorf("Set(%q): got %v, %v, want %v", in, a, err, want)
		}
	}
	if err := jwtcmd.Algorithm("mldsa65").Validate(); err == nil {
		t.Errorf("expected an error for mldsa65")
	}
	if got := jwtcmd.DefaultAlgorithm.DisplayName(); got != "ML-DSA-44" {
		t.Errorf("got %q", got)
	}
}

func createKey(t *testing.T, dir string, fv jwtcmd.CreateFlags) string {
	t.Helper()
	keyFile := filepath.Join(dir, fv.KeyUser+"-"+fv.KeyID+".json")
	var out bytes.Buffer
	if err := jwtcmd.Create(t.Context(), fv, keyFile, jwtcmd.WithCreateOutput(&out)); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.Contains(out.String(), keyFile) {
		t.Errorf("unexpected output: %s", out.String())
	}
	return keyFile
}

func TestCreate(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	fv := jwtcmd.CreateFlags{KeyUser: "alice", KeyID: "k1"}
	keyFile := createKey(t, dir, fv)
	pubFile := strings.TrimSuffix(keyFile, ".json") + ".pub.json"
	for f, want := range map[string]os.FileMode{keyFile: 0600, pubFile: 0644} {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%v: mode %v, want %v", f, fi.Mode().Perm(), want)
		}
	}

	quiet := jwtcmd.WithCreateOutput(&bytes.Buffer{})
	if err := jwtcmd.Create(ctx, fv, keyFile, quiet); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("expected an error for an existing file, got %v", err)
	}
	fv.Update = true
	if err := jwtcmd.Create(ctx, fv, keyFile, quiet); err != nil {
		t.Errorf("--update: %v", err)
	}
	for _, tc := range []struct {
		fv   jwtcmd.CreateFlags
		file string
		err  string
	}{
		{jwtcmd.CreateFlags{KeyUser: "a"}, filepath.Join(dir, "x.json"), "key id is required"},
		{jwtcmd.CreateFlags{KeyID: "a"}, filepath.Join(dir, "x.json"), "key user is required"},
		{jwtcmd.CreateFlags{KeyUser: "a", KeyID: "b"}, "", "a key file, or - for stdout, is required"},
		{jwtcmd.CreateFlags{KeyUser: "a", KeyID: "b"}, filepath.Join(dir, "x.yaml"), "expected a .json file"},
		{jwtcmd.CreateFlags{KeyUser: "a", KeyID: "b", Algorithm: "mldsa65"}, filepath.Join(dir, "y.json"), "unsupported signing algorithm"},
		{jwtcmd.CreateFlags{KeyUser: "a", KeyID: "b", PublicKey: "-"}, filepath.Join(dir, "z.json"), "--public-key must name a file"},
	} {
		if err := jwtcmd.Create(ctx, tc.fv, tc.file, quiet); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%+v %q: got %v, want an error containing %q", tc.fv, tc.file, err, tc.err)
		}
	}

	// Defaults for the key id and user.
	defFile := filepath.Join(dir, "defaults.json")
	if err := jwtcmd.Create(ctx, jwtcmd.CreateFlags{}, defFile, quiet,
		jwtcmd.WithDefaultKeyID("default-id"), jwtcmd.WithDefaultKeyUser("default-user")); err != nil {
		t.Fatal(err)
	}
	ks := keys.NewInMemoryKeyStore()
	if err := jwtcmd.LoadKeys(ctx, ks, []string{defFile}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := ks.Get("default-user", "default-id"); !ok {
		t.Errorf("default key not found: %v", ks.KeySpecs())
	}
}

// createToStdout runs Create with its key file set to "-" and stdout
// replaced by a pipe, as in "jwt create - | cloudeng-keychain write item -",
// and returns what was written to stdout.
func createToStdout(t *testing.T, fv jwtcmd.CreateFlags, opts ...jwtcmd.CreateOption) ([]byte, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	done := make(chan []byte)
	go func() {
		data, _ := io.ReadAll(r)
		done <- data
	}()
	cerr := jwtcmd.Create(t.Context(), fv, "-", opts...)
	w.Close()
	return <-done, cerr
}

func TestCreateStdoutAndLoadKeys(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	quiet := jwtcmd.WithCreateOutput(&bytes.Buffer{})
	fv := jwtcmd.CreateFlags{KeyUser: "bob", KeyID: "k2", Algorithm: jwtcmd.Ed25519}
	data, err := createToStdout(t, fv, quiet)
	if err != nil {
		t.Fatal(err)
	}
	// No public key file is written by default when writing to stdout.
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("unexpected files: %v", entries)
	}
	// A local filesystem stands in for the keychain: items are file names
	// and the item holds the bytes piped to it.
	kfs := localfs.New()
	ctx := keyscmd.ContextWithKeychainFS(t.Context(), kfs, kfs)
	item := filepath.Join(dir, "keychain-item")
	if err := os.WriteFile(item, data, 0600); err != nil {
		t.Fatal(err)
	}
	// An item holding a key store is also supported.
	storeItem := filepath.Join(dir, "keychain-store")
	kw := keyscmd.NewKeyWriter(kfs)
	if err := kw.SetKeys(ctx, storeItem, false, keys.NewInfo("dave", "k4", []byte("secret"))); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "pub.json")
	fv.KeyID, fv.PublicKey = "k5", pub
	if _, err := createToStdout(t, fv, quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pub); err != nil {
		t.Errorf("public key not written: %v", err)
	}
	fileKey := createKey(t, dir, jwtcmd.CreateFlags{KeyUser: "carol", KeyID: "k3"})

	ks := keys.NewInMemoryKeyStore()
	if err := jwtcmd.LoadKeys(ctx, ks, []string{fileKey}, []string{item, storeItem}); err != nil {
		t.Fatal(err)
	}
	ctx = keys.ContextWithKeyStore(ctx, ks)
	infos, err := jwtcmd.ResolveKeys(ctx, keys.KeySpec{User: "bob", ID: "k2"}, keys.KeySpec{ID: "k3"}, keys.KeySpec{ID: "k4"})
	if err != nil || len(infos) != 3 {
		t.Fatalf("ResolveKeys: %v, %v", infos, err)
	}
	if _, err := jwtcmd.ResolveKeys(ctx, keys.KeySpec{ID: "missing"}); !errors.Is(err, jwtutil.ErrKeyNotFound) {
		t.Errorf("expected ErrKeyNotFound, got %v", err)
	}
	if _, err := jwtcmd.ResolveKeys(t.Context(), keys.KeySpec{ID: "k3"}); !errors.Is(err, jwtutil.ErrNoKeyStore) {
		t.Errorf("expected ErrNoKeyStore, got %v", err)
	}
	if err := jwtcmd.LoadKeys(t.Context(), ks, nil, []string{item}); err == nil {
		t.Errorf("expected an error for keychain items without a keychain")
	}
	if err := jwtcmd.LoadKeys(t.Context(), ks, []string{filepath.Join(dir, "missing.json")}, nil); err == nil {
		t.Errorf("expected an error for a missing file")
	}
}

func testConfigs(spec keys.KeySpec, alg jwtcmd.Algorithm) (jwtcmd.IssuerConfig, jwtcmd.VerifierConfig) {
	cookie := jwtutil.JWTCookieConfig{
		Name:             "test_jwt",
		ScopeAndDuration: cookies.ScopeAndDuration{Path: "/", Duration: time.Hour},
		Insecure:         true,
	}
	ic := jwtcmd.IssuerConfig{
		JWTCookieSignerConfig: jwtutil.JWTCookieSignerConfig{
			JWTCookieConfig: cookie,
			JWTSignerConfig: jwtutil.JWTSignerConfig{Issuer: "test-issuer", Audience: []string{"test-audience"}, Duration: time.Hour},
		},
		SigningKey: spec,
		Algorithm:  alg,
		Redirect:   "http://127.0.0.1:1/dashboard",
	}
	vc := jwtcmd.VerifierConfig{
		JWTCookieValidatorConfig: jwtutil.JWTCookieValidatorConfig{
			JWTCookieConfig:    cookie,
			JWTValidatorConfig: jwtutil.JWTValidatorConfig{Issuer: "test-issuer", Audience: []string{"test-audience"}},
		},
		VerificationKeys: []keys.KeySpec{spec},
	}
	return ic, vc
}

type issuerRun struct {
	url  chan string
	done chan error
	out  bytes.Buffer
}

func startIssuer(ctx context.Context, cfg jwtcmd.IssuerConfig, fv jwtcmd.IssuerFlags, opts ...jwtcmd.IssuerOption) *issuerRun {
	r := &issuerRun{url: make(chan string, 1), done: make(chan error, 1)}
	opts = append([]jwtcmd.IssuerOption{
		jwtcmd.WithIssuerOutput(&r.out),
		jwtcmd.WithReady(func(u string) { r.url <- u })}, opts...)
	go func() {
		r.done <- jwtcmd.RunIssuer(ctx, cfg, fv, opts...)
	}()
	return r
}

func (r *issuerRun) wait(t *testing.T) string {
	t.Helper()
	select {
	case u := <-r.url:
		return u
	case err := <-r.done:
		t.Fatalf("RunIssuer: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for the issuer")
	}
	return ""
}

func noRedirectClient(insecureTLS bool) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS}, //nolint:gosec // self-signed test certificate.
		},
	}
}

func get(t *testing.T, client *http.Client, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestRunIssuer(t *testing.T) {
	for _, alg := range []jwtcmd.Algorithm{jwtcmd.MLDSA44, jwtcmd.Ed25519} {
		t.Run(string(alg), func(t *testing.T) {
			testRunIssuer(t, alg)
		})
	}
}

func loadTestKey(t *testing.T, alg jwtcmd.Algorithm) (context.Context, keys.KeySpec) {
	t.Helper()
	spec := keys.KeySpec{User: "alice", ID: "k-" + string(alg)}
	keyFile := createKey(t, t.TempDir(), jwtcmd.CreateFlags{KeyUser: spec.User, KeyID: spec.ID, Algorithm: alg})
	ks := keys.NewInMemoryKeyStore()
	if err := jwtcmd.LoadKeys(t.Context(), ks, []string{keyFile}, nil); err != nil {
		t.Fatal(err)
	}
	return keys.ContextWithKeyStore(t.Context(), ks), spec
}

func testRunIssuer(t *testing.T, alg jwtcmd.Algorithm) {
	ctx, spec := loadTestKey(t, alg)
	ic, vc := testConfigs(spec, alg)

	run := startIssuer(ctx, ic, jwtcmd.IssuerFlags{OneShot: true, IssueRedirect: true})
	authURL := run.wait(t)
	base, _, found := strings.Cut(authURL, "/auth/")
	if !found {
		t.Fatalf("unexpected URL %q", authURL)
	}
	client := noRedirectClient(false)
	if resp := get(t, client, base+"/other"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("other path: got %v", resp.Status)
	}
	resp := get(t, client, authURL)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != ic.Redirect {
		t.Errorf("got %v, location %q", resp.Status, resp.Header.Get("Location"))
	}
	if err := <-run.done; err != nil {
		t.Fatalf("one-shot issuer: %v", err)
	}
	if !strings.Contains(run.out.String(), "Server stopped") {
		t.Errorf("unexpected output: %s", run.out.String())
	}
	checkIssuedCookie(ctx, t, resp, vc)
}

// TestRunIssuerWithSigner checks that a signer supplied by WithSigner is
// used in place of jwt_signing_key, which need not then be set, and that
// the issuer does not need a key store in its context.
func TestRunIssuerWithSigner(t *testing.T) {
	keyCtx, spec := loadTestKey(t, jwtcmd.Ed25519)
	signer, err := jwtutil.SignerForKey(keyCtx, spec)
	if err != nil {
		t.Fatal(err)
	}
	ic, vc := testConfigs(spec, jwtcmd.Ed25519)
	// Without a signing key there is no key user to take the subject from.
	ic.SigningKey = keys.KeySpec{}

	if err := jwtcmd.RunIssuer(t.Context(), ic, jwtcmd.IssuerFlags{}); err == nil || !strings.Contains(err.Error(), "jwt_signing_key") {
		t.Errorf("no signing key or signer: got %v", err)
	}

	run := startIssuer(t.Context(), ic, jwtcmd.IssuerFlags{OneShot: true},
		jwtcmd.WithSigner(signer), jwtcmd.WithDefaultSubject(spec.User))
	authURL := run.wait(t)
	resp := get(t, noRedirectClient(false), authURL)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("got %v", resp.Status)
	}
	if err := <-run.done; err != nil {
		t.Fatalf("RunIssuer: %v", err)
	}
	checkIssuedCookie(keyCtx, t, resp, vc)
}

func checkIssuedCookie(ctx context.Context, t *testing.T, resp *http.Response, vc jwtcmd.VerifierConfig) {
	t.Helper()
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == vc.Name {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("no cookie set: %v", resp.Header)
	}
	cv, err := vc.NewCookieValidator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := cv.ParseAndValidate(ctx, []byte(cookie.Value))
	if err != nil {
		t.Fatalf("validating the issued cookie: %v", err)
	}
	if sub, _ := tok.Subject(); sub != "alice" {
		t.Errorf("got subject %q, want alice", sub)
	}
	// A validator expecting a different audience rejects the cookie.
	vc.Audience = []string{"other"}
	cv, err = vc.NewCookieValidator(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cv.ParseAndValidate(ctx, []byte(cookie.Value)); err == nil {
		t.Errorf("expected a validation error for the wrong audience")
	}
}

func TestRunIssuerTLS(t *testing.T) {
	dir := t.TempDir()
	keyFile := createKey(t, dir, jwtcmd.CreateFlags{KeyUser: "alice", KeyID: "k1", Algorithm: jwtcmd.Ed25519})
	ks := keys.NewInMemoryKeyStore()
	if err := jwtcmd.LoadKeys(t.Context(), ks, []string{keyFile}, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(keys.ContextWithKeyStore(t.Context(), ks))
	defer cancel()
	ic, _ := testConfigs(keys.KeySpec{User: "alice", ID: "k1"}, jwtcmd.Ed25519)
	ic.Redirect = ""
	ic.Insecure = false
	run := startIssuer(ctx, ic, jwtcmd.IssuerFlags{
		FixedURLPath: "/fixed",
		ServerTLSFlags: webappcmd.ServerTLSFlags{
			SelfSigned: true,
			TLSPolicy:  webapp.TLSPolicyTransitional,
		},
	})
	authURL := run.wait(t)
	if !strings.HasPrefix(authURL, "https://") || !strings.HasSuffix(authURL, "/fixed") {
		t.Fatalf("unexpected URL %q", authURL)
	}
	resp := get(t, noRedirectClient(true), authURL)
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 1 || !resp.Cookies()[0].Secure {
		t.Errorf("got %v, cookies %v", resp.Status, resp.Cookies())
	}
	// The issuer's self-signed certificate defaults to ECDSA, which
	// browsers support, rather than ML-DSA.
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("no peer certificates")
	}
	if got := resp.TLS.PeerCertificates[0].PublicKeyAlgorithm; got != x509.ECDSA {
		t.Errorf("got certificate key algorithm %v, want ECDSA", got)
	}
	cancel()
	if err := <-run.done; err != nil {
		t.Errorf("RunIssuer: %v", err)
	}
}

// TestRunIssuerRejectsForeignHost checks that the issuer does not issue a
// cookie to a request whose Host header is not a loopback host on its port,
// as sent by a browser to a domain that has been re-pointed to 127.0.0.1
// (DNS rebinding), nor to a cross-site request.
func TestRunIssuerRejectsForeignHost(t *testing.T) {
	ctx, spec := loadTestKey(t, jwtcmd.Ed25519)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ic, vc := testConfigs(spec, jwtcmd.Ed25519)
	run := startIssuer(ctx, ic, jwtcmd.IssuerFlags{FixedURLPath: "/login"})
	authURL := run.wait(t)
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(u.Host)
	client := noRedirectClient(false)
	for _, tc := range []struct {
		name, host, secFetchSite string
	}{
		{"foreign host", "attacker.example:" + port, ""},
		{"foreign host without port", "attacker.example", ""},
		{"wrong port", "127.0.0.1:1", ""},
		{"cross-site", u.Host, "cross-site"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		if tc.secFetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%v: got %v, want %v", tc.name, resp.Status, http.StatusForbidden)
		}
		if len(resp.Cookies()) != 0 {
			t.Errorf("%v: unexpected cookies: %v", tc.name, resp.Cookies())
		}
	}
	// The same URL with a loopback host is served.
	for _, host := range []string{u.Host, "localhost:" + port} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%v: got %v", host, resp.Status)
			continue
		}
		checkIssuedCookie(ctx, t, resp, vc)
	}
	cancel()
	if err := <-run.done; err != nil {
		t.Errorf("RunIssuer: %v", err)
	}
}

// TestRunIssuerOneShotIgnoresNonNavigation checks that HEAD and POST
// requests and browser prefetches neither receive a cookie nor shut down a
// one-shot issuer.
func TestRunIssuerOneShotIgnoresNonNavigation(t *testing.T) {
	ctx, spec := loadTestKey(t, jwtcmd.Ed25519)
	ic, vc := testConfigs(spec, jwtcmd.Ed25519)
	run := startIssuer(ctx, ic, jwtcmd.IssuerFlags{OneShot: true})
	authURL := run.wait(t)
	client := noRedirectClient(false)
	for _, tc := range []struct {
		method, header, value string
		want                  int
	}{
		{http.MethodHead, "", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "Sec-Purpose", "prefetch", http.StatusServiceUnavailable},
		{http.MethodGet, "Sec-Purpose", "prefetch;prerender", http.StatusServiceUnavailable},
		{http.MethodGet, "Purpose", "prefetch", http.StatusServiceUnavailable},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, authURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.header != "" {
			req.Header.Set(tc.header, tc.value)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want || len(resp.Cookies()) != 0 {
			t.Errorf("%v %v=%v: got %v, cookies %v, want %v", tc.method, tc.header, tc.value, resp.Status, resp.Cookies(), tc.want)
		}
	}
	// The server is still running and issues a cookie to a GET.
	resp := get(t, client, authURL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %v", resp.Status)
	}
	checkIssuedCookie(ctx, t, resp, vc)
	if err := <-run.done; err != nil {
		t.Fatalf("one-shot issuer: %v", err)
	}
}

func TestRunIssuerErrors(t *testing.T) {
	dir := t.TempDir()
	keyFile := createKey(t, dir, jwtcmd.CreateFlags{KeyUser: "alice", KeyID: "k1"})
	ks := keys.NewInMemoryKeyStore()
	if err := jwtcmd.LoadKeys(t.Context(), ks, []string{keyFile}, nil); err != nil {
		t.Fatal(err)
	}
	ctx := keys.ContextWithKeyStore(t.Context(), ks)
	spec := keys.KeySpec{User: "alice", ID: "k1"}

	ic, _ := testConfigs(spec, jwtcmd.MLDSA44)
	// An ML-DSA-44 JWT is about 3.5KiB, so a large claim pushes the cookie
	// over the limit, which must be detected before serving.
	ic.Claims = map[string]string{"padding": strings.Repeat("x", 600)}
	err := jwtcmd.RunIssuer(ctx, ic, jwtcmd.IssuerFlags{}, jwtcmd.WithIssuerOutput(&bytes.Buffer{}))
	if !errors.Is(err, cookies.ErrCookieTooLarge) {
		t.Errorf("expected ErrCookieTooLarge, got %v", err)
	}

	ic, _ = testConfigs(spec, jwtcmd.MLDSA44)
	if err := jwtcmd.RunIssuer(ctx, ic, jwtcmd.IssuerFlags{Address: "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("expected a loopback error, got %v", err)
	}
	if err := jwtcmd.RunIssuer(ctx, ic, jwtcmd.IssuerFlags{FixedURLPath: "auth"}); err == nil {
		t.Errorf("expected an error for a relative fixed URL path")
	}
	ic.SigningKey = keys.KeySpec{User: "alice", ID: "missing"}
	if err := jwtcmd.RunIssuer(ctx, ic, jwtcmd.IssuerFlags{}); !errors.Is(err, jwtutil.ErrKeyNotFound) {
		t.Errorf("expected ErrKeyNotFound, got %v", err)
	}
	ic.SigningKey = keys.KeySpec{}
	if err := jwtcmd.RunIssuer(ctx, ic, jwtcmd.IssuerFlags{}); err == nil || !strings.Contains(err.Error(), "jwt_signing_key") {
		t.Errorf("expected a jwt_signing_key error, got %v", err)
	}
}

func TestServerURL(t *testing.T) {
	for _, tc := range []struct {
		addr string
		tls  bool
		want string
	}{
		{":8080", false, "http://127.0.0.1:8080"},
		{"127.0.0.1:1", true, "https://127.0.0.1:1"},
		{"[::1]:2", false, "http://[::1]:2"},
	} {
		if got := jwtcmd.ServerURL(tc.addr, tc.tls); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.addr, got, tc.want)
		}
	}
}
