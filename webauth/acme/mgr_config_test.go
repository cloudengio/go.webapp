// Copyright 2021 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package acme_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/devtest"
	"cloudeng.io/webapp/webauth/acme"
	"golang.org/x/crypto/acme/autocert"
)

// helloWithConn returns a *tls.ClientHelloInfo with a non-nil Conn, as is
// required for the RemoteAddr() call made by the code under test when it
// rejects a hello for not supporting ECDSA.
func helloWithConn(t *testing.T, serverName string, opts ...func(*tls.ClientHelloInfo)) *tls.ClientHelloInfo {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	hello := &tls.ClientHelloInfo{
		ServerName: serverName,
		Conn:       serverConn,
	}
	for _, opt := range opts {
		opt(hello)
	}
	return hello
}

var (
	ecdsaCipherSuite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	rsaCipherSuite   = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
)

func TestSupportsECDSA(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hello *tls.ClientHelloInfo
		want  bool
	}{
		{
			name:  "no information at all",
			hello: &tls.ClientHelloInfo{},
			want:  false,
		},
		{
			name: "ecdsa cipher suite present",
			hello: &tls.ClientHelloInfo{
				CipherSuites: []uint16{rsaCipherSuite, ecdsaCipherSuite},
			},
			want: true,
		},
		{
			name: "only rsa cipher suites",
			hello: &tls.ClientHelloInfo{
				CipherSuites: []uint16{rsaCipherSuite},
			},
			want: false,
		},
		{
			name: "rsa-only signature schemes short-circuits despite ecdsa cipher suite",
			hello: &tls.ClientHelloInfo{
				SignatureSchemes: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PKCS1WithSHA256},
				CipherSuites:     []uint16{ecdsaCipherSuite},
			},
			want: false,
		},
		{
			name: "ecdsa signature scheme and matching cipher suite",
			hello: &tls.ClientHelloInfo{
				SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
				CipherSuites:     []uint16{ecdsaCipherSuite},
			},
			want: true,
		},
		{
			name: "unsupported curve despite ecdsa cipher suite",
			hello: &tls.ClientHelloInfo{
				SupportedCurves: []tls.CurveID{tls.CurveP384},
				CipherSuites:    []uint16{ecdsaCipherSuite},
			},
			want: false,
		},
		{
			name: "supported curve and matching cipher suite",
			hello: &tls.ClientHelloInfo{
				SupportedCurves: []tls.CurveID{tls.CurveP256},
				CipherSuites:    []uint16{ecdsaCipherSuite},
			},
			want: true,
		},
		{
			name: "tls 1.3 only, ecdsa signature scheme, no P-256 key exchange",
			hello: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{tls.VersionTLS13},
				SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256},
				SupportedCurves:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
				CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
			},
			want: true,
		},
		{
			name: "tls 1.3 only, no ecdsa signature scheme",
			hello: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{tls.VersionTLS13},
				SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tls.MLDSA65},
				CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
			},
			want: false,
		},
		{
			name: "tls 1.3 only, P-384 but not P-256 signature scheme",
			hello: &tls.ClientHelloInfo{
				SupportedVersions: []uint16{tls.VersionTLS13},
				SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384},
				CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
			},
			want: false,
		},
		{
			name: "tls 1.3 suites without tls 1.3 version",
			hello: &tls.ClientHelloInfo{
				SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
				CipherSuites:     []uint16{tls.TLS_AES_128_GCM_SHA256},
			},
			want: false,
		},
		{name: "nil hello", hello: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := acme.SupportsECDSA(tc.hello); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSupportsPostQuantum(t *testing.T) {
	tls12, tls13 := []uint16{tls.VersionTLS12}, []uint16{tls.VersionTLS13, tls.VersionTLS12}

	if acme.SupportsMLDSA(nil) || acme.SupportsMLKEM(nil) {
		t.Error("nil hello should not support any post-quantum algorithms")
	}

	for _, tc := range []struct {
		scheme   tls.SignatureScheme
		versions []uint16
		want     bool
	}{
		{tls.MLDSA44, tls13, true},
		{tls.MLDSA65, tls13, true},
		{tls.MLDSA87, tls13, true},
		{tls.ECDSAWithP256AndSHA256, tls13, false},
		{tls.MLDSA65, tls12, false},
	} {
		hello := &tls.ClientHelloInfo{
			SupportedVersions: tc.versions,
			SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tc.scheme},
		}
		if got := acme.SupportsMLDSA(hello); got != tc.want {
			t.Errorf("SupportsMLDSA: %v %v: got %v, want %v", tc.scheme, tc.versions, got, tc.want)
		}
	}

	for _, tc := range []struct {
		curve    tls.CurveID
		versions []uint16
		want     bool
	}{
		{tls.X25519MLKEM768, tls13, true},
		{tls.SecP256r1MLKEM768, tls13, true},
		{tls.SecP384r1MLKEM1024, tls13, true},
		{tls.MLKEM1024, tls13, true},
		{tls.CurveP256, tls13, false},
		{tls.X25519MLKEM768, tls12, false},
	} {
		hello := &tls.ClientHelloInfo{
			SupportedVersions: tc.versions,
			SupportedCurves:   []tls.CurveID{tls.X25519, tc.curve},
		}
		if got := acme.SupportsMLKEM(hello); got != tc.want {
			t.Errorf("SupportsMLKEM: %v %v: got %v, want %v", tc.curve, tc.versions, got, tc.want)
		}
	}
}

// TestGetCertificateTLS13Autocert verifies that autocert itself selects an
// ECDSA certificate for real, TLS 1.3 only, clients. The cache contains only
// an ECDSA certificate, so the handshake fails if autocert asks for an RSA one.
func TestGetCertificateTLS13Autocert(t *testing.T) {
	for _, allowRSA := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow-rsa-%v", allowRSA), func(t *testing.T) {
			testGetCertificateTLS13Autocert(t, allowRSA)
		})
	}
}

func testGetCertificateTLS13Autocert(t *testing.T, allowRSA bool) {
	ctx := t.Context()
	const host = "www.example.com"
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cache := autocert.DirCache(filepath.Join(dir, "cache"))
	certFile := cacheCert(t, cache, host, host, key)
	// Use an unreachable ACME service so that no certificates can be issued.
	mgr, err := acme.NewAutocertManager(cache, acme.AutocertConfig{
		Provider:             "https://127.0.0.1:1/dir",
		AllowRSACertificates: allowRSA,
	}, host)
	if err != nil {
		t.Fatal(err)
	}

	var supportsMLDSA, supportsMLKEM bool
	var curve tls.CurveID
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		curve = r.TLS.CurveID
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Prevent httptest from using its own certificate.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			supportsMLDSA, supportsMLKEM = acme.SupportsMLDSA(hello), acme.SupportsMLKEM(hello)
			return mgr.TLSConfig(), nil
		},
	}
	server.StartTLS()
	defer server.Close()

	for _, curves := range [][]tls.CurveID{
		webapp.StrictCurves,
		{tls.X25519MLKEM768, tls.X25519}, // no P-256.
	} {
		client, err := webapp.NewHTTPClient(ctx, webapp.WithCustomCAPEMFile(certFile),
			webapp.WithTLSPolicy(webapp.TLSPolicyStrict))
		if err != nil {
			t.Fatal(err)
		}
		transport := client.Transport.(*http.Transport)
		transport.TLSClientConfig.ServerName = host
		transport.TLSClientConfig.CurvePreferences = curves
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("%v: %v", curves, err)
		}
		resp.Body.Close()
		if !supportsMLDSA || !supportsMLKEM {
			t.Errorf("%v: got mldsa %v, mlkem %v, want true for both", curves, supportsMLDSA, supportsMLKEM)
		}
		if got, want := curve, tls.X25519MLKEM768; got != want {
			t.Errorf("%v: got %v, want %v", curves, got, want)
		}
	}
}

// cacheCert stores a self signed certificate for host in the cache, in the
// format used by autocert, and returns the name of a file containing it.
func cacheCert(t *testing.T, cache autocert.Cache, cacheKey, host string, key crypto.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := devtest.NewSelfSignedCert(certFile, keyFile,
		devtest.CertPrivateKey(key), devtest.CertDNSHosts(host)); err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Put(t.Context(), cacheKey, slices.Concat(keyPEM, certPEM)); err != nil {
		t.Fatal(err)
	}
	return certFile
}

// TestManagerGetCertificateAllowRSASelection verifies that, when RSA
// certificates are allowed, they are used only for clients that do not support
// ECDSA. Both types of certificate are cached.
func TestManagerGetCertificateAllowRSASelection(t *testing.T) {
	const host = "www.example.com"
	cache := autocert.DirCache(t.TempDir())
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cacheCert(t, cache, host, host, ecdsaKey)
	cacheCert(t, cache, host+"+rsa", host, rsaKey) // the key used by autocert.
	mgr, err := acme.NewAutocertManager(cache, acme.AutocertConfig{
		Provider:             "https://127.0.0.1:1/dir",
		AllowRSACertificates: true,
	}, host)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaScheme := []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256}
	rsaScheme := []tls.SignatureScheme{tls.PSSWithSHA256}
	tls13Suite := []uint16{tls.TLS_AES_128_GCM_SHA256}
	for _, tc := range []struct {
		name    string
		version uint16
		schemes []tls.SignatureScheme
		suites  []uint16
		want    x509.PublicKeyAlgorithm
	}{
		{"tls 1.3 ecdsa", tls.VersionTLS13, ecdsaScheme, tls13Suite, x509.ECDSA},
		{"tls 1.3 rsa", tls.VersionTLS13, rsaScheme, tls13Suite, x509.RSA},
		{"tls 1.2 ecdsa", tls.VersionTLS12, ecdsaScheme, []uint16{ecdsaCipherSuite}, x509.ECDSA},
		{"tls 1.2 rsa", tls.VersionTLS12, ecdsaScheme, []uint16{rsaCipherSuite}, x509.RSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hello := helloWithConn(t, host, func(h *tls.ClientHelloInfo) {
				h.SupportedVersions = []uint16{tc.version}
				h.SignatureSchemes = tc.schemes
				h.CipherSuites = tc.suites
			})
			cert, err := mgr.GetCertificate(hello)
			if err != nil {
				t.Fatal(err)
			}
			if got := cert.Leaf.PublicKeyAlgorithm; got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGetCertificateECDSAOnly(t *testing.T) {
	wantCert := &tls.Certificate{}
	var calledWith *tls.ClientHelloInfo
	getCert := acme.GetCertificateECDSAOnly(func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		calledWith = hello
		return wantCert, nil
	})

	t.Run("ecdsa supported", func(t *testing.T) {
		calledWith = nil
		hello := helloWithConn(t, "example.com", func(h *tls.ClientHelloInfo) {
			h.CipherSuites = []uint16{ecdsaCipherSuite}
		})
		cert, err := getCert(hello)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cert != wantCert {
			t.Errorf("got %v, want %v", cert, wantCert)
		}
		if calledWith != hello {
			t.Error("wrapped getCert was not called with the supplied hello")
		}
	})

	t.Run("ecdsa not supported", func(t *testing.T) {
		calledWith = nil
		hello := helloWithConn(t, "example.com", func(h *tls.ClientHelloInfo) {
			h.CipherSuites = []uint16{rsaCipherSuite}
		})
		_, err := getCert(hello)
		if err == nil || !strings.Contains(err.Error(), "does not support ECDSA certificates") {
			t.Errorf("got %v, want an ECDSA-unsupported error", err)
		}
		if calledWith != nil {
			t.Error("wrapped getCert should not have been called")
		}
	})
}

func TestFlags(t *testing.T) {
	ctx := context.Background()
	cl := acme.ServiceFlags{}
	flagSet := &flag.FlagSet{}
	err := flags.RegisterFlagsInStruct(flagSet, "subcmd", &cl, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = flagSet.Parse([]string{
		"--acme-renew-before=1h",
		"--acme-tls-policy=strict",
		"--acme-email=foo@bar"})
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := acme.NewAutocertManager(autocert.DirCache(t.TempDir()), cl.AutocertConfig(), "login.domain", "allowed-domain-a", "allowed-domain-b")
	if err != nil {
		t.Fatal(err)
	}

	hostPolicy := mgr.HostPolicy
	for _, host := range []string{"login.domain", "allowed-domain-a", "allowed-domain-b"} {
		if err := hostPolicy(ctx, host); err != nil {
			t.Fatalf("unexpected error for host %v: %v", host, err)
		}
	}

	err = hostPolicy(ctx, "not-there")
	if err == nil || !strings.Contains(err.Error(), `host "not-there" not configured in HostWhitelist`) {
		t.Errorf("missing or unexpected error: %v", err)
	}

	if got, want := cl.AutocertConfig().TLSPolicy, webapp.TLSPolicyStrict; got != want {
		t.Errorf("got %v, want %v", got, want)
	}

	if got, want := cl.AutocertConfig().ClientTLSPolicy, webapp.TLSPolicyTransitional; got != want {
		t.Errorf("got %v, want %v", got, want)
	}

	if err := flagSet.Parse([]string{"--acme-tls-policy=transitional", "--acme-client-tls-policy=strict"}); err != nil {
		t.Fatal(err)
	}
	cfg := cl.AutocertConfig()
	if got, want := cfg.TLSPolicy, webapp.TLSPolicyTransitional; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, want := cfg.ClientTLSPolicy, webapp.TLSPolicyStrict; got != want {
		t.Errorf("got %v, want %v", got, want)
	}

	if got, want := mgr.Client.DirectoryURL, acme.LetsEncryptStaging; got != want {
		t.Errorf("got %v, want %v", got, want)
	}

	if got, want := mgr.RenewBefore, time.Hour; got != want {
		t.Errorf("got %v, want %v", got, want)
	}

}

// newTestManager creates a Manager with no allowed hosts, so that any call to
// the underlying autocert.Manager.GetCertificate that gets past the
// AllowRSACertificates check fails fast (on HostPolicy, before any network
// access) with a distinctly different error than the ECDSA-rejection one,
// making it possible to tell which check, if any, rejected the request.
func newTestManager(t *testing.T, allowRSA bool) *acme.Manager {
	t.Helper()
	mgr, err := acme.NewAutocertManager(autocert.DirCache(t.TempDir()), acme.AutocertConfig{
		AllowRSACertificates: allowRSA,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mgr
}

func TestManagerGetCertificateRefusesRSAWhenNotAllowed(t *testing.T) {
	mgr := newTestManager(t, false)

	hello := helloWithConn(t, "test.example.com", func(h *tls.ClientHelloInfo) {
		h.CipherSuites = []uint16{rsaCipherSuite}
	})
	_, err := mgr.GetCertificate(hello)
	if err == nil || !strings.Contains(err.Error(), "does not support ECDSA certificates") {
		t.Errorf("got %v, want an ECDSA-unsupported error", err)
	}
}

func TestManagerGetCertificateAllowsECDSAWhenNotAllowingRSA(t *testing.T) {
	mgr := newTestManager(t, false)

	// The client does support ECDSA, so the RSA check should pass and the
	// request should fall through to the underlying autocert.Manager, which
	// fails fast on HostPolicy since no hosts are configured.
	hello := helloWithConn(t, "test.example.com", func(h *tls.ClientHelloInfo) {
		h.CipherSuites = []uint16{ecdsaCipherSuite}
	})
	_, err := mgr.GetCertificate(hello)
	if err == nil || strings.Contains(err.Error(), "does not support ECDSA certificates") {
		t.Errorf("got %v, want a HostWhitelist error, not an ECDSA-unsupported error", err)
	}
	if !strings.Contains(err.Error(), "not configured in HostWhitelist") {
		t.Errorf("got %v, want a HostWhitelist error", err)
	}
}

func TestManagerGetCertificateAllowsRSAWhenAllowed(t *testing.T) {
	mgr := newTestManager(t, true)

	// AllowRSACertificates is true, so even an RSA-only client should fall
	// through to the underlying autocert.Manager without being rejected for
	// lacking ECDSA support, and fail fast on HostPolicy instead.
	hello := helloWithConn(t, "test.example.com", func(h *tls.ClientHelloInfo) {
		h.CipherSuites = []uint16{rsaCipherSuite}
	})
	_, err := mgr.GetCertificate(hello)
	if err == nil || strings.Contains(err.Error(), "does not support ECDSA certificates") {
		t.Errorf("got %v, want a HostWhitelist error, not an ECDSA-unsupported error", err)
	}
	if !strings.Contains(err.Error(), "not configured in HostWhitelist") {
		t.Errorf("got %v, want a HostWhitelist error", err)
	}
}

func TestManagerTLSConfigWiresGetCertificate(t *testing.T) {
	mgr := newTestManager(t, false)

	cfg := mgr.TLSConfig()
	if cfg.GetCertificate == nil {
		t.Fatal("cfg.GetCertificate is nil")
	}

	hello := helloWithConn(t, "test.example.com", func(h *tls.ClientHelloInfo) {
		h.CipherSuites = []uint16{rsaCipherSuite}
	})
	_, err := cfg.GetCertificate(hello)
	if err == nil || !strings.Contains(err.Error(), "does not support ECDSA certificates") {
		t.Errorf("got %v, want an ECDSA-unsupported error", err)
	}
}

// TestManagerTLSConfigKeyExchange verifies, using real handshakes, the TLS
// versions and key exchange groups accepted by the manager's tls.Config.
func TestManagerTLSConfigKeyExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := devtest.NewSelfSignedCert(certFile, keyFile, devtest.CertPrivateKey(key)); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := devtest.CertPoolForTesting(certFile)
	if err != nil {
		t.Fatal(err)
	}
	var serverCfg *tls.Config
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return serverCfg, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	for _, cfg := range []acme.AutocertConfig{{TLSPolicy: "bad"}, {ClientTLSPolicy: "bad"}} {
		if _, err := acme.NewAutocertManager(autocert.DirCache(dir), cfg); err == nil {
			t.Error("expected an error for an unknown policy")
		}
	}

	strict, transitional := webapp.TLSPolicyStrict, webapp.TLSPolicyTransitional
	for _, tc := range []struct {
		policy     webapp.TLSPolicy
		curve      tls.CurveID
		maxVersion uint16
		errMsg     string
	}{
		{strict, tls.X25519MLKEM768, tls.VersionTLS13, ""},
		{strict, tls.SecP256r1MLKEM768, tls.VersionTLS13, ""},
		{strict, tls.SecP384r1MLKEM1024, tls.VersionTLS13, ""},
		{strict, tls.MLKEM1024, tls.VersionTLS13, ""},
		{strict, tls.CurveP384, tls.VersionTLS13, ""},
		{strict, tls.X25519, tls.VersionTLS13, "handshake failure"},
		{strict, tls.CurveP256, tls.VersionTLS13, "handshake failure"},
		{strict, tls.CurveP384, tls.VersionTLS12, "protocol version"},
		{transitional, tls.X25519MLKEM768, tls.VersionTLS13, ""},
		{transitional, tls.X25519, tls.VersionTLS13, ""},
		{"", tls.CurveP384, tls.VersionTLS13, ""},
		{"", tls.X25519, tls.VersionTLS13, ""},
		{"", tls.CurveP256, tls.VersionTLS13, ""},
		{"", tls.CurveP384, tls.VersionTLS12, "protocol version"},
	} {
		mgr, err := acme.NewAutocertManager(autocert.DirCache(dir), acme.AutocertConfig{TLSPolicy: tc.policy})
		if err != nil {
			t.Fatal(err)
		}
		serverCfg = mgr.TLSConfig()
		serverCfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{
			RootCAs:          pool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tc.maxVersion,
			CurvePreferences: []tls.CurveID{tc.curve},
		})
		if tc.errMsg != "" {
			if err == nil {
				conn.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tc.errMsg) {
				t.Errorf("%v %v: got %v, want error containing %q", tc.curve, tls.VersionName(tc.maxVersion), err, tc.errMsg)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", tc.curve, err)
			continue
		}
		if got, want := conn.ConnectionState().CurveID, tc.curve; got != want {
			t.Errorf("got %v, want %v", got, want)
		}
		conn.Close()
	}
}
