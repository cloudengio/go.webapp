// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"cloudeng.io/file"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/devtest"
	"gopkg.in/yaml.v3"
)

func TestLoadOrCreateSelfSignedCert(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	opts := []webapp.SelfSignedOption{
		webapp.WithSelfSignedHosts("127.0.0.1:8443", "0.0.0.0:8443"),
		webapp.WithSelfSignedOrganizations("test-org"),
		webapp.WithSelfSignedValidity(7*24*time.Hour, 24*time.Hour),
		webapp.WithSelfSignedNowFunc(func() time.Time { return now }),
	}

	// Default algorithm is ECDSA P-256 and empty cacheFile is ephemeral.
	eph1, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, "", opts...)
	if err != nil {
		t.Fatal(err)
	}
	eph2, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, "", opts...)
	if err != nil {
		t.Fatal(err)
	}
	if eph1.Leaf == nil || eph2.Leaf == nil {
		t.Fatalf("expected Leaf to be populated on ephemeral certs")
	}
	if bytes.Equal(eph1.Certificate[0], eph2.Certificate[0]) {
		t.Fatalf("expected ephemeral certs to differ")
	}

	// File-backed cache reuses the same cert until SANs/algo change or near expiry.
	cacheFile := filepath.Join(t.TempDir(), "nested", "self-signed.pem")
	first, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, opts...)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert: %v", err)
	}
	second, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, opts...)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert (cached): %v", err)
	}
	if first.Leaf == nil || second.Leaf == nil {
		t.Fatalf("expected Leaf to be populated on created and cached certs")
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatalf("expected cached cert to be reused")
	}

	leaf, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("default signature algorithm = %v, want %v", leaf.SignatureAlgorithm, x509.ECDSAWithSHA256)
	}
	if len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "test-org" {
		t.Fatalf("organization = %v, want [test-org]", leaf.Subject.Organization)
	}

	testSelfSignedCacheRefresh(t, cacheFile, first.Certificate[0], now, opts)
}

func testSelfSignedCacheRefresh(t *testing.T, cacheFile string, firstDER []byte, now time.Time, opts []webapp.SelfSignedOption) {
	t.Helper()
	expanded, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		append(opts, webapp.WithSelfSignedHosts("extra.local"))...)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstDER, expanded.Certificate[0]) {
		t.Fatalf("expected regeneration when adding extra.local SAN")
	}

	// Changing key algorithm triggers regeneration cleanly.
	mldsaCert, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		append(opts,
			webapp.WithSelfSignedHosts("extra.local"),
			webapp.WithSelfSignedKeyAlgorithm(webapp.SelfSignedKeyMLDSA65),
		)...)
	if err != nil {
		t.Fatal(err)
	}
	mldsaLeaf, err := x509.ParseCertificate(mldsaCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if mldsaLeaf.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("signature algorithm = %v, want %v", mldsaLeaf.SignatureAlgorithm, x509.MLDSA65)
	}

	// Advancing time within minRemaining triggers regeneration.
	later := now.Add(6*24*time.Hour + time.Hour)
	refreshed, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		webapp.WithSelfSignedHosts("127.0.0.1:8443", "extra.local"),
		webapp.WithSelfSignedKeyAlgorithm(webapp.SelfSignedKeyMLDSA65),
		webapp.WithSelfSignedValidity(7*24*time.Hour, 24*time.Hour),
		webapp.WithSelfSignedNowFunc(func() time.Time { return later }),
	)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mldsaCert.Certificate[0], refreshed.Certificate[0]) {
		t.Fatalf("expected regeneration when remaining lifetime < minRemaining")
	}
}

func TestSelfSignedKeyAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		alg     webapp.SelfSignedKeyAlgorithm
		wantSig x509.SignatureAlgorithm
	}{
		{"", x509.ECDSAWithSHA256},
		{"ecdsa", x509.ECDSAWithSHA256},
		{webapp.SelfSignedKeyECDSAP384, x509.ECDSAWithSHA384},
		{webapp.SelfSignedKeyEd25519, x509.PureEd25519},
		{webapp.SelfSignedKeyRSA2048, x509.SHA256WithRSA},
		{webapp.SelfSignedKeyRSA4096, x509.SHA256WithRSA},
		{webapp.SelfSignedKeyMLDSA44, x509.MLDSA44},
		{webapp.SelfSignedKeyMLDSA65, x509.MLDSA65},
		{webapp.SelfSignedKeyMLDSA87, x509.MLDSA87},
	} {
		cacheFile := filepath.Join(t.TempDir(), "cert.pem")
		cert, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, webapp.WithSelfSignedKeyAlgorithm(tc.alg))
		if err != nil {
			t.Fatalf("%q: %v", tc.alg, err)
		}
		if cert.Leaf == nil {
			t.Fatalf("%q: expected Leaf to be populated", tc.alg)
		}
		if cert.Leaf.SignatureAlgorithm != tc.wantSig {
			t.Errorf("%q: signature algorithm = %v, want %v", tc.alg, cert.Leaf.SignatureAlgorithm, tc.wantSig)
		}
		cached, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, webapp.WithSelfSignedKeyAlgorithm(tc.alg))
		if err != nil {
			t.Fatalf("%q (cached): %v", tc.alg, err)
		}
		if !bytes.Equal(cert.Certificate[0], cached.Certificate[0]) {
			t.Errorf("%q: expected cached cert to be reused", tc.alg)
		}
	}
}

func TestSelfSignedCustomKeysAndErrors(t *testing.T) {
	// Custom caller-supplied RSA and ECDSA keys work directly, independent of TLSPolicy.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, "", webapp.WithSelfSignedPrivateKey(rsaKey))
	if err != nil {
		t.Fatal(err)
	}
	if rsaCert.Leaf.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Errorf("expected KeyUsageKeyEncipherment on RSA cert")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "",
		webapp.WithSelfSignedPrivateKey(ecKey),
		webapp.WithSelfSignedTLSPolicy(webapp.TLSPolicyStrict),
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || !slices.Equal(cfg.CurvePreferences, webapp.StrictCurves) {
		t.Fatalf("unexpected strict TLS config with custom ECDSA key: min=%v curves=%v", cfg.MinVersion, cfg.CurvePreferences)
	}

	if _, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "", webapp.WithSelfSignedKeyAlgorithm("bogus")); err == nil {
		t.Fatalf("expected error for unknown key algorithm")
	}
	if _, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "", webapp.WithSelfSignedTLSPolicy("invalid")); err == nil {
		t.Fatalf("expected error for invalid TLS policy")
	}
}

func TestSelfSignedKeyAlgorithmFlagAndYAML(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want webapp.SelfSignedKeyAlgorithm
	}{
		{"", webapp.SelfSignedKeyECDSAP256},
		{"ecdsa", webapp.SelfSignedKeyECDSAP256},
		{"p256", webapp.SelfSignedKeyECDSAP256},
		{"P384", webapp.SelfSignedKeyECDSAP384},
		{"eddsa", webapp.SelfSignedKeyEd25519},
		{"rsa", webapp.SelfSignedKeyRSA2048},
		{"rsa4096", webapp.SelfSignedKeyRSA4096},
		{"ml-dsa-44", webapp.SelfSignedKeyMLDSA44},
		{"ml-dsa-65", webapp.SelfSignedKeyMLDSA65},
		{"ml-dsa-87", webapp.SelfSignedKeyMLDSA87},
	} {
		var alg webapp.SelfSignedKeyAlgorithm
		if err := alg.Set(tc.in); err != nil {
			t.Fatalf("Set(%q): %v", tc.in, err)
		}
		if alg != tc.want || alg.String() != string(tc.want) {
			t.Fatalf("Set(%q): got %q, want %q", tc.in, alg, tc.want)
		}
		if err := alg.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", alg, err)
		}
	}

	if err := webapp.SelfSignedKeyAlgorithm("bogus").Validate(); err == nil {
		t.Fatal("expected Validate error for bogus algorithm")
	}
	var flagAlg webapp.SelfSignedKeyAlgorithm
	if err := flagAlg.Set("bogus"); err == nil {
		t.Fatal("expected Set error for bogus algorithm")
	}

	type doc struct {
		Alg webapp.SelfSignedKeyAlgorithm `yaml:"alg"`
	}
	var parsed doc
	if err := yaml.Unmarshal([]byte("alg: ml-dsa-65\n"), &parsed); err != nil {
		t.Fatalf("UnmarshalYAML: %v", err)
	}
	if parsed.Alg != webapp.SelfSignedKeyMLDSA65 {
		t.Fatalf("UnmarshalYAML: got %q, want %q", parsed.Alg, webapp.SelfSignedKeyMLDSA65)
	}
	if err := yaml.Unmarshal([]byte("alg: [not-a-string]\n"), &parsed); err == nil {
		t.Fatal("expected UnmarshalYAML decode error for sequence")
	}
	if err := yaml.Unmarshal([]byte("alg: unknown\n"), &parsed); err == nil {
		t.Fatal("expected UnmarshalYAML error for unknown algorithm")
	}
}

func TestSelfSignedPrivateKeyCachingAndHandshake(t *testing.T) {
	_, edKey1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	cacheFile := filepath.Join(t.TempDir(), "custom-key.pem")
	first, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		webapp.WithSelfSignedPrivateKey(edKey1),
		webapp.WithSelfSignedHosts("[::1]", ""),
	)
	if err != nil {
		t.Fatal(err)
	}
	second, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		webapp.WithSelfSignedPrivateKey(edKey1),
		webapp.WithSelfSignedHosts("[::1]"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("expected cached cert with matching custom private key to be reused")
	}
	if !slices.ContainsFunc(first.Leaf.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.IPv6loopback) }) {
		t.Fatalf("expected IPv6 loopback in SANs: %v", first.Leaf.IPAddresses)
	}

	third, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
		webapp.WithSelfSignedPrivateKey(mldsaKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Certificate[0], third.Certificate[0]) {
		t.Fatal("expected regeneration when custom private key changed")
	}
	if eq, ok := third.Leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(mldsaKey.Public()) {
		t.Fatal("expected regenerated cert to match new ML-DSA private key")
	}

	// Verify TLSConfigUsingSelfSignedCert works in a real TLS handshake.
	cfg, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, cacheFile,
		webapp.WithSelfSignedPrivateKey(mldsaKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(cfg.Certificates[0].Leaf)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("TLS handshake with self-signed server failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func encodeCertAndKey(t *testing.T, der []byte, key crypto.Signer) []byte {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// TestSelfSignedCacheNotReplaced verifies that files that were not created
// as a self-signed certificate cache are never modified.
func TestSelfSignedCacheNotReplaced(t *testing.T) {
	rootCert, rootKey := newCert(t, "test-ca", true, nil, nil)
	leafCert, leafKey := newCert(t, "localhost", false, rootCert, rootKey)
	_, keyOnly := pem.Decode(encodeCertAndKey(t, leafCert.Raw, leafKey)) // skip the certificate.

	dir := t.TempDir()
	caFile, caKeyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := devtest.NewSelfSignedCert(caFile, caKeyFile, devtest.CertIPAddresses("127.0.0.1", "::1")); err != nil {
		t.Fatal(err)
	}
	var devtestCA []byte
	for _, name := range []string{caFile, caKeyFile} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		devtestCA = append(devtestCA, data...)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"ca issued", encodeCertAndKey(t, leafCert.Raw, leafKey)},
		{"root ca", encodeCertAndKey(t, rootCert.Raw, rootKey)},
		{"key only", keyOnly},
		{"ca with the generated hosts", devtestCA},
		{"not pem", []byte("invalid pem")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheFile := filepath.Join(t.TempDir(), "cert.pem")
			if err := os.WriteFile(cacheFile, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, webapp.WithSelfSignedHosts("localhost"))
			if err == nil || !strings.Contains(err.Error(), "refusing to replace") {
				t.Errorf("missing or unexpected error: %v", err)
			}
			got, err := os.ReadFile(cacheFile)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Error("file was modified")
			}
		})
	}

	// Reading a directory always fails, regardless of the user running the test.
	if _, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, t.TempDir()); err == nil || !strings.Contains(err.Error(), "failed to read") {
		t.Errorf("missing or unexpected error: %v", err)
	}

	// Empty files can be replaced.
	cacheFile := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(cacheFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(cacheFile, cacheFile); err != nil {
		t.Error(err)
	}
}

func TestSelfSignedHosts(t *testing.T) {
	for _, tc := range []struct {
		host string
		dns  []string
		ips  []string
	}{
		{":8443", nil, nil},
		{" ", nil, nil},
		{"[]", nil, nil},
		{"[::]:8443", nil, nil},
		{" a.example.com:8443 ", []string{"a.example.com"}, nil},
		{"fe80::1%en0", nil, []string{"fe80::1"}},
		{"[fe80::1%en0]:8443", nil, []string{"fe80::1"}},
		{"10.0.0.1:80", nil, []string{"10.0.0.1"}},
		{"LOCALHOST", nil, nil},
		{"Example.COM", []string{"Example.COM"}, nil},
	} {
		t.Run(tc.host, func(t *testing.T) {
			cacheFile := filepath.Join(t.TempDir(), "cert.pem")
			first, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, webapp.WithSelfSignedHosts(tc.host))
			if err != nil {
				t.Fatal(err)
			}
			second, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile, webapp.WithSelfSignedHosts(strings.ToLower(tc.host)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
				t.Error("expected cached cert to be reused")
			}
			if got, want := first.Leaf.DNSNames, append([]string{"localhost"}, tc.dns...); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
			var ips []string
			for _, ip := range first.Leaf.IPAddresses {
				ips = append(ips, ip.String())
			}
			if got, want := ips, append([]string{"127.0.0.1", "::1"}, tc.ips...); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

var errKeychainNotFound = errors.New("keychain item not found")

type memoryKeychainFS struct {
	items    map[string][]byte
	modes    map[string]fs.FileMode
	writeErr error
}

func newMemoryKeychainFS() *memoryKeychainFS {
	return &memoryKeychainFS{
		items: make(map[string][]byte),
		modes: make(map[string]fs.FileMode),
	}
}

func (m *memoryKeychainFS) ReadFile(name string) ([]byte, error) {
	return m.ReadFileCtx(context.Background(), name)
}

func (m *memoryKeychainFS) ReadFileCtx(_ context.Context, name string) ([]byte, error) {
	data, ok := m.items[name]
	if !ok {
		return nil, errKeychainNotFound
	}
	return slices.Clone(data), nil
}

func (m *memoryKeychainFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return m.WriteFileCtx(context.Background(), name, data, perm)
}

func (m *memoryKeychainFS) WriteFileCtx(_ context.Context, name string, data []byte, perm fs.FileMode) error {
	if m.writeErr != nil {
		return m.writeErr
	}
	m.items[name] = slices.Clone(data)
	m.modes[name] = perm
	return nil
}

func (m *memoryKeychainFS) IsNotExist(err error) bool {
	return errors.Is(err, errKeychainNotFound)
}

func TestSelfSignedKeychainStore(t *testing.T) {
	store := newMemoryKeychainFS()
	const itemName = "keychain://cloudeng/self-signed-tls"

	// Explicit store creates, writes mode 0600, and reuses the cached cert.
	first, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), store, itemName,
		webapp.WithSelfSignedHosts("app.internal"),
	)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert (keychain create): %v", err)
	}
	if got := store.modes[itemName]; got != 0o600 {
		t.Fatalf("keychain item mode = %v, want 0600", got)
	}

	// Passing nil store falls back to file.ReadWriteFileFSFromContext(ctx).
	ctxWithStore := file.ContextWithReadWriteFileFS(t.Context(), store)
	second, err := webapp.LoadOrCreateSelfSignedCert(ctxWithStore, nil, itemName,
		webapp.WithSelfSignedHosts("app.internal"),
	)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert (context store): %v", err)
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("expected cached keychain certificate to be reused via context store")
	}

	// Refuses to replace non-self-signed entries in the keychain.
	store.items["other-secret"] = []byte("secret-value")
	if _, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), store, "other-secret"); err == nil || !strings.Contains(err.Error(), "refusing to replace") {
		t.Fatalf("expected refusing-to-replace error, got %v", err)
	}
	if !bytes.Equal(store.items["other-secret"], []byte("secret-value")) {
		t.Fatal("keychain entry was unexpectedly modified")
	}

	// Propagates store write failures.
	store.writeErr = errors.New("keychain locked")
	if _, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), store, "new-item"); err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("expected write error, got %v", err)
	}
}

func TestSelfSignedValidity(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name                   string
		validFor, minRemaining time.Duration
		age                    time.Duration
		reused                 bool
	}{
		{"default", 0, -1, 6*day - time.Second, true},
		{"default, near expiry", 0, -1, 6 * day, false},
		{"scaled default", time.Hour, -1, 45*time.Minute - time.Second, true},
		{"scaled default, near expiry", time.Hour, -1, 45 * time.Minute, false},
		{"no minimum", time.Hour, 0, time.Hour - time.Second, true},
		{"no minimum, expired", time.Hour, 0, time.Hour, false},
		{"explicit minimum", time.Hour, 30 * time.Minute, 29 * time.Minute, true},
		{"minimum equals lifetime", time.Hour, time.Hour, 0, false},
		{"minimum exceeds lifetime", time.Hour, day, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheFile := filepath.Join(t.TempDir(), "cert.pem")
			create := func(at time.Time) []byte {
				cert, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, cacheFile,
					webapp.WithSelfSignedValidity(tc.validFor, tc.minRemaining),
					webapp.WithSelfSignedNowFunc(func() time.Time { return at }))
				if err != nil {
					t.Fatal(err)
				}
				return cert.Certificate[0]
			}
			first, second := create(now), create(now.Add(tc.age))
			if got, want := bytes.Equal(first, second), tc.reused; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// TestSelfSignedNotCA verifies that the certificate is trusted, but that its
// private key can't be used to issue certificates for other hosts.
func TestSelfSignedNotCA(t *testing.T) {
	cert, err := webapp.LoadOrCreateSelfSignedCert(t.Context(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf.IsCA || cert.Leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("certificate is a CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	if _, err := webapp.VerifyCertChain("localhost", []*x509.Certificate{cert.Leaf}, pool); err != nil {
		t.Error(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"other.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, cert.Leaf, key.Public(), cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := webapp.VerifyCertChain("other.example.com", []*x509.Certificate{other}, pool); err == nil {
		t.Error("certificate for another host was accepted")
	}
}
