// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"cloudeng.io/webapp"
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
	eph1, err := webapp.LoadOrCreateSelfSignedCert("", opts...)
	if err != nil {
		t.Fatal(err)
	}
	eph2, err := webapp.LoadOrCreateSelfSignedCert("", opts...)
	if err != nil {
		t.Fatal(err)
	}
	if eph1.Leaf == nil || eph2.Leaf == nil {
		t.Fatalf("expected Leaf to be populated on ephemeral certs")
	}
	if bytes.Equal(eph1.Certificate[0], eph2.Certificate[0]) {
		t.Fatalf("expected ephemeral certs to differ")
	}

	// File-backed cache reuses the same cert until SANs/algo change, file corrupts, or near expiry.
	cacheFile := filepath.Join(t.TempDir(), "nested", "self-signed.pem")
	first, err := webapp.LoadOrCreateSelfSignedCert(cacheFile, opts...)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert: %v", err)
	}
	second, err := webapp.LoadOrCreateSelfSignedCert(cacheFile, opts...)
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
	expanded, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
		append(opts, webapp.WithSelfSignedHosts("extra.local"))...)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstDER, expanded.Certificate[0]) {
		t.Fatalf("expected regeneration when adding extra.local SAN")
	}

	// Changing key algorithm triggers regeneration cleanly.
	mldsaCert, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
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
	refreshed, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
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

	if err := os.WriteFile(cacheFile, []byte("invalid pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	repaired, err := webapp.LoadOrCreateSelfSignedCert(cacheFile, opts...)
	if err != nil {
		t.Fatalf("LoadOrCreateSelfSignedCert after corruption: %v", err)
	}
	if len(repaired.Certificate) != 1 {
		t.Fatalf("expected regenerated cert after corruption")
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
		cert, err := webapp.LoadOrCreateSelfSignedCert(cacheFile, webapp.WithSelfSignedKeyAlgorithm(tc.alg))
		if err != nil {
			t.Fatalf("%q: %v", tc.alg, err)
		}
		if cert.Leaf == nil {
			t.Fatalf("%q: expected Leaf to be populated", tc.alg)
		}
		if cert.Leaf.SignatureAlgorithm != tc.wantSig {
			t.Errorf("%q: signature algorithm = %v, want %v", tc.alg, cert.Leaf.SignatureAlgorithm, tc.wantSig)
		}
		cached, err := webapp.LoadOrCreateSelfSignedCert(cacheFile, webapp.WithSelfSignedKeyAlgorithm(tc.alg))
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
	rsaCert, err := webapp.LoadOrCreateSelfSignedCert("", webapp.WithSelfSignedPrivateKey(rsaKey))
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
	cfg, err := webapp.TLSConfigUsingSelfSignedCert("",
		webapp.WithSelfSignedPrivateKey(ecKey),
		webapp.WithSelfSignedTLSPolicy(webapp.TLSPolicyStrict),
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || !slices.Equal(cfg.CurvePreferences, webapp.StrictCurves) {
		t.Fatalf("unexpected strict TLS config with custom ECDSA key: min=%v curves=%v", cfg.MinVersion, cfg.CurvePreferences)
	}

	if _, err := webapp.TLSConfigUsingSelfSignedCert("", webapp.WithSelfSignedKeyAlgorithm("bogus")); err == nil {
		t.Fatalf("expected error for unknown key algorithm")
	}
	if _, err := webapp.TLSConfigUsingSelfSignedCert("", webapp.WithSelfSignedTLSPolicy("invalid")); err == nil {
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
	first, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
		webapp.WithSelfSignedPrivateKey(edKey1),
		webapp.WithSelfSignedHosts("[::1]", ""),
	)
	if err != nil {
		t.Fatal(err)
	}
	second, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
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

	third, err := webapp.LoadOrCreateSelfSignedCert(cacheFile,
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
	cfg, err := webapp.TLSConfigUsingSelfSignedCert(cacheFile,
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
