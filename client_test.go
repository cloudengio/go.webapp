// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"cloudeng.io/net/http/httptracing"
	"cloudeng.io/webapp"
)

func noCertError() string {
	switch runtime.GOOS {
	case "windows":
		return "x509: certificate signed by unknown authority"
	case "darwin":
		return "failed to verify certificate: x509: “localhost” certificate is not trusted"
	case "linux":
		return "x509: certificate signed by unknown authority"
	default:
		return "failed to verify certificate: x509: certificate signed by unknown authority"
	}
}

func newCert(t *testing.T, name string, isCA bool, signer *x509.Certificate, signerKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().Unix()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	if isCA {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
	}

	var parent *x509.Certificate
	var parentKey *rsa.PrivateKey
	if signer == nil {
		parent = template
		parentKey = privKey
	} else {
		parent = signer
		parentKey = signerKey
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, parent, &privKey.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatal(err)
	}

	return cert, privKey
}

func TestNewHTTPClient(t *testing.T) {
	ctx := context.Background()
	t.Run("default", func(t *testing.T) { testNewHTTPClientDefault(ctx, t) })
	t.Run("with-custom-ca", func(t *testing.T) { testNewHTTPClientWithCustomCA(ctx, t) })
	t.Run("with-dns-resolver-addr", func(t *testing.T) { testNewHTTPClientWithDNSServer(ctx, t) })
	t.Run("with-tracing", func(t *testing.T) { testNewHTTPClientWithTracing(ctx, t) })
	t.Run("hello-ecdsa", func(t *testing.T) { testNewHTTPClientHelloECDSA(ctx, t) })
	t.Run("key-exchange", func(t *testing.T) { testNewHTTPClientKeyExchange(ctx, t) })
	t.Run("requires-tls13", func(t *testing.T) { testNewHTTPClientRequiresTLS13(ctx, t) })
}

func testNewHTTPClientDefault(ctx context.Context, t *testing.T) {
	client, err := webapp.NewHTTPClient(ctx)
	if err != nil {
		t.Fatalf("NewHTTPClient failed: %v", err)
	}
	if client == nil {
		t.Fatal("expected a client, got nil")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected a default http.Transport, got %T", client.Transport)
	}
	if transport.TLSClientConfig.RootCAs != nil {
		t.Error("expected default RootCAs to be nil")
	}
}

func testNewHTTPClientWithCustomCA(ctx context.Context, t *testing.T) {
	// 1. Create a root CA and a server cert signed by it.
	rootCert, rootKey := newCert(t, "test-ca", true, nil, nil)
	serverCert, serverKey := newCert(t, "localhost", false, rootCert, rootKey)

	// 2. Start a TLS server with the server cert.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverCert.Raw},
			PrivateKey:  serverKey,
		}},
	}
	server.StartTLS()
	defer server.Close()

	// 3. Write the root CA to a temp file.
	tmpDir := t.TempDir()
	caPemFile := filepath.Join(tmpDir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCert.Raw})
	if err := os.WriteFile(caPemFile, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// 4. Create a client with the custom CA and make a request.
	client, err := webapp.NewHTTPClient(ctx, webapp.WithCustomCAPEMFile(caPemFile))
	if err != nil {
		t.Fatalf("NewHTTPClient with custom CA failed: %v", err)
	}

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request with custom CA failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status OK, got %v", resp.Status)
	}

	// 5. Create a default client and ensure the request fails.
	defaultClient := &http.Client{}
	_, err = defaultClient.Get(server.URL)
	if err == nil {
		t.Fatal("expected request with default client to fail")
	}
	expected := noCertError()
	if !strings.Contains(err.Error(), expected) {
		t.Errorf("expected %q, got: %v", expected, err)
	}
}

func testNewHTTPClientWithDNSServer(ctx context.Context, t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start fake DNS server: %v", err)
	}
	defer pc.Close()

	received := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 512)
		if _, _, err := pc.ReadFrom(buf); err == nil {
			received <- struct{}{}
		}
	}()

	client, err := webapp.NewHTTPClient(ctx, webapp.WithDNSServer(pc.LocalAddr().String()))
	if err != nil {
		t.Fatalf("NewHTTPClient with custom DNS resolver failed: %v", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://this-host-does-not-exist.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected request to fail since the fake DNS server never replies")
	}

	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("expected a DNS query to be sent to the custom resolver address")
	}
}

// testNewHTTPClientRequiresTLS13 verifies that NewHTTPClient, with the strict
// policy, negotiates TLS 1.3 and rejects servers that only support TLS 1.2 or older.
func testNewHTTPClientRequiresTLS13(ctx context.Context, t *testing.T) {
	rootCert, rootKey := newCert(t, "test-ca", true, nil, nil)
	serverCert, serverKey := newCert(t, "localhost", false, rootCert, rootKey)

	var capturedVersion uint16
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedVersion = r.TLS.Version
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverCert.Raw},
			PrivateKey:  serverKey,
		}},
	}
	server.StartTLS()
	defer server.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)

	client, err := webapp.NewHTTPClient(ctx, webapp.WithCustomCAPool(rootPool),
		webapp.WithTLSPolicy(webapp.TLSPolicyStrict))
	if err != nil {
		t.Fatalf("NewHTTPClient failed: %v", err)
	}

	resp, err := client.Get("https://localhost:" + port)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()

	if capturedVersion != tls.VersionTLS13 {
		t.Errorf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", capturedVersion, tls.VersionTLS13)
	}

	// Verify a TLS 1.2-only server is rejected.
	tls12Server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tls12Server.TLS = &tls.Config{ //nolint:gosec // G402: deliberately limited to TLS 1.2
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverCert.Raw},
			PrivateKey:  serverKey,
		}},
	}
	tls12Server.StartTLS()
	defer tls12Server.Close()

	_, tls12Port, err := net.SplitHostPort(strings.TrimPrefix(tls12Server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Get("https://localhost:" + tls12Port)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected TLS 1.2-only server to be rejected, but request succeeded")
	}
	if !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("expected a protocol version error, got: %v", err)
	}

	// The default policy allows TLS 1.2.
	client, err = webapp.NewHTTPClient(ctx, webapp.WithCustomCAPool(rootPool))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Get("https://localhost:" + tls12Port)
	if err != nil {
		t.Fatalf("transitional policy: %v", err)
	}
	resp.Body.Close()
}

// testNewHTTPClientHelloECDSA is a regression test to ensure that the
// transitional policy offers TLS 1.2 ECDSA cipher suites since deployed servers
// may use them to determine if a client supports ECDSA certificates.
func testNewHTTPClientHelloECDSA(ctx context.Context, t *testing.T) {
	for _, tc := range []struct {
		policy webapp.TLSPolicy
		want   bool
	}{
		{"", true},
		{webapp.TLSPolicyTransitional, true},
		{webapp.TLSPolicyStrict, false},
	} {
		var offered bool
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				offered = slices.Contains(hello.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
				return nil, nil
			},
		}
		server.StartTLS()
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		client, err := webapp.NewHTTPClient(ctx, webapp.WithCustomCAPool(pool), webapp.WithTLSPolicy(tc.policy))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		client.CloseIdleConnections()
		server.Close()
		if got, want := offered, tc.want; got != want {
			t.Errorf("%q: got %v, want %v", tc.policy, got, want)
		}
	}
}

// testNewHTTPClientKeyExchange verifies that NewHTTPClient will use ML-KEM or
// P-384 for key exchange, and the 256-bit classical curves only if the policy
// allows them.
func testNewHTTPClientKeyExchange(ctx context.Context, t *testing.T) {
	rootCert, rootKey := newCert(t, "test-ca", true, nil, nil)
	serverCert, serverKey := newCert(t, "localhost", false, rootCert, rootKey)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)

	for _, tc := range []struct {
		policy webapp.TLSPolicy
		curve  tls.CurveID
		ok     bool
	}{
		{webapp.TLSPolicyStrict, tls.X25519MLKEM768, true},
		{webapp.TLSPolicyStrict, tls.SecP256r1MLKEM768, true},
		{webapp.TLSPolicyStrict, tls.SecP384r1MLKEM1024, true},
		{webapp.TLSPolicyStrict, tls.MLKEM1024, true},
		{webapp.TLSPolicyStrict, tls.CurveP384, true},
		{webapp.TLSPolicyStrict, tls.X25519, false},
		{webapp.TLSPolicyStrict, tls.CurveP256, false},
		{webapp.TLSPolicyTransitional, tls.X25519MLKEM768, true},
		{webapp.TLSPolicyTransitional, tls.X25519, true},
		{"", tls.CurveP384, true},
		{"", tls.X25519, true},
		{"", tls.CurveP256, true},
	} {
		t.Run(fmt.Sprintf("%s-%v", tc.policy, tc.curve), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{serverCert.Raw},
					PrivateKey:  serverKey,
				}},
			}
			server.StartTLS()
			defer server.Close()
			client, err := webapp.NewHTTPClient(ctx, webapp.WithCustomCAPool(rootPool),
				webapp.WithTLSPolicy(tc.policy))
			if err != nil {
				t.Fatal(err)
			}
			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Get("https://localhost:" + port)
			if err != nil {
				if tc.ok || !strings.Contains(err.Error(), "handshake failure") {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			defer resp.Body.Close()
			if !tc.ok {
				t.Fatal("expected the handshake to fail")
			}
			if got, want := resp.TLS.CurveID, tc.curve; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func testNewHTTPClientWithTracing(ctx context.Context, t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	client, err := webapp.NewHTTPClient(ctx, webapp.WithTracingTransport(
		httptracing.WithTraceLogger(logger),
	))
	if err != nil {
		t.Fatalf("NewHTTPClient with tracing failed: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request with tracing client failed: %v", err)
	}
	resp.Body.Close()

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, `"method":"GET`) {
		t.Errorf("log output does not contain request trace: %s", logOutput)
	}
}
