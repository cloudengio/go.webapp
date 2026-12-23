// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webappcmd_test

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webappcmd"
)

func TestServerTLSConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		cfg webappcmd.ServerTLSConfig
		err string
	}{
		{webappcmd.ServerTLSConfig{}, ""},
		{webappcmd.ServerTLSConfig{SelfSigned: true}, ""},
		{webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{CertFile: "c"}}, "cert_file and key_file must both be specified"},
		{webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{CertFile: "c", KeyFile: "k"}, SelfSigned: true}, "self_signed cannot be combined"},
		{webappcmd.ServerTLSConfig{SelfSignedCache: "a", SelfSignedKeychainItem: "b"}, "cannot both be specified"},
		{webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{TLSPolicy: "bad"}}, "tls_policy:"},
		{webappcmd.ServerTLSConfig{SelfSignedAlgorithm: "bad"}, "self_signed_algorithm:"},
	} {
		err := tc.cfg.Validate()
		if tc.err == "" {
			if err != nil {
				t.Errorf("%+v: unexpected error: %v", tc.cfg, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%+v: got %v, want an error containing %q", tc.cfg, err, tc.err)
		}
	}
}

func TestServerTLSConfigMerge(t *testing.T) {
	// The strict default of the flag does not override a configured policy.
	cfg := webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{TLSPolicy: webapp.TLSPolicyTransitional}}
	if got := cfg.Merge(webappcmd.ServerTLSFlags{TLSPolicy: webapp.TLSPolicyStrict}); got.TLSPolicy != webapp.TLSPolicyTransitional {
		t.Errorf("got %v, want transitional", got.TLSPolicy)
	}
	cfg = webappcmd.ServerTLSConfig{}
	if got := cfg.Merge(webappcmd.ServerTLSFlags{TLSPolicy: webapp.TLSPolicyStrict}); got.TLSPolicy != webapp.TLSPolicyStrict {
		t.Errorf("got %v, want strict", got.TLSPolicy)
	}
	cfg = webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{TLSPolicy: webapp.TLSPolicyStrict}}
	got := cfg.Merge(webappcmd.ServerTLSFlags{
		TLSPolicy:              webapp.TLSPolicyTransitional,
		SelfSigned:             true,
		SelfSignedKeychainItem: "item",
		SelfSignedAlgorithm:    webapp.SelfSignedKeyEd25519,
	})
	if got.TLSPolicy != webapp.TLSPolicyTransitional || !got.SelfSigned || got.SelfSignedKeychainItem != "item" || got.SelfSignedAlgorithm != webapp.SelfSignedKeyEd25519 {
		t.Errorf("unexpected merge result: %+v", got)
	}
	if !got.Enabled() {
		t.Errorf("expected TLS to be enabled")
	}
}

func TestServerTLSConfigTLSConfig(t *testing.T) {
	ctx := t.Context()
	cfg, err := webappcmd.ServerTLSConfig{}.TLSConfig(ctx)
	if err != nil || cfg != nil {
		t.Fatalf("disabled: got %v, %v, want nil, nil", cfg, err)
	}

	cfg, err = webappcmd.ServerTLSConfig{SelfSigned: true, SelfSignedAlgorithm: webapp.SelfSignedKeyEd25519}.TLSConfig(ctx,
		webappcmd.WithServerTLSHosts("127.0.0.1"), webappcmd.WithServerTLSOrganization("test"))
	if err != nil || cfg == nil || len(cfg.Certificates) != 1 {
		t.Fatalf("self-signed: got %v, %v", cfg, err)
	}

	cache := filepath.Join(t.TempDir(), "cert.pem")
	sc := webappcmd.ServerTLSConfig{SelfSignedCache: cache, SelfSignedAlgorithm: webapp.SelfSignedKeyEd25519}
	first, err := sc.TLSConfig(ctx, webappcmd.WithServerTLSHosts("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := sc.TLSConfig(ctx, webappcmd.WithServerTLSHosts("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Certificates[0].Certificate[0]) != string(second.Certificates[0].Certificate[0]) {
		t.Errorf("expected the cached certificate to be reused")
	}

	// A half-configured cert/key pair is reported as enabled, and is an
	// error, rather than silently disabling TLS.
	half := webappcmd.ServerTLSConfig{TLSCertConfig: webapp.TLSCertConfig{CertFile: "c"}}
	if !half.Enabled() {
		t.Errorf("expected a cert file alone to report TLS as enabled")
	}
	if _, err := half.TLSConfig(ctx); err == nil || !strings.Contains(err.Error(), "cert_file and key_file") {
		t.Errorf("cert file alone: got %v", err)
	}

	_, err = webappcmd.ServerTLSConfig{SelfSignedKeychainItem: "item"}.TLSConfig(ctx)
	if err == nil || !strings.Contains(err.Error(), "no keychain is available") {
		t.Errorf("keychain item without a keychain: got %v", err)
	}
}

func TestServerTLSConfigDefaultAlgorithm(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		cfg  webappcmd.ServerTLSConfig
		opts []webappcmd.ServerTLSOption
		want x509.PublicKeyAlgorithm
	}{
		// WithServerTLSDefaultAlgorithm applies when no algorithm is configured...
		{webappcmd.ServerTLSConfig{SelfSigned: true},
			[]webappcmd.ServerTLSOption{webappcmd.WithServerTLSDefaultAlgorithm(webapp.SelfSignedKeyECDSAP256)}, x509.ECDSA},
		// ...but not when one is.
		{webappcmd.ServerTLSConfig{SelfSigned: true, SelfSignedAlgorithm: webapp.SelfSignedKeyEd25519},
			[]webappcmd.ServerTLSOption{webappcmd.WithServerTLSDefaultAlgorithm(webapp.SelfSignedKeyECDSAP256)}, x509.Ed25519},
	} {
		cfg, err := tc.cfg.TLSConfig(ctx, append(tc.opts, webappcmd.WithServerTLSHosts("127.0.0.1"))...)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if cert.PublicKeyAlgorithm != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.cfg, cert.PublicKeyAlgorithm, tc.want)
		}
	}
}
