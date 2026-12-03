// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/devtest"
	"gopkg.in/yaml.v3"
)

func TestTLSPolicyApply(t *testing.T) {
	for _, tc := range []struct {
		policy webapp.TLSPolicy
		curves []tls.CurveID
	}{
		{"", webapp.PreferredCurves},
		{webapp.TLSPolicyTransitional, webapp.PreferredCurves},
		{webapp.TLSPolicyStrict, webapp.StrictCurves},
	} {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if err := tc.policy.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		if got, want := cfg.MinVersion, uint16(tls.VersionTLS13); got != want {
			t.Errorf("%q: got %v, want %v", tc.policy, got, want)
		}
		if got, want := cfg.CurvePreferences, tc.curves; !slices.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", tc.policy, got, want)
		}
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if err := webapp.TLSPolicy("bad").Apply(cfg); err == nil || !strings.Contains(err.Error(), "unknown TLS policy") {
		t.Errorf("missing or unexpected error: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 || cfg.CurvePreferences != nil {
		t.Error("config was modified by an invalid policy")
	}
	if _, err := webapp.NewHTTPClient(t.Context(), webapp.WithTLSPolicy("bad")); err == nil {
		t.Error("expected an error for an unknown policy")
	}
}

func TestTLSPolicyConfig(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := devtest.NewSelfSignedCert(certFile, keyFile); err != nil {
		t.Fatal(err)
	}

	checkCurves := func(cfg webapp.HTTPServerConfig, want []tls.CurveID) {
		t.Helper()
		tlsCfg, err := cfg.TLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		if got := tlsCfg.CurvePreferences; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	}

	for _, tc := range []struct {
		policy string
		want   []tls.CurveID
	}{
		{"", webapp.PreferredCurves},
		{"transitional", webapp.PreferredCurves},
		{"strict", webapp.StrictCurves},
	} {
		var cfg webapp.HTTPServerConfig
		spec := "tls_certs:\n  cert_file: " + certFile + "\n  key_file: " + keyFile + "\n"
		args := []string{"--tls-cert=" + certFile, "--tls-key=" + keyFile}
		if tc.policy != "" {
			spec += "  tls_policy: " + tc.policy + "\n"
			args = append(args, "--tls-policy="+tc.policy)
		}
		if err := yaml.Unmarshal([]byte(spec), &cfg); err != nil {
			t.Fatal(err)
		}
		checkCurves(cfg, tc.want)

		var cl webapp.HTTPServerFlags
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		if err := flags.RegisterFlagsInStruct(fs, "subcmd", &cl, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		checkCurves(cl.HTTPServerConfig(), tc.want)
	}

	var cfg webapp.HTTPServerConfig
	err := yaml.Unmarshal([]byte("tls_certs:\n  tls_policy: bad\n"), &cfg)
	if err == nil || !strings.Contains(err.Error(), "unknown TLS policy") {
		t.Errorf("missing or unexpected error: %v", err)
	}
	var p webapp.TLSPolicy
	if err := p.Set("bad"); err == nil {
		t.Error("expected an error for an unknown policy")
	}
}

func TestLogNonStrictClients(t *testing.T) {
	for _, tc := range []struct {
		name       string
		curves     []tls.CurveID
		maxVersion uint16
		log        bool
	}{
		{"defaults", nil, tls.VersionTLS13, false},
		{"pre go 1.24 defaults", []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, tls.VersionTLS13, false},
		{"256-bit only", []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS13, true},
		{"tls 1.2", nil, tls.VersionTLS12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			ctx := ctxlog.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&out, nil)))
			existingCalled := false
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.EnableHTTP2 = true
			server.TLS = &tls.Config{
				MinVersion: tls.VersionTLS12,
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
					existingCalled = true
					return nil, nil
				},
			}
			webapp.LogNonStrictClients(ctx, server.TLS)
			server.StartTLS()
			transport := server.Client().Transport.(*http.Transport)
			transport.TLSClientConfig.CurvePreferences = tc.curves
			transport.TLSClientConfig.MaxVersion = tc.maxVersion
			resp, err := server.Client().Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			server.Close() // ensures that all logging is complete.
			if got, want := resp.ProtoMajor, 2; got != want {
				t.Errorf("got HTTP/%v, want HTTP/%v", got, want)
			}
			if !existingCalled {
				t.Error("existing GetConfigForClient was not called")
			}
			if got, want := strings.Contains(out.String(), "does not support the strict tls policy"), tc.log; got != want {
				t.Errorf("got %v, want %v: %v", got, want, out.String())
			}
		})
	}
}

func TestLogNonStrictClientsRejected(t *testing.T) {
	const grease = 0x7a7a
	tls12, tls13 := []uint16{tls.VersionTLS12}, []uint16{tls.VersionTLS13, tls.VersionTLS12}
	x25519, p521 := []tls.CurveID{tls.X25519}, []tls.CurveID{tls.CurveP521}
	errRejected := errors.New("rejected")

	configFor := func(policy webapp.TLSPolicy) *tls.Config {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if err := policy.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	strict, transitional := webapp.TLSPolicyStrict, webapp.TLSPolicyTransitional
	returns := func(cfg *tls.Config, err error) func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return func(*tls.ClientHelloInfo) (*tls.Config, error) { return cfg, err }
	}
	allowsTLS12 := &tls.Config{MinVersion: tls.VersionTLS12}

	for _, tc := range []struct {
		name     string
		cfg      *tls.Config
		existing func(*tls.ClientHelloInfo) (*tls.Config, error)
		versions []uint16
		curves   []tls.CurveID
		log      bool
	}{
		{"allowed", configFor(transitional), nil, tls13, x25519, true},
		{"version rejected", configFor(transitional), nil, tls12, x25519, false},
		{"version rejected with grease", configFor(transitional), nil, append([]uint16{grease}, tls12...), x25519, false},
		{"allowed with grease", configFor(transitional), nil, append([]uint16{grease}, tls13...), x25519, true},
		{"curve rejected", configFor(transitional), nil, tls13, p521, false},
		{"already strict", configFor(strict), nil, tls13, x25519, false},
		{"default config", &tls.Config{}, nil, tls12, x25519, true},                                //nolint:gosec // G402: tests the default version
		{"default config, tls 1.1", &tls.Config{}, nil, []uint16{tls.VersionTLS11}, x25519, false}, //nolint:gosec // G402
		{"tls 1.2 without curves", allowsTLS12, nil, tls12, nil, true},
		{"max version", &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}, nil, []uint16{tls.VersionTLS13}, x25519, false}, //nolint:gosec // G402: tests a lower maximum version
		{"existing allows", configFor(strict), returns(configFor(transitional), nil), tls13, x25519, true},
		{"existing rejects", configFor(transitional), returns(configFor(strict), nil), tls13, x25519, false},
		{"existing error", configFor(transitional), returns(nil, errRejected), tls13, x25519, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			ctx := ctxlog.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&out, nil)))
			cfg := tc.cfg.Clone()
			cfg.GetConfigForClient = tc.existing
			webapp.LogNonStrictClients(ctx, cfg)
			hello := &tls.ClientHelloInfo{SupportedVersions: tc.versions, SupportedCurves: tc.curves}
			got, err := cfg.GetConfigForClient(hello)
			var want *tls.Config
			var wantErr error
			if tc.existing != nil {
				want, wantErr = tc.existing(hello)
			}
			if got != want || !errors.Is(err, wantErr) {
				t.Errorf("got %p, %v, want %p, %v", got, err, want, wantErr)
			}
			if got, want := out.Len() > 0, tc.log; got != want {
				t.Errorf("got %v, want %v: %v", got, want, out.String())
			}
		})
	}
}

func TestPreferredCurvesIncludeStrict(t *testing.T) {
	want := slices.Concat(webapp.StrictCurves, []tls.CurveID{tls.X25519, tls.CurveP256})
	if got := webapp.PreferredCurves; len(webapp.StrictCurves) == 0 || !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
