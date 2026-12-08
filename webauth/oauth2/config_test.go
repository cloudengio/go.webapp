// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
)

func TestPresets(t *testing.T) {
	names := oauth2.Presets()
	for _, want := range []string{"amazon", "apple", "dropbox", "github", "gitlab", "google", "microsoft", "schwab", "slack", "spotify"} {
		if !slices.Contains(names, want) {
			t.Fatalf("Presets() = %v, missing %q", names, want)
		}
	}

	g, ok := oauth2.LookupPreset("GOOGLE")
	if !ok || g.PKCE == nil || !*g.PKCE || g.TokenURL == "" || g.AuthStyle != oauth2.AuthStyleInParams {
		t.Fatalf("unexpected Google preset: ok=%v %+v", ok, g)
	}

	s, ok := oauth2.LookupPreset("schwab")
	if !ok || s.PKCE == nil || *s.PKCE || s.AuthStyle != oauth2.AuthStyleInHeader {
		t.Fatalf("unexpected Schwab preset: ok=%v %+v", ok, s)
	}
	if s.AuthURL != "https://api.schwabapi.com/v1/oauth/authorize" ||
		s.TokenURL != "https://api.schwabapi.com/v1/oauth/token" {
		t.Fatalf("unexpected Schwab endpoints: %+v", s)
	}
}

func TestConfigYAMLAndJSON(t *testing.T) {
	const spec = `
redirect_base_url: http://127.0.0.1:8080
login_prefix: /auth/login
callback_prefix: /auth/callback
state_ttl: 5m
allowed_redirects:
  - http://127.0.0.1:3000/done
providers:
  google:
    provider: google
    client_id: google-client
    client_secret: google-secret
    scopes:
      - openid
      - email
    auth_params:
      access_type: offline
      prompt: consent
  schwab:
    provider: schwab
    client_id: schwab-client
    client_secret: schwab-secret
    redirect_url: https://127.0.0.1:8443/callback
  custom:
    client_id: custom-client
    client_secret: custom-secret
    auth_url: https://auth.example.com/authorize
    token_url: https://auth.example.com/token
    auth_style: header
    pkce: false
    scopes: [read, write]
`
	cfg, err := oauth2.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON oauth2.Config
	if err := json.Unmarshal(data, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if err := fromJSON.Validate(); err != nil {
		t.Fatalf("JSON Validate failed: %v", err)
	}

	cloned := cfg.Clone()
	cloned.Providers["google"].Scopes[0] = "changed"
	if cfg.Providers["google"].Scopes[0] != "openid" {
		t.Errorf("Clone mutated original Scopes")
	}

	mgr, err := oauth2.NewManager(t.Context(), cfg)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if got := mgr.Providers(); !slices.Equal(got, []string{"custom", "google", "schwab"}) {
		t.Errorf("Providers() = %v", got)
	}
	ep, ok := mgr.Endpoint("schwab")
	if !ok || ep.AuthStyle != xoauth2.AuthStyleInHeader {
		t.Errorf("schwab endpoint = %+v, ok=%v", ep, ok)
	}
}

func TestConfigValidationErrors(t *testing.T) {
	validProv := oauth2.ProviderConfig{
		Provider: "google",
		ClientID: "cid",
	}
	badConfigs := []struct {
		name string
		cfg  oauth2.Config
		want error
	}{
		{
			name: "no providers",
			cfg:  oauth2.Config{},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "invalid provider key",
			cfg: oauth2.Config{
				Providers: map[string]oauth2.ProviderConfig{"bad/name": validProv},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "missing client_id",
			cfg: oauth2.Config{
				Providers: map[string]oauth2.ProviderConfig{
					"g": {Provider: "google"},
				},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "unknown preset",
			cfg: oauth2.Config{
				Providers: map[string]oauth2.ProviderConfig{
					"x": {Provider: "does-not-exist", ClientID: "cid"},
				},
			},
			want: oauth2.ErrUnknownProvider,
		},
		{
			name: "missing urls",
			cfg: oauth2.Config{
				Providers: map[string]oauth2.ProviderConfig{
					"x": {ClientID: "cid"},
				},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "bad auth_style",
			cfg: oauth2.Config{
				Providers: map[string]oauth2.ProviderConfig{
					"x": {Provider: "google", ClientID: "cid", AuthStyle: "bogus"},
				},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "bad redirect_base_url",
			cfg: oauth2.Config{
				RedirectBaseURL: "ftp://example.com",
				Providers:       map[string]oauth2.ProviderConfig{"g": validProv},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "bad login_prefix",
			cfg: oauth2.Config{
				LoginPrefix: "login",
				Providers:   map[string]oauth2.ProviderConfig{"g": validProv},
			},
			want: oauth2.ErrInvalidConfig,
		},
		{
			name: "negative state_ttl",
			cfg: oauth2.Config{
				StateTTL:  -time.Second,
				Providers: map[string]oauth2.ProviderConfig{"g": validProv},
			},
			want: oauth2.ErrInvalidConfig,
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if !errors.Is(err, tc.want) {
				t.Errorf("Validate() error = %v, want %v", err, tc.want)
			}
		})
	}
}
