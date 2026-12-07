// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	_ "embed"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/cmdyaml"
	xoauth2 "golang.org/x/oauth2"
)

const (
	// DefaultLoginPrefix is the default URL path prefix for initiating OAuth2
	// authorization flows.
	DefaultLoginPrefix = "/oauth2/login"

	// DefaultCallbackPrefix is the default URL path prefix for receiving
	// OAuth2 authorization callbacks.
	DefaultCallbackPrefix = "/oauth2/callback"

	// DefaultStateTTL is the default lifetime for pending OAuth2 state entries.
	DefaultStateTTL = 10 * time.Minute

	// DefaultStateCookieName is the default cookie name used to bind browser
	// login requests to their OAuth2 callbacks.
	DefaultStateCookieName = "oauth2_state"
)

// AuthStyle controls how client credentials are sent to the token endpoint.
type AuthStyle string

const (
	// AuthStyleAuto lets golang.org/x/oauth2 auto-detect the authentication
	// style.
	AuthStyleAuto AuthStyle = "auto"

	// AuthStyleInParams sends client_id and client_secret in the POST form body.
	AuthStyleInParams AuthStyle = "params"

	// AuthStyleInHeader sends client_id and client_secret via HTTP Basic
	// authentication.
	AuthStyleInHeader AuthStyle = "header"
)

func (a AuthStyle) toOAuth2() (xoauth2.AuthStyle, error) {
	switch strings.ToLower(strings.TrimSpace(string(a))) {
	case "", string(AuthStyleAuto):
		return xoauth2.AuthStyleAutoDetect, nil
	case string(AuthStyleInParams), "in_params":
		return xoauth2.AuthStyleInParams, nil
	case string(AuthStyleInHeader), "in_header":
		return xoauth2.AuthStyleInHeader, nil
	default:
		return 0, fmt.Errorf("%w: unsupported auth_style %q", ErrInvalidConfig, a)
	}
}

//go:embed presets.yaml
var builtinPresetsYAML []byte

var loadBuiltinPresets = sync.OnceValues(func() (map[string]ProviderConfig, error) {
	cfg, err := ParseYAML(builtinPresetsYAML)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid embedded presets.yaml: %w", ErrInvalidConfig, err)
	}
	out := make(map[string]ProviderConfig, len(cfg.Providers))
	for name, p := range cfg.Providers {
		key := strings.ToLower(strings.TrimSpace(name))
		if _, err := resolveEndpoint(p); err != nil {
			return nil, fmt.Errorf("%w: preset %q: %w", ErrInvalidConfig, name, err)
		}
		out[key] = p.Clone()
	}
	return out, nil
})

// ParseYAML parses an OAuth 2.0 configuration (or preset file) in YAML format
// using strict field checking.
func ParseYAML(data []byte) (Config, error) {
	var cfg Config
	p := cmdyaml.NewParser(cmdyaml.WithStrictFields(true))
	if err := p.Parse(&cfg, data); err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	return cfg, nil
}

// LookupPreset returns a deep copy of the built-in ProviderConfig preset for
// name (case-insensitive) loaded from the embedded presets YAML.
func LookupPreset(name string) (ProviderConfig, bool) {
	presets, err := loadBuiltinPresets()
	if err != nil {
		return ProviderConfig{}, false
	}
	p, ok := presets[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return ProviderConfig{}, false
	}
	return p.Clone(), true
}

// Presets returns the sorted list of built-in preset names.
func Presets() []string {
	presets, err := loadBuiltinPresets()
	if err != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(presets))
}

// ProviderConfig configures a single OAuth 2.0 provider (and is also the
// schema used for built-in presets in presets.yaml).
type ProviderConfig struct {
	// Provider optionally selects a built-in or custom preset (such as
	// "google", "schwab", "github", or "microsoft"). Explicit fields set on
	// this ProviderConfig override values from the preset.
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty" doc:"preset provider name such as google, schwab, github, or microsoft"`

	// ClientID is the OAuth 2.0 application client ID.
	ClientID string `yaml:"client_id,omitempty" json:"client_id,omitempty" doc:"OAuth2 client ID"`

	// ClientSecret is the OAuth 2.0 application client secret.
	ClientSecret string `yaml:"client_secret,omitempty" json:"client_secret,omitempty" doc:"OAuth2 client secret"`

	// AuthURL overrides the provider authorization endpoint URL.
	AuthURL string `yaml:"auth_url,omitempty" json:"auth_url,omitempty" doc:"authorization endpoint URL"`

	// TokenURL overrides the provider token endpoint URL.
	TokenURL string `yaml:"token_url,omitempty" json:"token_url,omitempty" doc:"token endpoint URL"`

	// RedirectURL sets an explicit callback URI for this provider. When empty,
	// Manager derives it from Config.RedirectBaseURL and Config.CallbackPrefix
	// (or expects WithRedirectURL per BeginAuth call).
	RedirectURL string `yaml:"redirect_url,omitempty" json:"redirect_url,omitempty" doc:"explicit OAuth2 redirect URI for this provider"`

	// Scopes lists requested OAuth 2.0 scopes.
	Scopes []string `yaml:"scopes,omitempty" json:"scopes,omitempty" doc:"requested OAuth2 scopes"`

	// AuthStyle specifies how client credentials are sent to TokenURL
	// ("auto", "params", or "header").
	AuthStyle AuthStyle `yaml:"auth_style,omitempty" json:"auth_style,omitempty" doc:"token endpoint client auth style: auto, params, or header"`

	// PKCE overrides whether RFC 7636 S256 PKCE is used. When nil, the
	// provider preset default is used (enabled for most providers, disabled for
	// schwab).
	PKCE *bool `yaml:"pkce,omitempty" json:"pkce,omitempty" doc:"whether to use S256 PKCE; defaults to provider preset (true for most, false for schwab)"`

	// AuthParams specifies extra query parameters appended to authorization URLs
	// (for example, access_type=offline or prompt=consent for Google).
	AuthParams map[string]string `yaml:"auth_params,omitempty" json:"auth_params,omitempty" doc:"extra authorization URL query parameters"`

	// TokenParams specifies extra form parameters appended to token exchange
	// and refresh requests.
	TokenParams map[string]string `yaml:"token_params,omitempty" json:"token_params,omitempty" doc:"extra token endpoint form parameters"`
}

// Clone returns a deep copy of c.
func (c ProviderConfig) Clone() ProviderConfig {
	c.Scopes = slices.Clone(c.Scopes)
	c.AuthParams = maps.Clone(c.AuthParams)
	c.TokenParams = maps.Clone(c.TokenParams)
	if c.PKCE != nil {
		v := *c.PKCE
		c.PKCE = &v
	}
	return c
}

// Validate checks static fields of c using the embedded presets.
func (c ProviderConfig) Validate() error {
	_, err := c.resolve("", nil)
	return err
}

// Config configures a multi-provider OAuth 2.0 Manager (and defines the YAML
// schema for built-in and custom preset files).
type Config struct {
	// RedirectBaseURL is the base scheme+host(+optional path prefix) used to
	// construct default per-provider redirect URIs when a provider omits
	// RedirectURL (for example, "http://127.0.0.1:8080").
	RedirectBaseURL string `yaml:"redirect_base_url,omitempty" json:"redirect_base_url,omitempty" doc:"base URL used to construct default per-provider redirect URIs"`

	// LoginPrefix is the HTTP path prefix handled for initiating login
	// (defaults to /oauth2/login).
	LoginPrefix string `yaml:"login_prefix,omitempty" json:"login_prefix,omitempty" doc:"HTTP path prefix for login initiation; defaults to /oauth2/login"`

	// CallbackPrefix is the HTTP path prefix handled for callbacks (defaults to
	// /oauth2/callback).
	CallbackPrefix string `yaml:"callback_prefix,omitempty" json:"callback_prefix,omitempty" doc:"HTTP path prefix for OAuth2 callbacks; defaults to /oauth2/callback"`

	// StateTTL sets how long generated authorization state tokens remain valid
	// (defaults to 10m).
	StateTTL time.Duration `yaml:"state_ttl,omitempty" json:"state_ttl,omitempty" doc:"lifetime of pending authorization state tokens; defaults to 10m"`

	// AllowedRedirects lists allowed external post-login redirect URLs or
	// prefixes in addition to same-origin relative paths.
	AllowedRedirects []string `yaml:"allowed_redirects,omitempty" json:"allowed_redirects,omitempty" doc:"allowed post-login redirect URLs or prefixes"`

	// Providers maps logical provider names (such as "google", "schwab",
	// "work-google") to their OAuth 2.0 configurations.
	Providers map[string]ProviderConfig `yaml:"providers" json:"providers" doc:"configured OAuth2 providers keyed by logical name"`
}

// Clone returns a deep copy of c.
func (c Config) Clone() Config {
	c.AllowedRedirects = slices.Clone(c.AllowedRedirects)
	if c.Providers != nil {
		cloned := make(map[string]ProviderConfig, len(c.Providers))
		for k, v := range c.Providers {
			cloned[k] = v.Clone()
		}
		c.Providers = cloned
	}
	return c
}

// Validate verifies c is well-formed using the embedded presets.
func (c Config) Validate() error {
	_, err := c.resolveAll(nil)
	return err
}

func (c Config) normalizedPrefixes() (loginPrefix, callbackPrefix string, stateTTL time.Duration, err error) {
	loginPrefix = c.LoginPrefix
	if loginPrefix == "" {
		loginPrefix = DefaultLoginPrefix
	}
	callbackPrefix = c.CallbackPrefix
	if callbackPrefix == "" {
		callbackPrefix = DefaultCallbackPrefix
	}
	if !strings.HasPrefix(loginPrefix, "/") {
		return "", "", 0, fmt.Errorf("%w: login_prefix %q must start with /", ErrInvalidConfig, loginPrefix)
	}
	if !strings.HasPrefix(callbackPrefix, "/") {
		return "", "", 0, fmt.Errorf("%w: callback_prefix %q must start with /", ErrInvalidConfig, callbackPrefix)
	}
	loginPrefix = normalizePathPrefix(loginPrefix)
	callbackPrefix = normalizePathPrefix(callbackPrefix)

	stateTTL = c.StateTTL
	if stateTTL < 0 {
		return "", "", 0, fmt.Errorf("%w: state_ttl cannot be negative", ErrInvalidConfig)
	}
	if stateTTL == 0 {
		stateTTL = DefaultStateTTL
	}
	if c.RedirectBaseURL != "" {
		if err := validateAbsoluteURL("redirect_base_url", c.RedirectBaseURL); err != nil {
			return "", "", 0, err
		}
	}
	return loginPrefix, callbackPrefix, stateTTL, nil
}

func normalizePathPrefix(p string) string {
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func validateAbsoluteURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("%w: %s %q must be an absolute URL with host", ErrInvalidConfig, field, raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: %s %q scheme must be http or https", ErrInvalidConfig, field, raw)
	}
	return nil
}

type resolvedProvider struct {
	name        string
	oauthCfg    xoauth2.Config
	usePKCE     bool
	authParams  map[string]string
	tokenParams map[string]string
}

func (c ProviderConfig) resolve(defaultRedirect string, customPresets map[string]ProviderConfig) (resolvedProvider, error) {
	merged := c.Clone()
	if c.Provider != "" {
		preset, err := lookupCombinedPreset(c.Provider, customPresets)
		if err != nil {
			return resolvedProvider{}, err
		}
		merged = mergeProviderConfig(preset, merged)
	}

	if strings.TrimSpace(merged.ClientID) == "" {
		return resolvedProvider{}, fmt.Errorf("%w: client_id is required", ErrInvalidConfig)
	}

	ep, err := resolveEndpoint(merged)
	if err != nil {
		return resolvedProvider{}, err
	}

	redirectURL := strings.TrimSpace(merged.RedirectURL)
	if redirectURL == "" {
		redirectURL = defaultRedirect
	}
	if redirectURL != "" {
		if err := validateAbsoluteURL("redirect_url", redirectURL); err != nil {
			return resolvedProvider{}, err
		}
	}

	usePKCE := true
	if merged.PKCE != nil {
		usePKCE = *merged.PKCE
	}

	return resolvedProvider{
		oauthCfg: xoauth2.Config{
			ClientID:     merged.ClientID,
			ClientSecret: merged.ClientSecret,
			Endpoint:     ep,
			RedirectURL:  redirectURL,
			Scopes:       slices.Clone(merged.Scopes),
		},
		usePKCE:     usePKCE,
		authParams:  maps.Clone(merged.AuthParams),
		tokenParams: maps.Clone(merged.TokenParams),
	}, nil
}

func mergeProviderConfig(base, override ProviderConfig) ProviderConfig {
	out := base.Clone()
	out.Provider = override.Provider
	if override.ClientID != "" {
		out.ClientID = override.ClientID
	}
	if override.ClientSecret != "" {
		out.ClientSecret = override.ClientSecret
	}
	if override.AuthURL != "" {
		out.AuthURL = override.AuthURL
	}
	if override.TokenURL != "" {
		out.TokenURL = override.TokenURL
	}
	if override.RedirectURL != "" {
		out.RedirectURL = override.RedirectURL
	}
	if len(override.Scopes) > 0 {
		out.Scopes = slices.Clone(override.Scopes)
	}
	if override.AuthStyle != "" {
		out.AuthStyle = override.AuthStyle
	}
	if override.PKCE != nil {
		v := *override.PKCE
		out.PKCE = &v
	}
	out.AuthParams = mergeStringMap(out.AuthParams, override.AuthParams)
	out.TokenParams = mergeStringMap(out.TokenParams, override.TokenParams)
	return out
}

func mergeStringMap(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	maps.Copy(out, base)
	maps.Copy(out, override)
	return out
}

func resolveEndpoint(c ProviderConfig) (xoauth2.Endpoint, error) {
	if c.AuthURL == "" || c.TokenURL == "" {
		return xoauth2.Endpoint{}, fmt.Errorf("%w: auth_url and token_url (or provider preset) are required", ErrInvalidConfig)
	}
	if err := validateAbsoluteURL("auth_url", c.AuthURL); err != nil {
		return xoauth2.Endpoint{}, err
	}
	if err := validateAbsoluteURL("token_url", c.TokenURL); err != nil {
		return xoauth2.Endpoint{}, err
	}
	style, err := c.AuthStyle.toOAuth2()
	if err != nil {
		return xoauth2.Endpoint{}, err
	}
	return xoauth2.Endpoint{
		AuthURL:   c.AuthURL,
		TokenURL:  c.TokenURL,
		AuthStyle: style,
	}, nil
}

func lookupCombinedPreset(name string, custom map[string]ProviderConfig) (ProviderConfig, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if custom != nil {
		if p, ok := custom[key]; ok {
			return p.Clone(), nil
		}
	}
	builtins, err := loadBuiltinPresets()
	if err != nil {
		return ProviderConfig{}, err
	}
	if p, ok := builtins[key]; ok {
		return p.Clone(), nil
	}
	return ProviderConfig{}, fmt.Errorf("%w: unknown provider preset %q", ErrUnknownProvider, name)
}

func (c Config) resolveAll(customPresets map[string]ProviderConfig) (map[string]resolvedProvider, error) {
	if len(c.Providers) == 0 {
		return nil, fmt.Errorf("%w: at least one provider must be configured", ErrInvalidConfig)
	}
	_, callbackPrefix, _, err := c.normalizedPrefixes()
	if err != nil {
		return nil, err
	}
	out := make(map[string]resolvedProvider, len(c.Providers))
	for name, pcfg := range c.Providers {
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "/ \t\r\n") {
			return nil, fmt.Errorf("%w: invalid provider name %q", ErrInvalidConfig, name)
		}
		defaultRedirect := ""
		if c.RedirectBaseURL != "" {
			defaultRedirect = buildProviderRedirectURL(c.RedirectBaseURL, callbackPrefix, name)
		}
		res, err := pcfg.resolve(defaultRedirect, customPresets)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", name, err)
		}
		res.name = name
		out[name] = res
	}
	return out, nil
}

func buildProviderRedirectURL(baseURL, callbackPrefix, provider string) string {
	base := strings.TrimRight(baseURL, "/")
	prefix := strings.TrimRight(callbackPrefix, "/")
	if prefix == "" {
		return base + "/" + url.PathEscape(provider)
	}
	return base + prefix + "/" + url.PathEscape(provider)
}
