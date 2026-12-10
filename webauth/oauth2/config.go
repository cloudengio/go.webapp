// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	_ "embed"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/file/objstore"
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

	// DefaultStateCookieName is the default name of the cookie used to bind
	// browser login requests to their OAuth2 callbacks. A browser has at most
	// one outstanding login: starting another discards the previous one.
	DefaultStateCookieName = "oauth2_state"

	// DefaultRedirectQueryParam is the default query parameter read by the
	// login handler for a post-login redirect target.
	DefaultRedirectQueryParam = "redirect"

	// DefaultHTTPTimeout is the default timeout for token endpoint requests.
	DefaultHTTPTimeout = 30 * time.Second

	// DefaultClientSecretJWTTTL is the default lifetime of client secrets
	// generated as signed JWTs, see ClientSecretJWTConfig.
	DefaultClientSecretJWTTTL = 10 * time.Minute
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

// ResponseMode controls how the authorization server returns the
// authorization response (code and state) to the callback.
type ResponseMode string

const (
	// ResponseModeQuery returns the response as query parameters on a GET
	// request to the callback (the OAuth 2.0 default).
	ResponseModeQuery ResponseMode = "query"

	// ResponseModeFormPost returns the response as a form encoded POST to the
	// callback; Sign in with Apple requires this whenever the name or email
	// scopes are requested. Since the POST is a cross-site request, browser
	// binding uses a SameSite=None, Secure cookie for such providers.
	ResponseModeFormPost ResponseMode = "form_post"
)

func (r ResponseMode) normalize() (ResponseMode, error) {
	switch ResponseMode(strings.ToLower(strings.TrimSpace(string(r)))) {
	case "", ResponseModeQuery:
		return ResponseModeQuery, nil
	case ResponseModeFormPost:
		return ResponseModeFormPost, nil
	default:
		return "", fmt.Errorf("%w: unsupported response_mode %q", ErrInvalidConfig, r)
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
		if err := validatePreset(p); err != nil {
			return nil, fmt.Errorf("%w: preset %q: %w", ErrInvalidConfig, name, err)
		}
		out[key] = p.Clone()
	}
	return out, nil
})

// validatePreset checks a preset's endpoints, substituting a placeholder for
// any endpoint variable that the preset leaves for the user to supply.
func validatePreset(p ProviderConfig) error {
	vars := maps.Clone(p.EndpointVars)
	if vars == nil {
		vars = map[string]string{}
	}
	for _, u := range []string{p.AuthURL, p.TokenURL} {
		for _, m := range endpointVarRE.FindAllStringSubmatch(u, -1) {
			if _, ok := vars[m[1]]; !ok {
				vars[m[1]] = "placeholder.example.com"
			}
		}
	}
	p.EndpointVars = vars
	_, err := resolveEndpoint(p)
	return err
}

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
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty" doc:"preset provider name such as google, microsoft, apple, okta or schwab"`

	// ClientID is the OAuth 2.0 application client ID. Prefer ClientKey when
	// storing both client_id and client_secret in a keys.Info entry.
	ClientID string `yaml:"client_id,omitempty" json:"client_id,omitempty" doc:"OAuth2 client ID; prefer client_key"`

	// ClientKey names a key, in the cloudeng.io/cmdutil/keys key store carried
	// by the context passed to NewManager, in OAuth key_info format: its extra
	// field holds client_id (see ClientKeyExtra) and its token holds the
	// optional client_secret.
	ClientKey *keys.KeySpec `yaml:"client_key,omitempty" json:"client_key,omitempty" doc:"key store entry in key_info format holding client_id (in extra) and optional client_secret (in token)"`

	// ClientSecret is the OAuth 2.0 application client secret. Prefer
	// ClientKey or ClientSecretKey so that the secret is not stored in the
	// configuration.
	ClientSecret string `yaml:"client_secret,omitempty" json:"client_secret,omitempty" doc:"OAuth2 client secret; prefer client_key or client_secret_key"`

	// ClientSecretKey names a key, in the cloudeng.io/cmdutil/keys key store
	// carried by the context passed to NewManager, whose token is the client
	// secret.
	ClientSecretKey *keys.KeySpec `yaml:"client_secret_key,omitempty" json:"client_secret_key,omitempty" doc:"key store entry whose token is the client secret"`

	// ClientSecretJWT configures a client secret that is generated as a
	// short-lived signed JWT, as required by Sign in with Apple.
	ClientSecretJWT *ClientSecretJWTConfig `yaml:"client_secret_jwt,omitempty" json:"client_secret_jwt,omitempty" doc:"generate the client secret as a signed JWT (eg. Sign in with Apple)"`

	// AuthURL overrides the provider authorization endpoint URL. It may
	// contain {name} placeholders that are replaced by EndpointVars.
	AuthURL string `yaml:"auth_url,omitempty" json:"auth_url,omitempty" doc:"authorization endpoint URL, may contain {name} placeholders"`

	// TokenURL overrides the provider token endpoint URL. It may contain
	// {name} placeholders that are replaced by EndpointVars.
	TokenURL string `yaml:"token_url,omitempty" json:"token_url,omitempty" doc:"token endpoint URL, may contain {name} placeholders"`

	// EndpointVars supplies the values of {name} placeholders in AuthURL and
	// TokenURL, for example the tenant for microsoft or the domain for okta
	// and auth0. Values may not contain '/', '?', '#', '@', '\' or spaces.
	EndpointVars map[string]string `yaml:"endpoint_vars,omitempty" json:"endpoint_vars,omitempty" doc:"values for {name} placeholders in auth_url and token_url, eg. tenant for microsoft or domain for okta"`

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

	// ResponseMode selects how the authorization response is returned to the
	// callback: "query" (the default) or "form_post".
	ResponseMode ResponseMode `yaml:"response_mode,omitempty" json:"response_mode,omitempty" doc:"how the callback receives the authorization response: query (default) or form_post"`

	// AuthParams specifies extra query parameters appended to authorization URLs
	// (for example, access_type=offline or prompt=consent for Google).
	AuthParams map[string]string `yaml:"auth_params,omitempty" json:"auth_params,omitempty" doc:"extra authorization URL query parameters"`

	// TokenParams specifies extra form parameters added to token exchange
	// and refresh requests. They never replace parameters set by the OAuth 2.0
	// protocol itself (such as grant_type or code).
	TokenParams map[string]string `yaml:"token_params,omitempty" json:"token_params,omitempty" doc:"extra token endpoint form parameters for exchange and refresh requests"`
}

// ClientSecretJWTConfig configures a client secret that is generated as an
// ES256 signed JWT, as used by Sign in with Apple. The JWT's claims are:
// iss (Issuer), sub (Subject, defaulting to the client ID), aud (Audience),
// iat and exp (iat + TTL), and its header carries kid (KeyID).
type ClientSecretJWTConfig struct {
	// Key names the key store entry holding the ECDSA P-256 private key used
	// to sign the JWT, either PEM encoded (eg. an Apple .p8 file) or as
	// base64 encoded PKCS#8 DER.
	Key keys.KeySpec `yaml:"key" json:"key" doc:"key store entry holding the ECDSA P-256 signing key (PEM or base64 PKCS#8)"`

	// KeyID is the kid header value, defaulting to Key.ID.
	KeyID string `yaml:"kid,omitempty" json:"kid,omitempty" doc:"kid header value; defaults to the key's key_id"`

	// Issuer is the iss claim (the Team ID for Apple).
	Issuer string `yaml:"issuer,omitempty" json:"issuer,omitempty" doc:"iss claim; the Team ID for Apple"`

	// Subject is the sub claim, defaulting to the client ID.
	Subject string `yaml:"subject,omitempty" json:"subject,omitempty" doc:"sub claim; defaults to client_id"`

	// Audience is the aud claim (https://appleid.apple.com for Apple, as set
	// by the apple preset).
	Audience string `yaml:"audience,omitempty" json:"audience,omitempty" doc:"aud claim; set by the apple preset"`

	// TTL is the lifetime of each generated JWT, defaulting to
	// DefaultClientSecretJWTTTL. Generated JWTs are reused until less than
	// half of their lifetime remains.
	TTL time.Duration `yaml:"ttl,omitempty" json:"ttl,omitempty" doc:"lifetime of each generated JWT; defaults to 10m"`
}

// Clone returns a deep copy of c.
func (c ProviderConfig) Clone() ProviderConfig {
	c.Scopes = slices.Clone(c.Scopes)
	c.AuthParams = maps.Clone(c.AuthParams)
	c.TokenParams = maps.Clone(c.TokenParams)
	c.EndpointVars = maps.Clone(c.EndpointVars)
	if c.PKCE != nil {
		v := *c.PKCE
		c.PKCE = &v
	}
	if c.ClientKey != nil {
		v := *c.ClientKey
		c.ClientKey = &v
	}
	if c.ClientSecretKey != nil {
		v := *c.ClientSecretKey
		c.ClientSecretKey = &v
	}
	if c.ClientSecretJWT != nil {
		v := *c.ClientSecretJWT
		c.ClientSecretJWT = &v
	}
	return c
}

// Validate checks static fields of c using the embedded presets. Keys named
// by ClientSecretKey or ClientSecretJWT are only looked up by NewManager.
func (c ProviderConfig) Validate() error {
	_, err := c.resolve("", nil)
	return err
}

// StateConfig configures how pending authorization states are stored and
// bound to the browser that started the login.
type StateConfig struct {
	// CookieName is the name of the browser binding cookie (defaults to
	// DefaultStateCookieName).
	CookieName string `yaml:"cookie_name,omitempty" json:"cookie_name,omitempty" doc:"name of the browser binding cookie; defaults to oauth2_state"`

	// BrowserBinding controls whether logins started by the login handler are
	// bound to the browser via a cookie (defaults to true), which also limits
	// each browser to one outstanding login. Disabling it removes protection
	// against login CSRF.
	BrowserBinding *bool `yaml:"browser_binding,omitempty" json:"browser_binding,omitempty" doc:"bind logins to the browser with a cookie; defaults to true"`

	// InsecureCookie allows the binding cookie to be sent over plain HTTP, for
	// example for http://127.0.0.1 during local development. It cannot be
	// used with providers whose response_mode is form_post.
	InsecureCookie bool `yaml:"insecure_cookie,omitempty" json:"insecure_cookie,omitempty" doc:"allow the binding cookie over plain HTTP (local development only)"`

	// MaxPending limits the number of unexpired pending states held by the
	// default in-memory store (defaults to 10000).
	MaxPending int `yaml:"max_pending,omitempty" json:"max_pending,omitempty" doc:"maximum pending states held in memory; defaults to 10000"`

	// Prefix places state objects under this key prefix in the objstore.Store.
	Prefix string `yaml:"prefix,omitempty" json:"prefix,omitempty" doc:"key prefix for state objects stored in an objstore.Store"`

	// MultiReplica requires the Manager's StateStore to use an objstore.Store
	// whose Scope is ScopeGlobal.
	MultiReplica bool `yaml:"multi_replica,omitempty" json:"multi_replica,omitempty" doc:"require an objstore.Store with ScopeGlobal for multi-replica deployments"`
}

// Config configures a multi-provider OAuth 2.0 Manager (and defines the YAML
// schema for built-in and custom preset files). Options returns the
// Manager Options implied by the configuration, which NewManager applies
// before any explicitly supplied Options.
type Config struct {
	// RedirectBaseURL is the base scheme+host(+optional path prefix) used to
	// construct default per-provider redirect URIs when a provider omits
	// RedirectURL (for example, "http://127.0.0.1:8080").
	RedirectBaseURL string `yaml:"redirect_base_url,omitempty" json:"redirect_base_url,omitempty" doc:"base URL used to construct default per-provider redirect URIs"`

	// LoginPrefix is the HTTP path prefix handled for initiating login
	// (defaults to /oauth2/login).
	LoginPrefix string `yaml:"login_prefix,omitempty" json:"login_prefix,omitempty" doc:"HTTP path prefix for login initiation; defaults to /oauth2/login"`

	// CallbackPrefix is the HTTP path prefix handled for callbacks (defaults to
	// /oauth2/callback). It must differ from LoginPrefix.
	CallbackPrefix string `yaml:"callback_prefix,omitempty" json:"callback_prefix,omitempty" doc:"HTTP path prefix for OAuth2 callbacks; defaults to /oauth2/callback"`

	// StateTTL sets how long generated authorization state tokens remain valid
	// (defaults to 10m).
	StateTTL time.Duration `yaml:"state_ttl,omitempty" json:"state_ttl,omitempty" doc:"lifetime of pending authorization state tokens; defaults to 10m"`

	// AllowedRedirects lists allowed external post-login redirect URLs or
	// prefixes in addition to same-origin relative paths.
	AllowedRedirects []string `yaml:"allowed_redirects,omitempty" json:"allowed_redirects,omitempty" doc:"allowed post-login redirect URLs or prefixes"`

	// RedirectQueryParam is the query parameter read by the login handler for
	// a post-login redirect target (defaults to DefaultRedirectQueryParam). An
	// explicitly empty value disables query supplied redirect targets.
	RedirectQueryParam *string `yaml:"redirect_query_param,omitempty" json:"redirect_query_param,omitempty" doc:"login query parameter naming the post-login redirect; defaults to redirect, empty disables"`

	// HTTPTimeout is the timeout for token endpoint requests (defaults to
	// DefaultHTTPTimeout).
	HTTPTimeout time.Duration `yaml:"http_timeout,omitempty" json:"http_timeout,omitempty" doc:"timeout for token endpoint requests; defaults to 30s"`

	// State configures storage and browser binding of pending states.
	State StateConfig `yaml:"state,omitempty" json:"state,omitempty" doc:"storage and browser binding of pending authorization states"`

	// Presets defines custom presets, keyed by name, that providers may
	// refer to. A custom preset may itself refer to a built-in preset via
	// its provider field.
	Presets map[string]ProviderConfig `yaml:"presets,omitempty" json:"presets,omitempty" doc:"custom provider presets keyed by name"`

	// Providers maps logical provider names (such as "google", "schwab",
	// "work-google") to their OAuth 2.0 configurations.
	Providers map[string]ProviderConfig `yaml:"providers" json:"providers" doc:"configured OAuth2 providers keyed by logical name"`
}

// Clone returns a deep copy of c.
func (c Config) Clone() Config {
	c.AllowedRedirects = slices.Clone(c.AllowedRedirects)
	if c.RedirectQueryParam != nil {
		v := *c.RedirectQueryParam
		c.RedirectQueryParam = &v
	}
	if c.State.BrowserBinding != nil {
		v := *c.State.BrowserBinding
		c.State.BrowserBinding = &v
	}
	c.Presets = cloneProviders(c.Presets)
	c.Providers = cloneProviders(c.Providers)
	return c
}

func cloneProviders(in map[string]ProviderConfig) map[string]ProviderConfig {
	if in == nil {
		return nil
	}
	out := make(map[string]ProviderConfig, len(in))
	for k, v := range in {
		out[k] = v.Clone()
	}
	return out
}

// Options returns the Manager Options implied by c's HTTPTimeout,
// RedirectQueryParam, State and Presets fields. NewManager applies these
// Options before any that are passed to it explicitly, so explicit Options
// take precedence.
func (c Config) Options() []Option {
	var opts []Option
	if c.HTTPTimeout > 0 {
		opts = append(opts, WithHTTPClient(&http.Client{Timeout: c.HTTPTimeout}))
	}
	if c.RedirectQueryParam != nil {
		opts = append(opts, WithRedirectQueryParam(*c.RedirectQueryParam))
	}
	if c.State.CookieName != "" {
		opts = append(opts, WithStateCookieName(c.State.CookieName))
	}
	if c.State.BrowserBinding != nil && !*c.State.BrowserBinding {
		opts = append(opts, WithStateCookieName(""))
	}
	if c.State.InsecureCookie {
		opts = append(opts, WithInsecureStateCookie(true))
	}
	var storeOpts []StateStoreOption
	if c.State.MaxPending > 0 {
		storeOpts = append(storeOpts, WithMaxPendingStates(c.State.MaxPending))
	}
	if c.State.Prefix != "" {
		storeOpts = append(storeOpts, WithStatePrefix(c.State.Prefix))
	}
	if len(storeOpts) > 0 {
		opts = append(opts, WithStateStoreOptions(storeOpts...))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Presets)) {
		opts = append(opts, WithPreset(name, c.Presets[name]))
	}
	return opts
}

// Validate verifies c is well-formed using the embedded presets and the
// custom presets in c.Presets.
func (c Config) Validate() error {
	if err := c.State.validate(); err != nil {
		return err
	}
	_, err := c.resolveAll(normalizePresets(c.Presets))
	return err
}

func (s StateConfig) validate() error {
	if s.MaxPending < 0 {
		return fmt.Errorf("%w: state.max_pending cannot be negative", ErrInvalidConfig)
	}
	if s.CookieName != "" {
		if err := validateCookieName(s.CookieName); err != nil {
			return err
		}
	}
	if pfx := strings.Trim(s.Prefix, "/"); pfx != "" {
		if err := objstore.ValidateKey(pfx); err != nil {
			return fmt.Errorf("%w: state.prefix: %w", ErrInvalidConfig, err)
		}
	}
	return nil
}

func validateCookieName(name string) error {
	if err := (&http.Cookie{Name: name, Value: "x"}).Valid(); err != nil { //nolint:gosec // G124: only validates the name, the cookie is never set.
		return fmt.Errorf("%w: invalid state cookie name %q: %w", ErrInvalidConfig, name, err)
	}
	return nil
}

func normalizePresets(in map[string]ProviderConfig) map[string]ProviderConfig {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]ProviderConfig, len(in))
	for k, v := range in {
		out[strings.ToLower(strings.TrimSpace(k))] = v.Clone()
	}
	return out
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
	for _, p := range []struct{ field, value string }{
		{"login_prefix", loginPrefix},
		{"callback_prefix", callbackPrefix},
	} {
		if !strings.HasPrefix(p.value, "/") {
			return "", "", 0, fmt.Errorf("%w: %s %q must start with /", ErrInvalidConfig, p.field, p.value)
		}
		if strings.ContainsAny(p.value, "{}?#% \t\r\n") {
			return "", "", 0, fmt.Errorf("%w: %s %q must not contain wildcards, escapes, queries or spaces", ErrInvalidConfig, p.field, p.value)
		}
	}
	loginPrefix = normalizePathPrefix(loginPrefix)
	callbackPrefix = normalizePathPrefix(callbackPrefix)
	if loginPrefix == callbackPrefix {
		return "", "", 0, fmt.Errorf("%w: login_prefix and callback_prefix must differ (both are %q)", ErrInvalidConfig, loginPrefix)
	}

	stateTTL = c.StateTTL
	if stateTTL < 0 {
		return "", "", 0, fmt.Errorf("%w: state_ttl cannot be negative", ErrInvalidConfig)
	}
	if stateTTL == 0 {
		stateTTL = DefaultStateTTL
	}
	if c.HTTPTimeout < 0 {
		return "", "", 0, fmt.Errorf("%w: http_timeout cannot be negative", ErrInvalidConfig)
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

// canonicalURL returns raw as re-serialized by net/url; raw must already
// have been validated.
func canonicalURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.String()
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
	name            string
	oauthCfg        xoauth2.Config
	usePKCE         bool
	responseMode    ResponseMode
	authParams      map[string]string
	tokenParams     map[string]string
	clientKey       *keys.KeySpec
	clientSecretKey *keys.KeySpec
	clientSecretJWT *ClientSecretJWTConfig
	// dynamicSecret, if set, generates the client secret for each token
	// endpoint request; it and httpClient are set by NewManager.
	dynamicSecret func() (string, error)
	httpClient    *http.Client
}

func (c ProviderConfig) resolve(defaultRedirect string, customPresets map[string]ProviderConfig) (resolvedProvider, error) {
	if c.ClientID != "" && c.ClientKey != nil {
		return resolvedProvider{}, fmt.Errorf("%w: only one of client_id and client_key may be set", ErrInvalidConfig)
	}
	merged := c.Clone()
	if c.Provider != "" {
		preset, err := lookupCombinedPreset(c.Provider, customPresets, 0)
		if err != nil {
			return resolvedProvider{}, err
		}
		merged = mergeProviderConfig(preset, merged)
	}

	if strings.TrimSpace(merged.ClientID) == "" && merged.ClientKey == nil {
		return resolvedProvider{}, fmt.Errorf("%w: client_id or client_key is required", ErrInvalidConfig)
	}
	if err := merged.validateSecrets(); err != nil {
		return resolvedProvider{}, err
	}

	ep, err := resolveEndpoint(merged)
	if err != nil {
		return resolvedProvider{}, err
	}
	responseMode, err := merged.ResponseMode.normalize()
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

	rp := resolvedProvider{
		oauthCfg: xoauth2.Config{
			ClientID:     merged.ClientID,
			ClientSecret: merged.ClientSecret,
			Endpoint:     ep,
			RedirectURL:  redirectURL,
			Scopes:       slices.Clone(merged.Scopes),
		},
		usePKCE:         usePKCE,
		responseMode:    responseMode,
		authParams:      authParamsFor(merged.AuthParams, responseMode),
		tokenParams:     maps.Clone(merged.TokenParams),
		clientKey:       merged.ClientKey,
		clientSecretKey: merged.ClientSecretKey,
		clientSecretJWT: merged.ClientSecretJWT,
	}
	if rp.clientSecretJWT != nil {
		// The generated secret is sent in the request body, see tokenTransport.
		rp.oauthCfg.Endpoint.AuthStyle = xoauth2.AuthStyleInParams
		rp.clientSecretJWT = rp.clientSecretJWT.withDefaults(merged.ClientID)
	}
	return rp, nil
}

// authParamsFor returns the authorization URL parameters for a provider,
// requesting form_post responses when so configured.
func authParamsFor(params map[string]string, mode ResponseMode) map[string]string {
	out := maps.Clone(params)
	if mode != ResponseModeFormPost {
		return out
	}
	if out == nil {
		out = map[string]string{}
	}
	if _, ok := out["response_mode"]; !ok {
		out["response_mode"] = string(ResponseModeFormPost)
	}
	return out
}

func (j *ClientSecretJWTConfig) withDefaults(clientID string) *ClientSecretJWTConfig {
	jc := *j
	if jc.Subject == "" {
		jc.Subject = clientID
	}
	if jc.KeyID == "" {
		jc.KeyID = jc.Key.ID
	}
	if jc.TTL == 0 {
		jc.TTL = DefaultClientSecretJWTTTL
	}
	return &jc
}

func (c ProviderConfig) validateSecrets() error {
	if err := validateClientKeyConfig(c); err != nil {
		return err
	}
	n := 0
	if c.ClientSecret != "" {
		n++
	}
	if c.ClientSecretKey != nil {
		n++
		if c.ClientSecretKey.ID == "" {
			return fmt.Errorf("%w: client_secret_key requires a key_id", ErrInvalidConfig)
		}
	}
	if c.ClientSecretJWT != nil {
		n++
		if err := validateClientSecretJWT(c.ClientSecretJWT); err != nil {
			return err
		}
	}
	if n > 1 {
		return fmt.Errorf("%w: only one of client_secret, client_secret_key and client_secret_jwt may be set", ErrInvalidConfig)
	}
	return nil
}

func validateClientKeyConfig(c ProviderConfig) error {
	if c.ClientKey == nil {
		return nil
	}
	if c.ClientKey.ID == "" {
		return fmt.Errorf("%w: client_key requires a key_id", ErrInvalidConfig)
	}
	if c.ClientSecret != "" || c.ClientSecretKey != nil {
		return fmt.Errorf("%w: client_key cannot be combined with client_secret or client_secret_key", ErrInvalidConfig)
	}
	return nil
}

func validateClientSecretJWT(j *ClientSecretJWTConfig) error {
	switch {
	case j.Key.ID == "":
		return fmt.Errorf("%w: client_secret_jwt.key requires a key_id", ErrInvalidConfig)
	case j.Issuer == "":
		return fmt.Errorf("%w: client_secret_jwt.issuer is required", ErrInvalidConfig)
	case j.Audience == "":
		return fmt.Errorf("%w: client_secret_jwt.audience is required", ErrInvalidConfig)
	case j.TTL < 0 || (j.TTL > 0 && j.TTL < time.Minute):
		return fmt.Errorf("%w: client_secret_jwt.ttl must be at least 1m", ErrInvalidConfig)
	}
	return nil
}

func mergeProviderConfig(base, override ProviderConfig) ProviderConfig {
	out := base.Clone()
	out.Provider = override.Provider
	if override.ClientKey != nil {
		v := *override.ClientKey
		out.ClientKey = &v
		out.ClientID = ""
		out.ClientSecret = ""
		out.ClientSecretKey = nil
		// An inherited client_secret_jwt is kept: the client_key entry may
		// supply only the client_id, and bindProvider rejects one that also
		// holds a static secret.
	}
	if override.ClientID != "" {
		out.ClientID = override.ClientID
		out.ClientKey = nil
	}
	if override.ClientSecret != "" || override.ClientSecretKey != nil {
		// An explicitly configured static secret replaces any secret
		// configuration in the preset.
		out.ClientSecret = override.ClientSecret
		out.ClientSecretKey = override.ClientSecretKey
		out.ClientSecretJWT = nil
	}
	if override.ClientSecretJWT != nil {
		out.ClientSecretJWT = mergeClientSecretJWT(out.ClientSecretJWT, override.ClientSecretJWT)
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
	if override.ResponseMode != "" {
		out.ResponseMode = override.ResponseMode
	}
	if override.PKCE != nil {
		v := *override.PKCE
		out.PKCE = &v
	}
	out.EndpointVars = mergeStringMap(out.EndpointVars, override.EndpointVars)
	out.AuthParams = mergeStringMap(out.AuthParams, override.AuthParams)
	out.TokenParams = mergeStringMap(out.TokenParams, override.TokenParams)
	return out
}

func mergeClientSecretJWT(base, override *ClientSecretJWTConfig) *ClientSecretJWTConfig {
	if base == nil {
		v := *override
		return &v
	}
	out := *base
	if override.Key.ID != "" {
		out.Key = override.Key
	}
	if override.KeyID != "" {
		out.KeyID = override.KeyID
	}
	if override.Issuer != "" {
		out.Issuer = override.Issuer
	}
	if override.Subject != "" {
		out.Subject = override.Subject
	}
	if override.Audience != "" {
		out.Audience = override.Audience
	}
	if override.TTL != 0 {
		out.TTL = override.TTL
	}
	return &out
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

var endpointVarRE = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// expandEndpointVars replaces {name} placeholders in raw with the
// corresponding values in vars.
func expandEndpointVars(field, raw string, vars map[string]string) (string, error) {
	var missing []string
	out := endpointVarRE.ReplaceAllStringFunc(raw, func(m string) string {
		name := m[1 : len(m)-1]
		v, ok := vars[name]
		if !ok || v == "" {
			missing = append(missing, name)
			return m
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("%w: %s %q requires endpoint_vars %v", ErrInvalidConfig, field, raw, missing)
	}
	return out, nil
}

func validateEndpointVars(vars map[string]string) error {
	for k, v := range vars {
		if strings.ContainsAny(v, "/?#@\\ \t\r\n{}") {
			return fmt.Errorf("%w: endpoint_vars %q has invalid value %q", ErrInvalidConfig, k, v)
		}
	}
	return nil
}

func resolveEndpoint(c ProviderConfig) (xoauth2.Endpoint, error) {
	if c.AuthURL == "" || c.TokenURL == "" {
		return xoauth2.Endpoint{}, fmt.Errorf("%w: auth_url and token_url (or provider preset) are required", ErrInvalidConfig)
	}
	if err := validateEndpointVars(c.EndpointVars); err != nil {
		return xoauth2.Endpoint{}, err
	}
	authURL, err := expandEndpointVars("auth_url", c.AuthURL, c.EndpointVars)
	if err != nil {
		return xoauth2.Endpoint{}, err
	}
	tokenURL, err := expandEndpointVars("token_url", c.TokenURL, c.EndpointVars)
	if err != nil {
		return xoauth2.Endpoint{}, err
	}
	if err := validateAbsoluteURL("auth_url", authURL); err != nil {
		return xoauth2.Endpoint{}, err
	}
	if err := validateAbsoluteURL("token_url", tokenURL); err != nil {
		return xoauth2.Endpoint{}, err
	}
	style, err := c.AuthStyle.toOAuth2()
	if err != nil {
		return xoauth2.Endpoint{}, err
	}
	// Use the canonical form of the URLs, which golang.org/x/oauth2's
	// requests reproduce exactly, so that tokenTransport recognizes token
	// requests by URL.
	return xoauth2.Endpoint{
		AuthURL:   canonicalURL(authURL),
		TokenURL:  canonicalURL(tokenURL),
		AuthStyle: style,
	}, nil
}

// maxPresetDepth bounds how many custom presets may refer to one another.
const maxPresetDepth = 4

func lookupCombinedPreset(name string, custom map[string]ProviderConfig, depth int) (ProviderConfig, error) {
	if depth > maxPresetDepth {
		return ProviderConfig{}, fmt.Errorf("%w: preset %q: presets nested too deeply (or circular)", ErrInvalidConfig, name)
	}
	key := strings.ToLower(strings.TrimSpace(name))
	if p, ok := custom[key]; ok {
		p = p.Clone()
		if base := strings.ToLower(strings.TrimSpace(p.Provider)); base != "" && base != key {
			bp, err := lookupCombinedPreset(base, custom, depth+1)
			if err != nil {
				return ProviderConfig{}, err
			}
			p = mergeProviderConfig(bp, p)
		}
		return p, nil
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
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "/{}?#% \t\r\n") {
			return nil, fmt.Errorf("%w: invalid provider name %q", ErrInvalidConfig, name)
		}
		defaultRedirect := ""
		if c.RedirectBaseURL != "" {
			defaultRedirect = buildProviderRedirectURL(c.RedirectBaseURL, callbackPrefix, name)
		}
		if pcfg.Provider == "" && pcfg.AuthURL == "" && pcfg.TokenURL == "" {
			if _, err := lookupCombinedPreset(name, customPresets, 0); err == nil {
				pcfg.Provider = name
			}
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
