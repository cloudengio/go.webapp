// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"cloudeng.io/file"
	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp/cookies"
	xoauth2 "golang.org/x/oauth2"
)

var (
	// ErrUnknownProvider indicates that a requested provider name or preset is
	// not configured or registered.
	ErrUnknownProvider = errors.New("unknown oauth2 provider")

	// ErrInvalidConfig indicates an invalid Manager or ProviderConfig setting.
	ErrInvalidConfig = errors.New("invalid oauth2 configuration")

	// ErrInvalidState indicates a missing, unknown, replayed, or mismatched
	// OAuth 2.0 state parameter.
	ErrInvalidState = errors.New("invalid oauth2 state")

	// ErrExpiredState indicates an OAuth 2.0 state parameter has expired.
	ErrExpiredState = errors.New("expired oauth2 state")

	// ErrProviderMismatch indicates the state token belongs to a different
	// provider than the callback route requested.
	ErrProviderMismatch = errors.New("oauth2 state provider mismatch")

	// ErrMissingCode indicates that the OAuth 2.0 callback omitted code.
	ErrMissingCode = errors.New("missing oauth2 authorization code")

	// ErrInvalidRedirect indicates an untrusted post-login redirect target.
	ErrInvalidRedirect = errors.New("untrusted oauth2 redirect target")
)

// AuthorizationError represents an OAuth 2.0 error response returned by an
// authorization server to the callback endpoint.
type AuthorizationError struct {
	Provider    string
	Code        string
	Description string
	URI         string
}

// Error implements the error interface.
func (e *AuthorizationError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("oauth2 provider %q authorization error (%s): %s", e.Provider, e.Code, e.Description)
	}
	return fmt.Sprintf("oauth2 provider %q authorization error: %s", e.Provider, e.Code)
}

// AuthSession describes a newly initiated 3-legged OAuth 2.0 authorization
// flow.
type AuthSession struct {
	Provider  string
	State     string
	AuthURL   string
	ExpiresAt time.Time
}

// Result contains the token and flow metadata obtained after completing a
// 3-legged OAuth 2.0 code exchange.
type Result struct {
	Provider   string
	Token      *xoauth2.Token
	RedirectTo string
	State      string
}

// ResultHandler handles the HTTP response after a successful OAuth 2.0 callback
// exchange.
type ResultHandler func(w http.ResponseWriter, r *http.Request, res *Result)

// ErrorHandler handles HTTP responses for OAuth 2.0 login or callback errors.
// provider may be empty if it could not be determined.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, provider string, err error)

type managerOptions struct {
	httpClient          *http.Client
	stateStore          *StateStore
	customPresets       map[string]ProviderConfig
	stateCookieName     string
	insecureStateCookie bool
	redirectQueryParam  string
	resultHandler       ResultHandler
	errorHandler        ErrorHandler
	now                 func() time.Time
}

// Option configures a Manager.
type Option func(*managerOptions)

// WithHTTPClient sets the HTTP client used for OAuth 2.0 token exchanges and
// refreshes. Defaults to a client with a 30-second timeout.
func WithHTTPClient(client *http.Client) Option {
	return func(o *managerOptions) {
		if client != nil {
			o.httpClient = client
		}
	}
}

// WithStateStore sets the StateStore used to persist single-use authorization
// states. Defaults to NewMemoryStateStore().
func WithStateStore(store *StateStore) Option {
	return func(o *managerOptions) {
		if store != nil {
			o.stateStore = store
		}
	}
}

// WithStateFS configures a StateStore backed by objfs (and optional
// StateStoreOption settings) to persist single-use authorization states.
func WithStateFS(objfs file.ObjectFS, opts ...StateStoreOption) Option {
	return func(o *managerOptions) {
		o.stateStore = NewStateStore(objfs, opts...)
	}
}

// WithPreset registers or overrides a named ProviderConfig preset for this
// Manager.
func WithPreset(name string, preset ProviderConfig) Option {
	return func(o *managerOptions) {
		if o.customPresets == nil {
			o.customPresets = make(map[string]ProviderConfig)
		}
		o.customPresets[strings.ToLower(strings.TrimSpace(name))] = preset.Clone()
	}
}

// WithStateCookieName overrides the cookie name used to bind browser-initiated
// login requests to callbacks (defaults to DefaultStateCookieName). Passing ""
// disables browser state cookie binding.
func WithStateCookieName(name string) Option {
	return func(o *managerOptions) {
		o.stateCookieName = name
	}
}

// WithInsecureStateCookie allows the state binding cookie to be sent over plain
// HTTP (such as localhost/127.0.0.1 during CLI or local development).
func WithInsecureStateCookie(insecure bool) Option {
	return func(o *managerOptions) {
		o.insecureStateCookie = insecure
	}
}

// WithRedirectQueryParam configures the query parameter read by LoginHandler
// for post-login redirect targets (defaults to "redirect"). Passing "" disables
// query-supplied redirect targets.
func WithRedirectQueryParam(param string) Option {
	return func(o *managerOptions) {
		o.redirectQueryParam = param
	}
}

// WithResultHandler configures how HTTP callbacks handle successful token
// exchanges.
func WithResultHandler(fn ResultHandler) Option {
	return func(o *managerOptions) {
		o.resultHandler = fn
	}
}

// WithErrorHandler configures how HTTP handlers report login/callback errors.
func WithErrorHandler(fn ErrorHandler) Option {
	return func(o *managerOptions) {
		o.errorHandler = fn
	}
}

// AuthOption configures a single BeginAuth invocation.
type AuthOption func(*authOptions)

type authOptions struct {
	redirectURL    string
	redirectTo     string
	browserBinding string
	authParams     map[string]string
	scopes         []string
	hasScopes      bool
}

// WithRedirectURL overrides the provider's configured redirect_uri for a
// single authorization flow (useful when binding an ephemeral loopback port in
// a CLI tool).
func WithRedirectURL(rawURL string) AuthOption {
	return func(o *authOptions) {
		o.redirectURL = strings.TrimSpace(rawURL)
	}
}

// WithRedirectTo attaches a post-login redirect URL returned in Result after
// callback validation. Targets must be same-origin relative paths or match
// Config.AllowedRedirects.
func WithRedirectTo(target string) AuthOption {
	return func(o *authOptions) {
		o.redirectTo = target
	}
}

// WithAuthParams sets extra authorization URL query parameters for a single
// authorization flow, overriding any matching keys on ProviderConfig.AuthParams.
func WithAuthParams(params map[string]string) AuthOption {
	return func(o *authOptions) {
		if len(params) == 0 {
			return
		}
		if o.authParams == nil {
			o.authParams = make(map[string]string, len(params))
		}
		maps.Copy(o.authParams, params)
	}
}

// WithScopes overrides the provider's configured scopes for a single
// authorization flow.
func WithScopes(scopes ...string) AuthOption {
	return func(o *authOptions) {
		o.hasScopes = true
		o.scopes = slices.Clone(scopes)
	}
}

// Manager coordinates 3-legged OAuth 2.0 flows across one or more configured
// providers. It is safe for concurrent use by multiple goroutines.
type Manager struct {
	cfg            Config
	loginPrefix    string
	callbackPrefix string
	stateTTL       time.Duration
	providers      map[string]resolvedProvider
	providerNames  []string
	opts           managerOptions
}

// NewManager validates cfg and constructs a multi-provider Manager.
func NewManager(cfg Config, opts ...Option) (*Manager, error) {
	o := managerOptions{
		httpClient:         &http.Client{Timeout: 30 * time.Second},
		stateCookieName:    DefaultStateCookieName,
		redirectQueryParam: "redirect",
		now:                time.Now,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if o.stateStore == nil {
		o.stateStore = NewMemoryStateStore(withClock(o.now))
	}

	loginPrefix, callbackPrefix, stateTTL, err := cfg.normalizedPrefixes()
	if err != nil {
		return nil, err
	}
	providers, err := cfg.resolveAll(o.customPresets)
	if err != nil {
		return nil, err
	}
	if o.resultHandler == nil {
		o.resultHandler = defaultResultHandler
	}
	if o.errorHandler == nil {
		o.errorHandler = defaultErrorHandler
	}

	m := &Manager{
		cfg:            cfg.Clone(),
		loginPrefix:    loginPrefix,
		callbackPrefix: callbackPrefix,
		stateTTL:       stateTTL,
		providers:      providers,
		providerNames:  slices.Sorted(maps.Keys(providers)),
		opts:           o,
	}
	return m, nil
}

// Providers returns the sorted list of configured logical provider names.
func (m *Manager) Providers() []string {
	return slices.Clone(m.providerNames)
}

// Endpoint returns the resolved OAuth 2.0 endpoint for provider.
func (m *Manager) Endpoint(provider string) (xoauth2.Endpoint, bool) {
	p, ok := m.providers[provider]
	if !ok {
		return xoauth2.Endpoint{}, false
	}
	return p.oauthCfg.Endpoint, true
}

// BeginAuth starts a 3-legged authorization code flow for provider and persists
// its single-use state (and PKCE verifier, if enabled) in the StateStore.
func (m *Manager) BeginAuth(ctx context.Context, provider string, opts ...AuthOption) (*AuthSession, error) {
	prov, ok := m.providers[provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	var ao authOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&ao)
		}
	}
	return m.beginAuthWithInternalOpts(ctx, prov, ao)
}

func (m *Manager) beginAuthWithInternalOpts(ctx context.Context, prov resolvedProvider, ao authOptions) (*AuthSession, error) {
	if ao.redirectURL != "" {
		if err := validateAbsoluteURL("redirect_url", ao.redirectURL); err != nil {
			return nil, err
		}
	}
	if ao.redirectTo != "" && !m.isAllowedRedirect(ao.redirectTo) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRedirect, ao.redirectTo)
	}

	ocfg := prov.oauthCfg
	if ao.redirectURL != "" {
		ocfg.RedirectURL = ao.redirectURL
	}
	if ao.hasScopes {
		ocfg.Scopes = ao.scopes
	}

	state := generateRandomToken()
	verifier := ""
	authCodeOpts := m.buildAuthCodeOptions(prov, ao.authParams)
	if prov.usePKCE {
		verifier = xoauth2.GenerateVerifier()
		authCodeOpts = append(authCodeOpts, xoauth2.S256ChallengeOption(verifier))
	}

	expiresAt := m.opts.now().Add(m.stateTTL)
	entry := AuthState{
		Provider:       prov.name,
		Verifier:       verifier,
		RedirectURL:    ocfg.RedirectURL,
		BrowserBinding: ao.browserBinding,
		RedirectTo:     ao.redirectTo,
		ExpiresAt:      expiresAt,
	}
	if err := m.opts.stateStore.Save(ctx, state, entry); err != nil {
		return nil, err
	}

	return &AuthSession{
		Provider:  prov.name,
		State:     state,
		AuthURL:   ocfg.AuthCodeURL(state, authCodeOpts...),
		ExpiresAt: expiresAt,
	}, nil
}

func (m *Manager) buildAuthCodeOptions(prov resolvedProvider, overrides map[string]string) []xoauth2.AuthCodeOption {
	if len(prov.authParams) == 0 && len(overrides) == 0 {
		return nil
	}
	merged := make(map[string]string, len(prov.authParams)+len(overrides))
	maps.Copy(merged, prov.authParams)
	maps.Copy(merged, overrides)

	keys := slices.Sorted(maps.Keys(merged))
	opts := make([]xoauth2.AuthCodeOption, 0, len(keys))
	for _, k := range keys {
		opts = append(opts, xoauth2.SetAuthURLParam(k, merged[k]))
	}
	return opts
}

// CompleteAuth consumes state, verifies provider identity (when expectedProvider
// is non-empty), and exchanges code for an OAuth 2.0 token.
func (m *Manager) CompleteAuth(ctx context.Context, state, code, expectedProvider string) (*Result, error) {
	if state == "" {
		return nil, ErrInvalidState
	}
	if code == "" {
		return nil, ErrMissingCode
	}
	entry, err := m.opts.stateStore.Consume(ctx, state)
	if err != nil {
		return nil, err
	}
	if expectedProvider != "" && entry.Provider != expectedProvider {
		return nil, fmt.Errorf("%w: expected %q, got %q", ErrProviderMismatch, expectedProvider, entry.Provider)
	}
	return m.exchangeConsumedState(ctx, state, code, entry)
}

func (m *Manager) exchangeConsumedState(ctx context.Context, state, code string, entry AuthState) (*Result, error) {
	prov, ok := m.providers[entry.Provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, entry.Provider)
	}
	ocfg := prov.oauthCfg
	if entry.RedirectURL != "" {
		ocfg.RedirectURL = entry.RedirectURL
	}
	var exchOpts []xoauth2.AuthCodeOption
	if entry.Verifier != "" {
		exchOpts = append(exchOpts, xoauth2.VerifierOption(entry.Verifier))
	}
	for _, k := range slices.Sorted(maps.Keys(prov.tokenParams)) {
		exchOpts = append(exchOpts, xoauth2.SetAuthURLParam(k, prov.tokenParams[k]))
	}

	tok, err := ocfg.Exchange(m.withHTTPClient(ctx), code, exchOpts...)
	if err != nil {
		return nil, fmt.Errorf("oauth2 token exchange failed for %q: %w", entry.Provider, err)
	}
	return &Result{
		Provider:   entry.Provider,
		Token:      tok,
		RedirectTo: entry.RedirectTo,
		State:      state,
	}, nil
}

// TokenSource returns an auto-refreshing TokenSource for provider seeded with
// tok, using the Manager's configured HTTP client.
func (m *Manager) TokenSource(ctx context.Context, provider string, tok *xoauth2.Token) (xoauth2.TokenSource, error) {
	prov, ok := m.providers[provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	return prov.oauthCfg.TokenSource(m.withHTTPClient(ctx), tok), nil
}

// Client returns an *http.Client that injects and auto-refreshes OAuth 2.0
// bearer tokens for provider.
func (m *Manager) Client(ctx context.Context, provider string, tok *xoauth2.Token) (*http.Client, error) {
	ts, err := m.TokenSource(ctx, provider, tok)
	if err != nil {
		return nil, err
	}
	return xoauth2.NewClient(m.withHTTPClient(ctx), ts), nil
}

// Refresh forces a refresh-token exchange for provider using tok.RefreshToken.
func (m *Manager) Refresh(ctx context.Context, provider string, tok *xoauth2.Token) (*xoauth2.Token, error) {
	if tok == nil || tok.RefreshToken == "" {
		return nil, fmt.Errorf("%w: refresh_token is required", ErrInvalidConfig)
	}
	prov, ok := m.providers[provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	seed := *tok
	seed.AccessToken = ""
	seed.Expiry = time.Time{}
	refreshed, err := prov.oauthCfg.TokenSource(m.withHTTPClient(ctx), &seed).Token()
	if err != nil {
		return nil, fmt.Errorf("oauth2 token refresh failed for %q: %w", provider, err)
	}
	return refreshed, nil
}

func (m *Manager) withHTTPClient(ctx context.Context) context.Context {
	if m.opts.httpClient == nil {
		return ctx
	}
	return context.WithValue(ctx, xoauth2.HTTPClient, m.opts.httpClient)
}

// Handler returns an http.Handler serving multi-provider login initiation and
// callback routes under Config.LoginPrefix and Config.CallbackPrefix:
//   - GET {LoginPrefix}/{provider}
//   - GET {CallbackPrefix}/{provider}
//   - GET {CallbackPrefix}
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	loginBase := strings.TrimRight(m.loginPrefix, "/")
	callbackBase := strings.TrimRight(m.callbackPrefix, "/")

	mux.HandleFunc("GET "+loginBase+"/{provider}", m.handleLoginRoute)
	mux.HandleFunc("GET "+callbackBase+"/{provider}", m.handleCallbackRoute)
	if callbackBase == "" {
		mux.HandleFunc("GET /{$}", m.handleCallbackRoute)
	} else {
		mux.HandleFunc("GET "+callbackBase, m.handleCallbackRoute)
	}
	return mux
}

// LoginHandler returns an http.Handler that initiates login for the provider
// extracted from the request path ({provider} path value or final path segment).
func (m *Manager) LoginHandler() http.Handler {
	return http.HandlerFunc(m.handleLoginRoute)
}

// CallbackHandler returns an http.Handler that completes the OAuth 2.0
// authorization callback. It supports both provider-scoped callback paths and
// shared callback paths where the provider is recovered from the state token.
func (m *Manager) CallbackHandler() http.Handler {
	return http.HandlerFunc(m.handleCallbackRoute)
}

func (m *Manager) handleLoginRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	provider := providerFromLoginRequest(r, m.loginPrefix)
	prov, ok := m.providers[provider]
	if !ok {
		m.opts.errorHandler(w, r, provider, fmt.Errorf("%w: %q", ErrUnknownProvider, provider))
		return
	}

	var ao authOptions
	if m.opts.redirectQueryParam != "" {
		ao.redirectTo = r.URL.Query().Get(m.opts.redirectQueryParam)
	}

	var cookieSecret string
	if m.opts.stateCookieName != "" {
		cookieSecret = generateRandomToken()
		ao.browserBinding = hashBrowserSecret(cookieSecret)
	}

	session, err := m.beginAuthWithInternalOpts(r.Context(), prov, ao)
	if err != nil {
		m.opts.errorHandler(w, r, provider, err)
		return
	}

	if cookieSecret != "" {
		m.setStateCookie(w, cookieSecret)
	}
	http.Redirect(w, r, session.AuthURL, http.StatusFound) //nolint:gosec // G710: redirect target is the configured OAuth2 authorization endpoint.
}

func (m *Manager) handleCallbackRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	expectedProvider := providerFromCallbackRequest(r, m.callbackPrefix)
	q := r.URL.Query()
	if errCode := q.Get("error"); errCode != "" {
		// Consume state if present so failed attempts cannot be replayed.
		provider := expectedProvider
		if st := q.Get("state"); st != "" {
			if entry, err := m.opts.stateStore.Consume(r.Context(), st); err == nil && provider == "" {
				provider = entry.Provider
			}
		}
		if m.opts.stateCookieName != "" {
			cookies.T(m.opts.stateCookieName).ReadAndClear(w, r)
		}
		m.opts.errorHandler(w, r, provider, &AuthorizationError{
			Provider:    provider,
			Code:        errCode,
			Description: q.Get("error_description"),
			URI:         q.Get("error_uri"),
		})
		return
	}

	state := q.Get("state")
	code := q.Get("code")
	if state == "" {
		m.opts.errorHandler(w, r, expectedProvider, ErrInvalidState)
		return
	}
	if code == "" {
		_, _ = m.opts.stateStore.Consume(r.Context(), state)
		m.opts.errorHandler(w, r, expectedProvider, ErrMissingCode)
		return
	}

	entry, err := m.opts.stateStore.Consume(r.Context(), state)
	if err != nil {
		m.opts.errorHandler(w, r, expectedProvider, err)
		return
	}
	if expectedProvider != "" && entry.Provider != expectedProvider {
		m.opts.errorHandler(w, r, expectedProvider, fmt.Errorf("%w: expected %q, got %q", ErrProviderMismatch, expectedProvider, entry.Provider))
		return
	}
	if err := m.verifyBrowserBinding(w, r, entry); err != nil {
		m.opts.errorHandler(w, r, entry.Provider, err)
		return
	}

	res, err := m.exchangeConsumedState(r.Context(), state, code, entry)
	if err != nil {
		m.opts.errorHandler(w, r, entry.Provider, err)
		return
	}
	m.opts.resultHandler(w, r, res)
}

func (m *Manager) setStateCookie(w http.ResponseWriter, secret string) {
	maxAge := int(m.stateTTL.Seconds())
	if maxAge <= 0 {
		maxAge = 1
	}
	ck := &http.Cookie{ //nolint:gosec // G124: Secure is controlled explicitly by WithInsecureStateCookie for http://127.0.0.1 loopback flows.
		Value:    secret,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  m.opts.now().Add(m.stateTTL),
		HttpOnly: true,
		Secure:   !m.opts.insecureStateCookie,
		SameSite: http.SameSiteLaxMode,
	}
	cookies.T(m.opts.stateCookieName).Set(w, ck)
}

func (m *Manager) verifyBrowserBinding(w http.ResponseWriter, r *http.Request, entry AuthState) error {
	if entry.BrowserBinding == "" {
		return nil
	}
	if m.opts.stateCookieName == "" {
		return fmt.Errorf("%w: missing browser state cookie binding", ErrInvalidState)
	}
	secret, ok := cookies.T(m.opts.stateCookieName).ReadAndClear(w, r)
	if !ok || secret == "" {
		return fmt.Errorf("%w: missing browser state cookie", ErrInvalidState)
	}
	gotHash := hashBrowserSecret(secret)
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(entry.BrowserBinding)) != 1 {
		return fmt.Errorf("%w: browser state cookie mismatch", ErrInvalidState)
	}
	return nil
}

func providerFromLoginRequest(r *http.Request, loginPrefix string) string {
	if v := r.PathValue("provider"); v != "" {
		return v
	}
	base := strings.TrimRight(loginPrefix, "/")
	if after, ok := strings.CutPrefix(r.URL.Path, base+"/"); ok {
		return strings.TrimSuffix(after, "/")
	}
	return ""
}

func providerFromCallbackRequest(r *http.Request, callbackPrefix string) string {
	if v := r.PathValue("provider"); v != "" {
		return v
	}
	base := strings.TrimRight(callbackPrefix, "/")
	if base != "" {
		if after, ok := strings.CutPrefix(r.URL.Path, base+"/"); ok {
			return strings.TrimSuffix(after, "/")
		}
	}
	return ""
}

func (m *Manager) isAllowedRedirect(dest string) bool {
	if isSameOriginRelative(dest) {
		return true
	}
	if len(m.cfg.AllowedRedirects) == 0 {
		return false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return false
	}
	for _, allowed := range m.cfg.AllowedRedirects {
		if isAllowedURL(u, dest, allowed) {
			return true
		}
	}
	return false
}

func isSameOriginRelative(dest string) bool {
	if dest == "" || !strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "//") {
		return false
	}
	if strings.Contains(dest, "\\") || strings.ContainsAny(dest, "\r\n\t") {
		return false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return false
	}
	return u.Scheme == "" && u.Host == "" && strings.HasPrefix(u.Path, "/")
}

func isAllowedURL(u *url.URL, target, pattern string) bool {
	if target == pattern {
		return true
	}
	p, err := url.Parse(pattern)
	if err != nil || p.Scheme == "" || p.Host == "" {
		return false
	}
	if !strings.EqualFold(u.Scheme, p.Scheme) || !strings.EqualFold(u.Host, p.Host) {
		return false
	}
	if p.Path == "" || p.Path == "/" {
		return true
	}
	return u.Path == p.Path || strings.HasPrefix(u.Path, strings.TrimSuffix(p.Path, "/")+"/")
}

func defaultResultHandler(w http.ResponseWriter, r *http.Request, res *Result) {
	if res.RedirectTo != "" {
		http.Redirect(w, r, res.RedirectTo, http.StatusSeeOther) //nolint:gosec // G710: RedirectTo is validated by BeginAuth/isAllowedRedirect.
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "Authentication complete for %s. You may close this window.\n", res.Provider) //nolint:gosec // G705: text/plain with nosniff and config-validated provider name.
}

func defaultErrorHandler(w http.ResponseWriter, r *http.Request, provider string, err error) {
	ctxlog.Error(r.Context(), "oauth2 authentication error", "provider", provider, "error", err)

	status := http.StatusBadRequest
	var msg string

	var authErr *AuthorizationError
	switch {
	case errors.Is(err, ErrUnknownProvider):
		status = http.StatusNotFound
		msg = "unknown oauth2 provider"
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrExpiredState), errors.Is(err, ErrProviderMismatch):
		msg = "invalid or expired oauth2 state"
	case errors.Is(err, ErrMissingCode):
		msg = "missing authorization code"
	case errors.Is(err, ErrInvalidRedirect):
		msg = "invalid redirect target"
	case errors.As(err, &authErr):
		msg = "authorization failed"
	default:
		status = http.StatusBadGateway
		msg = "token exchange failed"
	}

	http.Error(w, msg, status)
}
