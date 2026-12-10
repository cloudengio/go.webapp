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
	"path"
	"slices"
	"strings"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/logging/ctxlog"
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

// maxCallbackBody bounds the size of form_post callback request bodies.
const maxCallbackBody = 64 << 10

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
	// CallbackValues holds the parameters of the callback request other than
	// code and state, for example the user parameter that Sign in with Apple
	// posts on a user's first login. It is nil for CompleteAuth.
	CallbackValues url.Values
}

// ResultHandler handles the HTTP response after a successful OAuth 2.0 callback
// exchange.
type ResultHandler func(w http.ResponseWriter, r *http.Request, res *Result)

// ErrorHandler handles HTTP responses for OAuth 2.0 login or callback errors.
// provider may be empty if it could not be determined.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, provider string, err error)

type managerOptions struct {
	httpClient          *http.Client
	stateBackend        objstore.Store
	stateStore          *StateStore
	stateStoreOpts      []StateStoreOption
	customPresets       map[string]ProviderConfig
	stateCookieName     string
	insecureStateCookie bool
	redirectQueryParam  string
	resultHandler       ResultHandler
	errorHandler        ErrorHandler
	now                 func() time.Time
}

// Option configures a Manager. Config.Options returns the Options implied by
// a Config.
type Option func(*managerOptions)

// WithHTTPClient sets the HTTP client used for OAuth 2.0 token exchanges and
// refreshes. Defaults to a client with a DefaultHTTPTimeout timeout.
func WithHTTPClient(client *http.Client) Option {
	return func(o *managerOptions) {
		if client != nil {
			o.httpClient = client
		}
	}
}

// WithStateStore persists single-use authorization states in store,
// configured by opts and by any WithStateStoreOptions. Defaults to an
// in-memory objstore.Memory store.
func WithStateStore(store objstore.Store, opts ...StateStoreOption) Option {
	return func(o *managerOptions) {
		o.stateBackend = store
		o.stateStoreOpts = append(o.stateStoreOpts, opts...)
	}
}

// WithStateStoreOptions configures the StateStore created by the Manager
// (in memory, or in the objstore.Store supplied via WithStateStore).
func WithStateStoreOptions(opts ...StateStoreOption) Option {
	return func(o *managerOptions) {
		o.stateStoreOpts = append(o.stateStoreOpts, opts...)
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

// WithStateCookieName overrides the name of the cookie used to bind
// browser-initiated login requests to callbacks (defaults to
// DefaultStateCookieName). Passing "" disables browser binding, and with it
// the limit of one outstanding login per browser.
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
// for post-login redirect targets (defaults to DefaultRedirectQueryParam).
// Passing "" disables query-supplied redirect targets.
func WithRedirectQueryParam(param string) Option {
	return func(o *managerOptions) {
		o.redirectQueryParam = param
	}
}

// WithResultHandler configures how HTTP callbacks handle successful token
// exchanges. The default handler redirects to the post-login target, or
// writes a plain text confirmation, and discards the token: servers that
// need the token must supply their own ResultHandler.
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
	allowedRedirects []string
	loginPrefix      string
	callbackPrefix   string
	stateTTL         time.Duration
	providers        map[string]resolvedProvider
	providerNames    []string
	formPost         bool
	handler          http.Handler
	opts             managerOptions
}

// NewManager validates cfg and constructs a multi-provider Manager. The
// Options implied by cfg (see Config.Options) are applied before opts, so
// opts take precedence. ctx must carry a cloudeng.io/cmdutil/keys key store
// containing any keys named by the providers' client_secret_key or
// client_secret_jwt settings; it is not retained.
func NewManager(ctx context.Context, cfg Config, opts ...Option) (*Manager, error) {
	o := managerOptions{
		httpClient:         &http.Client{Timeout: DefaultHTTPTimeout},
		stateCookieName:    DefaultStateCookieName,
		redirectQueryParam: DefaultRedirectQueryParam,
		now:                time.Now,
	}
	for _, fn := range append(cfg.Options(), opts...) {
		if fn != nil {
			fn(&o)
		}
	}
	if err := validateManagerOptions(cfg, &o); err != nil {
		return nil, err
	}
	storeOpts := append([]StateStoreOption{withClock(o.now)}, o.stateStoreOpts...)
	o.stateStore = NewStateStore(o.stateBackend, storeOpts...)
	if cfg.State.MultiReplica && o.stateStore.Scope() != objstore.ScopeGlobal {
		return nil, fmt.Errorf("%w: state.multi_replica requires an objstore.Store with ScopeGlobal, got %s", ErrInvalidConfig, o.stateStore.Scope())
	}

	loginPrefix, callbackPrefix, stateTTL, err := cfg.normalizedPrefixes()
	if err != nil {
		return nil, err
	}
	providers, err := cfg.resolveAll(o.customPresets)
	if err != nil {
		return nil, err
	}
	formPost := false
	for name, p := range providers {
		if p, err = bindProvider(ctx, p, o); err != nil {
			return nil, fmt.Errorf("provider %q: %w", name, err)
		}
		providers[name] = p
		formPost = formPost || p.responseMode == ResponseModeFormPost
	}

	m := &Manager{
		allowedRedirects: slices.Clone(cfg.AllowedRedirects),
		loginPrefix:      loginPrefix,
		callbackPrefix:   callbackPrefix,
		stateTTL:         stateTTL,
		providers:        providers,
		providerNames:    slices.Sorted(maps.Keys(providers)),
		formPost:         formPost,
		opts:             o,
	}
	if m.handler, err = m.buildHandler(); err != nil {
		return nil, err
	}
	return m, nil
}

func validateManagerOptions(cfg Config, o *managerOptions) error {
	if err := cfg.State.validate(); err != nil {
		return err
	}
	if o.stateCookieName != "" {
		if err := validateCookieName(o.stateCookieName); err != nil {
			return err
		}
	}
	if o.resultHandler == nil {
		o.resultHandler = defaultResultHandler
	}
	if o.errorHandler == nil {
		o.errorHandler = defaultErrorHandler
	}
	return nil
}

// bindProvider obtains p's client secret from the key store in ctx, if so
// configured, and creates the HTTP client used for its token requests.
func bindProvider(ctx context.Context, p resolvedProvider, o managerOptions) (resolvedProvider, error) {
	if p.responseMode == ResponseModeFormPost && o.stateCookieName != "" && o.insecureStateCookie {
		return p, fmt.Errorf("%w: response_mode form_post requires a Secure, SameSite=None state cookie and cannot be used with an insecure state cookie", ErrInvalidConfig)
	}
	if p.clientKey != nil {
		cid, sec, err := lookupClientCredentials(ctx, "client_key", *p.clientKey)
		if err != nil {
			return p, err
		}
		secStr := strings.TrimSpace(string(sec))
		clear(sec)
		p.oauthCfg.ClientID = cid
		if p.clientSecretJWT != nil {
			if secStr != "" {
				return p, fmt.Errorf("%w: client_key token must be empty when client_secret_jwt is also set", ErrInvalidConfig)
			}
			p.clientSecretJWT = p.clientSecretJWT.withDefaults(cid)
		} else {
			p.oauthCfg.ClientSecret = secStr
		}
	}
	if p.clientSecretKey != nil {
		tok, err := keyToken(ctx, "client_secret_key", *p.clientSecretKey)
		if err != nil {
			return p, err
		}
		p.oauthCfg.ClientSecret = strings.TrimSpace(string(tok))
		clear(tok)
	}
	if p.clientSecretJWT != nil {
		js, err := newJWTClientSecret(ctx, *p.clientSecretJWT, o.now)
		if err != nil {
			return p, err
		}
		p.dynamicSecret = js.secret
	}
	p.httpClient = o.httpClient
	if len(p.tokenParams) > 0 || p.dynamicSecret != nil {
		c := *o.httpClient
		base := c.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		c.Transport = &tokenTransport{
			base:     base,
			tokenURL: p.oauthCfg.Endpoint.TokenURL,
			params:   p.tokenParams,
			secret:   p.dynamicSecret,
		}
		p.httpClient = &c
	}
	return p, nil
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

// ClientID returns the resolved OAuth 2.0 client_id for provider.
func (m *Manager) ClientID(provider string) (string, bool) {
	p, ok := m.providers[provider]
	if !ok {
		return "", false
	}
	return p.oauthCfg.ClientID, true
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
// is non-empty), and exchanges code for an OAuth 2.0 token. It is intended for
// flows started by BeginAuth: a state bound to a browser by the login handler
// is rejected with ErrInvalidState, since its binding cookie can only be
// checked by CompleteAuthRequest.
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
	if entry.BrowserBinding != "" {
		return nil, fmt.Errorf("%w: state is bound to a browser, use CompleteAuthRequest", ErrInvalidState)
	}
	return m.exchangeConsumedState(ctx, state, code, entry)
}

// CompleteAuthRequest completes the authorization flow for the callback
// request r, which may be a GET (response_mode query) or a form encoded POST
// (response_mode form_post). It consumes the state, verifies the provider
// (when expectedProvider is non-empty) and the browser binding cookie set by
// the login handler, which it clears, and exchanges the code for a token. An
// error response from the authorization server is returned as an
// *AuthorizationError.
func (m *Manager) CompleteAuthRequest(w http.ResponseWriter, r *http.Request, expectedProvider string) (*Result, error) {
	res, _, err := m.completeAuthRequest(w, r, expectedProvider)
	return res, err
}

func (m *Manager) completeAuthRequest(w http.ResponseWriter, r *http.Request, expectedProvider string) (*Result, string, error) {
	params, err := callbackParams(w, r)
	if err != nil {
		return nil, expectedProvider, err
	}
	ctx := r.Context()
	state := params.Get("state")
	secret, hasSecret := m.takeStateCookie(w, r, state)

	if errCode := params.Get("error"); errCode != "" {
		authErr := m.authorizationError(ctx, params, expectedProvider)
		return nil, authErr.Provider, authErr
	}
	if state == "" {
		return nil, expectedProvider, ErrInvalidState
	}
	code := params.Get("code")
	if code == "" {
		_, _ = m.opts.stateStore.Consume(ctx, state)
		return nil, expectedProvider, ErrMissingCode
	}
	entry, err := m.opts.stateStore.Consume(ctx, state)
	if err != nil {
		return nil, expectedProvider, err
	}
	if err := m.checkCallback(r, entry, expectedProvider, secret, hasSecret); err != nil {
		return nil, entry.Provider, err
	}
	res, err := m.exchangeConsumedState(ctx, state, code, entry)
	if err != nil {
		return nil, entry.Provider, err
	}
	params.Del("state")
	params.Del("code")
	if len(params) > 0 {
		res.CallbackValues = params
	}
	return res, entry.Provider, nil
}

// authorizationError returns the error reported by the authorization server
// in params, consuming the state, if any, so that it cannot be replayed.
func (m *Manager) authorizationError(ctx context.Context, params url.Values, expectedProvider string) *AuthorizationError {
	provider := expectedProvider
	if state := params.Get("state"); state != "" {
		if entry, err := m.opts.stateStore.Consume(ctx, state); err == nil && provider == "" {
			provider = entry.Provider
		}
	}
	return &AuthorizationError{
		Provider:    provider,
		Code:        params.Get("error"),
		Description: params.Get("error_description"),
		URI:         params.Get("error_uri"),
	}
}

// checkCallback verifies that the consumed state entry matches the callback
// request: its provider, its method and its browser binding.
func (m *Manager) checkCallback(r *http.Request, entry AuthState, expectedProvider, secret string, hasSecret bool) error {
	if expectedProvider != "" && entry.Provider != expectedProvider {
		return fmt.Errorf("%w: expected %q, got %q", ErrProviderMismatch, expectedProvider, entry.Provider)
	}
	if r.Method == http.MethodPost && m.providers[entry.Provider].responseMode != ResponseModeFormPost {
		return fmt.Errorf("%w: provider %q does not use response_mode form_post", ErrInvalidState, entry.Provider)
	}
	return m.verifyBrowserBinding(entry, secret, hasSecret)
}

// callbackParams returns the authorization response parameters from the
// query of a GET request or the form encoded body of a POST request.
func callbackParams(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Method != http.MethodPost {
		return r.URL.Query(), nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBody)
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("%w: malformed callback form: %w", ErrInvalidState, err)
	}
	return r.PostForm, nil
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
	// Token params and any generated client secret are added by the
	// provider's tokenTransport.
	tok, err := ocfg.Exchange(withHTTPClient(ctx, prov), code, exchOpts...)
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
// tok, using the Manager's configured HTTP client. ctx is retained and used
// for every subsequent refresh, so it must outlive the TokenSource: do not
// pass a request scoped context.
func (m *Manager) TokenSource(ctx context.Context, provider string, tok *xoauth2.Token) (xoauth2.TokenSource, error) {
	prov, ok := m.providers[provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	return prov.oauthCfg.TokenSource(withHTTPClient(ctx, prov), tok), nil
}

// Client returns an *http.Client that injects and auto-refreshes OAuth 2.0
// bearer tokens for provider. As for TokenSource, ctx is retained for
// refreshes and must outlive the client.
func (m *Manager) Client(ctx context.Context, provider string, tok *xoauth2.Token) (*http.Client, error) {
	prov, ok := m.providers[provider]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, provider)
	}
	ctx = withHTTPClient(ctx, prov)
	return xoauth2.NewClient(ctx, prov.oauthCfg.TokenSource(ctx, tok)), nil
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
	refreshed, err := prov.oauthCfg.TokenSource(withHTTPClient(ctx, prov), &seed).Token()
	if err != nil {
		return nil, fmt.Errorf("oauth2 token refresh failed for %q: %w", provider, err)
	}
	return refreshed, nil
}

func withHTTPClient(ctx context.Context, prov resolvedProvider) context.Context {
	if prov.httpClient == nil {
		return ctx
	}
	return context.WithValue(ctx, xoauth2.HTTPClient, prov.httpClient)
}

// Handler returns an http.Handler serving multi-provider login initiation and
// callback routes under Config.LoginPrefix and Config.CallbackPrefix:
//   - GET {LoginPrefix}/{provider}
//   - GET {CallbackPrefix}/{provider}
//   - GET {CallbackPrefix}
//
// The callback routes also accept POST when any provider uses response_mode
// form_post. Unless WithResultHandler is used, a successful callback discards
// the token, see WithResultHandler.
func (m *Manager) Handler() http.Handler {
	return m.handler
}

// buildHandler creates the Handler's ServeMux, converting the panic that
// ServeMux raises for conflicting patterns into an error.
func (m *Manager) buildHandler() (h http.Handler, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: login_prefix %q and callback_prefix %q conflict: %v", ErrInvalidConfig, m.loginPrefix, m.callbackPrefix, r)
		}
	}()
	mux := http.NewServeMux()
	loginBase := strings.TrimRight(m.loginPrefix, "/")
	callbackBase := strings.TrimRight(m.callbackPrefix, "/")
	callbackExact := callbackBase
	if callbackExact == "" {
		callbackExact = "/{$}"
	}
	mux.HandleFunc("GET "+loginBase+"/{provider}", m.handleLoginRoute)
	methods := []string{"GET"}
	if m.formPost {
		methods = append(methods, "POST")
	}
	for _, method := range methods {
		mux.HandleFunc(method+" "+callbackBase+"/{provider}", m.handleCallbackRoute)
		mux.HandleFunc(method+" "+callbackExact, m.handleCallbackRoute)
	}
	return mux, nil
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

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (m *Manager) handleLoginRoute(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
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
		m.discardPreviousLogin(r)
		cookieSecret = generateRandomToken()
		ao.browserBinding = hashBrowserSecret(cookieSecret)
	}

	session, err := m.beginAuthWithInternalOpts(r.Context(), prov, ao)
	if err != nil {
		m.opts.errorHandler(w, r, provider, err)
		return
	}

	if cookieSecret != "" {
		m.setStateCookie(w, session.State, cookieSecret, prov.responseMode)
	}
	http.Redirect(w, r, session.AuthURL, http.StatusFound) //nolint:gosec // G710: redirect target is the configured OAuth2 authorization endpoint.
}

func (m *Manager) handleCallbackRoute(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	if r.Method != http.MethodGet && (r.Method != http.MethodPost || !m.formPost) {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res, provider, err := m.completeAuthRequest(w, r, providerFromCallbackRequest(r, m.callbackPrefix))
	if err != nil {
		m.opts.errorHandler(w, r, provider, err)
		return
	}
	m.opts.resultHandler(w, r, res)
}

// A browser has at most one outstanding login per Manager: the binding
// cookie has a fixed name and its value, "<state digest>.<secret>", names the
// flow it belongs to. Starting a new login discards the browser's previous
// pending state, so abandoned or repeated logins neither accumulate cookies
// nor fill the state store.

func (m *Manager) setStateCookie(w http.ResponseWriter, state, secret string, mode ResponseMode) {
	maxAge := max(int(m.stateTTL.Seconds()), 1)
	ck := m.stateCookie(stateKey(state)+"."+secret, maxAge, mode) //nolint:gosec // G124: Secure is controlled explicitly by WithInsecureStateCookie for http://127.0.0.1 loopback flows.
	ck.Expires = m.opts.now().Add(m.stateTTL)
	http.SetCookie(w, ck)
}

// stateCookie returns the binding cookie with the attributes used both to
// set it and to remove it.
func (m *Manager) stateCookie(value string, maxAge int, mode ResponseMode) *http.Cookie {
	ck := &http.Cookie{ //nolint:gosec // G124: Secure is controlled explicitly by WithInsecureStateCookie for http://127.0.0.1 loopback flows.
		Name:     m.opts.stateCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !m.opts.insecureStateCookie,
		SameSite: http.SameSiteLaxMode,
	}
	if mode == ResponseModeFormPost {
		// The callback is a cross-site POST, for which browsers only send
		// SameSite=None cookies, which must be Secure; NewManager rejects
		// form_post providers when the cookie is insecure.
		ck.SameSite = http.SameSiteNoneMode
		ck.Secure = true
	}
	return ck
}

// readStateCookie returns the state digest and secret held in the request's
// binding cookie, if it has a well formed one.
func (m *Manager) readStateCookie(r *http.Request) (digest, secret string, ok bool) {
	if m.opts.stateCookieName == "" {
		return "", "", false
	}
	ck, err := r.Cookie(m.opts.stateCookieName)
	if err != nil {
		return "", "", false
	}
	digest, secret, ok = strings.Cut(ck.Value, ".")
	if !ok || !isStateKey(digest) || secret == "" {
		return "", "", false
	}
	return digest, secret, true
}

// discardPreviousLogin removes the pending state of the browser's previous
// login, if any, enforcing one outstanding login per browser.
func (m *Manager) discardPreviousLogin(r *http.Request) {
	if digest, _, ok := m.readStateCookie(r); ok {
		m.opts.stateStore.discard(r.Context(), digest)
	}
}

// takeStateCookie returns the secret in the binding cookie if it belongs to
// state, and requests the cookie's removal. A cookie that belongs to a
// different (newer) login is left in place.
func (m *Manager) takeStateCookie(w http.ResponseWriter, r *http.Request, state string) (string, bool) {
	if state == "" {
		return "", false
	}
	digest, secret, ok := m.readStateCookie(r)
	if !ok || subtle.ConstantTimeCompare([]byte(digest), []byte(stateKey(state))) != 1 {
		return "", false
	}
	// The removal matches the attributes used by setStateCookie: form_post
	// callbacks are POSTs and their cookie is SameSite=None.
	mode := ResponseModeQuery
	if r.Method == http.MethodPost && !m.opts.insecureStateCookie {
		mode = ResponseModeFormPost
	}
	http.SetCookie(w, m.stateCookie("", -1, mode))
	return secret, true
}

func (m *Manager) verifyBrowserBinding(entry AuthState, secret string, hasSecret bool) error {
	if entry.BrowserBinding == "" {
		return nil
	}
	if m.opts.stateCookieName == "" {
		return fmt.Errorf("%w: missing browser state cookie binding", ErrInvalidState)
	}
	if !hasSecret || secret == "" {
		return fmt.Errorf("%w: browser state cookie is missing or belongs to another login", ErrInvalidState)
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
	if len(m.allowedRedirects) == 0 {
		return false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return false
	}
	for _, allowed := range m.allowedRedirects {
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
	// Compare cleaned paths so that dot segments cannot escape the prefix.
	up := path.Clean("/" + u.Path)
	pp := strings.TrimSuffix(path.Clean("/"+p.Path), "/")
	return up == pp || strings.HasPrefix(up, pp+"/")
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
	case errors.Is(err, ErrStateStoreFull):
		status = http.StatusServiceUnavailable
		msg = "too many pending logins, try again later"
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrExpiredState), errors.Is(err, ErrProviderMismatch):
		msg = "invalid or expired oauth2 state"
	case errors.Is(err, ErrMissingCode):
		msg = "missing authorization code"
	case errors.Is(err, ErrInvalidRedirect):
		msg = "invalid redirect target"
	case errors.As(err, &authErr):
		msg = "authorization failed"
	case errors.Is(err, ErrInvalidConfig):
		status = http.StatusInternalServerError
		msg = "oauth2 configuration error"
	default:
		status = http.StatusBadGateway
		msg = "token exchange failed"
	}

	http.Error(w, msg, status)
}
