# Package [cloudeng.io/webapp/webauth/oauth2](https://pkg.go.dev/cloudeng.io/webapp/webauth/oauth2?tab=doc)

```go
import cloudeng.io/webapp/webauth/oauth2
```

Package oauth2 implements configurable 3-legged OAuth 2.0 authorization code
flows for one or more providers served from a single HTTP server or local
CLI login listener.

It builds on golang.org/x/oauth2 and adds:
  - Multi-provider configuration (YAML/JSON/Go) with built-in presets loaded
    from an embedded YAML file using the exact same Config/ProviderConfig
    schema as user configuration: amazon, apple, auth0, dropbox, github,
    gitlab, google, microsoft (identity platform v2.0, per tenant),
    microsoft-live, okta, schwab, slack and spotify, plus arbitrary custom
    OAuth 2.0 services and custom presets.
  - Support for providers' idiosyncrasies: endpoint URLs parameterized by
    tenant or domain (endpoint_vars), form_post callbacks (response_mode),
    client secrets generated as signed JWTs (client_secret_jwt, as used by
    Sign in with Apple), client credentials held in a key store (client_key
    in key_info format, or client_secret_key) and extra token endpoint
    parameters (token_params) that are sent on both code exchange and
    refresh.
  - Automatic PKCE (S256) by default where supported, with per-provider
    opt-out for providers such as Charles Schwab that do not use PKCE.
  - Cryptographically random single-use state tokens, stored in memory or
    in a cloudeng.io/file/objstore.Store under SHA-256 derived names with
    TTL enforcement, browser-cookie binding (one pending login per browser),
    and provider-mixup protection.
  - Unified HTTP handlers (login initiation and callback) plus programmatic
    BeginAuth/CompleteAuth and TokenStore/token-refresh helpers suitable for
    CLI login workflows and web servers alike.

# Configuration

A Config is typically read from YAML using ParseYAML; NewManager applies the
Options implied by the Config (see Config.Options) before any passed to it
explicitly. The complete format is:

    redirect_base_url: https://app.example.com   # default redirect_uri base
    login_prefix: /oauth2/login                  # default
    callback_prefix: /oauth2/callback            # default, must differ from login_prefix
    state_ttl: 10m                               # default
    allowed_redirects: [https://app.example.com/home]
    redirect_query_param: redirect               # default; "" disables
    http_timeout: 30s                            # default
    state:
      cookie_name: oauth2_state                  # default binding cookie name
      browser_binding: true                      # default
      insecure_cookie: false                     # true for http://127.0.0.1 only
      max_pending: 10000                         # default, in-memory store
      prefix: oauth2-states                      # for WithStateStore
      multi_replica: false                       # require ScopeGlobal state store
    presets:                                     # custom presets
      corp-okta:
        provider: okta
        endpoint_vars: {domain: corp.okta.com}
    providers:
      google:
        provider: google
        client_key: {key_id: google-oauth}       # key_info with extra.client_id + token
        scopes: [openid, email]
        auth_params: {access_type: offline}
      work:
        provider: microsoft
        client_id: <id>
        client_secret_key: {key_id: ms-oauth-secret}
        endpoint_vars: {tenant: contoso.onmicrosoft.com}
        scopes: [openid, offline_access]
      apple:
        provider: apple
        client_id: com.example.service
        scopes: [name, email]
        client_secret_jwt:
          key: {key_id: apple-signing-key}       # the .p8 key, PEM encoded
          kid: ABC123DEFG                        # Apple's Key ID
          issuer: TEAM123456                     # Apple's Team ID
      okta:
        provider: corp-okta
        client_id: <id>
        client_secret: <secret>                  # prefer client_key or client_secret_key
        token_params: {audience: api://default}

Keys named by client_key, client_secret_key, and client_secret_jwt are
obtained from the cloudeng.io/cmdutil/keys key store carried by the context
passed to NewManager. When using client_key, each entry in the key store
uses the key_info format defined by ClientKeyExtra:

    key_id: google-oauth
    user: default            # optional
    token: <client_secret>   # optional for public PKCE clients
    extra:
      client_id: <client_id>

## Constants
### DefaultLoginPrefix, DefaultCallbackPrefix, DefaultStateTTL, DefaultStateCookieName, DefaultRedirectQueryParam, DefaultHTTPTimeout, DefaultClientSecretJWTTTL
```go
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
```

### DefaultRefreshLeaseTTL
```go
const DefaultRefreshLeaseTTL = 30 * time.Second
```
DefaultRefreshLeaseTTL is the default duration of the distributed lease held
while refreshing an OAuth 2.0 token.



## Variables
### ErrUnknownProvider, ErrInvalidConfig, ErrInvalidState, ErrExpiredState, ErrProviderMismatch, ErrMissingCode, ErrInvalidRedirect
```go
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

```

### ErrStateStoreFull
```go
ErrStateStoreFull = errors.New("oauth2 state store capacity exceeded")

```
ErrStateStoreFull is returned when an in-memory state store reaches its
bounded capacity of pending unexpired authorization states.



## Functions
### Func ClientCredentialsFromKeyInfo
```go
func ClientCredentialsFromKeyInfo(info keys.Info) (clientID string, clientSecret []byte, err error)
```
ClientCredentialsFromKeyInfo extracts the OAuth 2.0 client_id and
client_secret from info according to the ClientKeyExtra key_info format.
Callers should zero the returned secret slice when finished.

### Func NewClientKeyInfo
```go
func NewClientKeyInfo(user, id, clientID string, clientSecret []byte) keys.Info
```
NewClientKeyInfo creates a keys.Info holding an OAuth 2.0 client_id in extra
(ClientKeyExtra) and clientSecret as the key token. clientSecret is cloned
and the input slice is zeroed; it may be empty for public PKCE clients.

### Func Presets
```go
func Presets() []string
```
Presets returns the sorted list of built-in preset names.



## Types
### Type AccessTokenBackend
```go
type AccessTokenBackend int
```
AccessTokenBackend selects where short-lived access tokens are stored.

### Constants
### AccessTokenFile, AccessTokenKeychain, AccessTokenNone
```go
const (
	// AccessTokenFile stores access tokens in local 0600 JSON objects via
	// objstore/localstore (or an explicit AccessStore).
	AccessTokenFile AccessTokenBackend = iota
	// AccessTokenKeychain stores access tokens in RefreshStore alongside
	// refresh tokens.
	AccessTokenKeychain
	// AccessTokenNone keeps access tokens in an in-memory cache on TokenStore
	// without persisting them to disk or RefreshStore.
	AccessTokenNone
)
```



### Methods

```go
func (AccessTokenBackend) EnumValues() map[string]AccessTokenBackend
```
EnumValues satisfies flags.EnumType[AccessTokenBackend].


```go
func (b AccessTokenBackend) MarshalText() ([]byte, error)
```
MarshalText implements encoding.TextMarshaler so AccessTokenBackend encodes
as its string name in both JSON and YAML.


```go
func (b AccessTokenBackend) String() string
```


```go
func (b *AccessTokenBackend) UnmarshalText(text []byte) error
```
UnmarshalText implements encoding.TextUnmarshaler so AccessTokenBackend
decodes from its string name in both JSON and YAML.




### Type AccessTokenConfig
```go
type AccessTokenConfig struct {
	Backend AccessTokenBackend `yaml:"backend,omitempty" json:"backend,omitempty" doc:"access token storage backend: file (default), keychain, or none"`
	Dir     string             `yaml:"dir,omitempty" json:"dir,omitempty" doc:"directory for access token files when backend=file; defaults to <UserCacheDir>/oauth2/tokens"`
}
```
AccessTokenConfig configures short-lived access token storage.


### Type AuthOption
```go
type AuthOption func(*authOptions)
```
AuthOption configures a single BeginAuth invocation.

### Functions

```go
func WithAuthParams(params map[string]string) AuthOption
```
WithAuthParams sets extra authorization URL query parameters
for a single authorization flow, overriding any matching keys on
ProviderConfig.AuthParams.


```go
func WithRedirectTo(target string) AuthOption
```
WithRedirectTo attaches a post-login redirect URL returned in Result after
callback validation. Targets must be same-origin relative paths or match
Config.AllowedRedirects.


```go
func WithRedirectURL(rawURL string) AuthOption
```
WithRedirectURL overrides the provider's configured redirect_uri for a
single authorization flow (useful when binding an ephemeral loopback port in
a CLI tool).


```go
func WithScopes(scopes ...string) AuthOption
```
WithScopes overrides the provider's configured scopes for a single
authorization flow.




### Type AuthSession
```go
type AuthSession struct {
	Provider  string
	State     string
	AuthURL   string
	ExpiresAt time.Time
}
```
AuthSession describes a newly initiated 3-legged OAuth 2.0 authorization
flow.


### Type AuthState
```go
type AuthState struct {
	Provider       string    `json:"provider"`
	Verifier       string    `json:"verifier,omitempty"`
	RedirectURL    string    `json:"redirect_url,omitempty"`
	BrowserBinding string    `json:"browser_binding,omitempty"`
	RedirectTo     string    `json:"redirect_to,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
}
```
AuthState stores server-side data bound to an in-flight OAuth 2.0 state
parameter.


### Type AuthStyle
```go
type AuthStyle string
```
AuthStyle controls how client credentials are sent to the token endpoint.

### Constants
### AuthStyleAuto, AuthStyleInParams, AuthStyleInHeader
```go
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
```




### Type AuthorizationError
```go
type AuthorizationError struct {
	Provider    string
	Code        string
	Description string
	URI         string
}
```
AuthorizationError represents an OAuth 2.0 error response returned by an
authorization server to the callback endpoint.

### Methods

```go
func (e *AuthorizationError) Error() string
```
Error implements the error interface.




### Type Authorizer
```go
type Authorizer struct {
	// contains filtered or unexported fields
}
```
Authorizer authorizes outbound requests with the access tokens of a user
for a provider, obtained from a TokenStore, refreshing them when they
expire or when a server rejects them, see Invalidate. It implements
httpauth.Authorizer and xoauth2.TokenSource, and Transport returns an
http.RoundTripper that uses it and handles rejected tokens itself.

### Methods

```go
func (a *Authorizer) Invalidate(tok *xoauth2.Token)
```
Invalidate reports that a server rejected tok, for example with a 401
Unauthorized response, so that the next Token or WithAuthorization call
obtains a new one. The rejected token is removed from the TokenStore by that
next call, and only if the store still holds it.

It does nothing if tok has already been replaced, so that when several
requests made with the same token are rejected, the token is refreshed once
rather than once for each of them.


```go
func (a *Authorizer) Token() (*xoauth2.Token, error)
```
Token returns a valid OAuth 2.0 token, refreshing it via the TokenStore
when it has expired or been invalidated. It uses the context given to
TokenStore.Authorizer.


```go
func (a *Authorizer) Transport(base http.RoundTripper) http.RoundTripper
```
Transport returns an http.RoundTripper that authorizes each request using a,
and sends it using base, or http.DefaultTransport if base is nil. When a
response is 401 Unauthorized, it invalidates the token that was rejected,
see Invalidate, and sends the request once more with a new token, unless
its body cannot be sent again because req.GetBody is nil. The request is not
modified: a clone of it is sent.

Since every 401 response invalidates the token used, a server that rejects
even newly issued tokens, for example because consent was revoked or the
token lacks a scope it requires, causes a refresh for every request; callers
should stop sending requests that keep failing this way.


```go
func (a *Authorizer) WithAuthorization(ctx context.Context, req *http.Request) error
```
WithAuthorization sets the Authorization header of req to a valid token,
as described by Token, using ctx for any refresh.




### Type CachedAccessToken
```go
type CachedAccessToken struct {
	Provider    string          `json:"provider"`
	AccessToken keys.TokenBytes `json:"access_token"`
	TokenType   string          `json:"token_type,omitempty"`
	Expiry      time.Time       `json:"expiry,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at,omitempty"`
}
```
CachedAccessToken is the JSON structure written to the access token store.
It intentionally omits RefreshToken.

### Methods

```go
func (c *CachedAccessToken) Clear()
```
Clear zeros the cached access token bytes.


```go
func (c *CachedAccessToken) ToOAuth2Token() *xoauth2.Token
```
ToOAuth2Token converts c into an xoauth2.Token without a refresh token.


```go
func (c *CachedAccessToken) Valid(now time.Time) bool
```
Valid reports whether the cached access token is non-empty and not expired
at now (with a 10-second expiry skew).




### Type ClientCredentialsConfig
```go
type ClientCredentialsConfig struct {
	KeyID        string          `yaml:"key_id,omitempty" json:"key_id,omitempty" doc:"optional key_id for keys.Info; defaults to client_id when empty"`
	ClientID     string          `yaml:"client_id" json:"client_id" doc:"OAuth2 client ID"`
	ClientSecret keys.TokenBytes `yaml:"client_secret,omitempty" json:"client_secret,omitempty" doc:"OAuth2 client secret (optional for public PKCE clients)"`
}
```
ClientCredentialsConfig is a YAML/JSON-serializable configuration type for
CLIs that accept or store an OAuth 2.0 client_id and client_secret pair and
convert it into a keys.Info entry.

### Methods

```go
func (c ClientCredentialsConfig) Clear()
```
Clear zeros ClientSecret. Callers should call Clear, typically using a defer
statement, once the credentials are no longer needed.


```go
func (c ClientCredentialsConfig) KeyInfo(user string) (keys.Info, error)
```
KeyInfo creates a keys.Info for user holding ClientID in extra
(ClientKeyExtra) and ClientSecret as the token. The resulting Info uses
KeyID if set, falling back to ClientID.


```go
func (c ClientCredentialsConfig) KeyInfoWithID(user, keyID string) (keys.Info, error)
```
KeyInfoWithID creates a keys.Info for user and keyID (falling back to
ClientID when keyID is empty) holding ClientID in extra (ClientKeyExtra)
and ClientSecret as the token. The returned Info holds its own copy of
ClientSecret, so c may be cleared independently of it.


```go
func (c ClientCredentialsConfig) String() string
```
String redacts ClientSecret while formatting ClientCredentialsConfig.


```go
func (c ClientCredentialsConfig) Validate() error
```
Validate checks that ClientID is non-empty.




### Type ClientKeyExtra
```go
type ClientKeyExtra struct {
	ClientID string `json:"client_id" yaml:"client_id"`
}
```
ClientKeyExtra defines the schema of the extra field in a
cloudeng.io/cmdutil/keys.Info entry holding OAuth 2.0 client credentials
(client_id in extra and optional client_secret in token):

    key_id: google-oauth
    user: default            # optional
    token: <client_secret>   # optional for public clients
    extra:
      client_id: <client_id>


### Type ClientSecretJWTConfig
```go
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
```
ClientSecretJWTConfig configures a client secret that is generated as an
ES256 signed JWT, as used by Sign in with Apple. The JWT's claims are:
iss (Issuer), sub (Subject, defaulting to the client ID), aud (Audience),
iat and exp (iat + TTL), and its header carries kid (KeyID).


### Type Config
```go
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
```
Config configures a multi-provider OAuth 2.0 Manager (and defines the YAML
schema for built-in and custom preset files). Options returns the Manager
Options implied by the configuration, which NewManager applies before any
explicitly supplied Options.

### Functions

```go
func ParseYAML(data []byte) (Config, error)
```
ParseYAML parses an OAuth 2.0 configuration (or preset file) in YAML format
using strict field checking.



### Methods

```go
func (c Config) Clone() Config
```
Clone returns a deep copy of c.


```go
func (c Config) Options() []Option
```
Options returns the Manager Options implied by c's HTTPTimeout,
RedirectQueryParam, State and Presets fields. NewManager applies these
Options before any that are passed to it explicitly, so explicit Options
take precedence.


```go
func (c Config) Validate() error
```
Validate verifies c is well-formed using the embedded presets and the custom
presets in c.Presets.




### Type ErrorHandler
```go
type ErrorHandler func(w http.ResponseWriter, r *http.Request, provider string, err error)
```
ErrorHandler handles HTTP responses for OAuth 2.0 login or callback errors.
provider may be empty if it could not be determined.


### Type Manager
```go
type Manager struct {
	// contains filtered or unexported fields
}
```
Manager coordinates 3-legged OAuth 2.0 flows across one or more configured
providers. It is safe for concurrent use by multiple goroutines.

### Functions

```go
func NewManager(ctx context.Context, cfg Config, opts ...Option) (*Manager, error)
```
NewManager validates cfg and constructs a multi-provider Manager.
The Options implied by cfg (see Config.Options) are applied before opts,
so opts take precedence. ctx must carry a cloudeng.io/cmdutil/keys key
store containing any keys named by the providers' client_secret_key or
client_secret_jwt settings; it is not retained.



### Methods

```go
func (m *Manager) BeginAuth(ctx context.Context, provider string, opts ...AuthOption) (*AuthSession, error)
```
BeginAuth starts a 3-legged authorization code flow for provider and
persists its single-use state (and PKCE verifier, if enabled) in the
StateStore.


```go
func (m *Manager) CallbackHandler() http.Handler
```
CallbackHandler returns an http.Handler that completes the OAuth 2.0
authorization callback. It supports both provider-scoped callback paths and
shared callback paths where the provider is recovered from the state token.


```go
func (m *Manager) Client(ctx context.Context, provider string, tok *xoauth2.Token) (*http.Client, error)
```
Client returns an *http.Client that injects and auto-refreshes OAuth
2.0 bearer tokens for provider. As for TokenSource, ctx is retained for
refreshes and must outlive the client.


```go
func (m *Manager) ClientID(provider string) (string, bool)
```
ClientID returns the resolved OAuth 2.0 client_id for provider.


```go
func (m *Manager) CompleteAuth(ctx context.Context, state, code, expectedProvider string) (*Result, error)
```
CompleteAuth consumes state, verifies provider identity (when
expectedProvider is non-empty), and exchanges code for an OAuth 2.0 token.
It is intended for flows started by BeginAuth: a state bound to a browser by
the login handler is rejected with ErrInvalidState, since its binding cookie
can only be checked by CompleteAuthRequest.


```go
func (m *Manager) CompleteAuthRequest(w http.ResponseWriter, r *http.Request, expectedProvider string) (*Result, error)
```
CompleteAuthRequest completes the authorization flow for the callback
request r, which may be a GET (response_mode query) or a form encoded POST
(response_mode form_post). It consumes the state, verifies the provider
(when expectedProvider is non-empty) and the browser binding cookie set by
the login handler, which it clears, and exchanges the code for a token.
An error response from the authorization server is returned as an
*AuthorizationError.


```go
func (m *Manager) Endpoint(provider string) (xoauth2.Endpoint, bool)
```
Endpoint returns the resolved OAuth 2.0 endpoint for provider.


```go
func (m *Manager) Handler() http.Handler
```
Handler returns an http.Handler serving multi-provider login initiation and
callback routes under Config.LoginPrefix and Config.CallbackPrefix:
  - GET {LoginPrefix}/{provider}
  - GET {CallbackPrefix}/{provider}
  - GET {CallbackPrefix}

The callback routes also accept POST when any provider uses response_mode
form_post. Unless WithResultHandler is used, a successful callback discards
the token, see WithResultHandler.


```go
func (m *Manager) LoginHandler() http.Handler
```
LoginHandler returns an http.Handler that initiates login for the provider
extracted from the request path ({provider} path value or final path
segment).


```go
func (m *Manager) Providers() []string
```
Providers returns the sorted list of configured logical provider names.


```go
func (m *Manager) Refresh(ctx context.Context, provider string, tok *xoauth2.Token) (*xoauth2.Token, error)
```
Refresh forces a refresh-token exchange for provider using tok.RefreshToken.


```go
func (m *Manager) TokenSource(ctx context.Context, provider string, tok *xoauth2.Token) (xoauth2.TokenSource, error)
```
TokenSource returns an auto-refreshing TokenSource for provider seeded
with tok, using the Manager's configured HTTP client. ctx is retained and
used for every subsequent refresh, so it must outlive the TokenSource:
do not pass a request scoped context.




### Type Option
```go
type Option func(*managerOptions)
```
Option configures a Manager. Config.Options returns the Options implied by a
Config.

### Functions

```go
func WithErrorHandler(fn ErrorHandler) Option
```
WithErrorHandler configures how HTTP handlers report login/callback errors.


```go
func WithHTTPClient(client *http.Client) Option
```
WithHTTPClient sets the HTTP client used for OAuth 2.0 token exchanges and
refreshes. Defaults to a client with a DefaultHTTPTimeout timeout.


```go
func WithInsecureStateCookie(insecure bool) Option
```
WithInsecureStateCookie allows the state binding cookie to be sent over
plain HTTP (such as localhost/127.0.0.1 during CLI or local development).


```go
func WithPreset(name string, preset ProviderConfig) Option
```
WithPreset registers or overrides a named ProviderConfig preset for this
Manager.


```go
func WithRedirectQueryParam(param string) Option
```
WithRedirectQueryParam configures the query parameter read by LoginHandler
for post-login redirect targets (defaults to DefaultRedirectQueryParam).
Passing "" disables query-supplied redirect targets.


```go
func WithResultHandler(fn ResultHandler) Option
```
WithResultHandler configures how HTTP callbacks handle successful token
exchanges. The default handler redirects to the post-login target, or writes
a plain text confirmation, and discards the token: servers that need the
token must supply their own ResultHandler.


```go
func WithStateCookieName(name string) Option
```
WithStateCookieName overrides the name of the cookie used to
bind browser-initiated login requests to callbacks (defaults to
DefaultStateCookieName). Passing "" disables browser binding, and with it
the limit of one outstanding login per browser.


```go
func WithStateStore(store objstore.Store, opts ...StateStoreOption) Option
```
WithStateStore persists single-use authorization states in store, configured
by opts and by any WithStateStoreOptions. Defaults to an in-memory
objstore.Memory store.


```go
func WithStateStoreOptions(opts ...StateStoreOption) Option
```
WithStateStoreOptions configures the StateStore created by the Manager (in
memory, or in the objstore.Store supplied via WithStateStore).




### Type ProviderConfig
```go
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
```
ProviderConfig configures a single OAuth 2.0 provider (and is also the
schema used for built-in presets in presets.yaml).

### Functions

```go
func LookupPreset(name string) (ProviderConfig, bool)
```
LookupPreset returns a deep copy of the built-in ProviderConfig preset for
name (case-insensitive) loaded from the embedded presets YAML.



### Methods

```go
func (c ProviderConfig) Clone() ProviderConfig
```
Clone returns a deep copy of c.


```go
func (c ProviderConfig) Validate() error
```
Validate checks static fields of c using the embedded presets. Keys named by
ClientSecretKey or ClientSecretJWT are only looked up by NewManager.




### Type RefreshTokenConfig
```go
type RefreshTokenConfig struct {
	Item string `yaml:"item,omitempty" json:"item,omitempty" doc:"namespace prefix for storing refresh tokens; defaults to <keychain.item>-tokens or oauth2-tokens"`
}
```
RefreshTokenConfig configures long-lived refresh token key naming.


### Type ResponseMode
```go
type ResponseMode string
```
ResponseMode controls how the authorization server returns the authorization
response (code and state) to the callback.

### Constants
### ResponseModeQuery, ResponseModeFormPost
```go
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
```




### Type Result
```go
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
```
Result contains the token and flow metadata obtained after completing a
3-legged OAuth 2.0 code exchange.


### Type ResultHandler
```go
type ResultHandler func(w http.ResponseWriter, r *http.Request, res *Result)
```
ResultHandler handles the HTTP response after a successful OAuth 2.0
callback exchange.


### Type StateConfig
```go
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
```
StateConfig configures how pending authorization states are stored and bound
to the browser that started the login.


### Type StateStore
```go
type StateStore struct {
	// contains filtered or unexported fields
}
```
StateStore persists single-use in-flight OAuth 2.0 authorization states,
encoded as JSON and stored with TTLs in a cloudeng.io/file/objstore.Store
wrapped by objstore.Expiring.

Each state is stored under the SHA-256 digest of its value, so that
untrusted state query parameters can never cause path traversal.

When backed by *objstore.Memory (the default when no Store is provided),
StateStore removes expired entries itself and enforces WithMaxPendingStates.
When backed by a persistent Store (such as localstore.Store or a cloud
store), abandoned logins remain until consumed or removed by Sweep (when the
Store implements objstore.Lister) or storage lifecycle rules.

### Functions

```go
func NewMemoryStateStore(opts ...StateStoreOption) *StateStore
```
NewMemoryStateStore creates a bounded, concurrency-safe in-memory StateStore
backed by objstore.NewMemory.


```go
func NewStateStore(store objstore.Store, opts ...StateStoreOption) *StateStore
```
NewStateStore creates a StateStore layered over store using
objstore.Expiring and JSON encoding. If store is nil, a bounded
objstore.Memory is used.



### Methods

```go
func (s *StateStore) Consume(ctx context.Context, state string) (AuthState, error)
```
Consume atomically reads and deletes the state entry via Expiring.Take,
enforcing single use and expiration.


```go
func (s *StateStore) Save(ctx context.Context, state string, entry AuthState) error
```
Save encodes entry as JSON and stores it using Expiring.Put with IfAbsent,
keyed by a SHA-256 digest of state.


```go
func (s *StateStore) Scope() objstore.Scope
```
Scope returns the atomicity scope of the underlying objstore.Store.


```go
func (s *StateStore) Store() objstore.Store
```
Store returns the underlying objstore.Store.


```go
func (s *StateStore) Sweep(ctx context.Context) (int, error)
```
Sweep removes expired state entries under the configured prefix when the
underlying objstore.Store implements objstore.Lister.




### Type StateStoreOption
```go
type StateStoreOption func(*stateStoreConfig)
```
StateStoreOption configures a StateStore.

### Functions

```go
func WithMaxPendingStates(n int) StateStoreOption
```
WithMaxPendingStates limits how many unexpired pending states
an *objstore.Memory-backed StateStore retains before returning
ErrStateStoreFull.


```go
func WithStateFileMode(perm fs.FileMode) StateStoreOption
```
WithStateFileMode overrides the file permissions passed to PutOptions.Perm
when persisting encoded state entries (defaults to 0600).


```go
func WithStatePrefix(prefix string) StateStoreOption
```
WithStatePrefix places encoded state objects under prefix in the backing
objstore.Store.




### Type TokenStorageConfig
```go
type TokenStorageConfig struct {
	Refresh RefreshTokenConfig `yaml:"refresh,omitempty" json:"refresh,omitempty" doc:"long-lived refresh token storage configuration"`
	Access  AccessTokenConfig  `yaml:"access,omitempty" json:"access,omitempty" doc:"short-lived access token storage configuration"`
}
```
TokenStorageConfig configures where long-lived refresh tokens and
short-lived access tokens are stored.

### Methods

```go
func (t TokenStorageConfig) Validate() error
```
Validate validates the token storage configuration.




### Type TokenStore
```go
type TokenStore struct {
	Config TokenStorageConfig
	// KeychainItem is used to derive the default refresh token prefix.
	KeychainItem string
	// AppDir is used to derive the default access token directory.
	AppDir string
	// RefreshStore holds long-lived refresh tokens, refresh leases, and (when
	// Config.Access.Backend == AccessTokenKeychain) cached access tokens.
	RefreshStore objstore.Store
	// AccessStore caches short-lived access tokens when
	// Config.Access.Backend == AccessTokenFile. When nil, a localstore.Store
	// rooted at AccessTokenDir() is opened lazily.
	AccessStore objstore.Store
	// LeaseTTL sets the lifetime of refresh leases (defaults to
	// DefaultRefreshLeaseTTL).
	LeaseTTL time.Duration
	// Now defaults to time.Now().UTC().
	Now func() time.Time
	// contains filtered or unexported fields
}
```
TokenStore persists and refreshes OAuth 2.0 refresh and access tokens using
cloudeng.io/file/objstore.Store backends, coordinating concurrent refreshes
under an objstore.Lease. A TokenStore must not be copied after first use.

### Methods

```go
func (s *TokenStore) AccessToken(ctx context.Context, mgr *Manager, user, provider string) (*CachedAccessToken, error)
```
AccessToken returns a valid access token for user and provider, refreshing
under an objstore.Lease via mgr when the cached access token is missing
or expired (and re-checking the cache once the lease is held). If Refresh
returns a usable token alongside a persistence error, both the token and the
error are returned.


```go
func (s *TokenStore) AccessTokenDir() (string, error)
```
AccessTokenDir returns the directory used when Access.Backend is
AccessTokenFile.


```go
func (s *TokenStore) AccessTokenFilePath(provider, user string) (string, error)
```
AccessTokenFilePath returns the filesystem path for the cached access token
of provider and user when backed by localstore under AccessTokenDir.


```go
func (s *TokenStore) AccessTokenKey(provider, user string) string
```
AccessTokenKey returns the objstore key used to store the cached access
token for provider and user in the access token store.


```go
func (s *TokenStore) Authorizer(ctx context.Context, mgr *Manager, user, provider string) *Authorizer
```
Authorizer returns an Authorizer for user and provider backed by s and mgr.
ctx is used by Token, which has no context of its own, for every load, save,
invalidation and refresh that it makes, and so must not be canceled while
the Authorizer is in use. WithAuthorization and Transport use the context of
their request instead.


```go
func (s *TokenStore) HasRefreshToken(ctx context.Context, user, provider string) (bool, error)
```
HasRefreshToken reports whether a refresh token is stored for user and
provider without returning it, so that callers which only need to check for
its presence do not retain a copy of the token.


```go
func (s *TokenStore) HasValidAccessToken(ctx context.Context, user, provider string) (bool, error)
```
HasValidAccessToken reports whether an access token that has not expired,
see CachedAccessToken.Valid, is cached for user and provider, without
returning it. Use LoadAccessToken to distinguish an expired token from a
missing one.


```go
func (s *TokenStore) InvalidateAccessToken(ctx context.Context, user, provider, rejected string) error
```
InvalidateAccessToken removes the cached access token for user and provider
if it is still rejected, an access token that a server has rejected, so that
the next AccessToken call refreshes it. It does nothing, and returns nil,
if no access token is cached or the cached one has already been replaced by
another, for example by a concurrent refresh in this or another process.
An empty rejected removes whatever access token is cached. A cached token
that cannot be read is removed.


```go
func (s *TokenStore) LoadAccessToken(ctx context.Context, user, provider string) (*CachedAccessToken, bool, error)
```
LoadAccessToken retrieves the cached access token for user and provider.


```go
func (s *TokenStore) LoadRefreshToken(ctx context.Context, user, provider string) (*xoauth2.Token, bool, error)
```
LoadRefreshToken retrieves the stored refresh token for user and provider.


```go
func (s *TokenStore) Refresh(ctx context.Context, mgr *Manager, user, provider string) (*xoauth2.Token, error)
```
Refresh acquires the per-(user, provider) refresh lease, exchanges the
stored refresh token for a new access token via mgr, persists the updated
tokens, and returns the refreshed token.

If saving the rotated refresh token to RefreshStore fails after a successful
token exchange, Refresh returns both the refreshed token and the save error
so callers do not lose a valid token. Failures to update the access token
cache are logged as warnings and do not fail Refresh.


```go
func (s *TokenStore) RefreshItem() string
```
RefreshItem returns the namespace prefix used for storing refresh tokens.


```go
func (s *TokenStore) Save(ctx context.Context, user, provider string, tok *xoauth2.Token) error
```
Save stores tok's refresh token (if present) in RefreshStore and its access
token (if present) in the configured access token backend.


```go
func (s *TokenStore) TokenSource(ctx context.Context, mgr *Manager, user, provider string) xoauth2.TokenSource
```
TokenSource returns an xoauth2.TokenSource backed by s and mgr that returns
cached access tokens and refreshes automatically when expired. ctx is used
for every load, save and refresh made by the returned TokenSource and so
must not be canceled while the TokenSource is in use.







