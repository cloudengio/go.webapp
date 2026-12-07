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
    schema as user configuration (supporting google, schwab, github,
    microsoft, and arbitrary custom OAuth 2.0 services).
  - Automatic PKCE (S256) by default where supported, with per-provider
    opt-out for providers such as Charles Schwab that do not use PKCE.
  - Cryptographically random single-use state tokens layered over
    cloudeng.io/file.ObjectFS with JSON encoding, SHA-256 safe keys,
    TTL enforcement, optional SameSite=Lax browser-cookie binding, and
    provider-mixup protection.
  - Unified HTTP handlers (login initiation and callback) plus programmatic
    BeginAuth/CompleteAuth and token-refresh helpers suitable for CLI login
    workflows and web servers alike.

## Constants
### DefaultLoginPrefix, DefaultCallbackPrefix, DefaultStateTTL, DefaultStateCookieName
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

	// DefaultStateCookieName is the default cookie name used to bind browser
	// login requests to their OAuth2 callbacks.
	DefaultStateCookieName = "oauth2_state"
)
```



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
### Func Presets
```go
func Presets() []string
```
Presets returns the sorted list of built-in preset names.



## Types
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
```
Config configures a multi-provider OAuth 2.0 Manager (and defines the YAML
schema for built-in and custom preset files).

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
func (c Config) Validate() error
```
Validate verifies c is well-formed using the embedded presets.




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
func NewManager(cfg Config, opts ...Option) (*Manager, error)
```
NewManager validates cfg and constructs a multi-provider Manager.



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
Client returns an *http.Client that injects and auto-refreshes OAuth 2.0
bearer tokens for provider.


```go
func (m *Manager) CompleteAuth(ctx context.Context, state, code, expectedProvider string) (*Result, error)
```
CompleteAuth consumes state, verifies provider identity (when
expectedProvider is non-empty), and exchanges code for an OAuth 2.0 token.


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
TokenSource returns an auto-refreshing TokenSource for provider seeded with
tok, using the Manager's configured HTTP client.




### Type Option
```go
type Option func(*managerOptions)
```
Option configures a Manager.

### Functions

```go
func WithErrorHandler(fn ErrorHandler) Option
```
WithErrorHandler configures how HTTP handlers report login/callback errors.


```go
func WithHTTPClient(client *http.Client) Option
```
WithHTTPClient sets the HTTP client used for OAuth 2.0 token exchanges and
refreshes. Defaults to a client with a 30-second timeout.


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
for post-login redirect targets (defaults to "redirect"). Passing ""
disables query-supplied redirect targets.


```go
func WithResultHandler(fn ResultHandler) Option
```
WithResultHandler configures how HTTP callbacks handle successful token
exchanges.


```go
func WithStateCookieName(name string) Option
```
WithStateCookieName overrides the cookie name used to bind browser-initiated
login requests to callbacks (defaults to DefaultStateCookieName). Passing ""
disables browser state cookie binding.


```go
func WithStateFS(objfs file.ObjectFS, opts ...StateStoreOption) Option
```
WithStateFS configures a StateStore backed by objfs (and optional
StateStoreOption settings) to persist single-use authorization states.


```go
func WithStateStore(store *StateStore) Option
```
WithStateStore sets the StateStore used to persist single-use authorization
states. Defaults to NewMemoryStateStore().




### Type ProviderConfig
```go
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
Validate checks static fields of c using the embedded presets.




### Type Result
```go
type Result struct {
	Provider   string
	Token      *xoauth2.Token
	RedirectTo string
	State      string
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


### Type StateStore
```go
type StateStore struct {
	// contains filtered or unexported fields
}
```
StateStore persists single-use in-flight OAuth 2.0 authorization
states by encoding AuthState values as JSON objects stored in a
cloudeng.io/file.ObjectFS.

Each state key is mapped to a SHA-256 hex object name under the configured
prefix so untrusted state query parameters can never cause path traversal.

### Functions

```go
func NewMemoryStateStore(opts ...StateStoreOption) *StateStore
```
NewMemoryStateStore creates an in-memory StateStore backed by a bounded,
concurrency-safe in-memory cloudeng.io/file.ObjectFS.


```go
func NewStateStore(objfs file.ObjectFS, opts ...StateStoreOption) *StateStore
```
NewStateStore creates a StateStore layered over objfs using JSON encoding.
If objfs is nil, an in-memory bounded file.ObjectFS implementation is used.



### Methods

```go
func (s *StateStore) Consume(ctx context.Context, state string) (AuthState, error)
```
Consume reads, deletes, and decodes the state entry from the backing
ObjectFS, enforcing single-use and expiration.


```go
func (s *StateStore) DeleteAll(ctx context.Context) error
```
DeleteAll deletes all state objects stored under the configured prefix.


```go
func (s *StateStore) Save(ctx context.Context, state string, entry AuthState) error
```
Save encodes entry as JSON and stores it in the backing ObjectFS keyed by a
SHA-256 digest of state.




### Type StateStoreOption
```go
type StateStoreOption func(*stateStoreConfig)
```
StateStoreOption configures a StateStore.

### Functions

```go
func WithMaxPendingStates(n int) StateStoreOption
```
WithMaxPendingStates limits how many unexpired pending states the default
in-memory backing ObjectFS retains before returning ErrStateStoreFull.


```go
func WithStateFileMode(perm fs.FileMode) StateStoreOption
```
WithStateFileMode overrides the file permissions passed to ObjectFS.Put when
persisting encoded state entries (defaults to 0600).


```go
func WithStatePrefix(prefix string) StateStoreOption
```
WithStatePrefix places encoded state objects under prefix in the backing
file.ObjectFS.







