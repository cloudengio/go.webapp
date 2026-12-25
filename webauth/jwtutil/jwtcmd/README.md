# Package [cloudeng.io/webapp/webauth/jwtutil/jwtcmd](https://pkg.go.dev/cloudeng.io/webapp/webauth/jwtutil/jwtcmd?tab=doc)

```go
import cloudeng.io/webapp/webauth/jwtutil/jwtcmd
```

Package jwtcmd provides the configuration and command implementations shared
by programs that protect a local web server with JWT cookies: the YAML
configuration of the cookie issuer and verifier, loading of the signing and
verification keys, creation of key pairs (jwt create) and a temporary server
that issues a cookie to a browser (jwt issuer).

jwt create does not access a keychain: it writes the new key to a file or to
stdout, so that it can be piped into a keychain tool, for example:

    <cmd> jwt create --key-user=me --key-id=signer - | cloudeng-keychain write <item> -

Keys are held in the cloudeng.io/cmdutil/keys key store carried by the
context. Reading keys from a keychain is through the keychain filesystems
stored in the context by cloudeng.io/cmdutil/keys/keyscmd (for example by
cloudeng.io/macos/cmdutil.WithKeychainFS), so that this package does not
depend on any particular keychain implementation.

A server verifies the cookies with the validator returned
by VerifierConfig.NewCookieValidator, typically by way of
cloudeng.io/webapp/websec.WithJWTCookie:

    cv, err := cfg.JWTVerifier.NewCookieValidator(ctx)
    ...
    handler := websec.NewLocalhostHandler(next,
        websec.WithAllowedHosts(hosts...),
        websec.WithJWTCookie(cv.Name(), cv))

## Functions
### Func Create
```go
func Create(ctx context.Context, fv CreateFlags, keyFile string, opts ...CreateOption) error
```
Create generates a new JWT signing key pair and writes the private key,
as a JSON encoded keys.Info, to keyFile, which must be a .json file or "-"
for stdout. Stdout must be piped, so that the key can be passed directly to
a keychain or secrets manager, for example:

    jwt create --key-user=me --key-id=signer - | cloudeng-keychain write <item> -

Create does not access any keychain itself. The public key is written
to --public-key or, when keyFile is not stdout, to <key-file>.pub.json.
Existing files are only replaced with --update.

### Func LoadKeys
```go
func LoadKeys(ctx context.Context, ks *keys.InMemoryKeyStore, files, keychainItems []string) error
```
LoadKeys adds keys to ks from the named files and keychain items.
Each file or item may contain either a key store, as a list or map of
keys in JSON or YAML, or a single key as written by Create. Keychain
items are read from the read-only keychain filesystem in ctx (see
keyscmd.ReadOnlyKeychainFSFromContext), so that this package does not depend
on any particular keychain implementation.

### Func ResolveKeys
```go
func ResolveKeys(ctx context.Context, specs ...keys.KeySpec) ([]keys.Info, error)
```
ResolveKeys returns the keys named by specs from the key store in ctx.

### Func RunIssuer
```go
func RunIssuer(ctx context.Context, cfg IssuerConfig, fv IssuerFlags, opts ...IssuerOption) error
```
RunIssuer runs a temporary server, on the loopback address fv.Address,
that sets a JWT cookie as configured by cfg in any browser that
visits its authentication URL, a random path under /auth/ unless
fv.FixedURLPath is set. The JWT is signed with cfg.SigningKey from
the key store in ctx, or with the signer supplied by WithSigner.
Only requests from loopback clients, with a Host header that names
a loopback host and the server's port, and that were not initiated
cross-site are served (see websec.NewLocalhostHandler); in particular
this defends against DNS rebinding. The server uses TLS when cfg.TLSCerts,
merged with fv's TLS flags, enables it; a self-signed certificate cached
in a keychain item uses the read/write keychain filesystem in ctx (see
keyscmd.ReadWriteKeychainFSFromContext). Unless configured otherwise,
a self-signed certificate uses ECDSA P-256, rather than the ML-DSA-65
default of webappcmd.ServerTLSConfig, since browsers do not yet support
ML-DSA certificates.

Only GET requests issue a cookie, and speculative prefetch and prerender
requests are refused, so that neither consumes a OneShot server.

Before serving, RunIssuer creates a cookie to check that it is within the
size that browsers accept (see cookies.CheckSize), since a browser silently
drops a cookie that is too large. It returns when ctx is canceled or,
with fv.OneShot, once a cookie has been issued.

### Func ServerURL
```go
func ServerURL(listenAddr string, tls bool) string
```
ServerURL returns the base URL, without a trailing slash, of a server
listening on listenAddr, using https if tls is true. It is intended for
the loopback addresses that local servers such as RunIssuer listen on, eg.
"127.0.0.1:8080", "localhost:8080" or "[::1]:8080", which are used as given.
The only rewriting is of an address with no host, such as ":8080",
whose host is taken to be 127.0.0.1. listenAddr is not validated:
in particular a wildcard address such as "0.0.0.0:8080" or "[::]:8080"
is returned unchanged, which is not a URL that a browser can connect to.
listenAddr should be the address the server is actually listening on, eg.
net.Listener.Addr().String(), rather than a configured address with port 0.



## Types
### Type Algorithm
```go
type Algorithm string
```
Algorithm is a JWT signing algorithm for keys created by Create.

### Constants
### MLDSA44, Ed25519, DefaultAlgorithm
```go
const (
	// MLDSA44 is the post-quantum ML-DSA-44 algorithm, the default. Its JWT
	// cookies are about 3.5KiB, close to the 4KiB limit that browsers
	// impose on a cookie, so issuers check the size of the cookies they
	// create, see RunIssuer.
	MLDSA44 Algorithm = "mldsa44"
	// Ed25519 is the classical Ed25519 algorithm.
	Ed25519 Algorithm = "ed25519"
	// DefaultAlgorithm is the algorithm used when none is specified.
	DefaultAlgorithm = MLDSA44
)
```



### Methods

```go
func (a Algorithm) DisplayName() string
```
DisplayName returns a human readable name for a, such as ML-DSA-44.


```go
func (a Algorithm) NewKeyInfo(user, id string) (keys.Info, error)
```
NewKeyInfo creates a new signing key pair for user and id using a.


```go
func (a Algorithm) Normalize() (Algorithm, error)
```
Normalize returns the canonical form of a, accepting the aliases ml-dsa-44
and eddsa, and DefaultAlgorithm for an empty a.


```go
func (a *Algorithm) Set(v string) error
```
Set implements flag.Value, accepting the same values as Normalize.


```go
func (a Algorithm) String() string
```
String implements flag.Value.


```go
func (a Algorithm) Validate() error
```
Validate returns an error if a is not a supported algorithm.




### Type CreateFlags
```go
type CreateFlags struct {
	KeyID     string    `subcmd:"key-id,,key ID for the signing key pair"`
	KeyUser   string    `subcmd:"key-user,,user associated with the key pair"`
	Algorithm Algorithm `subcmd:"algorithm,mldsa44,'signing algorithm for the key pair: mldsa44 or ed25519'"`
	PublicKey string    `subcmd:"public-key,,'file to write the public key to, defaults to <key-file>.pub.json when the key file is not stdout'"`
	Update    bool      `subcmd:"update,false,overwrite existing key files"`
}
```
CreateFlags are the flags of the jwt create command.


### Type CreateOption
```go
type CreateOption func(*createOptions)
```
CreateOption configures Create.

### Functions

```go
func WithCreateOutput(w io.Writer) CreateOption
```
WithCreateOutput sets the writer that Create reports what it created to,
os.Stdout by default, or os.Stderr when the private key is written to
stdout.


```go
func WithDefaultKeyID(id string) CreateOption
```
WithDefaultKeyID sets the key ID used when --key-id is not specified.


```go
func WithDefaultKeyUser(user string) CreateOption
```
WithDefaultKeyUser sets the key user used when --key-user is not specified.




### Type IssuerConfig
```go
type IssuerConfig struct {
	jwtutil.JWTCookieSignerConfig `yaml:",inline"`
	// SigningKey names the key, in the key store in the context, used to
	// sign the JWTs.
	SigningKey keys.KeySpec              `yaml:"jwt_signing_key" doc:"jwt signing key spec"`
	Algorithm  Algorithm                 `yaml:"jwt_algorithm,omitempty" doc:"signing algorithm for jwt create: mldsa44 (default) or ed25519"`
	Redirect   string                    `yaml:"redirect" doc:"URL to redirect to after setting the cookie"`
	TLSCerts   webappcmd.ServerTLSConfig `yaml:"tls_certs,omitempty" doc:"TLS certificate and policy configuration for serving HTTPS; self-signed certificates default to ecdsa-p256 since browsers do not yet support ML-DSA certificates"`
}
```
IssuerConfig configures the issuer of JWT cookies, see RunIssuer.

### Methods

```go
func (c IssuerConfig) Validate() error
```
Validate returns an error if the configuration is incomplete or
inconsistent.




### Type IssuerFlags
```go
type IssuerFlags struct {
	Address       string `subcmd:"address,127.0.0.1:0,'loopback listen address for the authentication server (defaults to 127.0.0.1 on an ephemeral port)'"`
	OneShot       bool   `subcmd:"one-shot,false,shut down the server after the first cookie is issued"`
	OpenBrowser   bool   `subcmd:"open-browser,true,automatically open the authentication URL in the default browser"`
	FixedURLPath  string `subcmd:"fixed-url-path,,'fixed URL path for the authentication server (overrides the random path)'"`
	IssueRedirect bool   `subcmd:"issue-redirect,true,automatically issue a redirect after setting the authentication cookie"`
	webappcmd.ServerTLSFlags
}
```
IssuerFlags are the flags of the jwt issuer command.


### Type IssuerOption
```go
type IssuerOption func(*issuerOptions)
```
IssuerOption configures RunIssuer.

### Functions

```go
func WithDefaultRedirect(url string) IssuerOption
```
WithDefaultRedirect sets the URL to redirect to after setting the cookie
when the configuration's redirect is not set, typically the URL of the web
server that the cookie is for, see ServerURL.


```go
func WithDefaultSubject(subject string) IssuerOption
```
WithDefaultSubject sets the subject of issued JWTs when neither the
configuration's jwt_subject nor the signing key's user is set.


```go
func WithIssuerOutput(w io.Writer) IssuerOption
```
WithIssuerOutput sets the writer that the authentication URL and other
messages are written to, os.Stdout by default.


```go
func WithOpenLink(fn func(url string) error) IssuerOption
```
WithOpenLink sets the function used to open the authentication URL in a
browser, webapp.OpenLink by default.


```go
func WithReady(fn func(url string)) IssuerOption
```
WithReady sets a function that is called with the authentication URL once
the server is listening.


```go
func WithSigner(signer jwtutil.Signer) IssuerOption
```
WithSigner sets the signer used to sign the JWTs, in place of
cfg.SigningKey, which then need not be set. It allows for keys that are not
in the key store in the context, such as those held in a KMS.


```go
func WithTLSOrganization(org string) IssuerOption
```
WithTLSOrganization sets the organization of a self-signed certificate.




### Type VerifierConfig
```go
type VerifierConfig struct {
	jwtutil.JWTCookieValidatorConfig `yaml:",inline"`
	// VerificationKeys names the keys, in the key store in the context,
	// that the JWTs may be signed with; more than one allows for key
	// rotation.
	VerificationKeys []keys.KeySpec `yaml:"jwt_verification_keys" doc:"jwt verification key specs"`
}
```
VerifierConfig configures the verification of JWT cookies.

### Methods

```go
func (c VerifierConfig) NewCookieValidator(ctx context.Context) (*jwtutil.CookieValidator, error)
```
NewCookieValidator returns a validator for the configured cookie that
verifies a JWT's signature with the configured verification keys,
looked up in the key store in ctx, and validates its issuer, audience,
subject and claims as configured. It implements jwtutil.Validator and so can
be used with cloudeng.io/webapp/websec.WithJWTCookie, which then enforces
the configured claims on every request.







