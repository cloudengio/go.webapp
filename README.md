# Package [cloudeng.io/webapp](https://pkg.go.dev/cloudeng.io/webapp?tab=doc)

```go
import cloudeng.io/webapp
```

Package webapp and its sub-packages provide support for building webapps.
This includes utility routines for managing http.Server instances,
generating self-signed TLS certificates etc. The sub-packages provide
support for managing the assets to be served, various forms of
authentication and common toolchains such as webpack. For production
purposes assets are built into the server's binary, but for development they
are built into the binary but can be overridden from a local filesystem
or from a running development server that manages those assets (eg.
a webpack dev server instance). This provides the flexibility for both
simple deployment of production servers and iterative development within the
same application.

An example/template can be found in cmd/webapp.

## Constants
### ACMEHTTP01Prefix, ACMEHTTP01HTTPPrefix, ACMEHTTP01ChiPrefix
```go
const (
	// ACMEHTTP01Prefix is the well-known prefix for ACME HTTP-01 challenges.
	ACMEHTTP01Prefix = "/.well-known/acme-challenge/"
	// ACMEHTTP01HTTPPrefix is the well-known prefix for ACME HTTP-01 challenges
	// when used with http.ServeMux
	ACMEHTTP01HTTPPrefix = ACMEHTTP01Prefix
	// ACMEHTTP01ChiPrefix is the well-known prefix for ACME HTTP-01 challenges
	// when used with chi.Router
	ACMEHTTP01ChiPrefix = ACMEHTTP01Prefix + "*"
)
```

### PreferredTLSMinVersion
```go
const PreferredTLSMinVersion = tls.VersionTLS13
```
PreferredTLSMinVersion is the preferred minimum TLS version for tls.Config
instances created by this package.



## Variables
### PreferredCipherSuites
```go
PreferredCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
}

```
PreferredCipherSuites is the list of preferred cipher suites for tls.Config
instances created by this package.

### PreferredCurves
```go
PreferredCurves = slices.Concat(StrictCurves, []tls.CurveID{
	tls.X25519,
	tls.CurveP256,
})

```
PreferredCurves is the set of key exchange groups/curves enabled for
tls.Config instances created by this package unless TLSPolicyStrict is used.
It consists of StrictCurves and, for compatibility with peers that support
none of those, the classical 256-bit curves. Note that crypto/tls ignores
the order of this list and uses its own preference order, which favors the
ML-KEM groups.

### PreferredSignatureSchemes
```go
PreferredSignatureSchemes = []tls.SignatureScheme{
	tls.ECDSAWithP256AndSHA256,
	tls.ECDSAWithP384AndSHA384,
	tls.ECDSAWithP521AndSHA512,
}

```
PreferredSignatureSchemes is the list of preferred signature schemes
generally used for obtainint TLS certificates.

### StrictCurves
```go
StrictCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.CurveP384,
}

```
StrictCurves is the set of key exchange groups/curves allowed by
TLSPolicyStrict. It consists of the post-quantum ML-KEM groups, both hybrid
and pure, with P-384 as the only classical fallback. The classical 256-bit
curves are excluded other than as a component of a hybrid group.



## Functions
### Func FindLeafPEM
```go
func FindLeafPEM(certsPEM []*pem.Block) ([]byte, *x509.Certificate, error)
```
FindLeafPEM searches the supplied PEM blocks for the leaf certificate and
returns its DER encoding along with the parsed x509.Certificate.

### Func GetConfigForClientNoSNI
```go
func GetConfigForClientNoSNI(matcher func(addr string) bool, getConfig func(*tls.ClientHelloInfo) (*tls.Config, error)) func(*tls.ClientHelloInfo) (*tls.Config, error)
```
GetConfigForClientNoSNI returns a function that can be used as the
GetConfigForClient callback in a tls.Config to allow connections from
addresses that match the provided matcher function that do not include
an SNI (Server Name Indication) in the TLS handshake. This is primarily
intended for use with load balancer health checks etc.

### Func HealthzHandler
```go
func HealthzHandler() http.Handler
```
HealthzHandler returns a handler that returns "ok" and a 200 status code.

### Func LoadOrCreateSelfSignedCert
```go
func LoadOrCreateSelfSignedCert(ctx context.Context, store file.ReadWriteFileFS, cacheName string, opts ...SelfSignedOption) (tls.Certificate, error)
```
LoadOrCreateSelfSignedCert returns a self-signed TLS certificate using the
configured key algorithm (defaulting to ECDSA P-256) or caller-supplied
private key. When cacheName is non-empty, store is used to read and
write the combined PEM certificate and private key; if store is nil, any
file.ReadWriteFileFS in ctx (via file.ReadWriteFileFSFromContext) is used,
falling back to localfs.New().

When the cached entry already contains a valid self-signed certificate
matching the requested hosts, key algorithm, and remaining lifetime, that
certificate is reused without regenerating. Otherwise a new certificate is
generated and, when cacheName is non-empty, written to store with mode 0600.
The certificate is not a CA and hence its private key cannot be used to sign
certificates for other hosts.

An existing entry is only replaced if it is empty or contains a self-signed
certificate as created by this function; an error is returned if it cannot
be read or contains anything else, including a CA.

### Func LogNonStrictClients
```go
func LogNonStrictClients(ctx context.Context, cfg *tls.Config)
```
LogNonStrictClients configures cfg to log a warning, using the logger in
ctx, for every connection that cfg allows but that would be rejected if
TLSPolicyStrict were used, that is, from a client that does not support
TLS 1.3 or any of StrictCurves. Clients that cfg already rejects because of
their TLS versions or key exchange groups are not logged. The check is based
on what the client supports rather than what is negotiated. Any existing
GetConfigForClient function is preserved and any tls.Config that it returns
is used, in place of cfg, to determine which clients are allowed.

### Func NewHTTPClient
```go
func NewHTTPClient(ctx context.Context, opts ...HTTPClientOption) (*http.Client, error)
```
NewHTTPClient creates a new HTTP client configured according to the
specified options. TLSPolicyTransitional is used unless WithTLSPolicy is
specified.

### Func NewHTTPServer
```go
func NewHTTPServer(ctx context.Context, addr string, handler http.Handler) (net.Listener, *http.Server, error)
```
NewHTTPServer returns a new *http.Server using
netutil.ParseAddrDefaultPort(addr "http") to obtain the address to listen on
and NewHTTPServerOnly to create the server.

### Func NewHTTPServerOnly
```go
func NewHTTPServerOnly(ctx context.Context, addr string, handler http.Handler) *http.Server
```
NewHTTPServerOnly returns a new *http.Server whose address defaults to
":http" and with it's BaseContext set to the supplied context. ErrorLog is
set to log errors via the ctxlog package.

### Func NewTLSServer
```go
func NewTLSServer(ctx context.Context, addr string, handler http.Handler, cfg *tls.Config) (net.Listener, *http.Server, error)
```
NewTLSServer returns a new *http.Server using
netutil.ParseAddrDefaultPort(addr, "https") to obtain the address to listen
on and NewTLSServerOnly to create the server.

### Func NewTLSServerOnly
```go
func NewTLSServerOnly(ctx context.Context, addr string, handler http.Handler, cfg *tls.Config) *http.Server
```
NewTLSServerOnly returns a new *http.Server whose address defaults to
":https" and with it's BaseContext set to the supplied context and TLSConfig
set to the supplied config. ErrorLog is set to log errors via the ctxlog
package.

### Func OpenLink
```go
func OpenLink(link string) error
```
OpenLink opens link, which must be an http or https URL, in the user's
default browser. It returns once the browser has been asked to open it,
without waiting for the browser.

### Func OpenLinkWithSchemes
```go
func OpenLinkWithSchemes(link string, schemes ...string) error
```
OpenLinkWithSchemes is like OpenLink but accepts a link with any of the
given schemes, eg. vnc, which the system opens with its handler for that
scheme rather than with the browser.

### Func ParseCertsPEM
```go
func ParseCertsPEM(pemData []byte) ([]*x509.Certificate, error)
```
ParseCertsPEM parses certificates from the provided PEM data.

### Func ParseCipherSuite
```go
func ParseCipherSuite(name string) (uint16, error)
```
ParseCipherSuite returns the cipher suite ID for the given name, as returned
by tls.CipherSuiteName, e.g. "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".
It returns an error if name does not match any cipher suite known to the
crypto/tls package, including its insecure ones.

### Func ParseCurveID
```go
func ParseCurveID(name string) (tls.CurveID, error)
```
ParseCurveID returns the tls.CurveID for the given name, as returned by
tls.CurveID.String(), e.g. "CurveP256" or "X25519". It returns an error if
name does not match any known curve/group ID.

### Func ParsePEM
```go
func ParsePEM(pemData []byte) (privateKeys, publicKeys, certs []*pem.Block)
```
ParsePEM parses private keys and certificates from the provided PEM data.

### Func ParsePrivateKeyDER
```go
func ParsePrivateKeyDER(der []byte) (crypto.Signer, error)
```
ParsePrivateKeyDER parses a DER encoded private key. It tries PKCS#1,
PKCS#8 and then SEC 1 for EC keys.

### Func ParseSignatureAlgorithm
```go
func ParseSignatureAlgorithm(name string) (x509.SignatureAlgorithm, error)
```
ParseSignatureAlgorithm returns the x509.SignatureAlgorithm for the given
name, as returned by x509.SignatureAlgorithm.String(), e.g. "SHA256-RSA" or
"Ed25519". It returns an error if name does not match any known signature
algorithm.

### Func ParseSignatureScheme
```go
func ParseSignatureScheme(name string) (tls.SignatureScheme, error)
```
ParseSignatureScheme returns the tls.SignatureScheme for the given name,
as returned by tls.SignatureScheme.String(), e.g. "ECDSAWithP256AndSHA256".
It returns an error if name does not match any known signature scheme.

### Func ParseTLSVersion
```go
func ParseTLSVersion(name string) (uint16, error)
```
ParseTLSVersion returns the TLS version constant for the given name,
as returned by tls.VersionName, e.g. "TLS 1.3". It also accepts a "0x0304"-
style hex value (the fallback format tls.VersionName itself returns for
versions it does not recognize) or a plain decimal number (e.g. "772"), for
backwards compatibility with configs that specify the raw version number.
It returns an error if name does not match any of these forms.

### Func ReadAndParseCertsPEM
```go
func ReadAndParseCertsPEM(ctx context.Context, fs file.ReadFileFS, pemFile string) ([]*x509.Certificate, error)
```
ReadAndParseCertsPEM loads certificates from the specified PEM file.

### Func ReadAndParsePrivateKeyPEM
```go
func ReadAndParsePrivateKeyPEM(ctx context.Context, fs file.ReadFileFS, pemFile string) (crypto.Signer, error)
```
ReadAndParsePrivateKeyPEM reads and parses a PEM encoded private key from
the specified file.

### Func ReadBodyLimit
```go
func ReadBodyLimit(r *http.Request, replace bool, limit int64) ([]byte, error)
```
ReadBodyLimit reads the request body with a size limit and returns it as
a byte slice. If the body exceeds the limit ReadBodyLimit will return an
http.MaxBytesError. If replace is true, the request body is replaced with a
new reader that returns the same byte slice.

### Func RedirectPort80
```go
func RedirectPort80(ctx context.Context, redirects ...Port80Redirect) error
```
RedirectPort80 starts an http.Server that will redirect port 80 to the
specified redirect targets. The server will run in the background until the
supplied context is canceled.

### Func RemoteAddrFromClientHello
```go
func RemoteAddrFromClientHello(hello *tls.ClientHelloInfo) string
```
RemoteAddrFromClientHello returns the remote address of the connection from
the provided ClientHelloInfo. If the ClientHelloInfo or its Conn field is
nil, it returns an empty string.

### Func SafePath
```go
func SafePath(path string) error
```
SafePath checks if the given path is safe for use as a filename screening
for control characters, windows device names, relative paths, paths (eg.
a/b is not allowed) etc.

### Func SerialNumberHex
```go
func SerialNumberHex(serial *big.Int) string
```
SerialNumberHex formats a serial number as a hex string with leading zeros.

### Func SerialNumberOpenSSL
```go
func SerialNumberOpenSSL(serial *big.Int) string
```
SerialNumberOpenSSL formats a serial number in the same way as OpenSSL does.

### Func ServeTLSWithShutdown
```go
func ServeTLSWithShutdown(ctx context.Context, ln net.Listener, srv *http.Server, grace time.Duration) error
```
ServeTLSWithShutdown is like ServeWithShutdown except for a TLS server.
Note that any TLS options must be configured prior to calling this function
via the TLSConfig field in http.Server. If srv.BaseContext is nil it will be
set to return ctx.

### Func ServeWithShutdown
```go
func ServeWithShutdown(ctx context.Context, ln net.Listener, srv *http.Server, grace time.Duration) error
```
ServeWithShutdown runs srv.ListenAndServe in background and then waits for
the context to be canceled. It will then attempt to shutdown the web server
within the specified grace period. If srv.BaseContext is nil it will be set
to return ctx.

### Func TLSConfigUsingCertFiles
```go
func TLSConfigUsingCertFiles(certFile, keyFile string) (*tls.Config, error)
```
TLSConfigUsingCertFiles returns a tls.Config configured with the certificate
read from the supplied files.

### Func TLSConfigUsingCertFilesFS
```go
func TLSConfigUsingCertFilesFS(ctx context.Context, store file.ReadFileFS, certFile, keyFile string) (*tls.Config, error)
```
TLSConfigUsingCertFilesFS returns a tls.Config configured with the
certificate read from the supplied files which are accessed via the
specified file.ReadFileFS.

### Func TLSConfigUsingCertStore
```go
func TLSConfigUsingCertStore(ctx context.Context, store file.ReadFileFS, cacheOpts ...CertServingCacheOption) (*tls.Config, error)
```
TLSConfigUsingCertStore returns a tls.Config configured with the
certificate obtained from the specified certificate store accessed via a
CertServingCache created with the supplied options.

### Func TLSConfigUsingSelfSignedCert
```go
func TLSConfigUsingSelfSignedCert(ctx context.Context, store file.ReadWriteFileFS, cacheName string, opts ...SelfSignedOption) (*tls.Config, error)
```
TLSConfigUsingSelfSignedCert returns a *tls.Config using
LoadOrCreateSelfSignedCert and applies any configured TLSPolicy.

### Func VerifyCertChain
```go
func VerifyCertChain(dnsname string, certs []*x509.Certificate, roots *x509.CertPool) ([][]*x509.Certificate, error)
```
VerifyCertChain verifies the supplied certificate chain using the provided
root certificates and verifies that the leaf certificate is valid for the
specified dnsname. It returns the verified chains on success.

### Func WaitForServers
```go
func WaitForServers(ctx context.Context, interval time.Duration, addrs ...string) error
```
WaitForServers waits for all supplied addresses to be available by
attempting to open a TCP connection to each address at the specified
interval.

### Func WaitForURLs
```go
func WaitForURLs(ctx context.Context, client *http.Client, interval time.Duration, urls ...string) error
```
WaitForURLs waits for all supplied URLs to be available by attempting to
perform HTTP GET requests to each URL at the specified interval.



## Types
### Type CertServingCache
```go
type CertServingCache struct {
	// contains filtered or unexported fields
}
```
CertServingCache implements an in-memory cache of TLS/SSL certificates
loaded from a backing store. Validation of the certificates is performed
on loading rather than every use. It provides a GetCertificate method that
can be used by tls.Config. A TTL (default of 6 hours) is used so that the
in-memory cache will reload certificates from the store on a periodic basis
(with some jitter) to allow for certificates to be refreshed.

### Functions

```go
func NewCertServingCache(_ context.Context, certStore file.ReadFileFS, opts ...CertServingCacheOption) *CertServingCache
```
NewCertServingCache returns a new instance of CertServingCache that uses the
supplied file.ReadFileFS. The supplied context is a placeholder for future
use and is not currently used. The GetCertificate method uses the context in
the tls.ClientHelloInfo to read the certificate from the store.



### Methods

```go
func (m *CertServingCache) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
```
GetCertificate can be assigned to tls.Config.GetCertificate.




### Type CertServingCacheOption
```go
type CertServingCacheOption func(*CertServingCache)
```
CertServingCacheOption represents options to NewCertServingCache.

### Functions

```go
func WithCertCacheAllowedHosts(hosts ...string) CertServingCacheOption
```
WithCertCacheAllowedHosts sets the allowed hosts that the cache will serve
certificates for.


```go
func WithCertCacheNowFunc(fn func() time.Time) CertServingCacheOption
```
WithCertCacheNowFunc sets the function used to obtain the current time.
This is generally only required for testing purposes.


```go
func WithCertCacheRootCAs(rootCAs *x509.CertPool) CertServingCacheOption
```
WithCertCacheRootCAs sets the rootCAs to be used when verifying the validity
of the certificate loaded from the back store.


```go
func WithCertCacheTTL(ttl time.Duration) CertServingCacheOption
```
WithCertCacheTTL sets the in-memory TTL beyond which cache entries are
refreshed. This is generally only required for testing purposes.




### Type CipherSuites
```go
type CipherSuites []uint16
```
CipherSuites is a list of TLS cipher suite names, e.g.
"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" as returned by tls.CipherSuiteName.
When unmarshaled from YAML it accepts a list of such names, plus the
special name "insecure" which expands to every cipher suite returned by
tls.InsecureCipherSuites, and converts them to the corresponding crypto/tls
constants.

### Methods

```go
func (c CipherSuites) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (c CipherSuites) String() string
```
String implements fmt.Stringer, returning a comma separated list of the
cipher suite names in c, as returned by tls.CipherSuiteName.


```go
func (c *CipherSuites) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.




### Type CounterAdd
```go
type CounterAdd func(ctx context.Context, delta float64)
```
CounterAdd is a function that adds a delta to a counter metric.


### Type CounterInc
```go
type CounterInc func(ctx context.Context)
```
CounterInc is a function that increments a counter metric.


### Type CounterVecAdd
```go
type CounterVecAdd func(ctx context.Context, delta float64, labels ...string)
```
CounterVecAdd is a function that adds a delta to a counter metric with the
given labels.


### Type CounterVecInc
```go
type CounterVecInc func(ctx context.Context, labels ...string)
```
CounterVecInc is a function that increments a counter metric with the given
labels.


### Type HTTPClientOption
```go
type HTTPClientOption func(o *httpClientOptions)
```
HTTPClientOption is used to configure an HTTP client.

### Functions

```go
func WithCustomCAPEMFile(caPEMFile string) HTTPClientOption
```
WithCustomCAPEMFile configures the HTTP client to use the specified custom
CA PEM data as a root CA.


```go
func WithCustomCAPool(caPool *x509.CertPool) HTTPClientOption
```
WithCustomCAPool configures the HTTP client to use the specified custom CA
pool. It takes precedence over WithCustomCAPEMFile.


```go
func WithDNSServer(addr string) HTTPClientOption
```
WithDNSServer configures the HTTP client to send all of its DNS resolution
requests to the DNS server at the specified address, rather than using the
system's default resolver. addr may be a bare IP address, in which case the
standard DNS port (53) is used, or an address that includes an explicit
port.


```go
func WithTLSPolicy(policy TLSPolicy) HTTPClientOption
```
WithTLSPolicy configures the HTTP client to use the specified TLS policy.


```go
func WithTracingTransport(to ...httptracing.TraceRoundtripOption) HTTPClientOption
```
WithTracingTransport configures the HTTP client to use a tracing round
tripper with the specified options.




### Type HTTPServerConfig
```go
type HTTPServerConfig struct {
	Address  string        `yaml:"address,omitempty"`
	TLSCerts TLSCertConfig `yaml:"tls_certs,omitempty"`
}
```
HTTPServerConfig defines configuration for an http server.

### Methods

```go
func (hc HTTPServerConfig) TLSConfig() (*tls.Config, error)
```




### Type HTTPServerError
```go
type HTTPServerError string
```
HTTPServerError is an error that is returned by the HTTP server to the
client and logged using ctxlog. The value of the error is used to identify
the error in logs using the key 'error_src'. In addition, a random 64-bit
integer is generated for each error and included in the response body and
logs using the key 'error_id'.

### Methods

```go
func (e HTTPServerError) BadRequest(w http.ResponseWriter, r *http.Request, m string, args ...any)
```


```go
func (e HTTPServerError) Forbidden(w http.ResponseWriter, r *http.Request, m string, args ...any)
```


```go
func (e HTTPServerError) Internal(w http.ResponseWriter, r *http.Request, m string, args ...any)
```


```go
func (e HTTPServerError) NotFound(w http.ResponseWriter, r *http.Request, m string, args ...any)
```


```go
func (e HTTPServerError) SendAndLog(w http.ResponseWriter, r *http.Request, status int, m string, args ...any)
```
SendAndLog sends the error to the client and logs it using ctxlog.


```go
func (e HTTPServerError) Unauthorized(w http.ResponseWriter, r *http.Request, m string, args ...any)
```




### Type HTTPServerFlags
```go
type HTTPServerFlags struct {
	Address string `subcmd:"https,:8080,address to run https web server on"`
	TLSCertFlags
}
```
HTTPServerFlags defines commonly used flags for running an http server.
TLS certificates may be retrieved either from a local cert and key file as
specified by tls-cert and tls-key; this is generally used for testing or
when the domain certificates are available only as files. The altnerative,
preferred for production, source for TLS certificates is from a cache as
specified by tls-cert-cache-type and tls-cert-cache-name. The cache may be
on local disk, or preferably in some shared service such as Amazon's Secrets
Service.

### Methods

```go
func (cl HTTPServerFlags) HTTPServerConfig() HTTPServerConfig
```
HTTPServerConfig returns an HTTPServerConfig based on the supplied flags.




### Type Observe
```go
type Observe func(ctx context.Context, value float64)
```
Observe is a function that records a value for an observer metric.


### Type Port80Redirect
```go
type Port80Redirect struct {
	Pattern string
	Redirect
}
```
Port80Redirect is a Redirect that that will be registered using
http.ServeMux with the specified pattern.


### Type Redirect
```go
type Redirect struct {
	Description string         // description of the redirect, only used for logging
	Target      RedirectTarget // function that returns the target URL and HTTP status code
	Log         bool           // if true then log the redirect
}
```
Redirect defines a URL path prefix which will be redirected to the specified
target.

### Functions

```go
func RedirectAcmeHTTP01(host string) Redirect
```
RedirectAcmeHTTP01 returns a Redirect that will redirect ACME HTTP-01
challenges to the specified host.


```go
func RedirectToHTTPSPort(addr string) Redirect
```
RedirectToHTTPSPort returns a Redirect that will redirect to the specified
address using https but with the following defaults: - if addr does not
contain a host then the host from the request is used - if addr does not
contain a port then port 443 is used.



### Methods

```go
func (r Redirect) Handler() http.HandlerFunc
```
Handler returns a function that will redirect requests using the Target
function to determine the target URL and HTTP status code and will log the
redirect. It is provided for use with other middleware packages that expect
an http.Handler.




### Type RedirectTarget
```go
type RedirectTarget func(*http.Request) (string, int)
```
RedirectTarget is a function that given an http.Request returns the target
URL for the redirect and the HTTP status code to use. The request and in
particular the Request.URL should not be modified by RedirectTarget.

### Functions

```go
func LiteralRedirectTarget(to string, code int) RedirectTarget
```
LiteralRedirectTarget returns a RedirectTarget that always redirects to the
specified URL with the specified status code.




### Type SelfSignedKeyAlgorithm
```go
type SelfSignedKeyAlgorithm string
```
SelfSignedKeyAlgorithm selects the certificate key and signature algorithm
used for generated self-signed certificates. It is configured independently
of TLSPolicy, which governs TLS versions and key exchange groups rather
than certificate signature algorithms. The zero value defaults to
SelfSignedKeyECDSAP256.

### Constants
### SelfSignedKeyECDSAP256, SelfSignedKeyECDSAP384, SelfSignedKeyEd25519, SelfSignedKeyRSA2048, SelfSignedKeyRSA4096, SelfSignedKeyMLDSA44, SelfSignedKeyMLDSA65, SelfSignedKeyMLDSA87
```go
const (
	// SelfSignedKeyECDSAP256 selects ECDSA over P-256 (SHA-256).
	SelfSignedKeyECDSAP256 SelfSignedKeyAlgorithm = "ecdsa-p256"
	// SelfSignedKeyECDSAP384 selects ECDSA over P-384 (SHA-384).
	SelfSignedKeyECDSAP384 SelfSignedKeyAlgorithm = "ecdsa-p384"
	// SelfSignedKeyEd25519 selects Ed25519.
	SelfSignedKeyEd25519 SelfSignedKeyAlgorithm = "ed25519"
	// SelfSignedKeyRSA2048 selects 2048-bit RSA (SHA-256).
	SelfSignedKeyRSA2048 SelfSignedKeyAlgorithm = "rsa-2048"
	// SelfSignedKeyRSA4096 selects 4096-bit RSA (SHA-256).
	SelfSignedKeyRSA4096 SelfSignedKeyAlgorithm = "rsa-4096"
	// SelfSignedKeyMLDSA44 selects post-quantum ML-DSA-44.
	SelfSignedKeyMLDSA44 SelfSignedKeyAlgorithm = "mldsa44"
	// SelfSignedKeyMLDSA65 selects post-quantum ML-DSA-65.
	SelfSignedKeyMLDSA65 SelfSignedKeyAlgorithm = "mldsa65"
	// SelfSignedKeyMLDSA87 selects post-quantum ML-DSA-87.
	SelfSignedKeyMLDSA87 SelfSignedKeyAlgorithm = "mldsa87"
)
```



### Methods

```go
func (a *SelfSignedKeyAlgorithm) Set(v string) error
```
Set implements flag.Value.


```go
func (a SelfSignedKeyAlgorithm) String() string
```
String implements flag.Value.


```go
func (a *SelfSignedKeyAlgorithm) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.


```go
func (a SelfSignedKeyAlgorithm) Validate() error
```
Validate returns an error if a is not empty or a supported key algorithm.




### Type SelfSignedOption
```go
type SelfSignedOption func(*selfSignedOptions)
```
SelfSignedOption configures LoadOrCreateSelfSignedCert and
TLSConfigUsingSelfSignedCert.

### Functions

```go
func WithSelfSignedHosts(hosts ...string) SelfSignedOption
```
WithSelfSignedHosts adds extra DNS host names, IP addresses, or host:port
entries to the certificate's SANs. localhost, 127.0.0.1, and ::1 are always
included; unspecified IPs (0.0.0.0, ::) are ignored.


```go
func WithSelfSignedKeyAlgorithm(alg SelfSignedKeyAlgorithm) SelfSignedOption
```
WithSelfSignedKeyAlgorithm selects the key and signature algorithm
used when generating a new self-signed certificate (defaults to
SelfSignedKeyECDSAP256). When caching is enabled, a cached certificate using
a different algorithm is regenerated.


```go
func WithSelfSignedNowFunc(fn func() time.Time) SelfSignedOption
```
WithSelfSignedNowFunc overrides the clock used for certificate generation
and cache validity checks.


```go
func WithSelfSignedOrganizations(orgs ...string) SelfSignedOption
```
WithSelfSignedOrganizations sets the Subject Organization values for newly
generated certificates (defaults to "cloudeng llc").


```go
func WithSelfSignedPrivateKey(key crypto.Signer) SelfSignedOption
```
WithSelfSignedPrivateKey specifies a caller-supplied private key to use
when generating a new self-signed certificate (e.g. an RSA, ECDSA, Ed25519,
or ML-DSA crypto.Signer). It overrides WithSelfSignedKeyAlgorithm.


```go
func WithSelfSignedTLSPolicy(policy TLSPolicy) SelfSignedOption
```
WithSelfSignedTLSPolicy sets the TLSPolicy applied by
TLSConfigUsingSelfSignedCert. TLSPolicy controls TLS versions and key
exchange groups, not the certificate's key algorithm.


```go
func WithSelfSignedValidity(validFor, minRemaining time.Duration) SelfSignedOption
```
WithSelfSignedValidity sets the certificate lifetime for newly generated
certificates and the minimum remaining validity required to reuse a cached
certificate. A non-positive validFor retains the 7-day default. For a
negative minRemaining, and by default, the smaller of 24 hours and a quarter
of the certificate lifetime is used. A cached certificate is never reused,
and hence is always replaced, if minRemaining is not less than its lifetime.




### Type ServeFSWithHeaders
```go
type ServeFSWithHeaders struct {
	// contains filtered or unexported fields
}
```
ServeFSWithHeaders is an http.Handler that serves files from an fs.FS with
specified headers for specific URL paths.

### Functions

```go
func NewServeFSWithHeaders(fs fs.FS, next http.Handler, rewrite func(string) string) *ServeFSWithHeaders
```
NewServeFSWithHeaders creates a new ServeFSWithHeaders handler that serves
files from the provided fs.FS. The urlpaths registered via SetHeaders are
used to look up which headers to apply; the optional rewrite function is
applied to the URL path at registration time to produce the FS file path.

A leading '/' is stripped from the (possibly rewritten) path so URL paths
like "/index.html" map naturally to FS paths like "index.html".

The next handler is called for any URL path for which SetHeaders has not
been called. If next is nil such requests are answered with 404 Not Found.



### Methods

```go
func (s *ServeFSWithHeaders) ServeHTTP(w http.ResponseWriter, r *http.Request)
```


```go
func (s *ServeFSWithHeaders) SetHeaders(headers http.Header, urlpaths ...string)
```
SetHeaders registers headers for the given URL paths. The FS path for each
URL path is computed once here (applying rewrite if set, then stripping a
leading '/'), so ServeHTTP never derives a file path from request data.
If headers is empty the file is served via http.ServeFileFS without extra
headers.




### Type ServeWithHeaders
```go
type ServeWithHeaders struct {
	// contains filtered or unexported fields
}
```
ServeWithHeaders is an http.Handler that serves a byte slice with specified
headers and only supports GET requests to a specific URL path.

### Functions

```go
func NewServeWithHeaders(headers http.Header, data []byte, urlpath string) ServeWithHeaders
```
NewServeWithHeaders creates a new ServeWithHeaders handler.



### Methods

```go
func (s ServeWithHeaders) ServeHTTP(w http.ResponseWriter, r *http.Request)
```
ServeHTTP serves the file with the specified headers. If the requested URL
path does not match the handler's URL path, it responds with 404 Not Found.


```go
func (s ServeWithHeaders) URLPath() string
```
URLPath returns the URL path that this handler serves.




### Type SignatureAlgorithms
```go
type SignatureAlgorithms []x509.SignatureAlgorithm
```
SignatureAlgorithms is a list of x509 signature algorithm names, e.g.
"SHA256-RSA" as returned by x509.SignatureAlgorithm.String(). When
unmarshaled from YAML it accepts a list of such names, plus the special
shortnames "rsa", "dsa", "ecdsa", "ed25519", "mldsa" and "rsa-pss" which
each expand to every algorithm of that type, and converts them to the
corresponding crypto/x509 constants.

### Methods

```go
func (s SignatureAlgorithms) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (s SignatureAlgorithms) String() string
```
String implements fmt.Stringer, returning a comma separated
list of the signature algorithm names in s, as returned by
x509.SignatureAlgorithm.String().


```go
func (s *SignatureAlgorithms) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.




### Type TLSCertConfig
```go
type TLSCertConfig struct {
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`

	TLSPolicy TLSPolicy `yaml:"tls_policy,omitempty"`
}
```
TLSCertConfig defines configuration for TLS certificates obtained from local
files.

### Methods

```go
func (tc TLSCertConfig) TLSConfig() (*tls.Config, error)
```
TLSConfig returns a tls.Config with TLSPolicy applied to it.




### Type TLSCertFlags
```go
type TLSCertFlags struct {
	CertFile string `subcmd:"tls-cert,,tls certificate file"`
	KeyFile  string `subcmd:"tls-key,,tls private key file"`

	TLSPolicy TLSPolicy `subcmd:"tls-policy,transitional,'tls policy, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
}
```
TLSCertFlags defines commonly used flags for obtaining TLS/SSL certificates.
Certificates may be obtained in one of two ways: from a cache of
certificates, or from local files.

### Methods

```go
func (cl TLSCertFlags) TLSCertConfig() TLSCertConfig
```
Config returns a TLSCertConfig based on the supplied flags.




### Type TLSCurves
```go
type TLSCurves []tls.CurveID
```
TLSCurves is a list of TLS curve/group names, e.g. "CurveP256" or "X25519"
as returned by tls.CurveID.String(). When unmarshaled from YAML it accepts
a list of such names and converts them to the corresponding crypto/tls
constants.

### Methods

```go
func (c TLSCurves) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (c TLSCurves) String() string
```
String implements fmt.Stringer, returning a comma separated list of the
curve/group names in c, as returned by tls.CurveID.String().


```go
func (c *TLSCurves) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.




### Type TLSPolicy
```go
type TLSPolicy string
```
TLSPolicy selects the TLS versions and key exchange groups to use.
It allows for post-quantum key exchange to be required via configuration
once all peers support it. All policies prefer post-quantum key exchange.
The zero value is equivalent to TLSPolicyTransitional. TLSPolicy may be used
as a command line flag or in YAML configuration.

### Constants
### TLSPolicyTransitional, TLSPolicyStrict
```go
const (
	// TLSPolicyTransitional allows PreferredCurves, and hence classical key
	// exchange with peers that do not support ML-KEM. Servers require TLS 1.3,
	// clients will accept TLS 1.2.
	TLSPolicyTransitional TLSPolicy = "transitional"
	// TLSPolicyStrict requires TLS 1.3 and allows only StrictCurves.
	TLSPolicyStrict TLSPolicy = "strict"
)
```



### Methods

```go
func (p TLSPolicy) Apply(cfg *tls.Config) error
```
Apply sets the minimum TLS version and key exchange groups for use by a
server. The config is not modified if an error is returned.


```go
func (p *TLSPolicy) Set(v string) error
```
Set implements flag.Value.


```go
func (p TLSPolicy) String() string
```
String implements flag.Value.


```go
func (p *TLSPolicy) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.


```go
func (p TLSPolicy) Validate() error
```
Validate returns an error if the policy is not a known one. An empty policy
is valid.




### Type TLSSignatureSchemes
```go
type TLSSignatureSchemes []tls.SignatureScheme
```
TLSSignatureSchemes is a list of TLS signature scheme names, e.g.
"ECDSAWithP256AndSHA256" as returned by tls.SignatureScheme.String().
When unmarshaled from YAML it accepts a list of such names and converts them
to the corresponding crypto/tls constants.

### Methods

```go
func (s TLSSignatureSchemes) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (s TLSSignatureSchemes) String() string
```
String implements fmt.Stringer, returning a comma separated list of the
signature scheme names in s, as returned by tls.SignatureScheme.String().


```go
func (s *TLSSignatureSchemes) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.




### Type TLSVersion
```go
type TLSVersion uint16
```
TLSVersion is a single TLS version, e.g. "TLS 1.3" as returned by
tls.VersionName. When unmarshaled from YAML it accepts such a name,
or a "0x..." hex value for a version tls.VersionName does not recognize,
and converts it to the corresponding uint16 version number.

### Methods

```go
func (v TLSVersion) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (v TLSVersion) String() string
```
String implements fmt.Stringer, returning the version name, as returned by
tls.VersionName.


```go
func (v *TLSVersion) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.




### Type TLSVersions
```go
type TLSVersions []uint16
```
TLSVersions is a list of TLS version names, e.g. "TLS 1.3" as returned by
tls.VersionName. When unmarshaled from YAML it accepts a list of such names,
or "0x..." hex values for versions tls.VersionName does not recognize,
and converts them to the corresponding uint16 version numbers.

### Methods

```go
func (v TLSVersions) MarshalYAML() (any, error)
```
MarshalYAML implements yaml.Marshaler.


```go
func (v TLSVersions) String() string
```
String implements fmt.Stringer, returning a comma separated list of the
version names in v, as returned by tls.VersionName.


```go
func (v *TLSVersions) UnmarshalYAML(node *yaml.Node) error
```
UnmarshalYAML implements yaml.Unmarshaler.






## Examples
### [ExampleServeWithShutdown](https://pkg.go.dev/cloudeng.io/webapp?tab=doc#example-ServeWithShutdown)

### [ExampleHTTPServerError](https://pkg.go.dev/cloudeng.io/webapp?tab=doc#example-HTTPServerError)




