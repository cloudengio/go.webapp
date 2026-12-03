# Package [cloudeng.io/webapp/webauth/acme](https://pkg.go.dev/cloudeng.io/webapp/webauth/acme?tab=doc)

```go
import cloudeng.io/webapp/webauth/acme
```

Package acme provides support for working with ACNE service providers such
as letsencrypt.org.

## Constants
### LetsEncryptStaging, LetsEncryptProduction
```go
const (
	// LetsEncryptStaging is the URL for the letsencrypt.org staging service
	// and is used as the default by this package.
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// LetsEncryptProduction is the URL for the letsencrypt.org production service.
	LetsEncryptProduction = acme.LetsEncryptURL
)
```



## Functions
### Func GetCertificateECDSAOnly
```go
func GetCertificateECDSAOnly(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error)
```
GetCertificateECDSAOnly returns a GetCertificate function that wraps
the provided autocert.Manager's GetCertificate function with a check
that the client supports ECDSA certificates, returning an error if not.
The hello passed to getCert is amended, if need be, so that autocert, which
only recognizes ECDSA support when advertised via TLS 1.2 cipher suites,
will also select an ECDSA certificate for clients that only support TLS 1.3.

### Func RefreshMetricStatusValues
```go
func RefreshMetricStatusValues() []string
```
RefreshMetricStatusValues returns the list of values that will be used for
the "status" label of the refresh metric.

### Func RefreshMetricsColumns
```go
func RefreshMetricsColumns() []string
```
RefreshMetricsColumns returns the list of columns that will be used for the
refresh metric. Host is populated with the host name and status is populated
with the outcome of the refresh operation as per RefreshMetricStatusValues.

### Func SupportsECDSA
```go
func SupportsECDSA(hello *tls.ClientHelloInfo) bool
```
SupportsECDSA returns true if the client supports the P-256 ECDSA
certificates issued by autocert. For TLS 1.3 this is determined solely
by the signature schemes, since TLS 1.3 cipher suites do not specify the
certificate type and its supported groups apply only to key exchange.
For earlier versions the test is the same as that used by autocert.

### Func SupportsMLDSA
```go
func SupportsMLDSA(hello *tls.ClientHelloInfo) bool
```
SupportsMLDSA returns true if the client supports certificates that use
the post-quantum ML-DSA signature algorithm, with any of the ML-DSA-44,
ML-DSA-65 or ML-DSA-87 parameter sets. ML-DSA requires TLS 1.3. Note that
autocert cannot currently obtain ML-DSA certificates.

### Func SupportsMLKEM
```go
func SupportsMLKEM(hello *tls.ClientHelloInfo) bool
```
SupportsMLKEM returns true if the client supports post-quantum key exchange
using ML-KEM, either as a hybrid with an elliptic curve or on its own.
ML-KEM requires TLS 1.3. Key exchange is independent of the type of
certificate used.



## Types
### Type AutocertConfig
```go
type AutocertConfig struct {
	// Contact email for the ACME account, note, changing this may create
	// a new account with the ACME provider. The key associated with an account
	// is required for revoking certificates issued using that account.
	Email       string        `yaml:"email"`
	UserAgent   string        `yaml:"user_agent"`    // User agent to use when connecting to the ACME service.
	Provider    string        `yaml:"acme_provider"` // ACME service provider URL or 'letsencrypt' or 'letsencrypt-staging'.
	RenewBefore time.Duration `yaml:"renew_before"`  // How early certificates should be renewed before they expire.

	AllowRSACertificates bool `yaml:"allow_rsa_certificates" doc:"if true, allow RSA certificates to be issued for clients that do not support ECDSA, otherwise only ECDSA certificates will be issued"`

	TLSPolicy webapp.TLSPolicy `yaml:"tls_policy,omitempty" doc:"tls policy used by Manager.TLSConfig, one of transitional or strict, defaults to transitional"`

	// ClientTLSPolicy is for use, via webapp.WithTLSPolicy, when creating the
	// HTTP client used to connect to the ACME service. It is validated, but not
	// otherwise used, by NewAutocertManager, which does not configure an HTTP client.
	ClientTLSPolicy webapp.TLSPolicy `yaml:"client_tls_policy,omitempty" doc:"tls policy for connecting to the acme service, one of transitional or strict, defaults to transitional"`
}
```
AutocertConfig represents the configuration required to create an
autocert.Manager.

### Methods

```go
func (ac AutocertConfig) DirectoryURL() string
```




### Type Client
```go
type Client struct {
	// contains filtered or unexported fields
}
```
Client implements an ACME client that periodically refreshes certificates
for a set of hosts using the provided autocert.Manager.

### Functions

```go
func NewClient(mgr *Manager, opts ...ClientOption) *Client
```
NewClient creates a new client that refreshes certificates for the provided
hosts using the autocert.Manager.



### Methods

```go
func (s *Client) Start(ctx context.Context, hosts ...string) (func() error, error)
```
Start starts the client, refreshing certificates for the provided hosts.
It returns a function that can be called to stop the client.




### Type ClientOption
```go
type ClientOption func(o *clientOptions)
```

### Functions

```go
func WithRefreshInterval(interval time.Duration) ClientOption
```
WithRefreshInterval configures the client to refresh certificates at the
provided interval. The default is 1 hour.


```go
func WithRefreshMetric(refresh webapp.CounterVecInc) ClientOption
```
WithRefreshMetric configures the client to increment the provided metric
with the outcome of each refresh operation. The metric will be incremented
with the labels: host, status.


```go
func WithRefreshOnFailure(interval time.Duration) ClientOption
```
WithRefreshOnFailure configures the client to refresh certificates at the
provided interval when a refresh fails. If not set, the default is 1 minute.




### Type Manager
```go
type Manager struct {
	*autocert.Manager
	// contains filtered or unexported fields
}
```
Manager embeds an autocert.Manager but overrides the GetCertificate function
to enforce the AllowRSACertificates setting.

### Functions

```go
func NewAutocertManager(cache autocert.Cache, cl AutocertConfig, allowedHosts ...string) (*Manager, error)
```
NewAutocertManager creates a new autocert.Manager from the supplied config.
Any supplied hosts specify the allowed hosts for the manager, ie. those for
which it will obtain/renew certificates.



### Methods

```go
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
```


```go
func (m *Manager) TLSConfig() *tls.Config
```
TLSConfig returns a tls.Config obtained using from the underlying
autocert.Manager, but with the GetCertificate function replaced with the
Manager's GetCertificate function, which enforces the AllowRSACertificates
setting. The minimum TLS version and key exchange groups are determined by
AutocertConfig.TLSPolicy.




### Type ServiceFlags
```go
type ServiceFlags struct {
	Provider    string        `subcmd:"acme-service,letsencrypt-staging,'the acme service to use, specify letsencrypt or letsencrypt-staging or a url'"`
	RenewBefore time.Duration `subcmd:"acme-renew-before,720h,how early certificates should be renewed before they expire."`
	Email       string        `subcmd:"acme-email,,email to contact for information on the domain"`
	UserAgent   string        `subcmd:"acme-user-agent,cloudeng.io/webapp/webauth/acme,'user agent to use when connecting to the acme service'"`

	TLSPolicy       webapp.TLSPolicy `subcmd:"acme-tls-policy,transitional,'tls policy for servers that use certificates obtained from the acme service, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
	ClientTLSPolicy webapp.TLSPolicy `subcmd:"acme-client-tls-policy,transitional,'tls policy for connecting to the acme service, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
}
```
ServiceFlags represents the flags required to configure an ACME client
instance for managing TLS certificates for hosts/domains using the acme
http-01 challenge. Note that wildcard domains are not supported by this
challenge. The currently supported/tested acme service providers are
letsencrypt staging and production via the values 'letsencrypt-staging' and
'letsencrypt' for the --acme-service flag; however any URL can be specified
via this flag, in particular to use pebble for testing set this to the URL
of the local pebble instance and also set the --acme-testing-ca flag to
point to the pebble CA certificate pem file.

### Methods

```go
func (f ServiceFlags) AutocertConfig() AutocertConfig
```
AutocertConfig converts the flag values to a AutocertConfig instance.







