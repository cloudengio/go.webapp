# Package [cloudeng.io/webapp/webproxy](https://pkg.go.dev/cloudeng.io/webapp/webproxy?tab=doc)

```go
import cloudeng.io/webapp/webproxy
```

Package webproxy provides an egress HTTP, HTTPS (CONNECT), and SOCKS5 proxy
that enforces allow and deny policies across domains, IP addresses/CIDRs,
ports, URLs, content types, and fetched response bodies.

## Variables
### ErrDenied, ErrNotAllowed, ErrInvalidPolicy
```go
// ErrDenied is returned when a target, IP, URL, content type, or payload is
// explicitly denied or blocked by SSRF protection.
ErrDenied = errors.New("webproxy: access denied by policy")
// ErrNotAllowed is returned when an allowlist is configured and the target,
// IP, URL, content type, or payload does not match it.
ErrNotAllowed = errors.New("webproxy: target not in allowlist")
// ErrInvalidPolicy is returned when a PolicyConfig contains invalid rules.
ErrInvalidPolicy = errors.New("webproxy: invalid policy configuration")

```



## Functions
### Func CanonicalHost
```go
func CanonicalHost(host string) (string, error)
```
CanonicalHost normalizes a DNS hostname to lowercase ASCII punycode with no
trailing dot.

### Func NewMITMCA
```go
func NewMITMCA(orgs ...string) (tls.Certificate, error)
```
NewMITMCA generates an ephemeral ECDSA P-256 CA certificate suitable for
MITMConfig.CACert in development and testing.



## Types
### Type DialFunc
```go
type DialFunc = netutil.DialFunc
```
DialFunc dials a concrete network address (already validated by
PolicyDialer).


### Type HTTPAuthenticator
```go
type HTTPAuthenticator = httpauth.Authenticator
```
HTTPAuthenticator authorizes inbound HTTP or HTTPS CONNECT proxy requests
using any authentication scheme (for example Proxy-Authorization Basic,
Bearer, Digest, Negotiate/SPNEGO, or TLS peer certificates via r.TLS).


### Type HTTPAuthenticatorFunc
```go
type HTTPAuthenticatorFunc = httpauth.AuthenticatorFunc
```
HTTPAuthenticatorFunc is a function adapter implementing HTTPAuthenticator.


### Type LookupFunc
```go
type LookupFunc = netutil.LookupFunc
```
LookupFunc resolves host into IP addresses (defaults to
net.Resolver.LookupNetIP).


### Type MITMConfig
```go
type MITMConfig struct {
	// CACert is the proxy root/intermediate CA certificate and private key
	// used to sign per-host leaf certificates. Clients must trust CACert.
	CACert tls.Certificate

	// LeafTTL controls the lifetime of minted leaf certificates (defaults to
	// 24 hours).
	LeafTTL time.Duration

	// MaxCachedCerts caps the in-memory leaf certificate cache (defaults to
	// 1024).
	MaxCachedCerts int

	// UpstreamTLSConfig optionally overrides the TLS configuration used when
	// dialing upstream HTTPS servers (e.g. custom RootCAs for testing).
	UpstreamTLSConfig *tls.Config
}
```
MITMConfig configures optional TLS interception on HTTPS CONNECT tunnels so
URL, header, Content-Type, and body policies apply to HTTPS traffic as well.


### Type Option
```go
type Option func(*serverOptions)
```
Option configures a Server.

### Functions

```go
func WithDialFunc(fn DialFunc) Option
```
WithDialFunc overrides the underlying TCP dialer used after PolicyDialer
validates destination IPs.


```go
func WithDialTimeout(d time.Duration) Option
```
WithDialTimeout sets the timeout for DNS resolution and upstream TCP dialing
(defaults to 10s).


```go
func WithHTTPAuthenticator(auth HTTPAuthenticator) Option
```
WithHTTPAuthenticator configures authentication for the HTTP and HTTPS
CONNECT proxy listener using any scheme supported by auth.


```go
func WithLookupFunc(fn LookupFunc) Option
```
WithLookupFunc overrides the DNS lookup function used by PolicyDialer.


```go
func WithMITM(cfg MITMConfig) Option
```
WithMITM enables optional TLS interception on HTTPS CONNECT tunnels.


```go
func WithMetrics(allowed, denied, errs webapp.CounterInc) Option
```
WithMetrics registers counters for allowed, denied, and errored proxy
requests.


```go
func WithPolicy(p *Policy) Option
```
WithPolicy supplies a pre-compiled Policy directly instead of compiling a
PolicyConfig in NewServer.


```go
func WithResolver(r *net.Resolver) Option
```
WithResolver overrides the DNS resolver used by PolicyDialer.


```go
func WithSOCKS5Authenticators(auths ...SOCKS5Authenticator) Option
```
WithSOCKS5Authenticators configures authentication methods for the SOCKS5
listener (for example socks5.UserPassAuthenticator or custom RFC 1928
methods). When omitted, no-auth (0x00) is enabled.


```go
func WithShutdownGrace(d time.Duration) Option
```
WithShutdownGrace sets the graceful HTTP server shutdown timeout (defaults
to 5s).




### Type Policy
```go
type Policy struct {
	// contains filtered or unexported fields
}
```
Policy is an immutable, concurrency-safe compiled policy snapshot.

### Functions

```go
func NewPolicy(cfg PolicyConfig) (*Policy, error)
```
NewPolicy compiles cfg into an immutable Policy.



### Methods

```go
func (p *Policy) CheckDomain(host string) error
```
CheckDomain verifies a non-IP hostname against domain allow and deny lists.


```go
func (p *Policy) CheckIP(addr netip.Addr) error
```
CheckIP verifies addr against default SSRF protections and IP allow/deny
lists.


```go
func (p *Policy) CheckPort(port int) error
```
CheckPort verifies that port is within 1..65535 and allowed by port rules.


```go
func (p *Policy) CheckResponseHeaders(resp *http.Response) error
```
CheckResponseHeaders checks Content-Length against MaxResponseBytes and
Content-Type against content-type rules.


```go
func (p *Policy) CheckTarget(host string, port int) error
```
CheckTarget checks host and port prior to DNS resolution (or directly
against IP rules when host is a literal IP address).


```go
func (p *Policy) CheckURL(rawURL string) error
```
CheckURL evaluates full URL prefix and regexp rules against rawURL.


```go
func (p *Policy) InspectBody(body []byte) error
```
InspectBody checks a fetched response body against MaxResponseBytes and body
regexp rules.


```go
func (p *Policy) InspectBodyPrefix(declaredType string, prefix []byte) error
```
InspectBodyPrefix checks a sniffed media type (if SniffContentType is true
or declaredType is empty) when content-type rules are configured.




### Type PolicyConfig
```go
type PolicyConfig struct {
	// AllowDomains and DenyDomains accept exact hostnames ("api.example.com"),
	// subdomain wildcards ("*.example.com", matching subdomains only), or
	// suffix rules (".example.com", matching both apex and subdomains).
	AllowDomains []string `yaml:"allow_domains,omitempty"`
	DenyDomains  []string `yaml:"deny_domains,omitempty"`

	// AllowIPs and DenyIPs accept IP addresses or CIDR prefixes.
	AllowIPs []string `yaml:"allow_ips,omitempty"`
	DenyIPs  []string `yaml:"deny_ips,omitempty"`

	// AllowPorts and DenyPorts restrict destination TCP ports (1..65535).
	AllowPorts []int `yaml:"allow_ports,omitempty"`
	DenyPorts  []int `yaml:"deny_ports,omitempty"`

	// AllowURLPrefixes and DenyURLPrefixes match full URL strings (e.g.
	// "https://api.example.com/v1/") for plain HTTP and MITM HTTPS requests.
	AllowURLPrefixes []string `yaml:"allow_url_prefixes,omitempty"`
	DenyURLPrefixes  []string `yaml:"deny_url_prefixes,omitempty"`

	// AllowURLRegexps and DenyURLRegexps match full URL strings for plain HTTP
	// and MITM HTTPS requests.
	AllowURLRegexps []string `yaml:"allow_url_regexps,omitempty"`
	DenyURLRegexps  []string `yaml:"deny_url_regexps,omitempty"`

	// AllowContentTypes and DenyContentTypes match normalized MIME media types
	// (e.g. "application/json" or "image/*") on plain HTTP and MITM HTTPS
	// responses.
	AllowContentTypes []string `yaml:"allow_content_types,omitempty"`
	DenyContentTypes  []string `yaml:"deny_content_types,omitempty"`

	// AllowBodyRegexps and DenyBodyRegexps match fetched response bodies for
	// plain HTTP and MITM HTTPS responses (up to MaxInspectBytes).
	AllowBodyRegexps []string `yaml:"allow_body_regexps,omitempty"`
	DenyBodyRegexps  []string `yaml:"deny_body_regexps,omitempty"`

	// MaxResponseBytes rejects plain HTTP and MITM HTTPS responses whose
	// Content-Length or read size exceeds this limit (0 means unlimited).
	MaxResponseBytes int64 `yaml:"max_response_bytes,omitempty"`

	// MaxInspectBytes caps how many bytes are buffered when AllowBodyRegexps or
	// DenyBodyRegexps are configured (defaults to 1 MiB when <= 0).
	MaxInspectBytes int64 `yaml:"max_inspect_bytes,omitempty"`

	// SniffContentType runs http.DetectContentType on up to the first 512 bytes
	// of response bodies when content-type rules are configured, catching
	// mismatched or missing Content-Type headers.
	SniffContentType bool `yaml:"sniff_content_type,omitempty"`

	// AllowPrivateIPs disables the default SSRF protection that blocks
	// loopback, private (RFC 1918/4193), link-local (including 169.254.0.0/16),
	// multicast, and unspecified IP addresses.
	AllowPrivateIPs bool `yaml:"allow_private_ips,omitempty"`

	// AllowRawIPs permits literal IP targets when AllowDomains is non-empty and
	// the IP is not explicitly matched by AllowIPs.
	AllowRawIPs bool `yaml:"allow_raw_ips,omitempty"`

	// AllowAll permits connections when neither AllowDomains nor AllowIPs is
	// configured (subject to deny lists and SSRF protections). When false and
	// AllowDomains/AllowIPs are both empty, only requests when at least one
	// deny rule is configured—or when AllowAll is explicitly set—are allowed.
	AllowAll bool `yaml:"allow_all,omitempty"`
}
```
PolicyConfig defines allow and deny rules enforced by a Policy.

Precedence: explicit deny rules (and SSRF blocks unless AllowPrivateIPs
is true) always override allow rules. When an allowlist for a dimension
(domains, IPs, ports, URLs, content types, or body regexps) is non-empty,
requests/responses must match at least one allow rule for that dimension.


### Type PolicyDialer
```go
type PolicyDialer struct {
	// contains filtered or unexported fields
}
```
PolicyDialer resolves hostnames once, validates the target and every
resolved IP against the active Policy (including SSRF protections),
and dials the validated IP addresses directly to prevent DNS rebinding.

### Functions

```go
func NewPolicyDialer(store *PolicyStore, resolver *net.Resolver, dial DialFunc, timeout time.Duration) *PolicyDialer
```
NewPolicyDialer returns a PolicyDialer backed by store.



### Methods

```go
func (d *PolicyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error)
```
DialContext validates network and address against the current Policy and
dials a validated IP address directly.


```go
func (d *PolicyDialer) ResolveAndCheck(ctx context.Context, p *Policy, host string) ([]netip.Addr, error)
```
ResolveAndCheck validates host against the current Policy (without DNS
lookup if denied) and returns all resolved IP addresses after verifying
every one passes Policy.CheckIP.




### Type PolicyStore
```go
type PolicyStore struct {
	// contains filtered or unexported fields
}
```
PolicyStore holds a Policy snapshot that can be swapped atomically for hot
reloads without blocking concurrent proxy requests.

### Functions

```go
func NewPolicyStore(p *Policy) (*PolicyStore, error)
```
NewPolicyStore creates a PolicyStore initialized with p.



### Methods

```go
func (s *PolicyStore) Get() *Policy
```
Get returns the current active Policy snapshot.


```go
func (s *PolicyStore) Reload(cfg PolicyConfig) error
```
Reload compiles cfg and atomically replaces the active Policy snapshot.




### Type SOCKS5Authenticator
```go
type SOCKS5Authenticator = socks5.Authenticator
```
SOCKS5Authenticator authenticates inbound SOCKS5 connections for any RFC
1928 authentication method (for example username/password RFC 1929, GSSAPI,
or custom private-use methods 0x80..0xFE).


### Type Server
```go
type Server struct {
	// contains filtered or unexported fields
}
```
Server runs filtering HTTP/HTTPS (CONNECT) and SOCKS5 proxy servers backed
by a shared PolicyStore and PolicyDialer.

### Functions

```go
func NewServer(ctx context.Context, cfg PolicyConfig, opts ...Option) (*Server, error)
```
NewServer constructs a Server from cfg and opts.



### Methods

```go
func (s *Server) DialContext(ctx context.Context, network, addr string) (net.Conn, error)
```
DialContext exposes the underlying PolicyDialer for callers that wish to
enforce the same egress policy directly.


```go
func (s *Server) HTTPHandler() http.Handler
```
HTTPHandler returns the http.Handler suitable for HTTP_PROXY and
HTTPS_PROXY.


```go
func (s *Server) ListenAndServe(ctx context.Context, httpAddr, socksAddr string) error
```
ListenAndServe binds TCP listeners for non-empty httpAddr and socksAddr and
serves until ctx is cancelled.


```go
func (s *Server) Policy() *Policy
```
Policy returns the active compiled Policy snapshot.


```go
func (s *Server) ReloadPolicy(cfg PolicyConfig) error
```
ReloadPolicy compiles cfg and atomically swaps the active Policy snapshot.


```go
func (s *Server) SOCKSServer() *socks5.Server
```
SOCKSServer returns the underlying SOCKS5 server suitable for ALL_PROXY.


```go
func (s *Server) Serve(ctx context.Context, httpLn, socksLn net.Listener) error
```
Serve runs the HTTP proxy on httpLn (if non-nil) and the SOCKS5 proxy on
socksLn (if non-nil) until ctx is cancelled or a listener fails.







