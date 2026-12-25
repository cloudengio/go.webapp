# Package [cloudeng.io/webapp/webappcmd](https://pkg.go.dev/cloudeng.io/webapp/webappcmd?tab=doc)

```go
import cloudeng.io/webapp/webappcmd
```

Package webappcmd provides CLI flag and configuration helpers for web
applications built with cloudeng.io/webapp.

## Types
### Type ServerTLSConfig
```go
type ServerTLSConfig struct {
	webapp.TLSCertConfig   `yaml:",inline"`
	SelfSigned             bool                          `yaml:"self_signed,omitempty" doc:"generate a self-signed certificate in memory on each run (or cache it in self_signed_cache or self_signed_keychain_item if set)"`
	SelfSignedCache        string                        `yaml:"self_signed_cache,omitempty" doc:"file path to cache the self-signed certificate and private key PEM across runs"`
	SelfSignedKeychainItem string                        `yaml:"self_signed_keychain_item,omitempty" doc:"keychain item name to cache the self-signed certificate and private key PEM across runs"`
	SelfSignedAlgorithm    webapp.SelfSignedKeyAlgorithm `yaml:"self_signed_algorithm,omitempty" doc:"key algorithm for self-signed TLS certificates (ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096, mldsa44, mldsa65, mldsa87); independent of tls_policy; defaults to mldsa65, unless the command sets a different default such as ecdsa-p256 for a server that browsers connect to"`
}
```
ServerTLSConfig configures the TLS certificate of a server: either from
local files (CertFile and KeyFile) or a self-signed certificate that is
created on each run, or cached in a file (SelfSignedCache) or keychain item
(SelfSignedKeychainItem) across runs. TLS is disabled when none of these is
configured.

### Methods

```go
func (c ServerTLSConfig) Enabled() bool
```
Enabled reports whether TLS is configured, via cert_file/key_file or any
of the self-signed options. It reports true if only one of cert_file and
key_file is set, so that such a misconfiguration is reported by Validate or
TLSConfig rather than silently disabling TLS.


```go
func (c ServerTLSConfig) Merge(flags ServerTLSFlags) ServerTLSConfig
```
Merge returns a copy of c overridden by any flags that were set.
The tls-policy flag, which defaults to strict, can only relax a configured
policy to transitional, or set one that was not configured.


```go
func (c ServerTLSConfig) TLSConfig(ctx context.Context, opts ...ServerTLSOption) (*tls.Config, error)
```
TLSConfig returns the tls.Config implied by c, or nil if TLS is not enabled.
The policy defaults to strict when not configured. Certificates read from
files are used as is; a self-signed certificate is created for the hosts
given by WithServerTLSHosts and, if configured, cached in the file named
by SelfSignedCache (using the read/write filesystem in ctx, if any, see
file.ReadWriteFileFSFromContext, or the local filesystem) or in the keychain
item named by SelfSignedKeychainItem, which requires WithServerTLSKeychain.


```go
func (c ServerTLSConfig) Validate() error
```
Validate returns an error if the configuration is inconsistent. The errors
are prefixed by the YAML name of the offending field.




### Type ServerTLSFlags
```go
type ServerTLSFlags struct {
	CertFile               string                        `subcmd:"tls-cert,,tls certificate file"`
	KeyFile                string                        `subcmd:"tls-key,,tls private key file"`
	TLSPolicy              webapp.TLSPolicy              `subcmd:"tls-policy,strict,'tls policy, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
	SelfSigned             bool                          `subcmd:"tls-self-signed,false,serve HTTPS using a self-signed certificate"`
	SelfSignedKeychainItem string                        `subcmd:"tls-self-signed-keychain-item,,keychain item name to cache the self-signed certificate in"`
	SelfSignedAlgorithm    webapp.SelfSignedKeyAlgorithm `subcmd:"tls-self-signed-algorithm,,'key algorithm for self-signed TLS certificates (ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096, mldsa44, mldsa65, mldsa87); defaults to mldsa65, unless the command sets a different default such as ecdsa-p256 for a server that browsers connect to'"`
}
```
ServerTLSFlags defines flags for configuring the TLS certificate of a
server, obtained either from local files or as a self-signed certificate.
Unlike webapp.TLSCertFlags, tls-policy defaults to strict.


### Type ServerTLSOption
```go
type ServerTLSOption func(*serverTLSOptions)
```
ServerTLSOption configures ServerTLSConfig.TLSConfig.

### Functions

```go
func WithServerTLSDefaultAlgorithm(alg webapp.SelfSignedKeyAlgorithm) ServerTLSOption
```
WithServerTLSDefaultAlgorithm sets the key algorithm of a self-signed
certificate when SelfSignedAlgorithm is not configured, in place of
webapp.SelfSignedKeyMLDSA65. For example, a server that browsers connect to
should use webapp.SelfSignedKeyECDSAP256, since browsers do not yet support
ML-DSA certificates.


```go
func WithServerTLSHosts(hosts ...string) ServerTLSOption
```
WithServerTLSHosts sets the host names and IP addresses that a self-signed
certificate is created for.


```go
func WithServerTLSKeychain(fs file.ReadWriteFileFS) ServerTLSOption
```
WithServerTLSKeychain sets the keychain used to cache a
self-signed certificate when SelfSignedKeychainItem is configured,
for example the read/write keychain filesystem stored in a context by
cloudeng.io/cmdutil/keys/keyscmd.ContextWithReadWriteKeychainFS.


```go
func WithServerTLSOrganization(org string) ServerTLSOption
```
WithServerTLSOrganization sets the organization of a self-signed
certificate.







