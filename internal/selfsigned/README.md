# Package [cloudeng.io/webapp/internal/selfsigned](https://pkg.go.dev/cloudeng.io/webapp/internal/selfsigned?tab=doc)

```go
import cloudeng.io/webapp/internal/selfsigned
```

Package selfsigned provides shared self-signed X.509 certificate
creation and PEM encoding helpers for cloudeng.io/webapp and
cloudeng.io/webapp/devtest.

## Functions
### Func CreateCert
```go
func CreateCert(priv crypto.Signer, isCA bool, dnsNames []string, ips []net.IP, orgs []string, notBefore, notAfter time.Time) (tls.Certificate, []byte, []byte, error)
```
CreateCert creates a self-signed X.509 certificate and encodes the
certificate and PKCS#8 private key as separate PEM blocks. The returned
tls.Certificate has Leaf populated. If isCA is true the private key can also
be used to sign certificates, for any host, that are trusted by anything
that trusts the returned certificate.




