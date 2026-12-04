// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"cloudeng.io/os/lockedfile"
	"cloudeng.io/webapp/internal/selfsigned"
	"gopkg.in/yaml.v3"
)

const (
	defaultSelfSignedValidity        = 7 * 24 * time.Hour
	maxDefaultSelfSignedMinRemaining = 24 * time.Hour
)

// SelfSignedKeyAlgorithm selects the certificate key and signature algorithm
// used for generated self-signed certificates. It is configured independently
// of TLSPolicy, which governs TLS versions and key exchange groups rather than
// certificate signature algorithms. The zero value defaults to
// SelfSignedKeyECDSAP256.
type SelfSignedKeyAlgorithm string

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

func (a SelfSignedKeyAlgorithm) canonical() (SelfSignedKeyAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(string(a))) {
	case "", "ecdsa", "ecdsa-p256", "p256":
		return SelfSignedKeyECDSAP256, nil
	case "ecdsa-p384", "p384":
		return SelfSignedKeyECDSAP384, nil
	case "ed25519", "eddsa":
		return SelfSignedKeyEd25519, nil
	case "rsa", "rsa-2048", "rsa2048":
		return SelfSignedKeyRSA2048, nil
	case "rsa-4096", "rsa4096":
		return SelfSignedKeyRSA4096, nil
	case "mldsa44", "ml-dsa-44":
		return SelfSignedKeyMLDSA44, nil
	case "mldsa65", "ml-dsa-65":
		return SelfSignedKeyMLDSA65, nil
	case "mldsa87", "ml-dsa-87":
		return SelfSignedKeyMLDSA87, nil
	default:
		return "", fmt.Errorf("unknown self-signed certificate key algorithm %q", string(a))
	}
}

// Validate returns an error if a is not empty or a supported key algorithm.
func (a SelfSignedKeyAlgorithm) Validate() error {
	_, err := a.canonical()
	return err
}

// Set implements flag.Value.
func (a *SelfSignedKeyAlgorithm) Set(v string) error {
	canon, err := SelfSignedKeyAlgorithm(v).canonical()
	if err != nil {
		return err
	}
	*a = canon
	return nil
}

// String implements flag.Value.
func (a SelfSignedKeyAlgorithm) String() string {
	return string(a)
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (a *SelfSignedKeyAlgorithm) UnmarshalYAML(node *yaml.Node) error {
	var name string
	if err := node.Decode(&name); err != nil {
		return fmt.Errorf("unmarshal: %w", err)
	}
	return a.Set(name)
}

type selfSignedOptions struct {
	hosts        []string
	orgs         []string
	validFor     time.Duration
	minRemaining time.Duration
	keyAlg       SelfSignedKeyAlgorithm
	privKey      crypto.Signer
	policy       TLSPolicy
	now          func() time.Time
}

// SelfSignedOption configures LoadOrCreateSelfSignedCert and
// TLSConfigUsingSelfSignedCert.
type SelfSignedOption func(*selfSignedOptions)

// WithSelfSignedHosts adds extra DNS host names, IP addresses, or host:port
// entries to the certificate's SANs. localhost, 127.0.0.1, and ::1 are always
// included; unspecified IPs (0.0.0.0, ::) are ignored.
func WithSelfSignedHosts(hosts ...string) SelfSignedOption {
	return func(o *selfSignedOptions) {
		o.hosts = append(o.hosts, hosts...)
	}
}

// WithSelfSignedOrganizations sets the Subject Organization values for newly
// generated certificates (defaults to "cloudeng llc").
func WithSelfSignedOrganizations(orgs ...string) SelfSignedOption {
	return func(o *selfSignedOptions) {
		o.orgs = append([]string(nil), orgs...)
	}
}

// WithSelfSignedValidity sets the certificate lifetime for newly generated
// certificates and the minimum remaining validity required to reuse a cached
// certificate. A non-positive validFor retains the 7-day default. For a
// negative minRemaining, and by default, the smaller of 24 hours and a quarter of
// the certificate lifetime is used. A cached certificate is never reused, and
// hence is always replaced, if minRemaining is not less than its lifetime.
func WithSelfSignedValidity(validFor, minRemaining time.Duration) SelfSignedOption {
	return func(o *selfSignedOptions) {
		if validFor > 0 {
			o.validFor = validFor
		}
		o.minRemaining = minRemaining
	}
}

// WithSelfSignedKeyAlgorithm selects the key and signature algorithm used when
// generating a new self-signed certificate (defaults to SelfSignedKeyECDSAP256).
// When caching is enabled, a cached certificate using a different algorithm is
// regenerated.
func WithSelfSignedKeyAlgorithm(alg SelfSignedKeyAlgorithm) SelfSignedOption {
	return func(o *selfSignedOptions) {
		o.keyAlg = alg
	}
}

// WithSelfSignedPrivateKey specifies a caller-supplied private key to use when
// generating a new self-signed certificate (e.g. an RSA, ECDSA, Ed25519, or
// ML-DSA crypto.Signer). It overrides WithSelfSignedKeyAlgorithm.
func WithSelfSignedPrivateKey(key crypto.Signer) SelfSignedOption {
	return func(o *selfSignedOptions) {
		o.privKey = key
	}
}

// WithSelfSignedTLSPolicy sets the TLSPolicy applied by
// TLSConfigUsingSelfSignedCert. TLSPolicy controls TLS versions and key
// exchange groups, not the certificate's key algorithm.
func WithSelfSignedTLSPolicy(policy TLSPolicy) SelfSignedOption {
	return func(o *selfSignedOptions) {
		o.policy = policy
	}
}

// WithSelfSignedNowFunc overrides the clock used for certificate generation
// and cache validity checks.
func WithSelfSignedNowFunc(fn func() time.Time) SelfSignedOption {
	return func(o *selfSignedOptions) {
		if fn != nil {
			o.now = fn
		}
	}
}

func defaultSelfSignedOptions(opts ...SelfSignedOption) selfSignedOptions {
	o := selfSignedOptions{
		orgs:         []string{"cloudeng llc"},
		validFor:     defaultSelfSignedValidity,
		minRemaining: -1,
		now:          time.Now,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if o.minRemaining < 0 {
		o.minRemaining = min(maxDefaultSelfSignedMinRemaining, o.validFor/4)
	}
	return o
}

// LoadOrCreateSelfSignedCert returns a self-signed TLS certificate using the
// configured key algorithm (defaulting to ECDSA P-256) or caller-supplied
// private key. When cacheFile is non-empty and already contains a valid
// combined PEM certificate and private key matching the requested hosts, key
// algorithm, and remaining lifetime, that certificate is reused without
// regenerating. Otherwise a new certificate is generated and, when cacheFile
// is non-empty, written atomically with mode 0600. The certificate is not a CA
// and hence its private key cannot be used to sign certificates for other hosts.
//
// An existing cacheFile is only replaced if it is empty or contains a
// self-signed certificate as created by this function; an error is returned if
// it cannot be read or contains anything else, including a CA. Creation is serialized, within
// and across processes, using a lock file named cacheFile with a .lock suffix,
// which is not removed.
func LoadOrCreateSelfSignedCert(cacheFile string, opts ...SelfSignedOption) (tls.Certificate, error) {
	return loadOrCreateSelfSignedCert(cacheFile, defaultSelfSignedOptions(opts...))
}

func loadOrCreateSelfSignedCert(cacheFile string, o selfSignedOptions) (tls.Certificate, error) {
	canonAlg, err := o.keyAlg.canonical()
	if err != nil {
		return tls.Certificate{}, err
	}
	o.keyAlg = canonAlg
	dnsNames, ips := collectSelfSignedSANs(o.hosts...)
	if cacheFile == "" {
		cert, _, err := createSelfSignedCert(o, dnsNames, ips)
		return cert, err
	}

	// The cache file is replaced atomically and hence can be read without
	// holding the lock, which also allows for read-only caches.
	cacheFile = filepath.Clean(cacheFile)
	cert, ok, err := loadSelfSignedCert(cacheFile, o, dnsNames, ips)
	if ok || err != nil {
		return cert, err
	}

	dir := filepath.Dir(cacheFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create self-signed cert cache directory %q: %w", dir, err)
	}
	unlock, err := lockedfile.MutexAt(cacheFile + ".lock").Lock()
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to lock self-signed cert cache %q: %w", cacheFile, err)
	}
	defer unlock()

	// Another caller may have created the certificate.
	cert, ok, err = loadSelfSignedCert(cacheFile, o, dnsNames, ips)
	if ok || err != nil {
		return cert, err
	}
	cert, pemData, err := createSelfSignedCert(o, dnsNames, ips)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeSelfSignedCache(cacheFile, pemData); err != nil {
		return tls.Certificate{}, err
	}
	return cert, nil
}

func createSelfSignedCert(o selfSignedOptions, dnsNames []string, ips []net.IP) (tls.Certificate, []byte, error) {
	priv := o.privKey
	if priv == nil {
		var err error
		if priv, err = generateSelfSignedKey(o.keyAlg); err != nil {
			return tls.Certificate{}, nil, err
		}
	}
	now := o.now()
	cert, certPEM, keyPEM, err := selfsigned.CreateCert(priv, false, dnsNames, ips, o.orgs, now.Add(-time.Minute), now.Add(o.validFor))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return cert, slices.Concat(certPEM, keyPEM), nil
}

// TLSConfigUsingSelfSignedCert returns a *tls.Config using
// LoadOrCreateSelfSignedCert and applies any configured TLSPolicy.
func TLSConfigUsingSelfSignedCert(cacheFile string, opts ...SelfSignedOption) (*tls.Config, error) {
	o := defaultSelfSignedOptions(opts...)
	if err := o.policy.Validate(); err != nil {
		return nil, err
	}
	cert, err := loadOrCreateSelfSignedCert(cacheFile, o)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		CipherSuites: slices.Clone(PreferredCipherSuites),
		MinVersion:   PreferredTLSMinVersion,
	}
	if err := o.policy.Apply(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func collectSelfSignedSANs(hosts ...string) (dnsNames []string, ips []net.IP) {
	dnsNames = []string{"localhost"}
	ips = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			h = h[1 : len(h)-1]
		}
		if h == "" { // includes addresses without a host, such as ":8080".
			continue
		}
		// IPv6 zones cannot be represented in a certificate.
		if addr, _, ok := strings.Cut(h, "%"); ok && net.ParseIP(addr) != nil {
			h = addr
		}
		if ip := net.ParseIP(h); ip != nil {
			if !ip.IsUnspecified() && !slices.ContainsFunc(ips, ip.Equal) {
				ips = append(ips, ip)
			}
			continue
		}
		if !slices.ContainsFunc(dnsNames, func(d string) bool { return strings.EqualFold(d, h) }) {
			dnsNames = append(dnsNames, h)
		}
	}
	return dnsNames, ips
}

// loadSelfSignedCert returns the certificate in cacheFile and true if it can be
// used as is, and false if a new one should be created to replace it.
// An error is returned if the file must not be replaced.
func loadSelfSignedCert(cacheFile string, o selfSignedOptions, dnsNames []string, ips []net.IP) (tls.Certificate, bool, error) {
	data, err := os.ReadFile(cacheFile) //nolint:gosec // cacheFile is caller-configured.
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(data) == 0) {
		return tls.Certificate{}, false, nil
	}
	if err != nil {
		return tls.Certificate{}, false, fmt.Errorf("failed to read self-signed cert cache: %w", err)
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		return tls.Certificate{}, false, fmt.Errorf("refusing to replace %q, it does not contain a certificate and private key: %w", cacheFile, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false, fmt.Errorf("refusing to replace %q: %w", cacheFile, err)
	}
	if len(cert.Certificate) != 1 || !isGeneratedSelfSigned(leaf) {
		return tls.Certificate{}, false, fmt.Errorf("refusing to replace %q, it does not contain a generated self-signed certificate", cacheFile)
	}
	now := o.now()
	if now.Before(leaf.NotBefore) || !now.Add(o.minRemaining).Before(leaf.NotAfter) ||
		!matchesRequestedKey(leaf, o.privKey, o.keyAlg) ||
		!coversSANs(leaf, dnsNames, ips) {
		return tls.Certificate{}, false, nil
	}
	cert.Leaf = leaf
	return cert, true, nil
}

// isGeneratedSelfSigned returns true if cert is self-signed, is not a CA and has
// the SANs that are included in all generated certificates.
func isGeneratedSelfSigned(cert *x509.Certificate) bool {
	dnsNames, ips := collectSelfSignedSANs()
	// CheckSignatureFrom is not used since it requires that cert be a CA.
	return !cert.IsCA && bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil &&
		coversSANs(cert, dnsNames, ips)
}

func matchesRequestedKey(leaf *x509.Certificate, privKey crypto.Signer, alg SelfSignedKeyAlgorithm) bool {
	if privKey != nil {
		eq, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		return ok && eq.Equal(privKey.Public())
	}
	switch alg {
	case SelfSignedKeyECDSAP256:
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		return ok && pub.Curve == elliptic.P256()
	case SelfSignedKeyECDSAP384:
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		return ok && pub.Curve == elliptic.P384()
	case SelfSignedKeyEd25519:
		return leaf.SignatureAlgorithm == x509.PureEd25519
	case SelfSignedKeyRSA2048:
		pub, ok := leaf.PublicKey.(*rsa.PublicKey)
		return ok && pub.N.BitLen() == 2048
	case SelfSignedKeyRSA4096:
		pub, ok := leaf.PublicKey.(*rsa.PublicKey)
		return ok && pub.N.BitLen() == 4096
	case SelfSignedKeyMLDSA44:
		return leaf.SignatureAlgorithm == x509.MLDSA44
	case SelfSignedKeyMLDSA65:
		return leaf.SignatureAlgorithm == x509.MLDSA65
	case SelfSignedKeyMLDSA87:
		return leaf.SignatureAlgorithm == x509.MLDSA87
	default:
		return false
	}
}

func coversSANs(leaf *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	for _, name := range dnsNames {
		if err := leaf.VerifyHostname(name); err != nil {
			return false
		}
	}
	for _, ip := range ips {
		if err := leaf.VerifyHostname(ip.String()); err != nil {
			return false
		}
	}
	return true
}

func writeSelfSignedCache(cacheFile string, data []byte) error {
	dir := filepath.Dir(cacheFile)
	tmp, err := os.CreateTemp(dir, ".self-signed-*.pem")
	if err != nil {
		return fmt.Errorf("failed to create temp self-signed cert file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName) //nolint:gosec // tmpName was created by os.CreateTemp above.
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write self-signed cert cache %q: %w", cacheFile, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close self-signed cert cache %q: %w", cacheFile, err)
	}
	if err := os.Rename(tmpName, cacheFile); err != nil { //nolint:gosec // cacheFile is caller-configured.
		return fmt.Errorf("failed to install self-signed cert cache %q: %w", cacheFile, err)
	}
	cleanup = false
	return nil
}

func generateSelfSignedKey(alg SelfSignedKeyAlgorithm) (crypto.Signer, error) {
	switch alg {
	case SelfSignedKeyECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case SelfSignedKeyECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case SelfSignedKeyEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case SelfSignedKeyRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case SelfSignedKeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case SelfSignedKeyMLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case SelfSignedKeyMLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case SelfSignedKeyMLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unknown self-signed certificate key algorithm %q", string(alg))
	}
}
