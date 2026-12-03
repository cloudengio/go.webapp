// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"cloudeng.io/webapp/internal/selfsigned"
	"gopkg.in/yaml.v3"
)

const (
	defaultSelfSignedValidity     = 7 * 24 * time.Hour
	defaultSelfSignedMinRemaining = 24 * time.Hour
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
// certificate. Non-positive validFor values retain the 7-day default;
// negative minRemaining values retain the 24-hour default.
func WithSelfSignedValidity(validFor, minRemaining time.Duration) SelfSignedOption {
	return func(o *selfSignedOptions) {
		if validFor > 0 {
			o.validFor = validFor
		}
		if minRemaining >= 0 {
			o.minRemaining = minRemaining
		}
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
		minRemaining: defaultSelfSignedMinRemaining,
		now:          time.Now,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	return o
}

// LoadOrCreateSelfSignedCert returns a self-signed TLS certificate using the
// configured key algorithm (defaulting to ECDSA P-256) or caller-supplied
// private key. When cacheFile is non-empty and already contains a valid
// combined PEM certificate and private key matching the requested hosts, key
// algorithm, and remaining lifetime, that certificate is reused without
// regenerating. Otherwise a new certificate is generated and, when cacheFile
// is non-empty, written atomically with mode 0600.
func LoadOrCreateSelfSignedCert(cacheFile string, opts ...SelfSignedOption) (tls.Certificate, error) {
	return loadOrCreateSelfSignedCert(cacheFile, defaultSelfSignedOptions(opts...))
}

func loadOrCreateSelfSignedCert(cacheFile string, o selfSignedOptions) (tls.Certificate, error) {
	canonAlg, err := o.keyAlg.canonical()
	if err != nil {
		return tls.Certificate{}, err
	}
	dnsNames, ips := collectSelfSignedSANs(o.hosts...)
	if cacheFile != "" {
		if cert, ok := loadValidSelfSignedCert(cacheFile, dnsNames, ips, o.now(), o.minRemaining, o.privKey, canonAlg); ok {
			return cert, nil
		}
	}
	priv := o.privKey
	if priv == nil {
		priv, err = generateSelfSignedKey(canonAlg)
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	now := o.now()
	cert, certPEM, keyPEM, err := selfsigned.CreateCert(priv, dnsNames, ips, o.orgs, now.Add(-time.Minute), now.Add(o.validFor))
	if err != nil {
		return tls.Certificate{}, err
	}
	if cacheFile != "" {
		pemData := slices.Concat(certPEM, keyPEM)
		if err := writeSelfSignedCache(cacheFile, pemData); err != nil {
			return tls.Certificate{}, err
		}
	}
	return cert, nil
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
		if h == "" {
			continue
		}
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			h = h[1 : len(h)-1]
		}
		if ip := net.ParseIP(h); ip != nil {
			if !ip.IsUnspecified() && !slices.ContainsFunc(ips, ip.Equal) {
				ips = append(ips, ip)
			}
			continue
		}
		if !slices.Contains(dnsNames, h) {
			dnsNames = append(dnsNames, h)
		}
	}
	return dnsNames, ips
}

func loadValidSelfSignedCert(cacheFile string, dnsNames []string, ips []net.IP, now time.Time, minRemaining time.Duration, privKey crypto.Signer, alg SelfSignedKeyAlgorithm) (tls.Certificate, bool) {
	data, err := os.ReadFile(filepath.Clean(cacheFile)) //nolint:gosec // cacheFile is caller-configured.
	if err != nil {
		return tls.Certificate{}, false
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false
	}
	if now.Before(leaf.NotBefore) || !now.Add(minRemaining).Before(leaf.NotAfter) {
		return tls.Certificate{}, false
	}
	if !matchesRequestedKey(leaf, privKey, alg) {
		return tls.Certificate{}, false
	}
	if !coversSANs(leaf, dnsNames, ips) {
		return tls.Certificate{}, false
	}
	cert.Leaf = leaf
	return cert, true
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
	cleanPath := filepath.Clean(cacheFile)
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create self-signed cert cache directory %q: %w", dir, err)
	}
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
		return fmt.Errorf("failed to write self-signed cert cache %q: %w", cleanPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close self-signed cert cache %q: %w", cleanPath, err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil { //nolint:gosec // cleanPath is caller-configured.
		return fmt.Errorf("failed to install self-signed cert cache %q: %w", cleanPath, err)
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
