// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"cloudeng.io/net/netutil"
	"cloudeng.io/webapp"
)

const (
	defaultMITMLeafTTL        = 24 * time.Hour
	defaultMITMMaxCachedCerts = 1024
)

// MITMConfig configures optional TLS interception on HTTPS CONNECT tunnels so
// URL, header, Content-Type, and body policies apply to HTTPS traffic as well.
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

// NewMITMCA generates an ephemeral ECDSA P-256 CA certificate suitable for
// MITMConfig.CACert in development and testing.
func NewMITMCA(orgs ...string) (tls.Certificate, error) {
	if len(orgs) == 0 {
		orgs = []string{"cloudeng webproxy MITM CA"}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate MITM CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: orgs, CommonName: orgs[0]},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create MITM CA cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse MITM CA cert: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

type targetHostCtxKey struct{}

func contextWithTargetHost(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, targetHostCtxKey{}, host)
}

func targetHostFromContext(ctx context.Context) string {
	v, _ := ctx.Value(targetHostCtxKey{}).(string)
	return v
}

type mitmConn struct {
	net.Conn
	targetHost string
}

type mitmListener struct {
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	closed bool
	mu     sync.Mutex
}

func newMITMListener() *mitmListener {
	return &mitmListener{
		conns: make(chan net.Conn, 64),
		done:  make(chan struct{}),
	}
}

func (l *mitmListener) enqueue(c net.Conn) error {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	select {
	case l.conns <- c:
		return nil
	case <-l.done:
		return net.ErrClosed
	}
}

func (l *mitmListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *mitmListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.done)
		l.mu.Unlock()
		for {
			select {
			case c := <-l.conns:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *mitmListener) Addr() net.Addr {
	return mitmAddr{}
}

type mitmAddr struct{}

func (mitmAddr) Network() string { return "tcp" }
func (mitmAddr) String() string  { return "webproxy-mitm" }

type cachedLeafCert struct {
	cert    *tls.Certificate
	expires time.Time
}

type mitmManager struct {
	caLeaf  *x509.Certificate
	caKey   crypto.Signer
	caChain [][]byte
	leafTTL time.Duration
	maxSize int

	mu    sync.Mutex
	cache map[string]cachedLeafCert
	order []string

	listener *mitmListener
	server   *http.Server
}

func newMITMManager(ctx context.Context, cfg MITMConfig, handler http.Handler) (*mitmManager, error) {
	if len(cfg.CACert.Certificate) == 0 || cfg.CACert.PrivateKey == nil {
		return nil, fmt.Errorf("%w: MITM CACert and PrivateKey are required", ErrInvalidPolicy)
	}
	caLeaf := cfg.CACert.Leaf
	if caLeaf == nil {
		var err error
		caLeaf, err = x509.ParseCertificate(cfg.CACert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("%w: parse MITM CACert: %w", ErrInvalidPolicy, err)
		}
	}
	if !caLeaf.IsCA {
		return nil, fmt.Errorf("%w: MITM CACert must have IsCA=true", ErrInvalidPolicy)
	}
	signer, ok := cfg.CACert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: MITM CA PrivateKey must implement crypto.Signer", ErrInvalidPolicy)
	}
	leafTTL := cfg.LeafTTL
	if leafTTL <= 0 {
		leafTTL = defaultMITMLeafTTL
	}
	maxSize := cfg.MaxCachedCerts
	if maxSize <= 0 {
		maxSize = defaultMITMMaxCachedCerts
	}

	m := &mitmManager{
		caLeaf:   caLeaf,
		caKey:    signer,
		caChain:  cfg.CACert.Certificate,
		leafTTL:  leafTTL,
		maxSize:  maxSize,
		cache:    make(map[string]cachedLeafCert),
		listener: newMITMListener(),
	}

	tlsCfg := &tls.Config{
		MinVersion:     webapp.PreferredTLSMinVersion,
		CipherSuites:   webapp.PreferredCipherSuites,
		GetCertificate: m.getCertificate,
	}
	srv := webapp.NewTLSServerOnly(ctx, "", handler, tlsCfg)
	srv.ConnContext = func(base context.Context, c net.Conn) context.Context {
		if mc, ok := c.(*mitmConn); ok {
			return contextWithTargetHost(base, mc.targetHost)
		}
		return base
	}
	m.server = srv
	return m, nil
}

func (m *mitmManager) serve(ctx context.Context, grace time.Duration) error {
	err := webapp.ServeTLSWithShutdown(ctx, m.listener, m.server, grace)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (m *mitmManager) close() {
	_ = m.listener.Close()
}

func (m *mitmManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := hello.ServerName
	if host == "" {
		host = targetHostFromContext(hello.Context())
	}
	if host == "" {
		return nil, errors.New("webproxy mitm: missing target hostname")
	}
	if norm, err := CanonicalHost(host); err == nil {
		host = norm
	}

	now := time.Now()
	m.mu.Lock()
	if entry, ok := m.cache[host]; ok && now.Add(m.leafTTL/4).Before(entry.expires) {
		m.mu.Unlock()
		return entry.cert, nil
	}
	m.mu.Unlock()

	cert, expires, err := m.mintLeaf(host, now)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if entry, ok := m.cache[host]; ok && now.Add(m.leafTTL/4).Before(entry.expires) {
		return entry.cert, nil
	}
	if _, exists := m.cache[host]; !exists {
		if len(m.order) >= m.maxSize {
			evict := m.order[0]
			m.order = m.order[1:]
			delete(m.cache, evict)
		}
		m.order = append(m.order, host)
	}
	m.cache[host] = cachedLeafCert{cert: cert, expires: expires}
	return cert, nil
}

func (m *mitmManager) mintLeaf(host string, now time.Time) (*tls.Certificate, time.Time, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	expires := now.Add(m.leafTTL)
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              expires,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if ip, err := netip.ParseAddr(netutil.TrimIPv6(strings.TrimSpace(host))); err == nil {
		tmpl.IPAddresses = []net.IP{ip.Unmap().AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, m.caLeaf, priv.Public(), m.caKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("create leaf cert for %q: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse leaf cert for %q: %w", host, err)
	}
	chain := append([][]byte{der}, m.caChain...)
	return &tls.Certificate{
		Certificate: chain,
		PrivateKey:  priv,
		Leaf:        leaf,
	}, expires, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return serial, nil
}
