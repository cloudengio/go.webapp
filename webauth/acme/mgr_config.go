// Copyright 2021 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package acme provides support for working with ACNE service providers
// such as letsencrypt.org.
package acme

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"time"

	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const (
	// LetsEncryptStaging is the URL for the letsencrypt.org staging service
	// and is used as the default by this package.
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// LetsEncryptProduction is the URL for the letsencrypt.org production service.
	LetsEncryptProduction = acme.LetsEncryptURL
)

// ServiceFlags represents the flags required to configure an ACME client
// instance for managing TLS certificates for hosts/domains using the
// acme http-01 challenge. Note that wildcard domains are not supported
// by this challenge.
// The currently supported/tested acme service providers are letsencrypt
// staging and production via the values 'letsencrypt-staging' and
// 'letsencrypt' for the --acme-service flag; however any URL can be specified
// via this flag, in particular to use pebble for testing set this to the URL
// of the local pebble instance and also set the --acme-testing-ca
// flag to point to the pebble CA certificate pem file.
type ServiceFlags struct {
	Provider    string        `subcmd:"acme-service,letsencrypt-staging,'the acme service to use, specify letsencrypt or letsencrypt-staging or a url'"`
	RenewBefore time.Duration `subcmd:"acme-renew-before,720h,how early certificates should be renewed before they expire."`
	Email       string        `subcmd:"acme-email,,email to contact for information on the domain"`
	UserAgent   string        `subcmd:"acme-user-agent,cloudeng.io/webapp/webauth/acme,'user agent to use when connecting to the acme service'"`

	TLSPolicy       webapp.TLSPolicy `subcmd:"acme-tls-policy,transitional,'tls policy for servers that use certificates obtained from the acme service, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
	ClientTLSPolicy webapp.TLSPolicy `subcmd:"acme-client-tls-policy,transitional,'tls policy for connecting to the acme service, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
}

// AutocertConfig converts the flag values to a AutocertConfig instance.
func (f ServiceFlags) AutocertConfig() AutocertConfig {
	return AutocertConfig{
		Provider:        f.Provider,
		RenewBefore:     f.RenewBefore,
		Email:           f.Email,
		UserAgent:       f.UserAgent,
		TLSPolicy:       f.TLSPolicy,
		ClientTLSPolicy: f.ClientTLSPolicy,
	}
}

// AutocertConfig represents the configuration required to create an
// autocert.Manager.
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

func (ac AutocertConfig) DirectoryURL() string {
	switch ac.Provider {
	case "letsencrypt":
		return LetsEncryptProduction
	case "letsencrypt-staging":
		return LetsEncryptStaging
	default:
		if len(ac.Provider) == 0 {
			return LetsEncryptStaging
		}
		return ac.Provider
	}
}

// Manager embeds an autocert.Manager but overrides the GetCertificate function
// to enforce the AllowRSACertificates setting.
type Manager struct {
	*autocert.Manager
	getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	tlsPolicy      webapp.TLSPolicy
}

func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.getCertificate(hello)
}

// TLSConfig returns a tls.Config obtained using from the underlying autocert.Manager,
// but with the GetCertificate function replaced with the Manager's GetCertificate
// function, which enforces the AllowRSACertificates setting. The minimum TLS
// version and key exchange groups are determined by AutocertConfig.TLSPolicy.
func (m *Manager) TLSConfig() *tls.Config {
	cfg := m.Manager.TLSConfig()
	cfg.GetCertificate = m.GetCertificate
	// The policy is validated by NewAutocertManager and hence can't fail.
	_ = m.tlsPolicy.Apply(cfg)
	return cfg
}

// NewAutocertManager creates a new autocert.Manager from the supplied config.
// Any supplied hosts specify the allowed hosts for the manager, ie. those
// for which it will obtain/renew certificates.
func NewAutocertManager(cache autocert.Cache, cl AutocertConfig, allowedHosts ...string) (*Manager, error) {
	if cache == nil {
		return nil, fmt.Errorf("no cache provided")
	}
	if err := cl.TLSPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("tls policy: %w", err)
	}
	if err := cl.ClientTLSPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("client tls policy: %w", err)
	}
	hostPolicy := autocert.HostWhitelist(allowedHosts...)

	provider := cl.Provider
	switch provider {
	case "letsencrypt":
		provider = LetsEncryptProduction
	case "letsencrypt-staging":
		provider = LetsEncryptStaging
	default:
		if len(provider) == 0 {
			provider = LetsEncryptStaging
		} else if _, err := url.Parse(provider); err != nil {
			return nil, fmt.Errorf("invalid url: %v: %v", provider, err)
		}
	}
	client := &acme.Client{
		DirectoryURL: provider,
		UserAgent:    cl.UserAgent,
	}
	mgr := &autocert.Manager{
		Prompt:      acme.AcceptTOS,
		Cache:       cache,
		Client:      client,
		Email:       cl.Email,
		HostPolicy:  hostPolicy,
		RenewBefore: cl.RenewBefore,
	}
	lmgr := &Manager{
		Manager:   mgr,
		tlsPolicy: cl.TLSPolicy,
	}
	if cl.AllowRSACertificates {
		lmgr.getCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Without this autocert would use RSA for all TLS 1.3 only clients.
			if SupportsECDSA(hello) {
				hello = autocertECDSAHello(hello)
			}
			return mgr.GetCertificate(hello)
		}
	} else {
		lmgr.getCertificate = GetCertificateECDSAOnly(mgr.GetCertificate)
	}
	return lmgr, nil
}

// GetCertificateECDSAOnly returns a GetCertificate function that wraps the
// provided autocert.Manager's GetCertificate function with a check that the client
// supports ECDSA certificates, returning an error if not.
// The hello passed to getCert is amended, if need be, so that autocert, which
// only recognizes ECDSA support when advertised via TLS 1.2 cipher suites, will
// also select an ECDSA certificate for clients that only support TLS 1.3.
func GetCertificateECDSAOnly(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello != nil && !SupportsECDSA(hello) {
			logger := slog.New(slog.DiscardHandler)
			if ctx := hello.Context(); ctx != nil {
				if l := ctxlog.Logger(ctx); l != nil {
					logger = l
				}
			}
			logger.Info("GetCertificateECDSAOnly client does not support ECDSA certificates",
				"server_name", hello.ServerName,
				"remote_addr", webapp.RemoteAddrFromClientHello(hello),
				"tls_versions", webapp.TLSVersions(hello.SupportedVersions).String(),
				"ciphersuites", webapp.CipherSuites(hello.CipherSuites).String(),
				"signature_schemes", webapp.TLSSignatureSchemes(hello.SignatureSchemes).String(),
				"supported_curves", webapp.TLSCurves(hello.SupportedCurves).String())
			return nil, fmt.Errorf("hello for %s from %s does not support ECDSA certificates", hello.ServerName, webapp.RemoteAddrFromClientHello(hello))
		}
		return getCert(autocertECDSAHello(hello))
	}
}

// autocertECDSAHello returns a hello that autocert's internal supportsECDSA
// function will recognize as supporting ECDSA. That function ignores TLS 1.3
// and hence requires a TLS 1.2 ECDSA cipher suite and, if any curves are
// specified, P-256; without these autocert would use an RSA certificate.
// It must only be called for a nil hello or one for which SupportsECDSA is true.
// The original hello is never modified, and is returned as is if no changes
// are required.
func autocertECDSAHello(hello *tls.ClientHelloInfo) *tls.ClientHelloInfo {
	if hello == nil || supportsECDSATLS12(hello) {
		return hello
	}
	amended := *hello
	amended.CipherSuites = append(slices.Clone(hello.CipherSuites),
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	if hello.SupportedCurves != nil {
		amended.SupportedCurves = append(slices.Clone(hello.SupportedCurves), tls.CurveP256)
	}
	return &amended
}

// SupportsECDSA returns true if the client supports the P-256 ECDSA
// certificates issued by autocert. For TLS 1.3 this is determined solely by the
// signature schemes, since TLS 1.3 cipher suites do not specify the
// certificate type and its supported groups apply only to key exchange. For
// earlier versions the test is the same as that used by autocert.
func SupportsECDSA(hello *tls.ClientHelloInfo) bool {
	if hello == nil {
		return false
	}
	if supportsTLS13(hello) && slices.Contains(hello.SignatureSchemes, tls.ECDSAWithP256AndSHA256) {
		return true
	}
	return supportsECDSATLS12(hello)
}

// SupportsMLDSA returns true if the client supports certificates that use the
// post-quantum ML-DSA signature algorithm, with any of the ML-DSA-44, ML-DSA-65
// or ML-DSA-87 parameter sets. ML-DSA requires TLS 1.3. Note that autocert
// cannot currently obtain ML-DSA certificates.
func SupportsMLDSA(hello *tls.ClientHelloInfo) bool {
	return supportsTLS13(hello) && slices.ContainsFunc(hello.SignatureSchemes,
		func(s tls.SignatureScheme) bool {
			return s == tls.MLDSA44 || s == tls.MLDSA65 || s == tls.MLDSA87
		})
}

// SupportsMLKEM returns true if the client supports post-quantum key exchange
// using ML-KEM, either as a hybrid with an elliptic curve or on its own. ML-KEM
// requires TLS 1.3. Key exchange is independent of the type of certificate used.
func SupportsMLKEM(hello *tls.ClientHelloInfo) bool {
	return supportsTLS13(hello) && slices.ContainsFunc(hello.SupportedCurves,
		func(c tls.CurveID) bool {
			switch c {
			case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
				return true
			}
			return false
		})
}

func supportsTLS13(hello *tls.ClientHelloInfo) bool {
	return hello != nil && slices.Contains(hello.SupportedVersions, tls.VersionTLS13)
}

// supportsECDSATLS12 is taken from acme/autocert.go and must accept only
// those hellos that autocert itself accepts.
func supportsECDSATLS12(hello *tls.ClientHelloInfo) bool {
	if hello.SignatureSchemes != nil {
		ecdsaOK := false
	schemeLoop:
		for _, scheme := range hello.SignatureSchemes {
			const tlsECDSAWithSHA1 tls.SignatureScheme = 0x0203 // constant added in Go 1.10
			switch scheme {
			case tlsECDSAWithSHA1, tls.ECDSAWithP256AndSHA256,
				tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512:
				ecdsaOK = true
				break schemeLoop
			}
		}
		if !ecdsaOK {
			return false
		}
	}
	if hello.SupportedCurves != nil {
		if !slices.Contains(hello.SupportedCurves, tls.CurveP256) {
			return false
		}
	}
	for _, suite := range hello.CipherSuites {
		switch suite {
		case tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:
			return true
		}
	}
	return false
}
