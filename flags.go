// Copyright 2020 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp

import (
	"context"
	"crypto/tls"
	"fmt"

	"cloudeng.io/file"
)

// TLSCertFlags defines commonly used flags for obtaining TLS/SSL certificates.
// Certificates may be obtained in one of two ways: from a cache of
// certificates, or from local files.
type TLSCertFlags struct {
	CertFile string `subcmd:"tls-cert,,tls certificate file"`
	KeyFile  string `subcmd:"tls-key,,tls private key file"`

	TLSPolicy TLSPolicy `subcmd:"tls-policy,transitional,'tls policy, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
}

// Config returns a TLSCertConfig based on the supplied flags.
func (cl TLSCertFlags) TLSCertConfig() TLSCertConfig {
	return TLSCertConfig(cl)
}

// TLSCertConfig defines configuration for TLS certificates obtained
// from local files.
type TLSCertConfig struct {
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`

	TLSPolicy TLSPolicy `yaml:"tls_policy,omitempty"`
}

// TLSConfig returns a tls.Config with TLSPolicy applied to it.
func (tc TLSCertConfig) TLSConfig() (*tls.Config, error) {
	cfg, err := TLSConfigUsingCertFiles(tc.CertFile, tc.KeyFile)
	if err != nil {
		return nil, err
	}
	if err := tc.TLSPolicy.Apply(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// HTTPServerFlags defines commonly used flags for running an http server.
// TLS certificates may be retrieved either from a local cert and key file
// as specified by tls-cert and tls-key; this is generally used for testing
// or when the domain certificates are available only as files.
// The altnerative, preferred for production, source for TLS certificates
// is from a cache as specified by tls-cert-cache-type and tls-cert-cache-name.
// The cache may be on local disk, or preferably in some shared service such
// as Amazon's Secrets Service.
type HTTPServerFlags struct {
	Address string `subcmd:"https,:8080,address to run https web server on"`
	TLSCertFlags
}

// HTTPServerConfig returns an HTTPServerConfig based on the supplied flags.
func (cl HTTPServerFlags) HTTPServerConfig() HTTPServerConfig {
	return HTTPServerConfig{
		Address:  cl.Address,
		TLSCerts: cl.TLSCertConfig(),
	}
}

// HTTPServerConfig defines configuration for an http server.
type HTTPServerConfig struct {
	Address  string        `yaml:"address,omitempty"`
	TLSCerts TLSCertConfig `yaml:"tls_certs,omitempty"`
}

func (hc HTTPServerConfig) TLSConfig() (*tls.Config, error) {
	return hc.TLSCerts.TLSConfig()
}

// PreferredCipherSuites is the list of preferred cipher suites
// for tls.Config instances created by this package.
var PreferredCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
}

// PreferredCurves is the set of key exchange groups/curves enabled
// for tls.Config instances created by this package unless TLSPolicyStrict is
// used. It consists of StrictCurves and, for compatibility with peers that
// support none of those, the classical 256-bit curves. Note that crypto/tls
// ignores the order of this list and uses its own preference order, which favors
// the ML-KEM groups.
var PreferredCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.CurveP384,
	tls.X25519,
	tls.CurveP256,
}

// StrictCurves is the set of key exchange groups/curves allowed by
// TLSPolicyStrict. It consists of the post-quantum ML-KEM groups, both hybrid
// and pure, with P-384 as the only classical fallback. The classical 256-bit
// curves are excluded other than as a component of a hybrid group.
var StrictCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.CurveP384,
}

// PreferredTLSMinVersion is the preferred minimum TLS version
// for tls.Config instances created by this package.
const PreferredTLSMinVersion = tls.VersionTLS13

// PreferredSignatureSchemes is the list of preferred signature schemes
// generally used for obtainint TLS certificates.
var PreferredSignatureSchemes = []tls.SignatureScheme{
	tls.ECDSAWithP256AndSHA256,
	tls.ECDSAWithP384AndSHA384,
	tls.ECDSAWithP521AndSHA512,
}

// TLSConfigUsingCertStore returns a tls.Config configured with the
// certificate obtained from the specified certificate store accessed
// via a CertServingCache created with the supplied options.
func TLSConfigUsingCertStore(ctx context.Context, store file.ReadFileFS, cacheOpts ...CertServingCacheOption) (*tls.Config, error) {
	return &tls.Config{
		GetCertificate:   NewCertServingCache(ctx, store, cacheOpts...).GetCertificate,
		MinVersion:       PreferredTLSMinVersion,
		CipherSuites:     PreferredCipherSuites,
		CurvePreferences: PreferredCurves,
	}, nil
}

// TLSConfigUsingCertFiles returns a tls.Config configured with the
// certificate read from the supplied files.
func TLSConfigUsingCertFiles(certFile, keyFile string) (*tls.Config, error) {
	if len(certFile) == 0 || len(keyFile) == 0 {
		return nil, fmt.Errorf("both the crt and key files must be specified")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair from cert file %q and key file %q: %w", certFile, keyFile, err)
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       PreferredTLSMinVersion,
		CipherSuites:     PreferredCipherSuites,
		CurvePreferences: PreferredCurves,
	}, nil
}

// TLSConfigUsingCertFilesFS returns a tls.Config configured with the
// certificate read from the supplied files which are accessed via the
// specified file.ReadFileFS.
func TLSConfigUsingCertFilesFS(ctx context.Context, store file.ReadFileFS, certFile, keyFile string) (*tls.Config, error) {
	if len(certFile) == 0 || len(keyFile) == 0 {
		return nil, fmt.Errorf("both the crt and key files must be specified")
	}
	certFileData, err := store.ReadFileCtx(ctx, certFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read cert file %q: %w", certFile, err)
	}
	keyFileData, err := store.ReadFileCtx(ctx, keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file %q: %w", keyFile, err)
	}
	cert, err := tls.X509KeyPair(certFileData, keyFileData)
	if err != nil {
		return nil, fmt.Errorf("failed to create key pair from cert file %q and key file %q: %w", certFile, keyFile, err)
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       PreferredTLSMinVersion,
		CipherSuites:     PreferredCipherSuites,
		CurvePreferences: PreferredCurves,
	}, nil
}
