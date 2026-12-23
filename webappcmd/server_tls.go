// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package webappcmd provides CLI flag and configuration helpers for web
// applications built with cloudeng.io/webapp.
package webappcmd

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"

	"cloudeng.io/file"
	"cloudeng.io/file/localfs"
	"cloudeng.io/webapp"
)

// ServerTLSFlags defines flags for configuring the TLS certificate of a
// server, obtained either from local files or as a self-signed certificate.
// Unlike webapp.TLSCertFlags, tls-policy defaults to strict.
type ServerTLSFlags struct {
	CertFile               string                        `subcmd:"tls-cert,,tls certificate file"`
	KeyFile                string                        `subcmd:"tls-key,,tls private key file"`
	TLSPolicy              webapp.TLSPolicy              `subcmd:"tls-policy,strict,'tls policy, one of transitional or strict, strict requires post-quantum or P-384 key exchange'"`
	SelfSigned             bool                          `subcmd:"tls-self-signed,false,serve HTTPS using a self-signed certificate"`
	SelfSignedKeychainItem string                        `subcmd:"tls-self-signed-keychain-item,,keychain item name to cache the self-signed certificate in"`
	SelfSignedAlgorithm    webapp.SelfSignedKeyAlgorithm `subcmd:"tls-self-signed-algorithm,,'key algorithm for self-signed TLS certificates (ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096, mldsa44, mldsa65, mldsa87); defaults to mldsa65, unless the command sets a different default such as ecdsa-p256 for a server that browsers connect to'"`
}

// ServerTLSConfig configures the TLS certificate of a server: either from
// local files (CertFile and KeyFile) or a self-signed certificate that is
// created on each run, or cached in a file (SelfSignedCache) or keychain
// item (SelfSignedKeychainItem) across runs. TLS is disabled when none of
// these is configured.
type ServerTLSConfig struct {
	webapp.TLSCertConfig   `yaml:",inline"`
	SelfSigned             bool                          `yaml:"self_signed,omitempty" doc:"generate a self-signed certificate in memory on each run (or cache it in self_signed_cache or self_signed_keychain_item if set)"`
	SelfSignedCache        string                        `yaml:"self_signed_cache,omitempty" doc:"file path to cache the self-signed certificate and private key PEM across runs"`
	SelfSignedKeychainItem string                        `yaml:"self_signed_keychain_item,omitempty" doc:"keychain item name to cache the self-signed certificate and private key PEM across runs"`
	SelfSignedAlgorithm    webapp.SelfSignedKeyAlgorithm `yaml:"self_signed_algorithm,omitempty" doc:"key algorithm for self-signed TLS certificates (ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096, mldsa44, mldsa65, mldsa87); independent of tls_policy; defaults to mldsa65, unless the command sets a different default such as ecdsa-p256 for a server that browsers connect to"`
}

// Enabled reports whether TLS is configured, via cert_file/key_file or any
// of the self-signed options. It reports true if only one of cert_file and
// key_file is set, so that such a misconfiguration is reported by Validate
// or TLSConfig rather than silently disabling TLS.
func (c ServerTLSConfig) Enabled() bool {
	return c.selfSigned() || c.CertFile != "" || c.KeyFile != ""
}

func (c ServerTLSConfig) selfSigned() bool {
	return c.SelfSigned || c.SelfSignedCache != "" || c.SelfSignedKeychainItem != ""
}

// Validate returns an error if the configuration is inconsistent. The errors
// are prefixed by the YAML name of the offending field.
func (c ServerTLSConfig) Validate() error {
	if err := c.TLSPolicy.Validate(); err != nil {
		return fmt.Errorf("tls_policy: %w", err)
	}
	if err := c.SelfSignedAlgorithm.Validate(); err != nil {
		return fmt.Errorf("self_signed_algorithm: %w", err)
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return fmt.Errorf("cert_file and key_file must both be specified")
	}
	if c.selfSigned() && (c.CertFile != "" || c.KeyFile != "") {
		return fmt.Errorf("self_signed cannot be combined with cert_file or key_file")
	}
	if c.SelfSignedCache != "" && c.SelfSignedKeychainItem != "" {
		return fmt.Errorf("self_signed_cache and self_signed_keychain_item cannot both be specified")
	}
	return nil
}

// Merge returns a copy of c overridden by any flags that were set. The
// tls-policy flag, which defaults to strict, can only relax a configured
// policy to transitional, or set one that was not configured.
func (c ServerTLSConfig) Merge(flags ServerTLSFlags) ServerTLSConfig {
	if flags.CertFile != "" {
		c.CertFile = flags.CertFile
	}
	if flags.KeyFile != "" {
		c.KeyFile = flags.KeyFile
	}
	if flags.TLSPolicy == webapp.TLSPolicyTransitional || c.TLSPolicy == "" {
		c.TLSPolicy = flags.TLSPolicy
	}
	if flags.SelfSigned {
		c.SelfSigned = true
	}
	if flags.SelfSignedKeychainItem != "" {
		c.SelfSignedKeychainItem = flags.SelfSignedKeychainItem
	}
	if flags.SelfSignedAlgorithm != "" {
		c.SelfSignedAlgorithm = flags.SelfSignedAlgorithm
	}
	return c
}

// ServerTLSOption configures ServerTLSConfig.TLSConfig.
type ServerTLSOption func(*serverTLSOptions)

type serverTLSOptions struct {
	hosts            []string
	organization     string
	keychain         file.ReadWriteFileFS
	defaultAlgorithm webapp.SelfSignedKeyAlgorithm
}

// WithServerTLSHosts sets the host names and IP addresses that a self-signed
// certificate is created for.
func WithServerTLSHosts(hosts ...string) ServerTLSOption {
	return func(o *serverTLSOptions) {
		o.hosts = append(o.hosts, hosts...)
	}
}

// WithServerTLSOrganization sets the organization of a self-signed
// certificate.
func WithServerTLSOrganization(org string) ServerTLSOption {
	return func(o *serverTLSOptions) {
		o.organization = org
	}
}

// WithServerTLSDefaultAlgorithm sets the key algorithm of a self-signed
// certificate when SelfSignedAlgorithm is not configured, in place of
// webapp.SelfSignedKeyMLDSA65. For example, a server that browsers connect
// to should use webapp.SelfSignedKeyECDSAP256, since browsers do not yet
// support ML-DSA certificates.
func WithServerTLSDefaultAlgorithm(alg webapp.SelfSignedKeyAlgorithm) ServerTLSOption {
	return func(o *serverTLSOptions) {
		o.defaultAlgorithm = alg
	}
}

// WithServerTLSKeychain sets the keychain used to cache a self-signed
// certificate when SelfSignedKeychainItem is configured, for example the
// read/write keychain filesystem stored in a context by
// cloudeng.io/cmdutil/keys/keyscmd.ContextWithReadWriteKeychainFS.
func WithServerTLSKeychain(fs file.ReadWriteFileFS) ServerTLSOption {
	return func(o *serverTLSOptions) {
		o.keychain = fs
	}
}

// TLSConfig returns the tls.Config implied by c, or nil if TLS is not
// enabled. The policy defaults to strict when not configured. Certificates
// read from files are used as is; a self-signed certificate is created for
// the hosts given by WithServerTLSHosts and, if configured, cached in the
// file named by SelfSignedCache (using the read/write filesystem in ctx, if
// any, see file.ReadWriteFileFSFromContext, or the local filesystem) or in
// the keychain item named by SelfSignedKeychainItem, which requires
// WithServerTLSKeychain.
func (c ServerTLSConfig) TLSConfig(ctx context.Context, opts ...ServerTLSOption) (*tls.Config, error) {
	var o serverTLSOptions
	for _, opt := range opts {
		opt(&o)
	}
	if c.TLSPolicy == "" {
		c.TLSPolicy = webapp.TLSPolicyStrict
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var cfg *tls.Config
	var err error
	switch {
	case c.CertFile != "":
		cfg, err = c.TLSCertConfig.TLSConfig()
	case c.selfSigned():
		cfg, err = c.selfSignedTLSConfig(ctx, o)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	webapp.LogNonStrictClients(ctx, cfg)
	return cfg, nil
}

func (c ServerTLSConfig) selfSignedTLSConfig(ctx context.Context, o serverTLSOptions) (*tls.Config, error) {
	var store file.ReadWriteFileFS
	var cacheName string
	switch {
	case c.SelfSignedKeychainItem != "":
		if o.keychain == nil {
			return nil, fmt.Errorf("self_signed_keychain_item %q: no keychain is available", c.SelfSignedKeychainItem)
		}
		store, cacheName = o.keychain, c.SelfSignedKeychainItem
	case c.SelfSignedCache != "":
		cacheName = c.SelfSignedCache
		if s, ok := file.ReadWriteFileFSFromContext(ctx); ok && s != nil {
			store = s
		} else {
			store = localfs.New(localfs.WithFileLocking())
		}
	}
	sopts := []webapp.SelfSignedOption{
		webapp.WithSelfSignedHosts(o.hosts...),
		webapp.WithSelfSignedKeyAlgorithm(cmp.Or(c.SelfSignedAlgorithm, o.defaultAlgorithm, webapp.SelfSignedKeyMLDSA65)),
		webapp.WithSelfSignedTLSPolicy(c.TLSPolicy),
	}
	if o.organization != "" {
		sopts = append(sopts, webapp.WithSelfSignedOrganizations(o.organization))
	}
	return webapp.TLSConfigUsingSelfSignedCert(ctx, store, cacheName, sopts...)
}
