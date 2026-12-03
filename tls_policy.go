// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"

	"cloudeng.io/logging/ctxlog"
	"gopkg.in/yaml.v3"
)

// TLSPolicy selects the TLS versions and key exchange groups to use. It
// allows for post-quantum key exchange to be required via configuration once
// all peers support it. All policies prefer post-quantum key exchange. The zero
// value is equivalent to TLSPolicyTransitional. TLSPolicy may be used as a
// command line flag or in YAML configuration.
type TLSPolicy string

const (
	// TLSPolicyTransitional allows PreferredCurves, and hence classical key
	// exchange with peers that do not support ML-KEM. Servers require TLS 1.3,
	// clients will accept TLS 1.2.
	TLSPolicyTransitional TLSPolicy = "transitional"
	// TLSPolicyStrict requires TLS 1.3 and allows only StrictCurves.
	TLSPolicyStrict TLSPolicy = "strict"
)

// Validate returns an error if the policy is not a known one. An empty
// policy is valid.
func (p TLSPolicy) Validate() error {
	switch p {
	case "", TLSPolicyTransitional, TLSPolicyStrict:
		return nil
	}
	return fmt.Errorf("unknown TLS policy %q, must be one of %q or %q", string(p), string(TLSPolicyTransitional), string(TLSPolicyStrict))
}

// Set implements flag.Value.
func (p *TLSPolicy) Set(v string) error {
	np := TLSPolicy(v)
	if err := np.Validate(); err != nil {
		return err
	}
	*p = np
	return nil
}

// String implements flag.Value.
func (p TLSPolicy) String() string {
	return string(p)
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (p *TLSPolicy) UnmarshalYAML(node *yaml.Node) error {
	var name string
	if err := node.Decode(&name); err != nil {
		return fmt.Errorf("unmarshal: %v", err)
	}
	return p.Set(name)
}

// Apply sets the minimum TLS version and key exchange groups for use by
// a server. The config is not modified if an error is returned.
func (p TLSPolicy) Apply(cfg *tls.Config) error {
	if err := p.Validate(); err != nil {
		return err
	}
	cfg.MinVersion = PreferredTLSMinVersion
	cfg.CurvePreferences = p.curves()
	return nil
}

// applyClient is like Apply but for use by clients. TLSPolicyTransitional
// allows TLS 1.2 since clients that only support TLS 1.3 do not offer TLS 1.2
// ECDSA cipher suites and hence are rejected by servers that rely on those, as
// opposed to signature schemes, to determine support for ECDSA certificates,
// which includes prior versions of acme.GetCertificateECDSAOnly.
func (p TLSPolicy) applyClient(cfg *tls.Config) error {
	if err := p.Apply(cfg); err != nil {
		return err
	}
	if p != TLSPolicyStrict {
		cfg.MinVersion = tls.VersionTLS12
		cfg.CipherSuites = slices.Clone(PreferredCipherSuites)
	}
	return nil
}

func (p TLSPolicy) curves() []tls.CurveID {
	if p == TLSPolicyStrict {
		return slices.Clone(StrictCurves)
	}
	return slices.Clone(PreferredCurves)
}

// LogNonStrictClients configures cfg to log a warning, using the logger in ctx,
// for every connection from a client that cannot connect to a server that uses
// TLSPolicyStrict, that is, one that does not support TLS 1.3 or any of
// StrictCurves. The check is based on what the client supports rather than
// what is negotiated. Any existing GetConfigForClient function is preserved.
func LogNonStrictClients(ctx context.Context, cfg *tls.Config) {
	logger := ctxlog.Logger(ctx)
	existing := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !supportsStrict(hello) {
			logger.Warn("tls: client does not support the strict tls policy",
				"server_name", hello.ServerName,
				"remote_addr", RemoteAddrFromClientHello(hello),
				"tls_versions", TLSVersions(hello.SupportedVersions).String(),
				"supported_curves", TLSCurves(hello.SupportedCurves).String())
		}
		if existing != nil {
			return existing(hello)
		}
		return nil, nil
	}
}

func supportsStrict(hello *tls.ClientHelloInfo) bool {
	return slices.Contains(hello.SupportedVersions, tls.VersionTLS13) &&
		slices.ContainsFunc(hello.SupportedCurves, func(c tls.CurveID) bool {
			return slices.Contains(StrictCurves, c)
		})
}
