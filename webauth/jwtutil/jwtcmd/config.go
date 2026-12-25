// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/webapp/webappcmd"
	"cloudeng.io/webapp/webauth/jwtutil"
)

// IssuerConfig configures the issuer of JWT cookies, see RunIssuer.
type IssuerConfig struct {
	jwtutil.JWTCookieSignerConfig `yaml:",inline"`
	// SigningKey names the key, in the key store in the context, used to
	// sign the JWTs.
	SigningKey keys.KeySpec              `yaml:"jwt_signing_key" doc:"jwt signing key spec"`
	Algorithm  Algorithm                 `yaml:"jwt_algorithm,omitempty" doc:"signing algorithm for jwt create: mldsa44 (default) or ed25519"`
	Redirect   string                    `yaml:"redirect" doc:"URL to redirect to after setting the cookie"`
	TLSCerts   webappcmd.ServerTLSConfig `yaml:"tls_certs,omitempty" doc:"TLS certificate and policy configuration for serving HTTPS; self-signed certificates default to ecdsa-p256 since browsers do not yet support ML-DSA certificates"`
}

// Validate returns an error if the configuration is incomplete or
// inconsistent.
func (c IssuerConfig) Validate() error {
	return c.validate(true)
}

// validate is Validate, except that jwt_signing_key is only required if
// requireKey is set, ie. if no signer is supplied by WithSigner.
func (c IssuerConfig) validate(requireKey bool) error {
	if err := c.Algorithm.Validate(); err != nil {
		return fmt.Errorf("jwt_algorithm: %w", err)
	}
	if requireKey && c.SigningKey.ID == "" {
		return fmt.Errorf("jwt_signing_key: a key id is required")
	}
	if err := c.JWTCookieSignerConfig.Validate(); err != nil {
		return err
	}
	if err := c.JWTCookieConfig.Validate(); err != nil {
		return err
	}
	if err := c.TLSCerts.Validate(); err != nil {
		return fmt.Errorf("tls_certs.%w", err)
	}
	return nil
}

// VerifierConfig configures the verification of JWT cookies.
type VerifierConfig struct {
	jwtutil.JWTCookieValidatorConfig `yaml:",inline"`
	// VerificationKeys names the keys, in the key store in the context,
	// that the JWTs may be signed with; more than one allows for key
	// rotation.
	VerificationKeys []keys.KeySpec `yaml:"jwt_verification_keys" doc:"jwt verification key specs"`
}

// NewCookieValidator returns a validator for the configured cookie that
// verifies a JWT's signature with the configured verification keys, looked
// up in the key store in ctx, and validates its issuer, audience, subject and
// claims as configured. It implements jwtutil.Validator and so can be used
// with cloudeng.io/webapp/websec.WithJWTCookie, which then enforces the
// configured claims on every request.
func (c VerifierConfig) NewCookieValidator(ctx context.Context) (*jwtutil.CookieValidator, error) {
	if len(c.VerificationKeys) == 0 {
		return nil, fmt.Errorf("jwt_verification_keys: at least one key is required")
	}
	infos, err := ResolveKeys(ctx, c.VerificationKeys...)
	if err != nil {
		return nil, err
	}
	return c.JWTCookieValidatorConfig.NewCookieValidator(ctx, infos...)
}
