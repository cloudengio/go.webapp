// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd

import (
	"crypto/mldsa"
	"fmt"
	"strings"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/webapp/webauth/jwtutil"
)

// Algorithm is a JWT signing algorithm for keys created by Create.
type Algorithm string

const (
	// MLDSA44 is the post-quantum ML-DSA-44 algorithm, the default. Its JWT
	// cookies are about 3.5KiB, close to the 4KiB limit that browsers
	// impose on a cookie, so issuers check the size of the cookies they
	// create, see RunIssuer.
	MLDSA44 Algorithm = "mldsa44"
	// Ed25519 is the classical Ed25519 algorithm.
	Ed25519 Algorithm = "ed25519"
	// DefaultAlgorithm is the algorithm used when none is specified.
	DefaultAlgorithm = MLDSA44
)

// Normalize returns the canonical form of a, accepting the aliases
// ml-dsa-44 and eddsa, and DefaultAlgorithm for an empty a.
func (a Algorithm) Normalize() (Algorithm, error) {
	switch strings.ToLower(strings.TrimSpace(string(a))) {
	case "":
		return DefaultAlgorithm, nil
	case "mldsa44", "ml-dsa-44":
		return MLDSA44, nil
	case "ed25519", "eddsa":
		return Ed25519, nil
	default:
		return "", fmt.Errorf("unsupported signing algorithm %q: must be one of mldsa44 or ed25519", string(a))
	}
}

// Validate returns an error if a is not a supported algorithm.
func (a Algorithm) Validate() error {
	_, err := a.Normalize()
	return err
}

// NewKeyInfo creates a new signing key pair for user and id using a.
func (a Algorithm) NewKeyInfo(user, id string) (keys.Info, error) {
	alg, err := a.Normalize()
	if err != nil {
		return keys.Info{}, err
	}
	if alg == Ed25519 {
		return jwtutil.NewED25519KeyInfo(user, id)
	}
	return jwtutil.NewMLDSAKeyInfo(user, id, mldsa.MLDSA44())
}

// Set implements flag.Value, accepting the same values as Normalize.
func (a *Algorithm) Set(v string) error {
	alg, err := Algorithm(v).Normalize()
	if err != nil {
		return err
	}
	*a = alg
	return nil
}

// String implements flag.Value.
func (a Algorithm) String() string {
	return string(a)
}

// DisplayName returns a human readable name for a, such as ML-DSA-44.
func (a Algorithm) DisplayName() string {
	switch alg, _ := a.Normalize(); alg {
	case MLDSA44:
		return "ML-DSA-44"
	case Ed25519:
		return "Ed25519"
	default:
		return string(a)
	}
}
