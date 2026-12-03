// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtutil

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"

	"cloudeng.io/cmdutil/keys"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

type mldsaSpec struct {
	alg    jwa.SignatureAlgorithm
	params mldsa.Parameters
}

var mldsaSpecs = []mldsaSpec{
	{alg: jwa.MLDSA44(), params: mldsa.MLDSA44()},
	{alg: jwa.MLDSA65(), params: mldsa.MLDSA65()},
	{alg: jwa.MLDSA87(), params: mldsa.MLDSA87()},
}

func mldsaAlgForParams(params mldsa.Parameters) (jwa.SignatureAlgorithm, error) {
	for _, s := range mldsaSpecs {
		if s.params == params {
			return s.alg, nil
		}
	}
	return jwa.SignatureAlgorithm{}, fmt.Errorf("unsupported ML-DSA parameter set %v", params)
}

// NewMLDSAKeyInfo generates an ML-DSA key pair for the specified parameter set
// (e.g. mldsa.MLDSA65() or mldsa.MLDSA87()) and returns it as a keys.Info
// suitable for JWT signing and verification. The 32-byte private key seed is
// stored as the key's token, with the algorithm and public key in KeyExtra.
func NewMLDSAKeyInfo(user, id string, params mldsa.Parameters) (keys.Info, error) {
	alg, err := mldsaAlgForParams(params)
	if err != nil {
		return keys.Info{}, err
	}
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return keys.Info{}, fmt.Errorf("failed to generate an %s key pair: %w", alg, err)
	}
	info := keys.NewInfo(user, id, []byte(base64.StdEncoding.EncodeToString(priv.Bytes())))
	info.WithExtra(KeyExtra{
		Algorithm: alg.String(),
		PublicKey: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	})
	return info, nil
}

// MLDSA implements JWKKey for ML-DSA keys created by NewMLDSAKeyInfo.
type MLDSA struct {
	alg    jwa.SignatureAlgorithm
	params mldsa.Parameters
}

// Signer implements JWKKey by importing the base64-encoded ML-DSA private key
// seed stored as info's token.
func (m MLDSA) Signer(info keys.Info) (Signer, error) {
	tok := info.Token()
	defer tok.Clear()
	decoded, cleanup, err := decodeBase64(tok.Value())
	defer cleanup()
	if err != nil {
		return nil, fmt.Errorf("key %v: %w", info.KeySpec(), err)
	}
	priv, err := mldsa.NewPrivateKey(m.params, decoded)
	if err != nil {
		return nil, fmt.Errorf("key %v: invalid %s private key seed: %w", info.KeySpec(), m.alg, err)
	}
	jwkKey, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		return nil, fmt.Errorf("key %v: failed to import JWK: %w", info.KeySpec(), err)
	}
	return NewSigner(jwkKey, info.KeySpec().ID, m.alg)
}

// PublicKey implements JWKKey by importing the base64-encoded ML-DSA public
// key from info's extra information, or deriving it from the private key seed
// in info's token when PublicKey is empty.
func (m MLDSA) PublicKey(info keys.Info) (jwk.Key, error) {
	var extra KeyExtra
	if err := info.UnmarshalExtra(&extra); err != nil {
		return nil, fmt.Errorf("key %v: failed to unmarshal extra information: %w", info.KeySpec(), err)
	}
	var pub *mldsa.PublicKey
	if extra.PublicKey != "" {
		decoded, cleanup, err := decodeBase64([]byte(extra.PublicKey))
		defer cleanup()
		if err != nil {
			return nil, fmt.Errorf("key %v: public_key: %w", info.KeySpec(), err)
		}
		pub, err = mldsa.NewPublicKey(m.params, decoded)
		if err != nil {
			return nil, fmt.Errorf("key %v: invalid %s public_key: %w", info.KeySpec(), m.alg, err)
		}
	} else {
		tok := info.Token()
		defer tok.Clear()
		if len(tok.Value()) == 0 {
			return nil, fmt.Errorf("key %v: no public_key in extra information", info.KeySpec())
		}
		decoded, cleanup, err := decodeBase64(tok.Value())
		defer cleanup()
		if err != nil {
			return nil, fmt.Errorf("key %v: no public_key in extra and failed to decode token private key: %w", info.KeySpec(), err)
		}
		priv, err := mldsa.NewPrivateKey(m.params, decoded)
		if err != nil {
			return nil, fmt.Errorf("key %v: no public_key in extra and invalid %s private key seed: %w", info.KeySpec(), m.alg, err)
		}
		pub = priv.PublicKey()
	}

	jwkKey, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return nil, fmt.Errorf("key %v: failed to import JWK: %w", info.KeySpec(), err)
	}
	for _, kv := range []struct {
		k string
		v any
	}{
		{jwk.AlgorithmKey, m.alg},
		{jwk.KeyUsageKey, "sig"},
	} {
		if err := jwkKey.Set(kv.k, kv.v); err != nil {
			return nil, fmt.Errorf("key %v: %w", info.KeySpec(), err)
		}
	}
	if id := info.KeySpec().ID; id != "" {
		if err := jwkKey.Set(jwk.KeyIDKey, id); err != nil {
			return nil, fmt.Errorf("key %v: %w", info.KeySpec(), err)
		}
	}
	return jwkKey, nil
}

func init() {
	for _, s := range mldsaSpecs {
		spec := s
		algoRegistry.Register(spec.alg.String(), func(context.Context, ...any) (JWKKey, error) {
			return MLDSA{alg: spec.alg, params: spec.params}, nil
		})
	}
}
