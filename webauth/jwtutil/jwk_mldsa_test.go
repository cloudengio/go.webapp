// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtutil_test

import (
	"context"
	"crypto/mldsa"
	"testing"
	"time"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/webapp/webauth/jwtutil"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

func TestMLDSAKeyInfoSignAndVerify(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params mldsa.Parameters
		alg    jwa.SignatureAlgorithm
	}{
		{"ML-DSA-44", mldsa.MLDSA44(), jwa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65(), jwa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87(), jwa.MLDSA87()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testMLDSAKeyInfoRoundTrip(t, tc.params, tc.alg)
		})
	}
}

func testMLDSAKeyInfoRoundTrip(t *testing.T, params mldsa.Parameters, alg jwa.SignatureAlgorithm) {
	t.Helper()
	ctx := context.Background()
	info, err := jwtutil.NewMLDSAKeyInfo("test-user", "mldsa-key-1", params)
	if err != nil {
		t.Fatalf("NewMLDSAKeyInfo: %v", err)
	}

	store := keys.NewInMemoryKeyStore()
	store.Add(info)
	sctx := keys.ContextWithKeyStore(ctx, store)

	signer, err := jwtutil.SignerForKey(sctx, info.KeySpec())
	if err != nil {
		t.Fatalf("SignerForKey: %v", err)
	}

	pubJWK, err := jwtutil.PublicKeyFromKeyInfo(sctx, info)
	if err != nil {
		t.Fatalf("PublicKeyFromKeyInfo: %v", err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(pubJWK); err != nil {
		t.Fatalf("set.AddKey: %v", err)
	}
	verifier := jwtutil.NewValidator(set)

	tok, err := jwt.NewBuilder().
		Issuer("https://issuer.example").
		Subject("alice").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	signed, err := signer.Sign(ctx, tok)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parsed, err := verifier.ParseAndValidate(ctx, signed)
	if err != nil {
		t.Fatalf("ParseAndValidate: %v", err)
	}
	if sub, _ := parsed.Subject(); sub != "alice" {
		t.Errorf("subject: got %q, want alice", sub)
	}

	// Verify deriving public key from seed when PublicKey is omitted.
	seedOnly := keys.NewInfo("test-user", "mldsa-key-1", info.Token().Value())
	seedOnly.WithExtra(jwtutil.KeyExtra{Algorithm: alg.String()})
	derivedJWK, err := jwtutil.PublicKeyFromKeyInfo(sctx, seedOnly)
	if err != nil {
		t.Fatalf("PublicKeyFromKeyInfo (seed only): %v", err)
	}
	derivedSet := jwk.NewSet()
	if err := derivedSet.AddKey(derivedJWK); err != nil {
		t.Fatalf("derivedSet.AddKey: %v", err)
	}
	if _, err := jwtutil.NewValidator(derivedSet).ParseAndValidate(ctx, signed); err != nil {
		t.Fatalf("ParseAndValidate with derived key: %v", err)
	}
}
