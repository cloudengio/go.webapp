// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtutil_test

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"cloudeng.io/webapp/webauth/jwtutil"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

func newToken(t *testing.T) jwt.Token {
	t.Helper()
	tok, err := jwt.NewBuilder().
		Issuer("test-user").
		Audience([]string{"test"}).
		Subject("test").
		Expiration(time.Now().Add(time.Hour)).
		NotBefore(time.Now()).
		Claim("scope", "a,b").
		Build()
	if err != nil {
		t.Fatalf("failed to create token: %v", err)
	}
	return tok
}

// newED25519Signer generates a fresh ed25519 key pair, registered under id,
// and returns a Signer for it. It does not require a context or key store:
// NewSignerFromKeyInfo works directly from a keys.Info.
func newED25519Signer(t *testing.T, id string) jwtutil.Signer {
	t.Helper()
	info, err := jwtutil.NewED25519KeyInfo("", id)
	if err != nil {
		t.Fatalf("NewED25519KeyInfo: %v", err)
	}
	signer, err := jwtutil.NewSignerFromKeyInfo(context.Background(), info)
	if err != nil {
		t.Fatalf("NewSignerFromKeyInfo: %v", err)
	}
	return signer
}

func newMLDSA65Signer(t *testing.T, id string) jwtutil.Signer {
	t.Helper()
	info, err := jwtutil.NewMLDSAKeyInfo("", id, mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("NewMLDSAKeyInfo: %v", err)
	}
	signer, err := jwtutil.NewSignerFromKeyInfo(context.Background(), info)
	if err != nil {
		t.Fatalf("NewSignerFromKeyInfo: %v", err)
	}
	return signer
}

func TestSignAndVerifyED25519(t *testing.T) {
	testSignAndVerify(t, newED25519Signer(t, "test-key-001"))
}

func TestSignAndVerifyMLDSA65(t *testing.T) {
	testSignAndVerify(t, newMLDSA65Signer(t, "test-mldsa-key-001"))
}

func testSignAndVerify(t *testing.T, signer jwtutil.Signer) {
	t.Helper()
	ctx := t.Context()
	tokenBytes, err := signer.Sign(ctx, newToken(t))
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}
	if len(tokenBytes) == 0 {
		t.Fatal("Sign() returned an empty token string")
	}
	validationOptions := []jwt.ValidateOption{
		jwt.WithIssuer("test-user"),
		jwt.WithAudience("test"),
		jwt.WithAcceptableSkew(1 * time.Second),
		jwt.WithClaimValue("scope", "a,b"),
	}

	// Signer only signs; verification always goes through a separate
	// Validator built from its public key.
	publicKey, err := signer.PublicKey()
	if err != nil {
		t.Fatalf("failed to get public key: %v", err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(publicKey); err != nil {
		t.Fatalf("failed to add key to set: %v", err)
	}
	validator := jwtutil.NewValidator(set)

	t.Run("ValidToken", func(t *testing.T) {
		parsed, err := validator.ParseAndValidate(ctx, tokenBytes, validationOptions...)
		if err != nil {
			t.Fatalf("ParseAndValidate() failed: %v", err)
		}
		subject, _ := parsed.Subject()
		if got, want := subject, "test"; got != want {
			t.Errorf("got subject %q, want %q", got, want)
		}
	})

	t.Run("CorruptedToken", func(t *testing.T) {
		corrupted := slices.Clone(tokenBytes)
		corrupted[4] = 0xff
		_, err := validator.ParseAndValidate(ctx, corrupted, validationOptions...)
		if err == nil {
			t.Fatal("ParseAndValidate() should have failed for corrupted token")
		}
	})

	t.Run("MarshaledKeySet", func(t *testing.T) {
		jwks, err := marshalKeySet(publicKey)
		if err != nil {
			t.Fatalf("failed to marshal/unmarshal key set: %v", err)
		}
		_, err = jwtutil.NewValidator(jwks).ParseAndValidate(ctx, tokenBytes, validationOptions...)
		if err != nil {
			t.Fatalf("ParseAndValidate() failed: %v", err)
		}
	})

	t.Run("WrongKeyID", func(t *testing.T) {
		publicKey, err := signer.PublicKey()
		if err != nil {
			t.Fatalf("failed to get public key: %v", err)
		}
		diffKey, err := publicKey.Clone()
		if err != nil {
			t.Fatalf("failed to clone public key: %v", err)
		}
		if err := diffKey.Set(jwk.KeyIDKey, "diff-key"); err != nil {
			t.Fatalf("failed to set key ID: %v", err)
		}
		set := jwk.NewSet()
		if err := set.AddKey(diffKey); err != nil {
			t.Fatalf("failed to add key to set: %v", err)
		}
		_, err = jwtutil.NewValidator(set).ParseAndValidate(ctx, tokenBytes, validationOptions...)
		if err == nil {
			t.Fatal("ParseAndValidate() should have failed for wrong key ID")
		}
	})
}

func TestValidatorParseAndSkew(t *testing.T) {
	ctx := t.Context()
	signer := newED25519Signer(t, "test-key-skew")
	publicKey, err := signer.PublicKey()
	if err != nil {
		t.Fatalf("failed to get public key: %v", err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(publicKey); err != nil {
		t.Fatalf("failed to add key to set: %v", err)
	}
	validator := jwtutil.NewValidator(set)

	expiredTok, err := jwt.NewBuilder().
		Issuer("test-issuer").
		Audience([]string{"test-audience"}).
		Subject("test-expired").
		IssuedAt(time.Now().Add(-2 * time.Hour)).
		Expiration(time.Now().Add(-time.Hour)).
		Build()
	if err != nil {
		t.Fatalf("failed to build expired token: %v", err)
	}
	expiredBytes, err := signer.Sign(ctx, expiredTok)
	if err != nil {
		t.Fatalf("failed to sign expired token: %v", err)
	}

	// Parse verifies signature only, allowing inspection of expired tokens.
	parsed, err := validator.Parse(ctx, expiredBytes)
	if err != nil {
		t.Fatalf("Parse() failed for expired token: %v", err)
	}
	sub, _ := parsed.Subject()
	if got, want := sub, "test-expired"; got != want {
		t.Errorf("got subject %q, want %q", got, want)
	}

	// ParseAndValidate without skew fails because the token is expired.
	if _, err := validator.ParseAndValidate(ctx, expiredBytes); err == nil {
		t.Fatal("ParseAndValidate() should have failed for expired token without skew")
	}

	// ParseAndValidate with sufficient skew succeeds.
	parsedWithSkew, err := validator.ParseAndValidate(ctx, expiredBytes, jwt.WithAcceptableSkew(2*time.Hour))
	if err != nil {
		t.Fatalf("ParseAndValidate() failed with acceptable skew: %v", err)
	}
	subSkew, _ := parsedWithSkew.Subject()
	if got, want := subSkew, "test-expired"; got != want {
		t.Errorf("got subject %q, want %q", got, want)
	}
}

func marshalKeySet(key jwk.Key) (jwk.Set, error) {
	ks := jwk.NewSet()
	if err := ks.AddKey(key); err != nil {
		return nil, err
	}
	buf, err := json.Marshal(ks)
	if err != nil {
		return nil, err
	}
	out := jwk.NewSet()
	if err := json.Unmarshal(buf, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func TestContextToken(t *testing.T) {
	ctx := context.Background()
	if _, ok := jwtutil.TokenFromContext(ctx, "session"); ok {
		t.Fatal("expected no token in empty context")
	}
	if all := jwtutil.TokensFromContext(ctx); all != nil {
		t.Fatalf("expected nil map for empty context, got %v", all)
	}

	tok1 := newToken(t)
	tok2 := newToken(t)

	// Add first token
	ctx1 := jwtutil.ContextWithToken(ctx, "session", tok1)
	if _, ok := jwtutil.TokenFromContext(ctx, "session"); ok {
		t.Fatal("parent context should not be mutated")
	}

	retrieved1, ok := jwtutil.TokenFromContext(ctx1, "session")
	if !ok || retrieved1 != tok1 {
		t.Fatalf("expected tok1, got %v (ok=%v)", retrieved1, ok)
	}
	if _, ok := jwtutil.TokenFromContext(ctx1, "api"); ok {
		t.Fatal("expected no api token yet")
	}

	// Add second token to derived context
	ctx2 := jwtutil.ContextWithToken(ctx1, "api", tok2)
	retrieved1, ok = jwtutil.TokenFromContext(ctx2, "session")
	if !ok || retrieved1 != tok1 {
		t.Fatalf("expected session tok1 in ctx2, got %v", retrieved1)
	}
	retrieved2, ok := jwtutil.TokenFromContext(ctx2, "api")
	if !ok || retrieved2 != tok2 {
		t.Fatalf("expected api tok2 in ctx2, got %v", retrieved2)
	}

	// Verify all tokens map
	all := jwtutil.TokensFromContext(ctx2)
	if len(all) != 2 || all["session"] != tok1 || all["api"] != tok2 {
		t.Fatalf("unexpected tokens map: %v", all)
	}

	// Mutating returned map must not affect context
	delete(all, "session")
	if _, ok := jwtutil.TokenFromContext(ctx2, "session"); !ok {
		t.Fatal("mutating returned map affected context")
	}
}
