// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtutil_test

import (
	"context"
	"crypto/mldsa"
	"net/url"
	"testing"
	"time"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/webapp/webauth/jwtutil"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func newSignerValidatorFromInfo(t *testing.T, info keys.Info) (jwtutil.Signer, jwtutil.Validator) {
	t.Helper()

	signer, err := jwtutil.NewSignerFromKeyInfo(context.Background(), info)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	pk, err := signer.PublicKey()
	if err != nil {
		t.Fatalf("failed to get public key: %v", err)
	}

	set := jwk.NewSet()
	if err := set.AddKey(pk); err != nil {
		t.Fatalf("failed to add key to set: %v", err)
	}

	validator := jwtutil.NewValidator(set)
	return signer, validator
}

func newEd25519SignerValidator(t *testing.T, keyID string) (jwtutil.Signer, jwtutil.Validator) {
	t.Helper()
	info, err := jwtutil.NewED25519KeyInfo("", keyID)
	if err != nil {
		t.Fatalf("NewED25519KeyInfo: %v", err)
	}
	return newSignerValidatorFromInfo(t, info)
}

func newMLDSASignerValidator(t *testing.T, keyID string) (jwtutil.Signer, jwtutil.Validator) {
	t.Helper()
	info, err := jwtutil.NewMLDSAKeyInfo("", keyID, mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("NewMLDSAKeyInfo: %v", err)
	}
	return newSignerValidatorFromInfo(t, info)
}

func TestEmailVerification(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func(*testing.T, string) (jwtutil.Signer, jwtutil.Validator)
	}{
		{"ed25519", newEd25519SignerValidator},
		{"mldsa-65", newMLDSASignerValidator},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			signer, validator := tc.new(t, "email-key-001")

			emailAddress := "user@example.com"
			baseURL := "https://example.com/verify?source=email"
			issuer := "test-issuer"
			audience := "test-audience"
			expiresIn := 1 * time.Hour

			tokenBytes, err := jwtutil.CreateVerificationToken(ctx, signer, "email-verification", "email", emailAddress, expiresIn, issuer, audience)
			if err != nil {
				t.Fatalf("CreateVerificationToken failed: %v", err)
			}

			// Test 1: Generate URL
			verifURL, err := jwtutil.VerificationURL(baseURL, tokenBytes)
			if err != nil {
				t.Fatalf("VerificationURL failed: %v", err)
			}

			u, err := url.Parse(verifURL)
			if err != nil {
				t.Fatalf("failed to parse generated URL: %v", err)
			}

			// Verify the original query param remains
			if got, want := u.Query().Get("source"), "email"; got != want {
				t.Errorf("got %v, want %v", got, want)
			}

			// Extract the token parameter
			tokenStr := u.Query().Get("token")
			if tokenStr == "" {
				t.Fatal("missing token query parameter in generated URL")
			}

			// Test 2: Validation Success
			extractedEmail, err := jwtutil.ValidateVerificationToken[string](ctx, validator, tokenStr, "email-verification", issuer, audience, "email")
			if err != nil {
				t.Fatalf("ValidateVerificationToken failed: %v", err)
			}

			if got, want := extractedEmail, emailAddress; got != want {
				t.Errorf("got %v, want %v", got, want)
			}

			// Test 3: Validation Failure - Wrong Audience
			if _, err := jwtutil.ValidateVerificationToken[string](ctx, validator, tokenStr, "email-verification", issuer, "wrong-audience", "email"); err == nil {
				t.Fatal("expected validation failure due to wrong audience")
			}

			// Test 4: Validation Failure - Wrong Issuer
			if _, err := jwtutil.ValidateVerificationToken[string](ctx, validator, tokenStr, "email-verification", "wrong-issuer", audience, "email"); err == nil {
				t.Fatal("expected validation failure due to wrong issuer")
			}
		})
	}
}

func TestEmailVerificationExpiration(t *testing.T) {
	ctx := context.Background()
	signer, validator := newEd25519SignerValidator(t, "email-key-002")

	emailAddress := "user@example.com"
	issuer := "test-issuer"
	audience := "test-audience"

	// Create a token that expires instantly
	tokenBytes, err := jwtutil.CreateVerificationToken(ctx, signer, "email-verification", "email", emailAddress, -1*time.Minute, issuer, audience)
	if err != nil {
		t.Fatalf("CreateVerificationToken failed: %v", err)
	}

	if _, err := jwtutil.ValidateVerificationToken[string](ctx, validator, string(tokenBytes), "email-verification", issuer, audience, "email"); err == nil {
		t.Fatal("expected validation failure due to expired token")
	} else {
		t.Logf("expected validation error: %v", err)
	}
}
