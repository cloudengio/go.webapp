// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"cloudeng.io/webapp/cookies"
	"cloudeng.io/webapp/webauth/jwtutil"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// LoginManager defines the interface for managing logged in users who
// have authenticated using a passkey.
type LoginManager interface {
	// UserAuthenticated is called after a user has successfully logged in with a passkey.
	// It should be used to set a session Cookie, or a JWT token to be validated
	// on subsequent requests. The expiration parameter indicates how long the
	// login session should be valid.
	UserAuthenticated(r *http.Request, rw http.ResponseWriter, user UserID) error

	// AuthenticateUser is called to validate the user based on the request.
	// It should return the UserID of the authenticated user or an error if authentication fails.
	AuthenticateUser(r *http.Request) (UserID, error)
}

// JWTCookieLoginManager implements the LoginManager interface using JWTs stored in cookies.
type JWTCookieLoginManager struct {
	signer    jwtutil.Signer
	validator jwtutil.Validator
	issuer    string
	audience  []string

	loginCookie cookies.ScopeAndDuration
	// LoginCookie is set when the user has successfully logged in using
	// webauthn and is used to inform the server that the user has
	// successfully logged in
	LoginCookie cookies.Secure // initialized as cookies.T("webauthn_login")
}

// NewJWTCookieLoginManager creates a new JWTCookieLoginManager instance. Since
// signer only signs, the Validator used to verify the tokens it issues (see
// AuthenticateUser) is built here from its public key. It returns an error if
// signer's signatures are too large for its JWTs to fit in a cookie, see
// jwtutil.CheckCookieSigner.
func NewJWTCookieLoginManager(signer jwtutil.Signer, issuer string, cookie cookies.ScopeAndDuration) (JWTCookieLoginManager, error) {
	pub, err := signer.PublicKey()
	if err != nil {
		return JWTCookieLoginManager{}, fmt.Errorf("failed to get signer public key: %w", err)
	}
	if err := jwtutil.CheckCookieSigner(signer); err != nil {
		return JWTCookieLoginManager{}, err
	}
	set := jwk.NewSet()
	if err := set.AddKey(pub); err != nil {
		return JWTCookieLoginManager{}, fmt.Errorf("failed to build verification key set: %w", err)
	}
	m := JWTCookieLoginManager{
		signer:      signer,
		validator:   jwtutil.NewValidator(set),
		loginCookie: cookie.SetDefaults("", "/", 10*time.Minute),
		issuer:      issuer,
		audience:    []string{"webauthn"},
		LoginCookie: cookies.Secure("webauthn_login"),
	}
	return m, nil
}

func (m JWTCookieLoginManager) UserAuthenticated(r *http.Request, rw http.ResponseWriter, user UserID) error {
	ctx := r.Context()
	now := time.Now()
	// Create the JWT claims.
	token, err := jwt.NewBuilder().
		Issuer(m.issuer).
		Audience(m.audience).
		Subject(user.String()).
		Expiration(now.Add(m.loginCookie.Duration)).
		NotBefore(now).
		Build()
	if err != nil {
		return fmt.Errorf("failed to create token: %w", err)
	}
	tokenString, err := m.signer.Sign(ctx, token)
	if err != nil {
		return fmt.Errorf("failed to sign token: %w", err)
	}
	if err := m.LoginCookie.SetChecked(rw, m.loginCookie.Cookie(string(tokenString))); err != nil {
		return fmt.Errorf("failed to set login cookie: %w", err)
	}
	return nil
}

func (m JWTCookieLoginManager) AuthenticateUser(r *http.Request) (UserID, error) {
	tokenString, ok := m.LoginCookie.Read(r)
	if !ok {
		return nil, errors.New("missing authentication cookie")
	}
	validationOptions := []jwt.ValidateOption{jwt.WithIssuer(m.issuer)}
	for _, aud := range m.audience {
		validationOptions = append(validationOptions, jwt.WithAudience(aud))
	}
	token, err := m.validator.ParseAndValidate(r.Context(), []byte(tokenString), validationOptions...)
	if err != nil {
		return nil, err
	}
	subject, ok := token.Subject()
	if !ok {
		return nil, errors.New("missing subject")
	}
	uid, err := UserIDFromString(subject)
	if err != nil {
		return nil, err
	}
	return uid, nil
}
