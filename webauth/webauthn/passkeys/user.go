// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/webauthn"
)

// MaxUserIDLength is the maximum length, in bytes, of a UserID, which is the
// limit WebAuthn places on a user handle.
const MaxUserIDLength = 64

// UserID identifies a user to WebAuthn: it is the user handle that an
// authenticator stores with a passkey and returns when the passkey is used,
// and so is how a user is found when they log in.
//
// It is 1 to MaxUserIDLength bytes chosen by the application, eg. the primary
// key of the user's record, or random bytes from NewRandomUserID. WebAuthn
// requires that it contain no personally identifying information, such as an
// email address, since it is not protected by the authenticator.
//
// The zero value is not a valid UserID, see IsZero. A UserID is comparable
// and so may be used as a map key.
type UserID struct {
	b string
}

// NewUserID returns the UserID made up of b, which must be 1 to
// MaxUserIDLength bytes long.
func NewUserID(b []byte) (UserID, error) {
	if len(b) == 0 || len(b) > MaxUserIDLength {
		return UserID{}, fmt.Errorf("passkeys: invalid user ID length %d: must be 1 to %d bytes", len(b), MaxUserIDLength)
	}
	return UserID{b: string(b)}, nil
}

// NewRandomUserID returns a UserID of MaxUserIDLength random bytes.
func NewRandomUserID() (UserID, error) {
	b := make([]byte, MaxUserIDLength)
	if _, err := rand.Read(b); err != nil {
		return UserID{}, fmt.Errorf("passkeys: failed to generate user ID: %w", err)
	}
	return UserID{b: string(b)}, nil
}

// ParseUserID parses the form returned by String.
func ParseUserID(s string) (UserID, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return UserID{}, fmt.Errorf("passkeys: invalid user ID %q: %w", s, err)
	}
	return NewUserID(b)
}

// Bytes returns a copy of the bytes that make up the UserID.
func (u UserID) Bytes() []byte {
	return []byte(u.b)
}

// IsZero reports whether u is the zero value, which is not a valid UserID.
func (u UserID) IsZero() bool {
	return len(u.b) == 0
}

// String returns the UserID in base64.RawURLEncoding, the form ParseUserID
// accepts.
func (u UserID) String() string {
	return base64.RawURLEncoding.EncodeToString([]byte(u.b))
}

// MarshalText implements encoding.TextMarshaler, using the form String
// returns.
func (u UserID) MarshalText() ([]byte, error) {
	if u.IsZero() {
		return nil, errors.New("passkeys: cannot marshal a zero user ID")
	}
	return []byte(u.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (u *UserID) UnmarshalText(text []byte) error {
	id, err := ParseUserID(string(text))
	if err != nil {
		return err
	}
	*u = id
	return nil
}

// User represents a user that registers to use a passkey and implements
// webauthn.User. See UserData for storing and restoring one.
type User struct {
	id          UserID
	email       string // Supplied by the user and not verified by this package.
	displayName string
	credentials []webauthn.Credential
}

// NewUser returns a user with no credentials.
func NewUser(id UserID, email, displayName string) (*User, error) {
	if id.IsZero() {
		return nil, errors.New("passkeys: zero user ID")
	}
	return &User{id: id, email: email, displayName: displayName}, nil
}

// UserData is the persistent form of a User, for a UserDatabase to store and
// to restore the User from with NewUserFromData. It marshals to and from JSON,
// as does User itself.
type UserData struct {
	ID          UserID                `json:"id"`
	Email       string                `json:"email"`
	DisplayName string                `json:"display_name"`
	Credentials []webauthn.Credential `json:"credentials,omitempty"`
}

// NewUserFromData returns the User that d describes.
func NewUserFromData(d UserData) (*User, error) {
	u, err := NewUser(d.ID, d.Email, d.DisplayName)
	if err != nil {
		return nil, err
	}
	u.credentials = slices.Clone(d.Credentials)
	return u, nil
}

// Data returns the persistent form of the user. The credentials are copied,
// so later changes to the user do not affect it.
func (u *User) Data() UserData {
	return UserData{
		ID:          u.id,
		Email:       u.email,
		DisplayName: u.displayName,
		Credentials: slices.Clone(u.credentials),
	}
}

// MarshalJSON implements json.Marshaler, using UserData.
func (u *User) MarshalJSON() ([]byte, error) {
	return json.Marshal(u.Data())
}

// UnmarshalJSON implements json.Unmarshaler, using UserData.
func (u *User) UnmarshalJSON(b []byte) error {
	var d UserData
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	nu, err := NewUserFromData(d)
	if err != nil {
		return err
	}
	*u = *nu
	return nil
}

// ID returns the user's ID.
func (u *User) ID() UserID {
	return u.id
}

// Email returns the user's email address, as supplied by the user.
func (u *User) Email() string {
	return u.email
}

// DisplayName returns the user's display name.
func (u *User) DisplayName() string {
	return u.displayName
}

// UpdateCredential replaces the user's credential with the same ID as cred,
// reporting whether there was one.
func (u *User) UpdateCredential(cred webauthn.Credential) bool {
	for i, c := range u.credentials {
		if bytes.Equal(c.ID, cred.ID) {
			u.credentials[i] = cred
			return true
		}
	}
	return false
}

// WebAuthnID implements webauthn.User.
func (u *User) WebAuthnID() []byte {
	return u.id.Bytes()
}

// WebAuthnName implements webauthn.User.
func (u *User) WebAuthnName() string {
	return u.email
}

// WebAuthnDisplayName implements webauthn.User.
func (u *User) WebAuthnDisplayName() string {
	return u.displayName
}

// WebAuthnCredentials implements webauthn.User.
func (u *User) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

// AddCredential adds cred to the user's credentials.
func (u *User) AddCredential(cred webauthn.Credential) {
	u.credentials = append(u.credentials, cred)
}
