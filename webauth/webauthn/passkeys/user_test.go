// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"cloudeng.io/webapp/webauth/webauthn/passkeys"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestNewUser(t *testing.T) {
	id, err := passkeys.NewUserID([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	user, err := passkeys.NewUser(id, "test@example.com", "Test User")
	if err != nil {
		t.Fatal(err)
	}
	if user.ID() != id || !bytes.Equal(user.WebAuthnID(), []byte("0123456789abcdef")) {
		t.Errorf("ID: got %v, want %v", user.ID(), id)
	}
	if user.Email() != "test@example.com" || user.WebAuthnName() != "test@example.com" {
		t.Errorf("email: got %q, %q", user.Email(), user.WebAuthnName())
	}
	if user.DisplayName() != "Test User" || user.WebAuthnDisplayName() != "Test User" {
		t.Errorf("display name: got %q, %q", user.DisplayName(), user.WebAuthnDisplayName())
	}
	if len(user.WebAuthnCredentials()) != 0 {
		t.Errorf("a new user has credentials")
	}
	if _, err := passkeys.NewUser(passkeys.UserID{}, "a@b", "c"); err == nil {
		t.Error("NewUser accepted a zero UserID")
	}
}

// A UserID is whatever 1 to 64 bytes the application chooses, such as a 16
// byte primary key, and survives each of its encodings unchanged.
func TestUserID(t *testing.T) {
	random, err := passkeys.NewRandomUserID()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(random.Bytes()); got != passkeys.MaxUserIDLength {
		t.Errorf("random ID is %d bytes, want %d", got, passkeys.MaxUserIDLength)
	}
	other, _ := passkeys.NewRandomUserID()
	if random == other {
		t.Error("two random IDs are equal")
	}
	for _, n := range []int{1, 16, passkeys.MaxUserIDLength} {
		testUserIDRoundTrip(t, bytes.Repeat([]byte{0xfe}, n))
	}
	for _, b := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, passkeys.MaxUserIDLength+1)} {
		if _, err := passkeys.NewUserID(b); err == nil {
			t.Errorf("NewUserID accepted %d bytes", len(b))
		}
	}
	for _, s := range []string{"", "not-valid-base64-!", strings.Repeat("A", 100)} {
		if _, err := passkeys.ParseUserID(s); err == nil {
			t.Errorf("ParseUserID(%q) succeeded", s)
		}
	}
	if !(passkeys.UserID{}).IsZero() {
		t.Error("the zero UserID is not IsZero")
	}
	if _, err := (passkeys.UserID{}).MarshalText(); err == nil {
		t.Error("MarshalText of the zero UserID succeeded")
	}
}

// testUserIDRoundTrip checks that the UserID made from b survives each of
// its encodings unchanged.
func testUserIDRoundTrip(t *testing.T, b []byte) {
	t.Helper()
	id, err := passkeys.NewUserID(b)
	if err != nil {
		t.Fatalf("NewUserID(%d bytes): %v", len(b), err)
	}
	if id.IsZero() || !bytes.Equal(id.Bytes(), b) {
		t.Errorf("NewUserID(%d bytes): got %v", len(b), id.Bytes())
	}
	// Bytes returns a copy.
	id.Bytes()[0] = 0
	if !bytes.Equal(id.Bytes(), b) {
		t.Error("modifying the result of Bytes changed the ID")
	}
	parsed, err := passkeys.ParseUserID(id.String())
	if err != nil || parsed != id {
		t.Errorf("ParseUserID(String()): got %v, %v, want %v", parsed, err, id)
	}
	text, err := id.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var fromText passkeys.UserID
	if err := fromText.UnmarshalText(text); err != nil || fromText != id {
		t.Errorf("UnmarshalText(MarshalText()): got %v, %v, want %v", fromText, err, id)
	}
}

// A user stored as UserData, or as JSON, is restored exactly, and the stored
// form is a copy that later changes to the user do not affect.
func TestUserData(t *testing.T) {
	user := newUser(t)
	user.AddCredential(webauthn.Credential{ID: []byte("cred-1"), PublicKey: []byte("pk-1"), AttestationType: "none"})

	d := user.Data()
	restored, err := passkeys.NewUserFromData(d)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored, user) {
		t.Errorf("NewUserFromData(Data()): got %+v, want %+v", restored, user)
	}
	user.AddCredential(webauthn.Credential{ID: []byte("cred-2")})
	user.UpdateCredential(webauthn.Credential{ID: []byte("cred-1"), PublicKey: []byte("changed")})
	if len(d.Credentials) != 1 || string(d.Credentials[0].PublicKey) != "pk-1" {
		t.Errorf("changing the user changed its Data: %+v", d.Credentials)
	}

	buf, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON passkeys.User
	if err := json.Unmarshal(buf, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&fromJSON, user) {
		t.Errorf("JSON round trip: got %+v, want %+v", &fromJSON, user)
	}
	if strings.Contains(string(buf), `"id":""`) || !strings.Contains(string(buf), user.ID().String()) {
		t.Errorf("JSON does not hold the ID in text form: %s", buf)
	}
	if _, err := passkeys.NewUserFromData(passkeys.UserData{Email: "a@b"}); err == nil {
		t.Error("NewUserFromData accepted data without an ID")
	}
	if err := json.Unmarshal([]byte(`{"email":"a@b"}`), &fromJSON); err == nil {
		t.Error("unmarshaling a user without an ID succeeded")
	}
}

func TestUser_CredentialManagement(t *testing.T) {
	user := newUser(t)

	cred1 := webauthn.Credential{
		ID:        []byte("credential-id-1"),
		PublicKey: []byte("public-key-1"),
	}
	cred2 := webauthn.Credential{
		ID:        []byte("credential-id-2"),
		PublicKey: []byte("public-key-2"),
	}

	// Add a credential.
	user.AddCredential(cred1)
	if creds := user.WebAuthnCredentials(); len(creds) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(creds))
	}
	if !bytes.Equal(user.WebAuthnCredentials()[0].ID, cred1.ID) {
		t.Errorf("added credential has wrong ID")
	}

	// Add a second credential.
	user.AddCredential(cred2)
	if creds := user.WebAuthnCredentials(); len(creds) != 2 {
		t.Fatalf("expected 2 credentials, got %d", len(creds))
	}

	// Update the first credential.
	updatedCred1 := webauthn.Credential{
		ID:        []byte("credential-id-1"),
		PublicKey: []byte("new-public-key-1"),
	}
	wasUpdated := user.UpdateCredential(updatedCred1)
	if !wasUpdated {
		t.Error("UpdateCredential() returned false, want true")
	}

	creds := user.WebAuthnCredentials()
	if !bytes.Equal(creds[0].PublicKey, updatedCred1.PublicKey) {
		t.Errorf("credential was not updated correctly")
	}
	// Ensure the other credential was not affected.
	if !bytes.Equal(creds[1].PublicKey, cred2.PublicKey) {
		t.Errorf("updating one credential affected another")
	}

	// Try to update a non-existent credential.
	nonExistentCred := webauthn.Credential{ID: []byte("non-existent-id")}
	wasUpdated = user.UpdateCredential(nonExistentCred)
	if wasUpdated {
		t.Error("UpdateCredential() returned true for non-existent credential, want false")
	}
}
