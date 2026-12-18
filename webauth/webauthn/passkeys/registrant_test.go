// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"cloudeng.io/webapp/webauth/webauthn/passkeys"
)

// signup is a sign-up whose email address has been verified.
type signup struct {
	email, name string
}

// signupDB is a UserDatabase that completes verified sign-ups, keyed by
// ticket, atomically with storing the user they register.
type signupDB struct {
	*passkeys.RAMUserDatabase
	mu        sync.Mutex
	signups   map[string]signup
	stored    []string // tickets passed to StoreRegistered
	storeErr  error
	plainUsed bool
}

var _ passkeys.RegistrationStore = (*signupDB)(nil)

func newSignupDB(signups map[string]signup) *signupDB {
	return &signupDB{RAMUserDatabase: passkeys.NewRAMUserDatabase(), signups: signups}
}

func (db *signupDB) registrant(_ context.Context, _ *http.Request, req passkeys.BeginRegistrationRequest) (passkeys.Registrant, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	s, ok := db.signups[req.Ticket]
	if !ok {
		return passkeys.Registrant{}, fmt.Errorf("unknown sign-up: %w", passkeys.ErrRegistrationRefused)
	}
	return passkeys.Registrant{Email: s.email, DisplayName: s.name, Ticket: req.Ticket}, nil
}

func (db *signupDB) Store(ctx context.Context, user *passkeys.User) error {
	db.mu.Lock()
	db.plainUsed = true
	db.mu.Unlock()
	return db.RAMUserDatabase.Store(ctx, user)
}

func (db *signupDB) StoreRegistered(ctx context.Context, user *passkeys.User, ticket string) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.storeErr != nil {
		return db.storeErr
	}
	if _, ok := db.signups[ticket]; !ok {
		return fmt.Errorf("sign-up already used: %w", passkeys.ErrRegistrationRefused)
	}
	delete(db.signups, ticket)
	db.stored = append(db.stored, ticket)
	return db.RAMUserDatabase.Store(ctx, user)
}

func beginWithTicket(t *testing.T, h *passkeys.Handler, body string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/register/begin", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.BeginRegistration(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == string(passkeys.RegistrationCookie) {
			return rec, c.Value
		}
	}
	return rec, ""
}

func newRegistrantHandler(db *signupDB, opts ...passkeys.HandlerOption) (*passkeys.Handler, *passkeys.UserID) {
	id, _ := passkeys.NewUserID([]byte("registrant-user!"))
	opts = append([]passkeys.HandlerOption{
		passkeys.WithRegistrant(db.registrant),
		passkeys.WithNewUserID(func(context.Context) (passkeys.UserID, error) { return id, nil }),
	}, opts...)
	return passkeys.NewHandler(&mockWebAuthn{}, db, db, &mockLoginManager{}, opts...), &id
}

// The registrant, not the client, determines who registers, and its ticket
// reaches StoreRegistered, which is used instead of Store.
func TestRegistrant(t *testing.T) {
	ctx := t.Context()
	db := newSignupDB(map[string]signup{"t1": {"verified@example.com", "Verified"}})
	h, id := newRegistrantHandler(db)

	rec, key := beginWithTicket(t, h, `{"email":"attacker@example.com","display_name":"x","ticket":"t1"}`)
	if rec.Code != http.StatusOK || key == "" {
		t.Fatalf("BeginRegistration: %d: %s", rec.Code, rec.Body)
	}
	// A cancelled passkey prompt can be retried, since beginning does not
	// consume the sign-up.
	if _, key = beginWithTicket(t, h, `{"ticket":"t1"}`); key == "" {
		t.Fatal("second BeginRegistration with the same ticket failed")
	}
	if rec = finishRegistration(h, key); rec.Code != http.StatusOK {
		t.Fatalf("FinishRegistration: %d: %s", rec.Code, rec.Body)
	}
	user, err := db.Lookup(ctx, *id)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := user.Email(), "verified@example.com"; got != want {
		t.Errorf("email: got %q, want %q", got, want)
	}
	if got, want := user.DisplayName(), "Verified"; got != want {
		t.Errorf("display name: got %q, want %q", got, want)
	}
	if len(db.stored) != 1 || db.stored[0] != "t1" {
		t.Errorf("StoreRegistered tickets: %v", db.stored)
	}
	if db.plainUsed {
		t.Error("Store was called instead of StoreRegistered")
	}
}

func TestRegistrantErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"refused", fmt.Errorf("expired: %w", passkeys.ErrRegistrationRefused), http.StatusForbidden},
		{"registered", fmt.Errorf("taken: %w", passkeys.ErrAlreadyRegistered), http.StatusConflict},
		{"other", errors.New("database down"), http.StatusInternalServerError},
	} {
		h := passkeys.NewHandler(&mockWebAuthn{}, passkeys.NewRAMUserDatabase(), passkeys.NewRAMUserDatabase(), &mockLoginManager{},
			passkeys.WithRegistrant(func(context.Context, *http.Request, passkeys.BeginRegistrationRequest) (passkeys.Registrant, error) {
				return passkeys.Registrant{}, tc.err
			}))
		rec, key := beginWithTicket(t, h, `{"ticket":"t"}`)
		if rec.Code != tc.code || key != "" {
			t.Errorf("%s: got %d, key %q, want %d and no key", tc.name, rec.Code, key, tc.code)
		}
	}

	// An unknown ticket is refused.
	db := newSignupDB(map[string]signup{})
	h, _ := newRegistrantHandler(db)
	if rec, _ := beginWithTicket(t, h, `{"ticket":"nope"}`); rec.Code != http.StatusForbidden {
		t.Errorf("unknown ticket: got %d, want %d", rec.Code, http.StatusForbidden)
	}
}

// The EmailValidator checks the registrant's email address.
func TestRegistrantEmailValidated(t *testing.T) {
	db := newSignupDB(map[string]signup{"t1": {"taken@example.com", "Taken"}})
	var validated string
	h, _ := newRegistrantHandler(db, passkeys.WithEmailValidator(emailValidator(func(_ context.Context, email string) error {
		validated = email
		return passkeys.ErrAlreadyRegistered
	})))
	if rec, _ := beginWithTicket(t, h, `{"email":"free@example.com","ticket":"t1"}`); rec.Code != http.StatusConflict {
		t.Errorf("got %d, want %d", rec.Code, http.StatusConflict)
	}
	if validated != "taken@example.com" {
		t.Errorf("validated %q, want the registrant's email", validated)
	}
}

// Errors from StoreRegistered are reported by kind, and nothing is stored.
func TestStoreRegisteredErrors(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"refused", fmt.Errorf("used: %w", passkeys.ErrRegistrationRefused), http.StatusForbidden},
		{"registered", fmt.Errorf("taken: %w", passkeys.ErrAlreadyRegistered), http.StatusConflict},
		{"other", errors.New("database down"), http.StatusInternalServerError},
	} {
		db := newSignupDB(map[string]signup{"t1": {"a@example.com", "A"}})
		lm := &mockLoginManager{}
		id, _ := passkeys.NewUserID([]byte("registrant-user!"))
		h := passkeys.NewHandler(&mockWebAuthn{}, db, db, lm,
			passkeys.WithRegistrant(db.registrant),
			passkeys.WithNewUserID(func(context.Context) (passkeys.UserID, error) { return id, nil }),
			passkeys.WithLoginOnRegistration(true))
		_, key := beginWithTicket(t, h, `{"ticket":"t1"}`)
		db.storeErr = tc.err
		if rec := finishRegistration(h, key); rec.Code != tc.code {
			t.Errorf("%s: got %d, want %d", tc.name, rec.Code, tc.code)
		}
		if _, err := db.Lookup(ctx, id); !errors.Is(err, passkeys.ErrUserNotFound) {
			t.Errorf("%s: the user was stored: %v", tc.name, err)
		}
		if !lm.authenticatedUserID.IsZero() {
			t.Errorf("%s: the user was logged in", tc.name)
		}
	}

	// A sign-up used by one ceremony cannot complete another begun with the
	// same ticket.
	db := newSignupDB(map[string]signup{"t1": {"a@example.com", "A"}})
	h, _ := newRegistrantHandler(db)
	_, k1 := beginWithTicket(t, h, `{"ticket":"t1"}`)
	_, k2 := beginWithTicket(t, h, `{"ticket":"t1"}`)
	if rec := finishRegistration(h, k1); rec.Code != http.StatusOK {
		t.Fatalf("first finish: %d", rec.Code)
	}
	if rec := finishRegistration(h, k2); rec.Code != http.StatusForbidden {
		t.Errorf("second finish: got %d, want %d", rec.Code, http.StatusForbidden)
	}
}
