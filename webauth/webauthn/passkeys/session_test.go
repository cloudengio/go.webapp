// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/webauthn/passkeys"
	"github.com/go-webauthn/webauthn/webauthn"
)

var _ passkeys.SessionManager = (*passkeys.SessionStore)(nil)

// Two SessionStores over one objstore.Store share their sessions, as servers
// sharing a database table do, so a ceremony begun on one can be finished on
// the other, but only once.
func TestSessionStoreShared(t *testing.T) {
	ctx := t.Context()
	store := objstore.NewMemory()
	s1, s2 := passkeys.NewSessionStore(store), passkeys.NewSessionStore(store)
	user := newUser(t)
	user.AddCredential(webauthn.Credential{ID: []byte("cred")})
	sd := &webauthn.SessionData{Challenge: "c", UserID: user.WebAuthnID(), Expires: time.Now().Add(time.Minute).UTC()}

	key, err := s1.Registering(ctx, passkeys.PendingRegistration{User: user, Session: sd})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := s2.Registered(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	gotUser, gotSD := reg.User, reg.Session
	if !reflect.DeepEqual(gotUser, user) {
		t.Errorf("user: got %+v, want %+v", gotUser, user)
	}
	if !reflect.DeepEqual(gotSD, sd) {
		t.Errorf("session: got %+v, want %+v", gotSD, sd)
	}
	if _, err := s1.Registered(ctx, key); !errors.Is(err, passkeys.ErrSessionNotFound) {
		t.Errorf("second Registered: got %v, want ErrSessionNotFound", err)
	}

	key, err = s1.Authenticating(ctx, sd)
	if err != nil {
		t.Fatal(err)
	}
	if gotSD, err = s2.Authenticated(ctx, key); err != nil || !reflect.DeepEqual(gotSD, sd) {
		t.Errorf("Authenticated: got %+v, %v", gotSD, err)
	}
	if _, err := s2.Authenticated(ctx, key); !errors.Is(err, passkeys.ErrSessionNotFound) {
		t.Errorf("second Authenticated: got %v, want ErrSessionNotFound", err)
	}
	if store.Len() != 0 {
		t.Errorf("finished sessions left %d objects", store.Len())
	}
}

// A key issued for one kind of ceremony cannot finish the other, and keys
// that were never issued are not found.
func TestSessionStoreKinds(t *testing.T) {
	ctx := t.Context()
	s := passkeys.NewMemorySessionStore()
	user := newUser(t)
	sd := &webauthn.SessionData{Challenge: "c"}
	regKey, err := s.Registering(ctx, passkeys.PendingRegistration{User: user, Session: sd})
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := s.Authenticating(ctx, sd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticated(ctx, regKey); !errors.Is(err, passkeys.ErrSessionNotFound) {
		t.Errorf("Authenticated with a registration key: got %v", err)
	}
	if _, err := s.Registered(ctx, authKey); !errors.Is(err, passkeys.ErrSessionNotFound) {
		t.Errorf("Registered with an authentication key: got %v", err)
	}
	for _, key := range []string{"", "unknown", strings.Repeat("k", 1000), "../../etc"} {
		if _, err := s.Authenticated(ctx, key); !errors.Is(err, passkeys.ErrSessionNotFound) {
			t.Errorf("Authenticated(%q): got %v, want ErrSessionNotFound", key, err)
		}
	}
	// The unused sessions are still there to be finished properly.
	if _, err := s.Registered(ctx, regKey); err != nil {
		t.Errorf("Registered: %v", err)
	}
	if _, err := s.Authenticated(ctx, authKey); err != nil {
		t.Errorf("Authenticated: %v", err)
	}
	if _, err := s.Registering(ctx, passkeys.PendingRegistration{Session: sd}); err == nil {
		t.Error("Registering accepted a nil user")
	}
	if _, err := s.Registering(ctx, passkeys.PendingRegistration{User: user}); err == nil {
		t.Error("Registering accepted nil session data")
	}
	if _, err := s.Authenticating(ctx, nil); err == nil {
		t.Error("Authenticating accepted nil session data")
	}
}

// Neither the key sent to the client nor anything from which it could be
// recovered is stored, and the objects are below the configured prefix.
func TestSessionStoreHashesKeys(t *testing.T) {
	ctx := t.Context()
	store := objstore.NewMemory()
	s := passkeys.NewSessionStore(store, passkeys.WithSessionPrefix("app/pk"))
	key, err := s.Authenticating(ctx, &webauthn.SessionData{Challenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if len(key) < 40 {
		t.Errorf("session key %q is too short", key)
	}
	n := 0
	for k, err := range store.List(ctx, "") {
		if err != nil {
			t.Fatal(err)
		}
		n++
		if !strings.HasPrefix(k, "app/pk/auth/") {
			t.Errorf("object key %q is not below the prefix", k)
		}
		if strings.Contains(k, key) {
			t.Errorf("object key %q contains the session key", k)
		}
		data, _, err := store.Get(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(key)) {
			t.Errorf("stored object contains the session key")
		}
	}
	if n != 1 {
		t.Errorf("found %d objects, want 1", n)
	}
}

// Expired sessions are not returned, and Sweep removes them.
func TestSessionStoreExpiry(t *testing.T) {
	ctx := t.Context()
	for _, prefix := range []string{passkeys.DefaultSessionPrefix, "", "/app/pk/"} {
		store := objstore.NewMemory()
		s := passkeys.NewSessionStore(store,
			passkeys.WithSessionPrefix(prefix),
			passkeys.WithSessionTTL(time.Millisecond))
		key, err := s.Authenticating(ctx, &webauthn.SessionData{Challenge: "c"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Authenticating(ctx, &webauthn.SessionData{Challenge: "d"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		if _, err := s.Authenticated(ctx, key); !errors.Is(err, passkeys.ErrSessionNotFound) {
			t.Errorf("prefix %q Authenticated after expiry: got %v, want ErrSessionNotFound", prefix, err)
		}
		n, err := s.Sweep(ctx)
		if err != nil {
			t.Fatalf("prefix %q Sweep: %v", prefix, err)
		}
		if n != 1 || store.Len() != 0 {
			t.Errorf("prefix %q Sweep removed %d, leaving %d objects", prefix, n, store.Len())
		}
	}
}

// failingStore fails every operation, standing in for an unreachable
// database.
type failingStore struct{ objstore.Store }

var errStoreDown = errors.New("store down")

func (failingStore) Put(context.Context, string, []byte, objstore.PutOptions) (objstore.Version, error) {
	return "", errStoreDown
}

func (failingStore) Get(context.Context, string) ([]byte, objstore.Version, error) {
	return nil, "", errStoreDown
}

func registrationCookie(value string) *http.Cookie {
	return &http.Cookie{Name: string(passkeys.RegistrationCookie), Value: value,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func authenticationCookie(value string) *http.Cookie {
	return &http.Cookie{Name: string(passkeys.AuthenticationCookie), Value: value,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func errorMessage(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct{ Message string }
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	return resp.Message
}

// beginRegistration runs BeginRegistration and returns the session key from
// the cookie it sets.
func beginRegistration(t *testing.T, h *passkeys.Handler, email string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/register/begin",
		strings.NewReader(`{"email":"`+email+`","display_name":"Test User"}`))
	rec := httptest.NewRecorder()
	h.BeginRegistration(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == string(passkeys.RegistrationCookie) {
			return rec, c.Value
		}
	}
	return rec, ""
}

func finishRegistration(h *passkeys.Handler, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/register/finish", nil)
	req.AddCookie(registrationCookie(key))
	rec := httptest.NewRecorder()
	h.FinishRegistration(rec, req)
	return rec
}

// The application chooses the IDs of new users, and may have them logged in
// as soon as they have registered.
func TestHandlerRegistrationOptions(t *testing.T) {
	ctx := t.Context()
	db := passkeys.NewRAMUserDatabase()
	lm := &mockLoginManager{}
	id, err := passkeys.NewUserID([]byte("16-byte-user-id!"))
	if err != nil {
		t.Fatal(err)
	}
	h := passkeys.NewHandler(&mockWebAuthn{}, db, db, lm,
		passkeys.WithNewUserID(func(context.Context) (passkeys.UserID, error) { return id, nil }),
		passkeys.WithLoginOnRegistration(true))

	rec, key := beginRegistration(t, h, "new@example.com")
	if rec.Code != http.StatusOK || key == "" {
		t.Fatalf("BeginRegistration: %d, key %q", rec.Code, key)
	}
	if rec = finishRegistration(h, key); rec.Code != http.StatusOK {
		t.Fatalf("FinishRegistration: %d: %s", rec.Code, rec.Body)
	}
	user, err := db.Lookup(ctx, id)
	if err != nil {
		t.Fatalf("the user was not stored under the chosen ID: %v", err)
	}
	if user.Email() != "new@example.com" || len(user.WebAuthnCredentials()) != 1 {
		t.Errorf("stored user: %+v", user.Data())
	}
	if lm.authenticatedUserID != id {
		t.Errorf("logged in user: got %v, want %v", lm.authenticatedUserID, id)
	}

	// A session can be used once.
	if rec = finishRegistration(h, key); rec.Code != http.StatusBadRequest {
		t.Errorf("reused session: got %d, want %d", rec.Code, http.StatusBadRequest)
	}

	// Without the option, registering does not log the user in.
	lm = &mockLoginManager{}
	h = passkeys.NewHandler(&mockWebAuthn{}, db, db, lm)
	_, key = beginRegistration(t, h, "other@example.com")
	if rec = finishRegistration(h, key); rec.Code != http.StatusOK {
		t.Fatalf("FinishRegistration: %d", rec.Code)
	}
	if !lm.authenticatedUserID.IsZero() {
		t.Errorf("registering logged the user in without WithLoginOnRegistration")
	}

	// A failure to allocate an ID is the server's.
	h = passkeys.NewHandler(&mockWebAuthn{}, db, db, lm,
		passkeys.WithNewUserID(func(context.Context) (passkeys.UserID, error) { return passkeys.UserID{}, errStoreDown }))
	if rec, _ = beginRegistration(t, h, "x@example.com"); rec.Code != http.StatusInternalServerError {
		t.Errorf("failed ID allocation: got %d", rec.Code)
	}
}

type emailValidator func(ctx context.Context, email string) error

func (v emailValidator) Validate(ctx context.Context, email string) error { return v(ctx, email) }

func TestHandlerEmailValidation(t *testing.T) {
	db := passkeys.NewRAMUserDatabase()
	h := passkeys.NewHandler(&mockWebAuthn{}, db, db, &mockLoginManager{},
		passkeys.WithEmailValidator(emailValidator(func(ctx context.Context, email string) error {
			if ctx == nil {
				return errors.New("no context")
			}
			switch email {
			case "taken@example.com":
				return errors.Join(errors.New("lookup"), passkeys.ErrAlreadyRegistered)
			case "bad":
				return errors.New("malformed")
			}
			return nil
		})))
	for _, tc := range []struct {
		email string
		code  int
	}{
		{"ok@example.com", http.StatusOK},
		{"taken@example.com", http.StatusConflict},
		{"bad", http.StatusBadRequest},
	} {
		rec, key := beginRegistration(t, h, tc.email)
		if rec.Code != tc.code {
			t.Errorf("%s: got %d, want %d", tc.email, rec.Code, tc.code)
		}
		if (key != "") != (tc.code == http.StatusOK) {
			t.Errorf("%s: session cookie %q", tc.email, key)
		}
	}
}

// Session failures distinguish the client's problem from the server's.
func TestHandlerSessionErrors(t *testing.T) {
	db := passkeys.NewRAMUserDatabase()
	h := passkeys.NewHandler(&mockWebAuthn{}, db, db, &mockLoginManager{})
	rec := finishRegistration(h, "never-issued")
	if rec.Code != http.StatusBadRequest || errorMessage(t, rec) != "session not found or expired" {
		t.Errorf("unknown registration session: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/login/finish", nil)
	req.AddCookie(authenticationCookie("never-issued"))
	rec = httptest.NewRecorder()
	h.FinishAuthentication(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown authentication session: %d", rec.Code)
	}

	broken := passkeys.NewSessionStore(failingStore{})
	h = passkeys.NewHandler(&mockWebAuthn{}, broken, db, &mockLoginManager{})
	if rec, _ = beginRegistration(t, h, "a@example.com"); rec.Code != http.StatusInternalServerError {
		t.Errorf("unavailable store, begin: %d", rec.Code)
	}
	if rec = finishRegistration(h, "some-key"); rec.Code != http.StatusInternalServerError {
		t.Errorf("unavailable store, finish: %d", rec.Code)
	}
}

func authenticate(t *testing.T, h *passkeys.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.BeginDiscoverableAuthentication(rec, httptest.NewRequest(http.MethodPost, "/login/begin", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("BeginDiscoverableAuthentication: %d", rec.Code)
	}
	var key string
	for _, c := range rec.Result().Cookies() {
		if c.Name == string(passkeys.AuthenticationCookie) {
			key = c.Value
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/login/finish", nil)
	req.AddCookie(authenticationCookie(key))
	rec = httptest.NewRecorder()
	h.FinishAuthentication(rec, req)
	return rec
}

// A user is found by the handle their authenticator returns, whatever its
// length, and a handle that matches no user fails authentication rather than
// being reported as an internal error.
func TestHandlerAuthentication(t *testing.T) {
	ctx := t.Context()
	db := passkeys.NewRAMUserDatabase()
	id, _ := passkeys.NewUserID([]byte("short-id"))
	user, _ := passkeys.NewUser(id, "a@example.com", "A")
	user.AddCredential(webauthn.Credential{ID: []byte("test-credential-id")})
	if err := db.Store(ctx, user); err != nil {
		t.Fatal(err)
	}
	lm := &mockLoginManager{}
	wa := &mockWebAuthn{userHandle: id.Bytes()}
	h := passkeys.NewHandler(wa, db, db, lm)
	if rec := authenticate(t, h); rec.Code != http.StatusOK {
		t.Fatalf("FinishAuthentication: %d: %s", rec.Code, rec.Body)
	}
	if lm.authenticatedUserID != id {
		t.Errorf("logged in %v, want %v", lm.authenticatedUserID, id)
	}

	for name, handle := range map[string][]byte{
		"unknownUser": []byte("someone-else"),
		"emptyHandle": nil,
		"longHandle":  bytes.Repeat([]byte{1}, passkeys.MaxUserIDLength+1),
	} {
		wa.userHandle = handle
		if rec := authenticate(t, h); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want %d", name, rec.Code, http.StatusUnauthorized)
		}
	}
}

// A login whose user has since been removed is not authenticated.
func TestHandlerVerifyAuthentication(t *testing.T) {
	db := passkeys.NewRAMUserDatabase()
	user := newUser(t)
	lm := &mockLoginManager{authenticatedUserID: user.ID()}
	h := passkeys.NewHandler(&mockWebAuthn{}, db, db, lm)
	verify := func() int {
		rec := httptest.NewRecorder()
		h.VerifyAuthentication(rec, httptest.NewRequest(http.MethodGet, "/verify", nil))
		return rec.Code
	}
	if got := verify(); got != http.StatusUnauthorized {
		t.Errorf("unknown user: got %d, want %d", got, http.StatusUnauthorized)
	}
	if err := db.Store(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if got := verify(); got != http.StatusOK {
		t.Errorf("known user: got %d, want %d", got, http.StatusOK)
	}
}

type failingLookupDB struct{}

func (failingLookupDB) Store(context.Context, *passkeys.User) error { return nil }
func (failingLookupDB) Lookup(context.Context, passkeys.UserID) (*passkeys.User, error) {
	return nil, errStoreDown
}

// A backend lookup error during FinishAuthentication is reported as 500 rather
// than 401 Unauthorized.
func TestHandlerAuthenticationLookupError(t *testing.T) {
	db := passkeys.NewRAMUserDatabase()
	id, _ := passkeys.NewUserID([]byte("short-id"))
	h := passkeys.NewHandler(&mockWebAuthn{userHandle: id.Bytes()}, db, failingLookupDB{}, &mockLoginManager{})
	if rec := authenticate(t, h); rec.Code != http.StatusInternalServerError {
		t.Errorf("backend lookup error: got %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}
