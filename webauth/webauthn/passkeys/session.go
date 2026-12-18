// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package passkeys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"cloudeng.io/file/objstore"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrSessionNotFound is returned, possibly wrapped, by the SessionManager
// methods that end a ceremony when the session does not exist, has expired
// or has already been used. The Handler treats it as a bad request rather
// than as an internal error.
var ErrSessionNotFound = errors.New("passkeys: session not found or expired")

// SessionManager is the interface used by passkeys.Handler to keep the state
// of a WebAuthn ceremony between its 'begin' and 'finish' requests. The
// 'begin' methods return a key that the Handler sends to the client in a
// cookie; the 'finish' methods return the state stored under that key and
// must remove it, so that each ceremony can be finished at most once.
type SessionManager interface {
	// Registering stores the state of a registration ceremony.
	Registering(ctx context.Context, reg PendingRegistration) (tmpKey string, err error)
	// Registered returns and removes the state stored by Registering.
	Registered(ctx context.Context, tmpKey string) (PendingRegistration, error)

	// Authenticating stores the state of an authentication ceremony.
	Authenticating(ctx context.Context, sessionData *webauthn.SessionData) (tmpKey string, err error)
	// Authenticated returns and removes the state stored by Authenticating.
	Authenticated(ctx context.Context, tmpKey string) (sessionData *webauthn.SessionData, err error)
}

// PendingRegistration is the state of a registration ceremony kept between
// its 'begin' and 'finish' requests.
type PendingRegistration struct {
	// User is the user being registered.
	User *User
	// Ticket is the opaque value supplied by the application's
	// RegistrantFunc, if any, and handed to RegistrationStore.StoreRegistered.
	Ticket string
	// Session is the WebAuthn session data for the ceremony.
	Session *webauthn.SessionData
}

// DefaultSessionTTL is how long a ceremony's state is kept when
// WithSessionTTL is not supplied.
const DefaultSessionTTL = 5 * time.Minute

// DefaultSessionPrefix is the key prefix used when WithSessionPrefix is not
// supplied.
const DefaultSessionPrefix = "passkeys/sessions"

// SessionStore is a SessionManager that keeps ceremony state in an
// objstore.Store, with an expiry time. With a store shared between servers,
// such as a database table, a ceremony begun on one server can be finished
// on another.
//
// The key sent to the client is 32 random bytes. It is not stored: objects
// are stored under its SHA-256 digest, so that someone able to read the store
// cannot use what they read to finish another user's ceremony. Registration
// and authentication state are kept under different prefixes, so that a key
// issued for one cannot be used for the other.
//
// Expired state is never returned, but is removed only when it is next read
// or by Sweep.
type SessionStore struct {
	e      *objstore.Expiring
	prefix string
	ttl    time.Duration
}

// SessionStoreOption represents an option to NewSessionStore.
type SessionStoreOption func(*SessionStore)

// WithSessionTTL sets how long a ceremony's state is kept, see
// DefaultSessionTTL. It should be no shorter than the timeouts configured
// for webauthn.WebAuthn, which bound how long a user has to finish.
func WithSessionTTL(ttl time.Duration) SessionStoreOption {
	return func(s *SessionStore) {
		if ttl > 0 {
			s.ttl = ttl
		}
	}
}

// WithSessionPrefix sets the prefix of the keys used in the store, see
// DefaultSessionPrefix. Leading and trailing slashes are trimmed, and an
// empty prefix places objects at the root of the store.
func WithSessionPrefix(prefix string) SessionStoreOption {
	return func(s *SessionStore) { s.prefix = strings.Trim(prefix, "/") }
}

// NewSessionStore returns a SessionStore that keeps state in store, using the
// local clock for expiry.
func NewSessionStore(store objstore.Store, opts ...SessionStoreOption) *SessionStore {
	s := &SessionStore{prefix: DefaultSessionPrefix, ttl: DefaultSessionTTL}
	for _, fn := range opts {
		fn(s)
	}
	s.e = objstore.NewExpiring(store, time.Now)
	return s
}

// NewMemorySessionStore returns a SessionStore that keeps state in memory,
// which serves a single server.
func NewMemorySessionStore(opts ...SessionStoreOption) *SessionStore {
	return NewSessionStore(objstore.NewMemory(), opts...)
}

// Sweep removes expired state, returning the number of objects removed. It
// requires that the store implement objstore.Lister, and is intended to be
// called periodically by one server.
func (s *SessionStore) Sweep(ctx context.Context) (int, error) {
	if s.prefix == "" {
		return s.e.Sweep(ctx, "")
	}
	return s.e.Sweep(ctx, s.prefix+"/")
}

const (
	registrationKind   = "reg"
	authenticationKind = "auth"
	tmpKeyBytes        = 32
)

// sessionState is what is stored for a ceremony.
type sessionState struct {
	User    *UserData            `json:"user,omitempty"`
	Ticket  string               `json:"ticket,omitempty"`
	Session webauthn.SessionData `json:"session"`
}

func newTmpKey() (string, error) {
	b := make([]byte, tmpKeyBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("passkeys: failed to generate session key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// key returns the object key for tmpKey.
func (s *SessionStore) key(kind, tmpKey string) string {
	sum := sha256.Sum256([]byte(tmpKey))
	return path.Join(s.prefix, kind, hex.EncodeToString(sum[:]))
}

func (s *SessionStore) begin(ctx context.Context, kind string, state sessionState) (string, error) {
	tmpKey, err := newTmpKey()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("passkeys: failed to encode session: %w", err)
	}
	// IfAbsent guards against the vanishingly unlikely reuse of a key.
	if _, err := s.e.Put(ctx, s.key(kind, tmpKey), data, s.ttl, objstore.PutOptions{IfAbsent: true}); err != nil {
		return "", fmt.Errorf("passkeys: failed to store session: %w", err)
	}
	return tmpKey, nil
}

func (s *SessionStore) finish(ctx context.Context, kind, tmpKey string) (sessionState, error) {
	var state sessionState
	if len(tmpKey) == 0 || len(tmpKey) > 2*tmpKeyBytes {
		return state, ErrSessionNotFound
	}
	data, err := s.e.Take(ctx, s.key(kind, tmpKey))
	if errors.Is(err, objstore.ErrNotExist) {
		return state, ErrSessionNotFound
	}
	if err != nil {
		return state, fmt.Errorf("passkeys: failed to retrieve session: %w", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("passkeys: failed to decode session: %w", err)
	}
	return state, nil
}

// Registering implements SessionManager.
func (s *SessionStore) Registering(ctx context.Context, reg PendingRegistration) (string, error) {
	if reg.User == nil || reg.Session == nil {
		return "", errors.New("passkeys: nil user or session data")
	}
	d := reg.User.Data()
	return s.begin(ctx, registrationKind, sessionState{User: &d, Ticket: reg.Ticket, Session: *reg.Session})
}

// Registered implements SessionManager.
func (s *SessionStore) Registered(ctx context.Context, tmpKey string) (PendingRegistration, error) {
	state, err := s.finish(ctx, registrationKind, tmpKey)
	if err != nil {
		return PendingRegistration{}, err
	}
	if state.User == nil {
		return PendingRegistration{}, errors.New("passkeys: registration session has no user")
	}
	user, err := NewUserFromData(*state.User)
	if err != nil {
		return PendingRegistration{}, err
	}
	return PendingRegistration{User: user, Ticket: state.Ticket, Session: &state.Session}, nil
}

// Authenticating implements SessionManager.
func (s *SessionStore) Authenticating(ctx context.Context, sessionData *webauthn.SessionData) (string, error) {
	if sessionData == nil {
		return "", errors.New("passkeys: nil session data")
	}
	return s.begin(ctx, authenticationKind, sessionState{Session: *sessionData})
}

// Authenticated implements SessionManager.
func (s *SessionStore) Authenticated(ctx context.Context, tmpKey string) (*webauthn.SessionData, error) {
	state, err := s.finish(ctx, authenticationKind, tmpKey)
	if err != nil {
		return nil, err
	}
	return &state.Session, nil
}
