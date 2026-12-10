// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"cloudeng.io/file/objstore"
)

const (
	defaultMaxPendingStates             = 10000
	defaultStateFileMode    fs.FileMode = objstore.DefaultPerm

	// memSweepInterval bounds how often a bounded memory-backed StateStore scans
	// for expired entries when it is not full.
	memSweepInterval = time.Minute
)

// ErrStateStoreFull is returned when an in-memory state store reaches its
// bounded capacity of pending unexpired authorization states.
var ErrStateStoreFull = errors.New("oauth2 state store capacity exceeded")

// AuthState stores server-side data bound to an in-flight OAuth 2.0 state
// parameter.
type AuthState struct {
	Provider       string    `json:"provider"`
	Verifier       string    `json:"verifier,omitempty"`
	RedirectURL    string    `json:"redirect_url,omitempty"`
	BrowserBinding string    `json:"browser_binding,omitempty"`
	RedirectTo     string    `json:"redirect_to,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
}

// StateStore persists single-use in-flight OAuth 2.0 authorization states,
// encoded as JSON and stored with TTLs in a cloudeng.io/file/objstore.Store
// wrapped by objstore.Expiring.
//
// Each state is stored under the SHA-256 digest of its value, so that
// untrusted state query parameters can never cause path traversal.
//
// When backed by *objstore.Memory (the default when no Store is provided),
// StateStore removes expired entries itself and enforces WithMaxPendingStates.
// When backed by a persistent Store (such as localstore.Store or a cloud
// store), abandoned logins remain until consumed or removed by Sweep (when
// the Store implements objstore.Lister) or storage lifecycle rules.
type StateStore struct {
	expiring   *objstore.Expiring
	mem        *objstore.Memory
	prefix     string
	fileMode   fs.FileMode
	maxEntries int
	now        func() time.Time

	memMu     sync.Mutex
	lastSweep time.Time
}

// StateStoreOption configures a StateStore.
type StateStoreOption func(*stateStoreConfig)

type stateStoreConfig struct {
	prefix     string
	fileMode   fs.FileMode
	maxEntries int
	now        func() time.Time
}

// WithStatePrefix places encoded state objects under prefix in the backing
// objstore.Store.
func WithStatePrefix(prefix string) StateStoreOption {
	return func(c *stateStoreConfig) {
		c.prefix = strings.Trim(prefix, "/")
	}
}

// WithStateFileMode overrides the file permissions passed to PutOptions.Perm
// when persisting encoded state entries (defaults to 0600).
func WithStateFileMode(perm fs.FileMode) StateStoreOption {
	return func(c *stateStoreConfig) {
		if perm != 0 {
			c.fileMode = perm
		}
	}
}

// WithMaxPendingStates limits how many unexpired pending states an
// *objstore.Memory-backed StateStore retains before returning ErrStateStoreFull.
func WithMaxPendingStates(n int) StateStoreOption {
	return func(c *stateStoreConfig) {
		if n > 0 {
			c.maxEntries = n
		}
	}
}

func withClock(now func() time.Time) StateStoreOption {
	return func(c *stateStoreConfig) {
		if now != nil {
			c.now = now
		}
	}
}

// NewStateStore creates a StateStore layered over store using objstore.Expiring
// and JSON encoding. If store is nil, a bounded objstore.Memory is used.
func NewStateStore(store objstore.Store, opts ...StateStoreOption) *StateStore {
	cfg := stateStoreConfig{
		fileMode:   defaultStateFileMode,
		maxEntries: defaultMaxPendingStates,
		now:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if store == nil {
		store = objstore.NewMemory()
	}
	mem, _ := store.(*objstore.Memory)
	return &StateStore{
		expiring:   objstore.NewExpiring(store, cfg.now),
		mem:        mem,
		prefix:     cfg.prefix,
		fileMode:   cfg.fileMode,
		maxEntries: cfg.maxEntries,
		now:        cfg.now,
	}
}

// NewMemoryStateStore creates a bounded, concurrency-safe in-memory
// StateStore backed by objstore.NewMemory.
func NewMemoryStateStore(opts ...StateStoreOption) *StateStore {
	return NewStateStore(objstore.NewMemory(), opts...)
}

// Store returns the underlying objstore.Store.
func (s *StateStore) Store() objstore.Store {
	return s.expiring.Store()
}

// Scope returns the atomicity scope of the underlying objstore.Store.
func (s *StateStore) Scope() objstore.Scope {
	return s.expiring.Store().Scope()
}

// Save encodes entry as JSON and stores it using Expiring.Put with IfAbsent,
// keyed by a SHA-256 digest of state.
func (s *StateStore) Save(ctx context.Context, state string, entry AuthState) error {
	if state == "" {
		return fmt.Errorf("%w: state cannot be empty", ErrInvalidState)
	}
	var ttl time.Duration
	if !entry.ExpiresAt.IsZero() {
		ttl = entry.ExpiresAt.Sub(s.now())
		if ttl <= 0 {
			// Already expired entries are never stored; Sweep and Consume both
			// treat them as absent.
			return nil
		}
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("oauth2: encode state: %w", err)
	}
	if s.mem != nil && s.maxEntries > 0 {
		return s.saveBounded(ctx, stateKey(state), payload, ttl)
	}
	return s.putState(ctx, s.keyPath(stateKey(state)), payload, ttl)
}

func (s *StateStore) saveBounded(ctx context.Context, digest string, payload []byte, ttl time.Duration) error {
	now := s.now()
	s.memMu.Lock()
	defer s.memMu.Unlock()

	if s.mem.Len() >= s.maxEntries || now.Sub(s.lastSweep) >= memSweepInterval {
		_, _ = s.expiring.Sweep(ctx, s.prefix)
		s.lastSweep = now
	}
	if s.mem.Len() >= s.maxEntries {
		return ErrStateStoreFull
	}
	return s.putState(ctx, s.keyPath(digest), payload, ttl)
}

func (s *StateStore) putState(ctx context.Context, key string, payload []byte, ttl time.Duration) error {
	_, err := s.expiring.Put(ctx, key, payload, ttl, objstore.PutOptions{
		IfAbsent: true,
		Perm:     s.fileMode,
	})
	if err != nil {
		return fmt.Errorf("oauth2: write state: %w", err)
	}
	return nil
}

// Consume atomically reads and deletes the state entry via Expiring.Take,
// enforcing single use and expiration.
func (s *StateStore) Consume(ctx context.Context, state string) (AuthState, error) {
	if state == "" {
		return AuthState{}, ErrInvalidState
	}
	data, err := s.expiring.Take(ctx, s.keyPath(stateKey(state)))
	if err != nil {
		if errors.Is(err, objstore.ErrNotExist) || errors.Is(err, objstore.ErrInvalidKey) {
			return AuthState{}, ErrInvalidState
		}
		return AuthState{}, fmt.Errorf("oauth2: consume state: %w", err)
	}
	var entry AuthState
	if err := json.Unmarshal(data, &entry); err != nil {
		return AuthState{}, ErrInvalidState
	}
	if !entry.ExpiresAt.IsZero() && !s.now().Before(entry.ExpiresAt) {
		return AuthState{}, ErrExpiredState
	}
	return entry, nil
}

// Sweep removes expired state entries under the configured prefix when the
// underlying objstore.Store implements objstore.Lister.
func (s *StateStore) Sweep(ctx context.Context) (int, error) {
	return s.expiring.Sweep(ctx, s.prefix)
}

// discard removes the state stored under key, a digest as returned by
// stateKey, if it exists.
func (s *StateStore) discard(ctx context.Context, digest string) {
	if isStateKey(digest) {
		_, _ = s.expiring.Take(ctx, s.keyPath(digest))
	}
}

func (s *StateStore) keyPath(digest string) string {
	name := digest + ".json"
	if s.prefix == "" {
		return name
	}
	return path.Join(s.prefix, name)
}

func stateKey(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// isStateKey reports whether key has the form of a value returned by
// stateKey; keys from untrusted sources (cookies) must be checked since they
// are used to name stored objects.
func isStateKey(key string) bool {
	if len(key) != 2*sha256.Size {
		return false
	}
	for i := range len(key) {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// generateRandomToken returns a random string with 128 bits of entropy.
func generateRandomToken() string {
	return rand.Text()
}

func hashBrowserSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
