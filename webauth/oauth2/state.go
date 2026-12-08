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

	"cloudeng.io/file"
)

const (
	defaultMaxPendingStates             = 10000
	defaultStateFileMode    fs.FileMode = 0600
	defaultStateDirMode     fs.FileMode = 0700

	// memSweepInterval bounds how often the in-memory store scans for
	// expired entries when it is not full.
	memSweepInterval = time.Minute
)

// ErrStateStoreFull is returned when an in-memory state store reaches its
// bounded capacity of pending unexpired authorization states.
var ErrStateStoreFull = errors.New("oauth2 state store capacity exceeded")

// errStateNotFound is returned by a stateBackend when a state is unknown or
// has already been consumed.
var errStateNotFound = errors.New("oauth2 state not found")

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

// stateBackend stores encoded states.
type stateBackend interface {
	save(ctx context.Context, key string, data []byte, expiresAt time.Time) error
	// take returns and removes the named state, returning errStateNotFound
	// if it does not exist or has already been taken.
	take(ctx context.Context, key string) ([]byte, error)
	deleteAll(ctx context.Context) error
}

// StateStore persists single-use in-flight OAuth 2.0 authorization states,
// encoded as JSON, either in memory or in a cloudeng.io/file.ObjectFS.
//
// Each state is stored under the SHA-256 digest of its value, so that
// untrusted state query parameters can never cause path traversal.
//
// The in-memory store removes expired states itself and is bounded, see
// WithMaxPendingStates. States stored in an ObjectFS are only removed when
// consumed or by DeleteAll: abandoned logins must be cleaned up by the
// caller (or by the storage system, eg. an object lifecycle rule).
//
// A state is consumed at most once by any one StateStore. Processes that
// share an ObjectFS get the same guarantee only if its Delete fails with
// fs.ErrNotExist for every caller but one when several delete the same
// object concurrently; object stores such as S3 do not, and nor do all local
// file systems under concurrent access. Use a single process, or sticky
// routing of callbacks, when strict single use matters.
type StateStore struct {
	backend stateBackend
	now     func() time.Time
}

// StateStoreOption configures a StateStore.
type StateStoreOption func(*stateStoreConfig)

type stateStoreConfig struct {
	prefix     string
	fileMode   fs.FileMode
	dirMode    fs.FileMode
	maxEntries int
	now        func() time.Time
}

// WithStatePrefix places encoded state objects under prefix in the backing
// file.ObjectFS.
func WithStatePrefix(prefix string) StateStoreOption {
	return func(c *stateStoreConfig) {
		c.prefix = strings.Trim(prefix, "/")
	}
}

// WithStateFileMode overrides the file permissions passed to ObjectFS.Put when
// persisting encoded state entries (defaults to 0600).
func WithStateFileMode(perm fs.FileMode) StateStoreOption {
	return func(c *stateStoreConfig) {
		if perm != 0 {
			c.fileMode = perm
		}
	}
}

// WithMaxPendingStates limits how many unexpired pending states the default
// in-memory store retains before returning ErrStateStoreFull.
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

// NewStateStore creates a StateStore layered over objfs using JSON encoding.
// If objfs is nil, a bounded in-memory store is used.
func NewStateStore(objfs file.ObjectFS, opts ...StateStoreOption) *StateStore {
	cfg := stateStoreConfig{
		fileMode:   defaultStateFileMode,
		dirMode:    defaultStateDirMode,
		maxEntries: defaultMaxPendingStates,
		now:        time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	var backend stateBackend
	if objfs == nil {
		backend = newMemBackend(cfg.maxEntries, cfg.now)
	} else {
		backend = &objfsBackend{
			objfs:    objfs,
			prefix:   cfg.prefix,
			fileMode: cfg.fileMode,
			dirMode:  cfg.dirMode,
		}
	}
	return &StateStore{backend: backend, now: cfg.now}
}

// NewMemoryStateStore creates a bounded, concurrency-safe in-memory
// StateStore.
func NewMemoryStateStore(opts ...StateStoreOption) *StateStore {
	return NewStateStore(nil, opts...)
}

// Save encodes entry as JSON and stores it keyed by a SHA-256 digest of state.
func (s *StateStore) Save(ctx context.Context, state string, entry AuthState) error {
	if state == "" {
		return fmt.Errorf("%w: state cannot be empty", ErrInvalidState)
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("oauth2: encode state: %w", err)
	}
	return s.backend.save(ctx, stateKey(state), payload, entry.ExpiresAt)
}

// Consume reads, deletes, and decodes the state entry, enforcing single use
// and expiration.
func (s *StateStore) Consume(ctx context.Context, state string) (AuthState, error) {
	if state == "" {
		return AuthState{}, ErrInvalidState
	}
	data, err := s.backend.take(ctx, stateKey(state))
	if err != nil {
		if errors.Is(err, errStateNotFound) {
			return AuthState{}, ErrInvalidState
		}
		return AuthState{}, err
	}
	var entry AuthState
	if err := json.Unmarshal(data, &entry); err != nil {
		return AuthState{}, ErrInvalidState
	}
	if !entry.ExpiresAt.IsZero() && s.now().After(entry.ExpiresAt) {
		return AuthState{}, ErrExpiredState
	}
	return entry, nil
}

// discard removes the state stored under key, a digest as returned by
// stateKey, if it exists.
func (s *StateStore) discard(ctx context.Context, key string) {
	if isStateKey(key) {
		_, _ = s.backend.take(ctx, key)
	}
}

// DeleteAll deletes all stored states.
func (s *StateStore) DeleteAll(ctx context.Context) error {
	return s.backend.deleteAll(ctx)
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

// objfsBackend stores states in a file.ObjectFS.
type objfsBackend struct {
	objfs    file.ObjectFS
	prefix   string
	fileMode fs.FileMode
	dirMode  fs.FileMode

	ensureMu sync.Mutex
	ensured  bool

	// takeMu serializes take for the same key within this process; keys
	// are SHA-256 digests so the first byte spreads them evenly.
	takeMu [64]sync.Mutex
}

func (b *objfsBackend) path(key string) string {
	name := key + ".json"
	if b.prefix == "" {
		return name
	}
	return path.Join(b.prefix, name)
}

func (b *objfsBackend) ensurePrefix(ctx context.Context) error {
	if b.prefix == "" {
		return nil
	}
	b.ensureMu.Lock()
	defer b.ensureMu.Unlock()
	if b.ensured {
		return nil
	}
	if err := b.objfs.EnsurePrefix(ctx, b.prefix, b.dirMode); err != nil {
		return fmt.Errorf("oauth2: ensure state prefix %q: %w", b.prefix, err)
	}
	b.ensured = true
	return nil
}

func (b *objfsBackend) save(ctx context.Context, key string, data []byte, _ time.Time) error {
	if err := b.ensurePrefix(ctx); err != nil {
		return err
	}
	if err := b.objfs.Put(ctx, b.path(key), b.fileMode, data); err != nil {
		return fmt.Errorf("oauth2: write state: %w", err)
	}
	return nil
}

func (b *objfsBackend) take(ctx context.Context, key string) ([]byte, error) {
	mu := &b.takeMu[hexNibblePair(key)%uint(len(b.takeMu))]
	mu.Lock()
	defer mu.Unlock()
	name := b.path(key)
	data, err := b.objfs.Get(ctx, name)
	if err != nil {
		if b.isNotExist(err) {
			return nil, errStateNotFound
		}
		return nil, fmt.Errorf("oauth2: read state: %w", err)
	}
	if err := b.objfs.Delete(ctx, name); err != nil {
		if b.isNotExist(err) {
			// Another process consumed the state between Get and Delete; see
			// StateStore for the limits of this check.
			return nil, errStateNotFound
		}
		return nil, fmt.Errorf("oauth2: delete state: %w", err)
	}
	return data, nil
}

// isNotExist reports whether err indicates a missing object, consulting the
// ObjectFS's own IsNotExist method if it has one.
func (b *objfsBackend) isNotExist(err error) bool {
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if checker, ok := b.objfs.(interface{ IsNotExist(error) bool }); ok {
		return checker.IsNotExist(err)
	}
	return false
}

func (b *objfsBackend) deleteAll(ctx context.Context) error {
	// Holding ensureMu prevents a concurrent save from re-creating the
	// prefix, and marking it as ensured, while it is being deleted.
	b.ensureMu.Lock()
	defer b.ensureMu.Unlock()
	b.ensured = false
	return b.objfs.DeleteAll(ctx, b.prefix)
}

// hexNibblePair returns the value of the first two hex digits of key.
func hexNibblePair(key string) uint {
	var v uint
	for i := 0; i < 2 && i < len(key); i++ {
		c := key[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint(c-'a'+10)
		}
	}
	return v
}

type memEntry struct {
	data      []byte
	expiresAt time.Time
}

// memBackend is a bounded in-memory store that removes expired entries
// periodically and whenever it is full.
type memBackend struct {
	mu         sync.Mutex
	maxEntries int
	now        func() time.Time
	lastSweep  time.Time
	entries    map[string]memEntry
}

func newMemBackend(maxEntries int, now func() time.Time) *memBackend {
	if maxEntries <= 0 {
		maxEntries = defaultMaxPendingStates
	}
	if now == nil {
		now = time.Now
	}
	return &memBackend{
		maxEntries: maxEntries,
		now:        now,
		entries:    make(map[string]memEntry),
	}
}

func (m *memBackend) sweepLocked(now time.Time) {
	for k, v := range m.entries {
		if !v.expiresAt.IsZero() && now.After(v.expiresAt) {
			delete(m.entries, k)
		}
	}
	m.lastSweep = now
}

func (m *memBackend) save(_ context.Context, key string, data []byte, expiresAt time.Time) error {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	_, exists := m.entries[key]
	full := !exists && len(m.entries) >= m.maxEntries
	if full || now.Sub(m.lastSweep) >= memSweepInterval {
		m.sweepLocked(now)
	}
	if !exists && len(m.entries) >= m.maxEntries {
		return ErrStateStoreFull
	}
	m.entries[key] = memEntry{data: data, expiresAt: expiresAt}
	return nil
}

func (m *memBackend) take(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.entries[key]
	if !ok {
		return nil, errStateNotFound
	}
	delete(m.entries, key)
	return ent.data, nil
}

func (m *memBackend) deleteAll(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.entries)
	return nil
}

// generateRandomToken returns a random string with 128 bits of entropy.
func generateRandomToken() string {
	return rand.Text()
}

func hashBrowserSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
