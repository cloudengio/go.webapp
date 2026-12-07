// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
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

// StateStore persists single-use in-flight OAuth 2.0 authorization states by
// encoding AuthState values as JSON objects stored in a cloudeng.io/file.ObjectFS.
//
// Each state key is mapped to a SHA-256 hex object name under the configured
// prefix so untrusted state query parameters can never cause path traversal.
type StateStore struct {
	mu          sync.Mutex
	objfs       file.ObjectFS
	prefix      string
	fileMode    fs.FileMode
	dirMode     fs.FileMode
	now         func() time.Time
	ensuredOnce bool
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
// in-memory backing ObjectFS retains before returning ErrStateStoreFull.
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
// If objfs is nil, an in-memory bounded file.ObjectFS implementation is used.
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
	if objfs == nil {
		objfs = newMemObjectFS(cfg.maxEntries, cfg.now)
	}
	return &StateStore{
		objfs:    objfs,
		prefix:   cfg.prefix,
		fileMode: cfg.fileMode,
		dirMode:  cfg.dirMode,
		now:      cfg.now,
	}
}

// NewMemoryStateStore creates an in-memory StateStore backed by a bounded,
// concurrency-safe in-memory cloudeng.io/file.ObjectFS.
func NewMemoryStateStore(opts ...StateStoreOption) *StateStore {
	return NewStateStore(nil, opts...)
}

// Save encodes entry as JSON and stores it in the backing ObjectFS keyed by a
// SHA-256 digest of state.
func (s *StateStore) Save(ctx context.Context, state string, entry AuthState) error {
	if state == "" {
		return fmt.Errorf("%w: state cannot be empty", ErrInvalidState)
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("oauth2: encode state: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.ensuredOnce && s.prefix != "" {
		if err := s.objfs.EnsurePrefix(ctx, s.prefix, s.dirMode); err != nil {
			return fmt.Errorf("oauth2: ensure state prefix %q: %w", s.prefix, err)
		}
		s.ensuredOnce = true
	}
	return s.objfs.Put(ctx, s.keyPath(state), s.fileMode, payload)
}

// Consume reads, deletes, and decodes the state entry from the backing
// ObjectFS, enforcing single-use and expiration.
func (s *StateStore) Consume(ctx context.Context, state string) (AuthState, error) {
	if state == "" {
		return AuthState{}, ErrInvalidState
	}
	key := s.keyPath(state)

	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := s.objfs.Get(ctx, key)
	if err != nil {
		if s.isNotExist(err) {
			return AuthState{}, ErrInvalidState
		}
		return AuthState{}, fmt.Errorf("oauth2: read state: %w", err)
	}

	if err := s.objfs.Delete(ctx, key); err != nil && !s.isNotExist(err) {
		return AuthState{}, fmt.Errorf("oauth2: delete state: %w", err)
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

// DeleteAll deletes all state objects stored under the configured prefix.
func (s *StateStore) DeleteAll(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensuredOnce = false
	return s.objfs.DeleteAll(ctx, s.prefix)
}

func (s *StateStore) isNotExist(err error) bool {
	if errors.Is(err, fs.ErrNotExist) || os.IsNotExist(err) {
		return true
	}
	if checker, ok := s.objfs.(interface{ IsNotExist(error) bool }); ok {
		return checker.IsNotExist(err)
	}
	return false
}

func (s *StateStore) keyPath(state string) string {
	sum := sha256.Sum256([]byte(state))
	name := hex.EncodeToString(sum[:]) + ".json"
	if s.prefix == "" {
		return name
	}
	return path.Join(s.prefix, name)
}

type memEntry struct {
	data      []byte
	expiresAt time.Time
}

type memObjectFS struct {
	mu         sync.Mutex
	maxEntries int
	now        func() time.Time
	entries    map[string]memEntry
}

var _ file.ObjectFS = (*memObjectFS)(nil)

func newMemObjectFS(maxEntries int, now func() time.Time) *memObjectFS {
	if maxEntries <= 0 {
		maxEntries = defaultMaxPendingStates
	}
	if now == nil {
		now = time.Now
	}
	return &memObjectFS{
		maxEntries: maxEntries,
		now:        now,
		entries:    make(map[string]memEntry),
	}
}

func (m *memObjectFS) Get(_ context.Context, name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.entries[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), ent.data...), nil
}

func (m *memObjectFS) Put(_ context.Context, name string, _ fs.FileMode, data []byte) error {
	now := m.now()
	var parsed AuthState
	_ = json.Unmarshal(data, &parsed)

	m.mu.Lock()
	defer m.mu.Unlock()

	for k, v := range m.entries {
		if !v.expiresAt.IsZero() && now.After(v.expiresAt) {
			delete(m.entries, k)
		}
	}
	if len(m.entries) >= m.maxEntries {
		if _, exists := m.entries[name]; !exists {
			return ErrStateStoreFull
		}
	}
	m.entries[name] = memEntry{
		data:      append([]byte(nil), data...),
		expiresAt: parsed.ExpiresAt,
	}
	return nil
}

func (m *memObjectFS) EnsurePrefix(context.Context, string, fs.FileMode) error {
	return nil
}

func (m *memObjectFS) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[name]; !ok {
		return fs.ErrNotExist
	}
	delete(m.entries, name)
	return nil
}

func (m *memObjectFS) DeleteAll(_ context.Context, prefix string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prefix == "" {
		clear(m.entries)
		return nil
	}
	pfx := strings.TrimRight(prefix, "/") + "/"
	for k := range m.entries {
		if strings.HasPrefix(k, pfx) || k == prefix {
			delete(m.entries, k)
		}
	}
	return nil
}

func generateRandomToken() string {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// crypto/rand.Read on supported Go platforms panics or succeeds; wrap
		// defensively rather than silently returning zeros.
		panic(fmt.Errorf("oauth2: failed to read random bytes: %w", err))
	}
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func hashBrowserSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
