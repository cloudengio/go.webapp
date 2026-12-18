// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/file/objstore"
	"cloudeng.io/file/objstore/localstore"
	"cloudeng.io/logging/ctxlog"
	xoauth2 "golang.org/x/oauth2"
)

// DefaultRefreshLeaseTTL is the default duration of the distributed lease held
// while refreshing an OAuth 2.0 token.
const DefaultRefreshLeaseTTL = 30 * time.Second

var errProviderMismatch = errors.New("stored token provider mismatch")

// AccessTokenBackend selects where short-lived access tokens are stored.
type AccessTokenBackend int

const (
	// AccessTokenFile stores access tokens in local 0600 JSON objects via
	// objstore/localstore (or an explicit AccessStore).
	AccessTokenFile AccessTokenBackend = iota
	// AccessTokenKeychain stores access tokens in RefreshStore alongside
	// refresh tokens.
	AccessTokenKeychain
	// AccessTokenNone keeps access tokens in an in-memory cache on TokenStore
	// without persisting them to disk or RefreshStore.
	AccessTokenNone
)

// EnumValues satisfies flags.EnumType[AccessTokenBackend].
func (AccessTokenBackend) EnumValues() map[string]AccessTokenBackend {
	return map[string]AccessTokenBackend{
		"file":     AccessTokenFile,
		"keychain": AccessTokenKeychain,
		"none":     AccessTokenNone,
	}
}

func (b AccessTokenBackend) String() string {
	return flags.Enum[AccessTokenBackend]{Value: b}.String()
}

// MarshalText implements encoding.TextMarshaler so AccessTokenBackend encodes
// as its string name in both JSON and YAML.
func (b AccessTokenBackend) MarshalText() ([]byte, error) {
	if !b.isValid() {
		return nil, fmt.Errorf("%w: tokens.access.backend: unknown backend %d", ErrInvalidConfig, int(b))
	}
	return []byte(b.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler so AccessTokenBackend
// decodes from its string name in both JSON and YAML.
func (b *AccessTokenBackend) UnmarshalText(text []byte) error {
	var e flags.Enum[AccessTokenBackend]
	if err := e.Set(string(text)); err != nil {
		return fmt.Errorf("%w: tokens.access.backend: %w", ErrInvalidConfig, err)
	}
	*b = e.Value
	return nil
}

func (b AccessTokenBackend) isValid() bool {
	return slices.Contains(slices.Collect(maps.Values(b.EnumValues())), b)
}

// TokenStorageConfig configures where long-lived refresh tokens and short-lived
// access tokens are stored.
type TokenStorageConfig struct {
	Refresh RefreshTokenConfig `yaml:"refresh,omitempty" json:"refresh,omitempty" doc:"long-lived refresh token storage configuration"`
	Access  AccessTokenConfig  `yaml:"access,omitempty" json:"access,omitempty" doc:"short-lived access token storage configuration"`
}

// Validate validates the token storage configuration.
func (t TokenStorageConfig) Validate() error {
	if !t.Access.Backend.isValid() {
		return fmt.Errorf("%w: tokens.access.backend: unknown backend %d", ErrInvalidConfig, int(t.Access.Backend))
	}
	if strings.TrimSpace(t.Access.Dir) != "" && t.Access.Backend != AccessTokenFile {
		return fmt.Errorf("%w: tokens.access.dir is only valid with tokens.access.backend=file", ErrInvalidConfig)
	}
	return nil
}

// RefreshTokenConfig configures long-lived refresh token key naming.
type RefreshTokenConfig struct {
	Item string `yaml:"item,omitempty" json:"item,omitempty" doc:"namespace prefix for storing refresh tokens; defaults to <keychain.item>-tokens or oauth2-tokens"`
}

// AccessTokenConfig configures short-lived access token storage.
type AccessTokenConfig struct {
	Backend AccessTokenBackend `yaml:"backend,omitempty" json:"backend,omitempty" doc:"access token storage backend: file (default), keychain, or none"`
	Dir     string             `yaml:"dir,omitempty" json:"dir,omitempty" doc:"directory for access token files when backend=file; defaults to <UserCacheDir>/oauth2/tokens"`
}

type storedRefreshToken struct {
	Provider     string          `json:"provider"`
	RefreshToken keys.TokenBytes `json:"refresh_token"`
	TokenType    string          `json:"token_type,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at,omitempty"`
}

func (r *storedRefreshToken) clear() {
	r.RefreshToken.Clear()
}

// CachedAccessToken is the JSON structure written to the access token store.
// It intentionally omits RefreshToken.
type CachedAccessToken struct {
	Provider    string          `json:"provider"`
	AccessToken keys.TokenBytes `json:"access_token"`
	TokenType   string          `json:"token_type,omitempty"`
	Expiry      time.Time       `json:"expiry,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at,omitempty"`
}

// Clear zeros the cached access token bytes.
func (c *CachedAccessToken) Clear() {
	if c != nil {
		c.AccessToken.Clear()
	}
}

// Valid reports whether the cached access token is non-empty and not expired
// at now (with a 10-second expiry skew).
func (c *CachedAccessToken) Valid(now time.Time) bool {
	if c == nil || len(c.AccessToken) == 0 {
		return false
	}
	return unexpired(c.Expiry, now)
}

// accessTokenExpirySkew is how long before its expiry an access token is
// treated as expired.
const accessTokenExpirySkew = 10 * time.Second

// unexpired reports whether a token that expires at expiry, never if it is
// zero, can still be used at now.
func unexpired(expiry, now time.Time) bool {
	return expiry.IsZero() || expiry.After(now.Add(accessTokenExpirySkew))
}

// ToOAuth2Token converts c into an xoauth2.Token without a refresh token.
func (c *CachedAccessToken) ToOAuth2Token() *xoauth2.Token {
	if c == nil {
		return nil
	}
	return &xoauth2.Token{
		AccessToken: string(c.AccessToken),
		TokenType:   c.TokenType,
		Expiry:      c.Expiry,
	}
}

// TokenStore persists and refreshes OAuth 2.0 refresh and access tokens using
// cloudeng.io/file/objstore.Store backends, coordinating concurrent refreshes
// under an objstore.Lease. A TokenStore must not be copied after first use.
type TokenStore struct {
	Config TokenStorageConfig
	// KeychainItem is used to derive the default refresh token prefix.
	KeychainItem string
	// AppDir is used to derive the default access token directory.
	AppDir string
	// RefreshStore holds long-lived refresh tokens, refresh leases, and (when
	// Config.Access.Backend == AccessTokenKeychain) cached access tokens.
	RefreshStore objstore.Store
	// AccessStore caches short-lived access tokens when
	// Config.Access.Backend == AccessTokenFile. When nil, a localstore.Store
	// rooted at AccessTokenDir() is opened lazily.
	AccessStore objstore.Store
	// LeaseTTL sets the lifetime of refresh leases (defaults to
	// DefaultRefreshLeaseTTL).
	LeaseTTL time.Duration
	// Now defaults to time.Now().UTC().
	Now func() time.Time

	mu          sync.Mutex
	localAccess objstore.Store
	localDir    string
	noneCache   *objstore.Memory
}

func (s *TokenStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *TokenStore) leaseTTL() time.Duration {
	if s.LeaseTTL > 0 {
		return s.LeaseTTL
	}
	return DefaultRefreshLeaseTTL
}

// RefreshItem returns the namespace prefix used for storing refresh tokens.
func (s *TokenStore) RefreshItem() string {
	if item := strings.TrimSpace(s.Config.Refresh.Item); item != "" {
		return item
	}
	if item := strings.TrimSpace(s.KeychainItem); item != "" {
		return item + "-tokens"
	}
	return "oauth2-tokens"
}

func (s *TokenStore) refreshPrefix() string {
	return objstore.HashedKey("", "ns", s.RefreshItem())
}

// AccessTokenDir returns the directory used when Access.Backend is AccessTokenFile.
func (s *TokenStore) AccessTokenDir() (string, error) {
	if dir := strings.TrimSpace(s.Config.Access.Dir); dir != "" {
		return dir, nil
	}
	appDir := strings.TrimSpace(s.AppDir)
	if appDir == "" {
		appDir = "oauth2"
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("failed to determine user cache directory: %w", err)
	}
	return filepath.Join(cacheDir, appDir, "tokens"), nil
}

// AccessTokenKey returns the objstore key used to store the cached access token
// for provider and user in the access token store.
func (s *TokenStore) AccessTokenKey(provider, user string) string {
	switch s.Config.Access.Backend {
	case AccessTokenKeychain:
		return objstore.HashedKey(s.refreshPrefix(), "access", provider, user)
	default:
		return objstore.HashedKey("access", provider, user)
	}
}

// AccessTokenFilePath returns the filesystem path for the cached access token
// of provider and user when backed by localstore under AccessTokenDir.
func (s *TokenStore) AccessTokenFilePath(provider, user string) (string, error) {
	dir, err := s.AccessTokenDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.FromSlash(s.AccessTokenKey(provider, user))), nil
}

func (s *TokenStore) refreshKey(provider, user string) string {
	return objstore.HashedKey(s.refreshPrefix(), "refresh", provider, user)
}

func (s *TokenStore) leaseKey(provider, user string) string {
	return objstore.HashedKey(s.refreshPrefix(), "lease", provider, user)
}

func (s *TokenStore) accessStore() (objstore.Store, error) {
	switch s.Config.Access.Backend {
	case AccessTokenFile:
		if s.AccessStore != nil {
			return s.AccessStore, nil
		}
		dir, err := s.AccessTokenDir()
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.localAccess != nil && s.localDir == dir {
			return s.localAccess, nil
		}
		ls, err := localstore.New(dir)
		if err != nil {
			return nil, fmt.Errorf("failed to open access token store %q: %w", dir, err)
		}
		s.localAccess = ls
		s.localDir = dir
		return ls, nil
	case AccessTokenKeychain:
		if s.RefreshStore == nil {
			return nil, fmt.Errorf("no refresh token store configured")
		}
		return s.RefreshStore, nil
	case AccessTokenNone:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.noneCache == nil {
			s.noneCache = objstore.NewMemory()
		}
		return s.noneCache, nil
	default:
		return nil, fmt.Errorf("%w: tokens.access.backend: unknown backend %d", ErrInvalidConfig, int(s.Config.Access.Backend))
	}
}

// Save stores tok's refresh token (if present) in RefreshStore and its access
// token (if present) in the configured access token backend.
func (s *TokenStore) Save(ctx context.Context, user, provider string, tok *xoauth2.Token) error {
	if tok == nil {
		return fmt.Errorf("cannot save nil token")
	}
	now := s.now()
	if err := s.saveRefreshToken(ctx, user, provider, tok, now); err != nil {
		return err
	}
	return s.saveAccessToken(ctx, user, provider, tok, now)
}

func (s *TokenStore) saveRefreshToken(ctx context.Context, user, provider string, tok *xoauth2.Token, now time.Time) error {
	if tok.RefreshToken == "" {
		return nil
	}
	if s.RefreshStore == nil {
		return fmt.Errorf("no refresh token store configured")
	}
	rec := storedRefreshToken{
		Provider:     provider,
		RefreshToken: keys.TokenBytes(tok.RefreshToken),
		TokenType:    tok.TokenType,
		UpdatedAt:    now,
	}
	data, err := json.Marshal(rec) //nolint:gosec // G117: intentionally persisting refresh token into objstore with 0600 mode.
	if err != nil {
		return fmt.Errorf("failed to marshal refresh token: %w", err)
	}
	defer clear(data)
	key := s.refreshKey(provider, user)
	if _, err := s.RefreshStore.Put(ctx, key, data, objstore.PutOptions{Perm: objstore.DefaultPerm}); err != nil {
		return fmt.Errorf("failed to store refresh token: %w", err)
	}
	return nil
}

func (s *TokenStore) saveAccessToken(ctx context.Context, user, provider string, tok *xoauth2.Token, now time.Time) error {
	if tok.AccessToken == "" {
		return nil
	}
	store, err := s.accessStore()
	if err != nil {
		return err
	}
	cached := CachedAccessToken{
		Provider:    provider,
		AccessToken: keys.TokenBytes(tok.AccessToken),
		TokenType:   tok.TokenType,
		Expiry:      tok.Expiry,
		UpdatedAt:   now,
	}
	data, err := json.MarshalIndent(cached, "", "  ") //nolint:gosec // G117: intentionally caching access token in 0600 store object.
	if err != nil {
		return fmt.Errorf("failed to marshal access token: %w", err)
	}
	defer clear(data)
	key := s.AccessTokenKey(provider, user)
	if _, err := store.Put(ctx, key, data, objstore.PutOptions{Perm: objstore.DefaultPerm}); err != nil {
		return fmt.Errorf("failed to write cached access token: %w", err)
	}
	return nil
}

// loadRefreshRecord reads and parses the stored refresh token record for
// user and provider. The caller must clear the returned record.
func (s *TokenStore) loadRefreshRecord(ctx context.Context, user, provider string) (storedRefreshToken, bool, error) {
	if s.RefreshStore == nil {
		return storedRefreshToken{}, false, fmt.Errorf("no refresh token store configured")
	}
	data, _, err := s.RefreshStore.Get(ctx, s.refreshKey(provider, user))
	if err != nil {
		if errors.Is(err, objstore.ErrNotExist) {
			return storedRefreshToken{}, false, nil
		}
		return storedRefreshToken{}, false, err
	}
	defer clear(data)
	var rec storedRefreshToken
	if err := json.Unmarshal(data, &rec); err != nil {
		rec.clear() // the token may have been decoded before the error.
		return storedRefreshToken{}, false, fmt.Errorf("failed to parse stored refresh token: %w", err)
	}
	if err := checkTokenProvider(rec.Provider, provider); err != nil {
		rec.clear()
		return storedRefreshToken{}, false, err
	}
	return rec, true, nil
}

// LoadRefreshToken retrieves the stored refresh token for user and provider.
func (s *TokenStore) LoadRefreshToken(ctx context.Context, user, provider string) (*xoauth2.Token, bool, error) {
	rec, ok, err := s.loadRefreshRecord(ctx, user, provider)
	if err != nil || !ok {
		return nil, false, err
	}
	defer rec.clear()
	return &xoauth2.Token{
		RefreshToken: string(rec.RefreshToken),
		TokenType:    rec.TokenType,
	}, true, nil
}

// HasRefreshToken reports whether a refresh token is stored for user and
// provider without returning it, so that callers which only need to check
// for its presence do not retain a copy of the token.
func (s *TokenStore) HasRefreshToken(ctx context.Context, user, provider string) (bool, error) {
	rec, ok, err := s.loadRefreshRecord(ctx, user, provider)
	rec.clear()
	return ok, err
}

// HasValidAccessToken reports whether an access token that has not expired,
// see CachedAccessToken.Valid, is cached for user and provider, without
// returning it. Use LoadAccessToken to distinguish an expired token from a
// missing one.
func (s *TokenStore) HasValidAccessToken(ctx context.Context, user, provider string) (bool, error) {
	cached, ok, err := s.LoadAccessToken(ctx, user, provider)
	defer cached.Clear()
	if err != nil || !ok {
		return false, err
	}
	return cached.Valid(s.now()), nil
}

// LoadAccessToken retrieves the cached access token for user and provider.
func (s *TokenStore) LoadAccessToken(ctx context.Context, user, provider string) (*CachedAccessToken, bool, error) {
	store, err := s.accessStore()
	if err != nil {
		return nil, false, err
	}
	data, _, err := store.Get(ctx, s.AccessTokenKey(provider, user))
	if err != nil {
		if errors.Is(err, objstore.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer clear(data)
	var cached CachedAccessToken
	if err := json.Unmarshal(data, &cached); err != nil {
		return nil, false, fmt.Errorf("failed to parse cached access token: %w", err)
	}
	if err := checkTokenProvider(cached.Provider, provider); err != nil {
		cached.Clear()
		return nil, false, err
	}
	return &cached, true, nil
}

func checkTokenProvider(stored, provider string) error {
	if stored != "" && stored != provider {
		return fmt.Errorf("%w: stored token is for provider %q, not %q", errProviderMismatch, stored, provider)
	}
	return nil
}

// Refresh acquires the per-(user, provider) refresh lease, exchanges the stored
// refresh token for a new access token via mgr, persists the updated tokens,
// and returns the refreshed token.
//
// If saving the rotated refresh token to RefreshStore fails after a successful
// token exchange, Refresh returns both the refreshed token and the save error
// so callers do not lose a valid token. Failures to update the access token
// cache are logged as warnings and do not fail Refresh.
func (s *TokenStore) Refresh(ctx context.Context, mgr *Manager, user, provider string) (*xoauth2.Token, error) {
	release, err := s.acquireRefreshLease(ctx, user, provider)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.refreshLocked(ctx, mgr, user, provider)
}

func (s *TokenStore) acquireRefreshLease(ctx context.Context, user, provider string) (func(), error) {
	if s.RefreshStore == nil {
		return nil, fmt.Errorf("no refresh token store configured")
	}
	lease, err := objstore.Acquire(ctx, s.RefreshStore, s.leaseKey(provider, user), s.leaseTTL(), objstore.WithLeaseClock(s.now))
	if err != nil {
		return nil, fmt.Errorf("failed to acquire refresh lease for %q: %w", provider, err)
	}
	return func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = lease.Release(relCtx)
	}, nil
}

func (s *TokenStore) refreshLocked(ctx context.Context, mgr *Manager, user, provider string) (*xoauth2.Token, error) {
	seed, found, err := s.LoadRefreshToken(ctx, user, provider)
	if err != nil {
		return nil, err
	}
	if !found || seed.RefreshToken == "" {
		return nil, fmt.Errorf("no refresh token stored for provider %q (user=%q)", provider, user)
	}
	refreshed, err := mgr.Refresh(ctx, provider, seed)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token for %q: %w", provider, err)
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = seed.RefreshToken
	}
	now := s.now()
	if err := s.saveRefreshToken(ctx, user, provider, refreshed, now); err != nil {
		return refreshed, fmt.Errorf("oauth2: refreshed token for %q could not be saved: %w", provider, err)
	}
	if err := s.saveAccessToken(ctx, user, provider, refreshed, now); err != nil {
		ctxlog.Warn(ctx, "oauth2: failed to cache refreshed access token", "provider", provider, "error", err)
	}
	return refreshed, nil
}

// AccessToken returns a valid access token for user and provider, refreshing
// under an objstore.Lease via mgr when the cached access token is missing or
// expired (and re-checking the cache once the lease is held). If Refresh returns
// a usable token alongside a persistence error, both the token and the error
// are returned.
func (s *TokenStore) AccessToken(ctx context.Context, mgr *Manager, user, provider string) (*CachedAccessToken, error) {
	cached, ok, err := s.LoadAccessToken(ctx, user, provider)
	if err == nil && ok && cached.Valid(s.now()) {
		return cached, nil
	}
	if err != nil {
		if errors.Is(err, errProviderMismatch) {
			return nil, err
		}
		ctxlog.Warn(ctx, "oauth2: ignoring unreadable cached access token", "provider", provider, "error", err)
	}

	release, err := s.acquireRefreshLease(ctx, user, provider)
	if err != nil {
		return nil, err
	}
	defer release()

	if cached, ok, err := s.LoadAccessToken(ctx, user, provider); err == nil && ok && cached.Valid(s.now()) {
		return cached, nil
	}

	refreshed, refreshErr := s.refreshLocked(ctx, mgr, user, provider)
	if refreshed == nil {
		return nil, refreshErr
	}
	return &CachedAccessToken{
		Provider:    provider,
		AccessToken: keys.TokenBytes(refreshed.AccessToken),
		TokenType:   refreshed.TokenType,
		Expiry:      refreshed.Expiry,
		UpdatedAt:   s.now(),
	}, refreshErr
}

// TokenSource returns an xoauth2.TokenSource backed by s and mgr that returns
// cached access tokens and refreshes automatically when expired. ctx is used
// for every load, save and refresh made by the returned TokenSource and so
// must not be canceled while the TokenSource is in use.
func (s *TokenStore) TokenSource(ctx context.Context, mgr *Manager, user, provider string) xoauth2.TokenSource {
	return xoauth2.ReuseTokenSource(nil, storeTokenSource{
		ctx:      ctx,
		store:    s,
		mgr:      mgr,
		user:     user,
		provider: provider,
	})
}

type storeTokenSource struct {
	ctx      context.Context
	store    *TokenStore
	mgr      *Manager
	user     string
	provider string
}

func (ts storeTokenSource) Token() (*xoauth2.Token, error) {
	cached, err := ts.store.AccessToken(ts.ctx, ts.mgr, ts.user, ts.provider)
	if err != nil {
		return nil, err
	}
	defer cached.Clear()
	return cached.ToOAuth2Token(), nil
}

// InvalidateAccessToken removes the cached access token for user and provider
// if it is still rejected, an access token that a server has rejected, so that
// the next AccessToken call refreshes it. It does nothing, and returns nil, if
// no access token is cached or the cached one has already been replaced by
// another, for example by a concurrent refresh in this or another process. An
// empty rejected removes whatever access token is cached. A cached token that
// cannot be read is removed.
func (s *TokenStore) InvalidateAccessToken(ctx context.Context, user, provider, rejected string) error {
	store, err := s.accessStore()
	if err != nil {
		return err
	}
	key := s.AccessTokenKey(provider, user)
	data, version, err := store.Get(ctx, key)
	if err != nil {
		if errors.Is(err, objstore.ErrNotExist) {
			return nil
		}
		return err
	}
	defer clear(data)
	if rejected != "" {
		var cached CachedAccessToken
		if json.Unmarshal(data, &cached) == nil {
			same := subtle.ConstantTimeCompare(cached.AccessToken, []byte(rejected)) == 1
			cached.Clear()
			if !same {
				return nil
			}
		}
	}
	// The delete is conditional on the version read, so that a token stored
	// since, by a refresh, is not removed.
	err = store.Delete(ctx, key, version)
	if errors.Is(err, objstore.ErrNotExist) || errors.Is(err, objstore.ErrConflict) {
		return nil
	}
	return err
}
