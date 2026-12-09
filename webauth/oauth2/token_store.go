// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file"
	"cloudeng.io/file/localfs"
	xoauth2 "golang.org/x/oauth2"
)

// AccessTokenBackend selects where short-lived access tokens are stored.
type AccessTokenBackend int

const (
	// AccessTokenFile stores access tokens in local 0600 JSON files.
	AccessTokenFile AccessTokenBackend = iota
	// AccessTokenKeychain stores access tokens in the configured keychain.
	AccessTokenKeychain
	// AccessTokenNone disables separate access token storage.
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

// UnmarshalYAML parses an AccessTokenBackend from YAML.
func (b *AccessTokenBackend) UnmarshalYAML(unmarshal func(any) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	var e flags.Enum[AccessTokenBackend]
	if err := e.Set(s); err != nil {
		return err
	}
	*b = e.Value
	return nil
}

// MarshalYAML formats an AccessTokenBackend as a YAML string.
func (b AccessTokenBackend) MarshalYAML() (any, error) {
	return b.String(), nil
}

// TokenStorageConfig configures where long-lived refresh tokens and short-lived
// access tokens are stored.
type TokenStorageConfig struct {
	Refresh RefreshTokenConfig `yaml:"refresh,omitempty" json:"refresh,omitempty" doc:"long-lived refresh token storage in the configured keychain"`
	Access  AccessTokenConfig  `yaml:"access,omitempty" json:"access,omitempty" doc:"short-lived access token storage"`
}

// Validate validates the token storage configuration.
func (t TokenStorageConfig) Validate() error {
	if strings.TrimSpace(t.Access.Dir) != "" && t.Access.Backend != AccessTokenFile {
		return fmt.Errorf("tokens.access.dir is only valid with tokens.access.backend=file")
	}
	return nil
}

// RefreshTokenConfig configures long-lived refresh token storage in the keychain.
type RefreshTokenConfig struct {
	Item string `yaml:"item,omitempty" json:"item,omitempty" doc:"keychain item name for storing refresh tokens; defaults to <keychain.item>-tokens or oauth2-tokens"`
}

// AccessTokenConfig configures short-lived access token storage.
type AccessTokenConfig struct {
	Backend AccessTokenBackend `yaml:"backend,omitempty" json:"backend,omitempty" doc:"access token storage backend: file (default), keychain, or none"`
	Dir     string             `yaml:"dir,omitempty" json:"dir,omitempty" doc:"directory for access token files when backend=file; defaults to <UserCacheDir>/oauth2/tokens"`
}

// TokenMetadata is stored in keys.Info.Extra alongside a refresh or access token.
type TokenMetadata struct {
	Provider  string    `json:"provider" yaml:"provider"`
	TokenType string    `json:"token_type,omitempty" yaml:"token_type,omitempty"`
	Expiry    time.Time `json:"expiry,omitempty" yaml:"expiry,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

// CachedAccessToken is the JSON structure written to the local access token
// cache file. It intentionally omits RefreshToken.
type CachedAccessToken struct {
	Provider    string    `json:"provider"`
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type,omitempty"`
	Expiry      time.Time `json:"expiry,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// Valid reports whether the cached access token is non-empty and not expired
// at now (with a 10-second expiry skew).
func (c *CachedAccessToken) Valid(now time.Time) bool {
	if c == nil || c.AccessToken == "" {
		return false
	}
	if c.Expiry.IsZero() {
		return true
	}
	return c.Expiry.After(now.Add(10 * time.Second))
}

// ToOAuth2Token converts c into an xoauth2.Token without a refresh token.
func (c *CachedAccessToken) ToOAuth2Token() *xoauth2.Token {
	if c == nil {
		return nil
	}
	return &xoauth2.Token{
		AccessToken: c.AccessToken,
		TokenType:   c.TokenType,
		Expiry:      c.Expiry,
	}
}

// TokenStore persists and refreshes OAuth 2.0 refresh and access tokens
// according to TokenStorageConfig.
type TokenStore struct {
	Config       TokenStorageConfig
	KeychainItem string
	AppDir       string
	RO           file.ReadFileFS
	RW           file.ReadWriteFileFS
	AccessFS     file.ReadWriteFileFS
	Now          func() time.Time
}

func (s TokenStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s TokenStore) accessFS() file.ReadWriteFileFS {
	if s.AccessFS != nil {
		return s.AccessFS
	}
	return localfs.New()
}

// RefreshItem returns the keychain item name used for storing refresh tokens.
func (s TokenStore) RefreshItem() string {
	if item := strings.TrimSpace(s.Config.Refresh.Item); item != "" {
		return item
	}
	if item := strings.TrimSpace(s.KeychainItem); item != "" {
		return item + "-tokens"
	}
	return "oauth2-tokens"
}

// AccessTokenDir returns the directory used when Access.Backend is AccessTokenFile.
func (s TokenStore) AccessTokenDir() (string, error) {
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

// AccessTokenFilePath returns the file path for the cached access token of
// provider and user.
func (s TokenStore) AccessTokenFilePath(provider, user string) (string, error) {
	dir, err := s.AccessTokenDir()
	if err != nil {
		return "", err
	}
	name := sanitizeTokenFilenamePart(provider)
	if user != "" {
		name += "-" + sanitizeTokenFilenamePart(user)
	}
	return filepath.Join(dir, name+".json"), nil
}

func sanitizeTokenFilenamePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func tokenKeyID(provider string) string {
	return "token:" + provider
}

func accessKeyID(provider string) string {
	return "access:" + provider
}

// Save stores tok's refresh token (if present) in the keychain and its access
// token (if present) in the configured access token backend.
func (s TokenStore) Save(ctx context.Context, user, provider string, tok *xoauth2.Token) error {
	if tok == nil {
		return fmt.Errorf("cannot save nil token")
	}
	now := s.now()
	if err := s.saveRefreshToken(ctx, user, provider, tok, now); err != nil {
		return err
	}
	return s.saveAccessToken(ctx, user, provider, tok, now)
}

func (s TokenStore) saveRefreshToken(ctx context.Context, user, provider string, tok *xoauth2.Token, now time.Time) error {
	if tok.RefreshToken == "" {
		return nil
	}
	if s.RW == nil {
		return fmt.Errorf("no read/write keychain filesystem configured")
	}
	ki := keys.NewInfo(user, tokenKeyID(provider), []byte(tok.RefreshToken))
	ki.WithExtra(TokenMetadata{
		Provider:  provider,
		TokenType: tok.TokenType,
		Expiry:    tok.Expiry,
		UpdatedAt: now,
	})
	defer ki.Token().Clear()

	kw := keyscmd.NewKeyWriter(s.RW)
	if err := kw.SetKeys(ctx, s.RefreshItem(), true, ki); err != nil {
		return fmt.Errorf("failed to store refresh token in %q: %w", s.RefreshItem(), err)
	}
	return nil
}

func (s TokenStore) saveAccessToken(ctx context.Context, user, provider string, tok *xoauth2.Token, now time.Time) error {
	if tok.AccessToken == "" {
		return nil
	}
	switch s.Config.Access.Backend {
	case AccessTokenFile:
		path, err := s.AccessTokenFilePath(provider, user)
		if err != nil {
			return err
		}
		if s.AccessFS == nil {
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return fmt.Errorf("failed to create access token directory: %w", err)
			}
		}
		cached := CachedAccessToken{
			Provider:    provider,
			AccessToken: tok.AccessToken,
			TokenType:   tok.TokenType,
			Expiry:      tok.Expiry,
			UpdatedAt:   now,
		}
		data, err := json.MarshalIndent(cached, "", "  ") //nolint:gosec // G117: intentionally caching access token in 0600 file
		if err != nil {
			return fmt.Errorf("failed to marshal access token: %w", err)
		}
		if err := s.accessFS().WriteFileCtx(ctx, path, data, 0600); err != nil {
			return fmt.Errorf("failed to write access token file %q: %w", path, err)
		}
	case AccessTokenKeychain:
		if s.RW == nil {
			return fmt.Errorf("no read/write keychain filesystem configured")
		}
		ki := keys.NewInfo(user, accessKeyID(provider), []byte(tok.AccessToken))
		ki.WithExtra(TokenMetadata{
			Provider:  provider,
			TokenType: tok.TokenType,
			Expiry:    tok.Expiry,
			UpdatedAt: now,
		})
		defer ki.Token().Clear()

		kw := keyscmd.NewKeyWriter(s.RW)
		if err := kw.SetKeys(ctx, s.RefreshItem(), true, ki); err != nil {
			return fmt.Errorf("failed to store access token in %q: %w", s.RefreshItem(), err)
		}
	case AccessTokenNone:
	}
	return nil
}

// LoadRefreshToken retrieves the stored refresh token for user and provider.
func (s TokenStore) LoadRefreshToken(ctx context.Context, user, provider string) (*xoauth2.Token, bool, error) {
	if s.RO == nil {
		return nil, false, fmt.Errorf("no read-only keychain filesystem configured")
	}
	kr := keyscmd.NewKeyReader(s.RO)
	ki, err := kr.GetKey(ctx, s.RefreshItem(), keys.KeySpec{User: user, ID: tokenKeyID(provider)})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, keyscmd.ErrKeyInfoNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	tok := ki.Token()
	defer tok.Clear()

	var meta TokenMetadata
	if err := ki.UnmarshalExtra(&meta); err != nil {
		return nil, false, fmt.Errorf("failed to unmarshal token metadata: %w", err)
	}
	return &xoauth2.Token{
		RefreshToken: string(tok.Value()),
		TokenType:    meta.TokenType,
		Expiry:       meta.Expiry,
	}, true, nil
}

// LoadAccessToken retrieves the cached access token for user and provider.
func (s TokenStore) LoadAccessToken(ctx context.Context, user, provider string) (*CachedAccessToken, bool, error) {
	switch s.Config.Access.Backend {
	case AccessTokenFile:
		path, err := s.AccessTokenFilePath(provider, user)
		if err != nil {
			return nil, false, err
		}
		data, err := s.accessFS().ReadFileCtx(ctx, path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, err
		}
		var cached CachedAccessToken
		if err := json.Unmarshal(data, &cached); err != nil {
			return nil, false, fmt.Errorf("failed to parse access token file %q: %w", path, err)
		}
		return &cached, true, nil
	case AccessTokenKeychain:
		if s.RO == nil {
			return nil, false, fmt.Errorf("no read-only keychain filesystem configured")
		}
		kr := keyscmd.NewKeyReader(s.RO)
		ki, err := kr.GetKey(ctx, s.RefreshItem(), keys.KeySpec{User: user, ID: accessKeyID(provider)})
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, keyscmd.ErrKeyInfoNotFound) {
				return nil, false, nil
			}
			return nil, false, err
		}
		tok := ki.Token()
		defer tok.Clear()

		var meta TokenMetadata
		if err := ki.UnmarshalExtra(&meta); err != nil {
			return nil, false, fmt.Errorf("failed to unmarshal access token metadata: %w", err)
		}
		return &CachedAccessToken{
			Provider:    provider,
			AccessToken: string(tok.Value()),
			TokenType:   meta.TokenType,
			Expiry:      meta.Expiry,
			UpdatedAt:   meta.UpdatedAt,
		}, true, nil
	case AccessTokenNone:
		return nil, false, nil
	default:
		return nil, false, nil
	}
}

// Refresh exchanges the stored refresh token for a new access token via mgr,
// saves the updated tokens, and returns the refreshed token.
func (s TokenStore) Refresh(ctx context.Context, mgr *Manager, user, provider string) (*xoauth2.Token, error) {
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
	if err := s.Save(ctx, user, provider, refreshed); err != nil {
		return nil, err
	}
	return refreshed, nil
}

// AccessToken returns a valid access token for user and provider, refreshing
// via mgr when the cached access token is missing or expired.
func (s TokenStore) AccessToken(ctx context.Context, mgr *Manager, user, provider string) (*CachedAccessToken, error) {
	cached, ok, err := s.LoadAccessToken(ctx, user, provider)
	if err != nil {
		return nil, err
	}
	if ok && cached.Valid(s.now()) {
		return cached, nil
	}
	refreshed, err := s.Refresh(ctx, mgr, user, provider)
	if err != nil {
		return nil, err
	}
	return &CachedAccessToken{
		Provider:    provider,
		AccessToken: refreshed.AccessToken,
		TokenType:   refreshed.TokenType,
		Expiry:      refreshed.Expiry,
		UpdatedAt:   s.now(),
	}, nil
}

// TokenSource returns an xoauth2.TokenSource backed by s and mgr that returns
// cached access tokens and refreshes automatically when expired.
func (s TokenStore) TokenSource(ctx context.Context, mgr *Manager, user, provider string) xoauth2.TokenSource {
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
	store    TokenStore
	mgr      *Manager
	user     string
	provider string
}

func (ts storeTokenSource) Token() (*xoauth2.Token, error) {
	cached, err := ts.store.AccessToken(ts.ctx, ts.mgr, ts.user, ts.provider)
	if err != nil {
		return nil, err
	}
	return cached.ToOAuth2Token(), nil
}
