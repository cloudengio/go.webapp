// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/file/localfs"
	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
)

func TestTokenStorageConfigValidate(t *testing.T) {
	if err := (oauth2.TokenStorageConfig{}).Validate(); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}
	if err := (oauth2.TokenStorageConfig{
		Access: oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenFile, Dir: "/tmp/tokens"},
	}).Validate(); err != nil {
		t.Fatalf("file backend with dir should be valid: %v", err)
	}
	if err := (oauth2.TokenStorageConfig{
		Access: oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenKeychain, Dir: "/tmp/tokens"},
	}).Validate(); err == nil {
		t.Fatal("expected error for dir with non-file backend")
	}
}

func TestTokenStoreSaveLoadAndAutoRefresh(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	keychainFS := localfs.New()
	kcItem := filepath.Join(tmp, "refresh.yaml")
	tokenDir := filepath.Join(tmp, "tokens")

	var refreshCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") != "refresh_token" {
			http.Error(w, "bad grant_type", http.StatusBadRequest)
			return
		}
		n := refreshCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("new-access-%d", n),
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": fmt.Sprintf("new-refresh-%d", n),
		})
	}))
	defer srv.Close()

	mgr, err := oauth2.NewManager(ctx, oauth2.Config{
		Providers: map[string]oauth2.ProviderConfig{
			"idp": {
				ClientID:     "cid",
				ClientSecret: "csec",
				AuthURL:      srv.URL + "/authorize",
				TokenURL:     srv.URL + "/token",
				AuthStyle:    oauth2.AuthStyleInParams,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	store := oauth2.TokenStore{
		Config: oauth2.TokenStorageConfig{
			Refresh: oauth2.RefreshTokenConfig{Item: kcItem},
			Access:  oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenFile, Dir: tokenDir},
		},
		RO:  keychainFS,
		RW:  keychainFS,
		Now: func() time.Time { return now },
	}

	// Save a token that is valid for 1 hour.
	initial := &xoauth2.Token{
		AccessToken:  "access-1",
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		Expiry:       now.Add(1 * time.Hour),
	}
	if err := store.Save(ctx, "alice", "idp", initial); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// AccessToken file must not contain refresh_token.
	accPath, err := store.AccessTokenFilePath("idp", "alice")
	if err != nil {
		t.Fatalf("AccessTokenFilePath failed: %v", err)
	}
	raw, err := os.ReadFile(accPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", accPath, err)
	}
	if strings.Contains(string(raw), "refresh-1") {
		t.Fatalf("access token file leaked refresh token: %s", string(raw))
	}

	// AccessToken should return the cached token without calling Refresh.
	assertAccessToken(ctx, t, store, mgr, "alice", "idp", "access-1", &refreshCalls, 0)

	// Advance clock past expiry: AccessToken should trigger Refresh automatically.
	now = now.Add(2 * time.Hour)
	assertAccessToken(ctx, t, store, mgr, "alice", "idp", "new-access-1", &refreshCalls, 1)

	// Verify rotated refresh token was persisted.
	refTok, ok, err := store.LoadRefreshToken(ctx, "alice", "idp")
	if err != nil || !ok {
		t.Fatalf("LoadRefreshToken = (%v, %v, %v), want ok=true", refTok, ok, err)
	}
	if refTok.RefreshToken != "new-refresh-1" {
		t.Errorf("RefreshToken = %q, want new-refresh-1", refTok.RefreshToken)
	}

	// Test TokenSource returns valid token without another refresh.
	ts := store.TokenSource(ctx, mgr, "alice", "idp")
	tsTok, err := ts.Token()
	if err != nil {
		t.Fatalf("TokenSource.Token failed: %v", err)
	}
	if tsTok.AccessToken != "new-access-1" || refreshCalls.Load() != 1 {
		t.Fatalf("TokenSource got (%q, calls=%d), want (new-access-1, 1)", tsTok.AccessToken, refreshCalls.Load())
	}
}

func assertAccessToken(ctx context.Context, t *testing.T, store oauth2.TokenStore, mgr *oauth2.Manager, user, provider, wantToken string, calls *atomic.Int32, wantCalls int32) {
	t.Helper()
	cached, err := store.AccessToken(ctx, mgr, user, provider)
	if err != nil {
		t.Fatalf("AccessToken failed: %v", err)
	}
	if cached.AccessToken != wantToken || calls.Load() != wantCalls {
		t.Fatalf("got (%q, calls=%d), want (%q, %d)", cached.AccessToken, calls.Load(), wantToken, wantCalls)
	}
}

func TestTokenStoreKeychainAccessBackend(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	keychainFS := localfs.New()
	kcItem := filepath.Join(tmp, "tokens.yaml")

	store := oauth2.TokenStore{
		Config: oauth2.TokenStorageConfig{
			Refresh: oauth2.RefreshTokenConfig{Item: kcItem},
			Access:  oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenKeychain},
		},
		RO: keychainFS,
		RW: keychainFS,
	}

	tok := &xoauth2.Token{
		AccessToken:  "kc-access",
		RefreshToken: "kc-refresh",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour).UTC(),
	}
	if err := store.Save(ctx, "bob", "svc", tok); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	cached, ok, err := store.LoadAccessToken(ctx, "bob", "svc")
	if err != nil || !ok {
		t.Fatalf("LoadAccessToken = (%v, %v, %v), want ok=true", cached, ok, err)
	}
	if cached.AccessToken != "kc-access" {
		t.Errorf("AccessToken = %q, want kc-access", cached.AccessToken)
	}

	// Verify both keys are stored in the same InMemoryKeyStore item.
	ims := keys.NewInMemoryKeyStore()
	if err := ims.ReadYAML(ctx, keychainFS, kcItem); err != nil {
		t.Fatalf("ReadYAML failed: %v", err)
	}
	if _, ok := ims.Get("bob", "token:svc"); !ok {
		t.Error("expected token:svc in keychain store")
	}
	if _, ok := ims.Get("bob", "access:svc"); !ok {
		t.Error("expected access:svc in keychain store")
	}
}
