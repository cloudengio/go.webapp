// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
	"gopkg.in/yaml.v3"
)

func TestAccessTokenBackendRoundTrip(t *testing.T) {
	type doc struct {
		Backend oauth2.AccessTokenBackend `yaml:"backend" json:"backend"`
	}
	for _, want := range []oauth2.AccessTokenBackend{
		oauth2.AccessTokenFile,
		oauth2.AccessTokenKeychain,
		oauth2.AccessTokenNone,
	} {
		in := doc{Backend: want}
		jb, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("json.Marshal(%v): %v", want, err)
		}
		if !strings.Contains(string(jb), `"`+want.String()+`"`) {
			t.Fatalf("json.Marshal(%v) = %s, want string backend name", want, jb)
		}
		var outJSON doc
		if err := json.Unmarshal(jb, &outJSON); err != nil || outJSON.Backend != want {
			t.Fatalf("json roundtrip %v: out=%v err=%v", want, outJSON.Backend, err)
		}

		yb, err := yaml.Marshal(in)
		if err != nil {
			t.Fatalf("yaml.Marshal(%v): %v", want, err)
		}
		var outYAML doc
		if err := yaml.Unmarshal(yb, &outYAML); err != nil || outYAML.Backend != want {
			t.Fatalf("yaml roundtrip %v: out=%v err=%v", want, outYAML.Backend, err)
		}
	}

	var bad doc
	if err := json.Unmarshal([]byte(`{"backend":"bogus"}`), &bad); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("invalid backend json: got %v, want ErrInvalidConfig", err)
	}
	if _, err := oauth2.AccessTokenBackend(99).MarshalText(); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("invalid backend MarshalText: got %v, want ErrInvalidConfig", err)
	}
}

func TestTokenStorageConfigValidate(t *testing.T) {
	if err := (oauth2.TokenStorageConfig{}).Validate(); err != nil {
		t.Fatalf("default config Validate: %v", err)
	}
	cfg := oauth2.TokenStorageConfig{
		Access: oauth2.AccessTokenConfig{
			Backend: oauth2.AccessTokenNone,
			Dir:     "/tmp/unused",
		},
	}
	if err := cfg.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("dir with none backend: got %v, want ErrInvalidConfig", err)
	}
}

func TestTokenStoreFileBackend(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	refStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		Config: oauth2.TokenStorageConfig{
			Refresh: oauth2.RefreshTokenConfig{Item: "my-cli"},
			Access: oauth2.AccessTokenConfig{
				Backend: oauth2.AccessTokenFile,
				Dir:     dir,
			},
		},
		RefreshStore: refStore,
		Now:          func() time.Time { return now },
	}
	if got := ts.RefreshItem(); got != "my-cli" {
		t.Fatalf("RefreshItem() = %q, want my-cli", got)
	}

	tok := &xoauth2.Token{
		AccessToken:  "acc-1",
		RefreshToken: "ref-1",
		TokenType:    "Bearer",
		Expiry:       now.Add(time.Hour),
	}
	if err := ts.Save(ctx, "alice", "google", tok); err != nil {
		t.Fatal(err)
	}

	// File must exist on disk at AccessTokenFilePath with mode 0600.
	path, err := ts.AccessTokenFilePath("google", "alice")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	if mode := info.Mode().Perm(); mode != 0600 {
		t.Errorf("access file mode = %o, want 0600", mode)
	}

	ref, ok, err := ts.LoadRefreshToken(ctx, "alice", "google")
	if err != nil || !ok || ref.RefreshToken != "ref-1" {
		t.Fatalf("LoadRefreshToken = (%+v, %v, %v)", ref, ok, err)
	}
	cached, ok, err := ts.LoadAccessToken(ctx, "alice", "google")
	if err != nil || !ok || string(cached.AccessToken) != "acc-1" {
		t.Fatalf("LoadAccessToken = (%+v, %v, %v)", cached, ok, err)
	}
	cached.Clear()
}

func TestTokenStoreKeychainBackend(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	refStore := objstore.NewMemory()
	accStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		KeychainItem: "cloudeng-app",
		Config: oauth2.TokenStorageConfig{
			Access: oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenKeychain},
		},
		RefreshStore: refStore,
		AccessStore:  accStore,
		Now:          func() time.Time { return now },
	}
	if got := ts.RefreshItem(); got != "cloudeng-app-tokens" {
		t.Fatalf("RefreshItem() = %q, want cloudeng-app-tokens", got)
	}
	tok := &xoauth2.Token{
		AccessToken:  "acc-kc",
		RefreshToken: "ref-kc",
		Expiry:       now.Add(time.Hour),
	}
	if err := ts.Save(ctx, "bob", "schwab", tok); err != nil {
		t.Fatal(err)
	}
	// Access token must be stored in RefreshStore, not AccessStore.
	if accStore.Len() != 0 {
		t.Errorf("expected AccessStore unused for keychain backend, got Len=%d", accStore.Len())
	}
	if _, _, err := refStore.Get(ctx, ts.AccessTokenKey("schwab", "bob")); err != nil {
		t.Errorf("expected access token in RefreshStore: %v", err)
	}
}

func TestTokenStoreNoneBackend(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	refStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		Config: oauth2.TokenStorageConfig{
			Access: oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenNone},
		},
		RefreshStore: refStore,
		Now:          func() time.Time { return now },
	}
	if got := ts.RefreshItem(); got != "oauth2-tokens" {
		t.Fatalf("RefreshItem() = %q, want oauth2-tokens", got)
	}
	tok := &xoauth2.Token{
		AccessToken:  "acc-mem",
		RefreshToken: "ref-mem",
		Expiry:       now.Add(time.Hour),
	}
	if err := ts.Save(ctx, "carol", "google", tok); err != nil {
		t.Fatal(err)
	}
	// RefreshStore has only refresh token; access token stays in ts's memory cache.
	if refStore.Len() != 1 {
		t.Errorf("RefreshStore.Len() = %d, want 1", refStore.Len())
	}
	cached, ok, err := ts.LoadAccessToken(ctx, "carol", "google")
	if err != nil || !ok || string(cached.AccessToken) != "acc-mem" {
		t.Fatalf("LoadAccessToken = (%+v, %v, %v)", cached, ok, err)
	}
	cached.Clear()
}

func TestTokenStoreKeyIsolation(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ts := &oauth2.TokenStore{
		Config: oauth2.TokenStorageConfig{
			Access: oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenKeychain},
		},
		RefreshStore: objstore.NewMemory(),
		Now:          func() time.Time { return now },
	}
	if err := ts.Save(ctx, "c", "a:b", &xoauth2.Token{
		AccessToken: "tok-1", RefreshToken: "ref-1", Expiry: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := ts.Save(ctx, "b:c", "a", &xoauth2.Token{
		AccessToken: "tok-2", RefreshToken: "ref-2", Expiry: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	got1, ok, err := ts.LoadAccessToken(ctx, "c", "a:b")
	if err != nil || !ok || string(got1.AccessToken) != "tok-1" {
		t.Fatalf("(c, a:b) = (%+v, %v, %v)", got1, ok, err)
	}
	got2, ok, err := ts.LoadAccessToken(ctx, "b:c", "a")
	if err != nil || !ok || string(got2.AccessToken) != "tok-2" {
		t.Fatalf("(b:c, a) = (%+v, %v, %v)", got2, ok, err)
	}
}

func TestTokenStoreRefreshAndTokenSource(t *testing.T) {
	ctx := t.Context()
	idp := newMockIDP(t, "cid", "csecret", true, false)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	mgr, err := oauth2.NewManager(ctx, oauth2.Config{
		RedirectBaseURL: "https://app.example.com",
		Providers: map[string]oauth2.ProviderConfig{
			"p": {
				ClientID:     "cid",
				ClientSecret: "csecret",
				AuthURL:      idp.server.URL + "/authorize",
				TokenURL:     idp.server.URL + "/token",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  objstore.NewMemory(),
		Now:          func() time.Time { return now },
	}

	// Seed an expired access token and an initial refresh token.
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{
		AccessToken:  "stale-acc",
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		Expiry:       now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	tokSrc := ts.TokenSource(ctx, mgr, "alice", "p")
	tok, err := tokSrc.Token()
	if err != nil {
		t.Fatalf("Token(): %v", err)
	}
	if tok.AccessToken == "" || tok.AccessToken == "stale-acc" {
		t.Errorf("expected refreshed access token, got %q", tok.AccessToken)
	}
	if got := idp.refreshCalls(); got != 1 {
		t.Errorf("refreshCount = %d, want 1", got)
	}

	// Subsequent call hits cached access token without calling IdP again.
	cached, err := ts.AccessToken(ctx, mgr, "alice", "p")
	if err != nil {
		t.Fatal(err)
	}
	defer cached.Clear()
	if string(cached.AccessToken) != tok.AccessToken {
		t.Errorf("cached AccessToken = %q, want %q", string(cached.AccessToken), tok.AccessToken)
	}
	if got := idp.refreshCalls(); got != 1 {
		t.Errorf("refreshCount after cache hit = %d, want 1", got)
	}

	// Refresh store holds the stored refresh token.
	refTok, ok, err := ts.LoadRefreshToken(ctx, "alice", "p")
	if err != nil || !ok || refTok.RefreshToken != "refresh-1" {
		t.Errorf("stored refresh token = (%+v, %v, %v)", refTok, ok, err)
	}
}

func TestTokenStoreConcurrentRefresh(t *testing.T) {
	ctx := t.Context()
	idp := newMockIDP(t, "cid", "csecret", true, false)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	mgr, err := oauth2.NewManager(ctx, oauth2.Config{
		RedirectBaseURL: "https://app.example.com",
		Providers: map[string]oauth2.ProviderConfig{
			"p": {
				ClientID:     "cid",
				ClientSecret: "csecret",
				AuthURL:      idp.server.URL + "/authorize",
				TokenURL:     idp.server.URL + "/token",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  objstore.NewMemory(),
		Now:          func() time.Time { return now },
	}
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{
		AccessToken:  "expired",
		RefreshToken: "refresh-1",
		Expiry:       now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		tokens []string
	)
	for range workers {
		wg.Go(func() {
			tok, err := ts.AccessToken(ctx, mgr, "alice", "p")
			if err != nil {
				t.Errorf("AccessToken: %v", err)
				return
			}
			mu.Lock()
			tokens = append(tokens, string(tok.AccessToken))
			mu.Unlock()
			tok.Clear()
		})
	}
	wg.Wait()

	if len(tokens) != workers {
		t.Fatalf("got %d tokens, want %d", len(tokens), workers)
	}
	for _, tok := range tokens {
		if tok != tokens[0] || tok == "expired" || tok == "" {
			t.Errorf("unexpected token %q across concurrent callers (%v)", tok, tokens)
		}
	}
	if got := idp.refreshCalls(); got != 1 {
		t.Errorf("refreshCount = %d, want 1 under concurrent callers", got)
	}
}

func newRefreshTestManager(t *testing.T) (*oauth2.Manager, *mockIDP) {
	t.Helper()
	idp := newMockIDP(t, "cid", "csecret", true, false)
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "https://app.example.com",
		Providers: map[string]oauth2.ProviderConfig{
			"p": {
				ClientID:     "cid",
				ClientSecret: "csecret",
				AuthURL:      idp.server.URL + "/authorize",
				TokenURL:     idp.server.URL + "/token",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return mgr, idp
}

func TestTokenStoreRefreshSaveErrorReturnsToken(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	base := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		RefreshStore: base,
		AccessStore:  objstore.NewMemory(),
		Now:          func() time.Time { return now },
	}
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{
		RefreshToken: "refresh-1",
	}); err != nil {
		t.Fatal(err)
	}

	// Fail subsequent refresh puts while letting leases succeed.
	ts.RefreshStore = &putFailStore{
		Store: base,
		shouldFail: func(key string) bool {
			return strings.Contains(key, "/refresh")
		},
	}
	tok, err := ts.Refresh(ctx, mgr, "alice", "p")
	if err == nil || tok == nil || tok.AccessToken == "" {
		t.Fatalf("Refresh() = (%+v, %v), want both token and save error", tok, err)
	}
}

func TestTokenStoreAccessSaveErrorNonFatal(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore: &putFailStore{
			Store:      objstore.NewMemory(),
			shouldFail: func(string) bool { return true },
		},
		Now: func() time.Time { return now },
	}
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{
		RefreshToken: "refresh-1",
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := ts.AccessToken(ctx, mgr, "alice", "p")
	if err != nil || tok == nil || len(tok.AccessToken) == 0 {
		t.Fatalf("AccessToken() = (%+v, %v), want usable token with non-fatal cache error", tok, err)
	}
	tok.Clear()
}

func TestTokenStoreCorruptCacheTriggersRefresh(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	accStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  accStore,
		Now:          func() time.Time { return now },
	}
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{
		RefreshToken: "refresh-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := accStore.Put(ctx, ts.AccessTokenKey("p", "alice"), []byte("{not-json"), objstore.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	tok, err := ts.AccessToken(ctx, mgr, "alice", "p")
	if err != nil || len(tok.AccessToken) == 0 {
		t.Fatalf("AccessToken() with corrupt cache = (%+v, %v)", tok, err)
	}
	tok.Clear()
}

func TestTokenStoreProviderMismatchRejected(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	accStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  accStore,
		Now:          func() time.Time { return now },
	}
	if _, err := accStore.Put(ctx, ts.AccessTokenKey("p", "alice"), []byte(`{"provider":"other","access_token":"abc"}`), objstore.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AccessToken(ctx, mgr, "alice", "p"); err == nil {
		t.Fatal("expected error for provider mismatch")
	}
}

type putFailStore struct {
	objstore.Store
	shouldFail func(key string) bool
}

func (p *putFailStore) Put(ctx context.Context, key string, data []byte, opts objstore.PutOptions) (objstore.Version, error) {
	if p.shouldFail != nil && p.shouldFail(key) {
		return "", errors.New("injected put failure")
	}
	return p.Store.Put(ctx, key, data, opts)
}

func (m *mockIDP) refreshCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshCount
}

// checkHasTokens checks what HasRefreshToken and HasValidAccessToken report.
func checkHasTokens(t *testing.T, ts *oauth2.TokenStore, when string, wantRef, wantAcc bool) {
	t.Helper()
	ctx := t.Context()
	if got, err := ts.HasRefreshToken(ctx, "alice", "p"); err != nil || got != wantRef {
		t.Errorf("HasRefreshToken %s = (%v, %v), want (%v, nil)", when, got, err, wantRef)
	}
	if got, err := ts.HasValidAccessToken(ctx, "alice", "p"); err != nil || got != wantAcc {
		t.Errorf("HasValidAccessToken %s = (%v, %v), want (%v, nil)", when, got, err, wantAcc)
	}
}

func TestTokenStoreHasTokens(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  objstore.NewMemory(),
		Now:          func() time.Time { return now },
	}
	checkHasTokens(t, ts, "before Save", false, false)

	tok := &xoauth2.Token{
		AccessToken:  "acc-1",
		RefreshToken: "ref-1",
		TokenType:    "Bearer",
		Expiry:       now.Add(time.Hour),
	}
	if err := ts.Save(ctx, "alice", "p", tok); err != nil {
		t.Fatal(err)
	}
	checkHasTokens(t, ts, "after Save", true, true)

	// An expired access token is not valid, but is not removed, and the
	// refresh token remains.
	now = now.Add(2 * time.Hour)
	checkHasTokens(t, ts, "after expiry", true, false)
	if _, ok, _ := ts.LoadAccessToken(ctx, "alice", "p"); !ok {
		t.Error("HasValidAccessToken removed the expired token")
	}

	// LoadRefreshToken must still return the token after the refactor.
	ref, ok, err := ts.LoadRefreshToken(ctx, "alice", "p")
	if err != nil || !ok || ref.RefreshToken != "ref-1" {
		t.Fatalf("LoadRefreshToken = (%+v, %v, %v)", ref, ok, err)
	}
}

func TestTokenStoreHasTokensErrors(t *testing.T) {
	ctx := t.Context()
	accStore := objstore.NewMemory()
	ts := &oauth2.TokenStore{
		RefreshStore: objstore.NewMemory(),
		AccessStore:  accStore,
	}
	if _, err := accStore.Put(ctx, ts.AccessTokenKey("q", "alice"), []byte(`{"provider":"other","access_token":"abc"}`), objstore.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := ts.HasValidAccessToken(ctx, "alice", "q"); err == nil || ok {
		t.Fatalf("HasValidAccessToken with provider mismatch = (%v, %v), want error", ok, err)
	}

	// Overwrite a saved refresh record with records that must be refused.
	refStore := objstore.NewMemory()
	ts = &oauth2.TokenStore{RefreshStore: refStore, AccessStore: objstore.NewMemory()}
	if err := ts.Save(ctx, "alice", "q", &xoauth2.Token{RefreshToken: "ref"}); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k, err := range refStore.List(ctx, "") {
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if len(keys) != 1 {
		t.Fatalf("expected one refresh record, got %v", keys)
	}
	for _, tc := range []struct{ name, data string }{
		{"provider mismatch", `{"provider":"other","refresh_token":"YWJj"}`},
		{"corrupt record", `{"refresh_token":"YWJj",`},
	} {
		if _, err := refStore.Put(ctx, keys[0], []byte(tc.data), objstore.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		if ok, err := ts.HasRefreshToken(ctx, "alice", "q"); err == nil || ok {
			t.Errorf("HasRefreshToken with %s = (%v, %v), want error", tc.name, ok, err)
		}
	}

	noStore := &oauth2.TokenStore{}
	if _, err := noStore.HasRefreshToken(ctx, "alice", "p"); err == nil {
		t.Fatal("expected error when no refresh store is configured")
	}
}
