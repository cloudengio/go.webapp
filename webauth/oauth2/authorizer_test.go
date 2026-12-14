// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
)

var authorizerNow = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

// newAuthorizerStore returns a TokenStore for backend holding a valid access
// token, stale-access, that a server will reject, and a refresh token that
// the mock IdP accepts.
func newAuthorizerStore(t *testing.T, backend oauth2.AccessTokenBackend, accessStore objstore.Store, tokenType string) *oauth2.TokenStore {
	t.Helper()
	ts := &oauth2.TokenStore{
		Config:       oauth2.TokenStorageConfig{Access: oauth2.AccessTokenConfig{Backend: backend}},
		RefreshStore: objstore.NewMemory(),
		AccessStore:  accessStore,
		Now:          func() time.Time { return authorizerNow },
	}
	if err := ts.Save(t.Context(), "alice", "p", &xoauth2.Token{
		AccessToken:  "stale-access",
		RefreshToken: "refresh-1",
		TokenType:    tokenType,
		Expiry:       authorizerNow.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return ts
}

func authorizationHeader(ctx context.Context, auth *oauth2.Authorizer) (string, error) {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com", nil)
	err := auth.WithAuthorization(ctx, req)
	return req.Header.Get("Authorization"), err
}

func TestAuthorizerInvalidate(t *testing.T) {
	for _, tc := range []struct {
		name        string
		backend     oauth2.AccessTokenBackend
		accessStore objstore.Store
	}{
		{"file", oauth2.AccessTokenFile, objstore.NewMemory()},
		{"keychain", oauth2.AccessTokenKeychain, nil},
		{"none", oauth2.AccessTokenNone, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			mgr, idp := newRefreshTestManager(t)
			ts := newAuthorizerStore(t, tc.backend, tc.accessStore, "Bearer")
			auth := ts.Authorizer(ctx, mgr, "alice", "p")

			stale, err := auth.Token()
			if err != nil || stale.AccessToken != "stale-access" {
				t.Fatalf("Token: got %v, %v, want stale-access", stale, err)
			}
			if got, err := authorizationHeader(ctx, auth); err != nil || got != "Bearer stale-access" {
				t.Fatalf("first Authorization = %q, %v, want Bearer stale-access", got, err)
			}

			// A 401 for the stale token refreshes it.
			auth.Invalidate(stale)
			if got, err := authorizationHeader(ctx, auth); err != nil || got != "Bearer access-refreshed" {
				t.Fatalf("Authorization after Invalidate = %q, %v, want Bearer access-refreshed", got, err)
			}
			if calls := idp.refreshCalls(); calls != 1 {
				t.Fatalf("refresh calls = %d, want 1", calls)
			}

			// A late 401 for the same stale token does not discard the new one.
			auth.Invalidate(stale)
			tok, err := auth.Token()
			if err != nil || tok.AccessToken != "access-refreshed" {
				t.Fatalf("Token after a late Invalidate = %v, %v, want access-refreshed", tok, err)
			}
			if calls := idp.refreshCalls(); calls != 1 {
				t.Fatalf("refresh calls after a late Invalidate = %d, want 1", calls)
			}
			cached, ok, err := ts.LoadAccessToken(ctx, "alice", "p")
			if err != nil || !ok || string(cached.AccessToken) != "access-refreshed" {
				t.Fatalf("stored access token = %+v, %v, %v, want access-refreshed", cached, ok, err)
			}
		})
	}
}

func TestAuthorizerConcurrentInvalidate(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	stale, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}

	// Every request made with the stale token is rejected.
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			auth.Invalidate(stale)
			tok, err := auth.Token()
			if err == nil && tok.AccessToken != "access-refreshed" {
				err = errors.New("got " + tok.AccessToken)
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if calls := idp.refreshCalls(); calls != 1 {
		t.Errorf("refresh calls = %d, want 1", calls)
	}
}

func TestInvalidateAccessTokenConditional(t *testing.T) {
	ctx := t.Context()
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	stored := func() string {
		cached, ok, err := ts.LoadAccessToken(ctx, "alice", "p")
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return ""
		}
		return string(cached.AccessToken)
	}

	// A token other than the one stored is not removed.
	if err := ts.InvalidateAccessToken(ctx, "alice", "p", "other-access"); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != "stale-access" {
		t.Fatalf("after invalidating another token: stored %q, want stale-access", got)
	}
	if err := ts.InvalidateAccessToken(ctx, "alice", "p", "stale-access"); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != "" {
		t.Fatalf("after invalidating the stored token: stored %q, want none", got)
	}
	// Missing tokens are ignored.
	if err := ts.InvalidateAccessToken(ctx, "alice", "p", "stale-access"); err != nil {
		t.Fatalf("missing token: %v", err)
	}
	if err := ts.InvalidateAccessToken(ctx, "alice", "missing", ""); err != nil {
		t.Fatalf("missing provider: %v", err)
	}
	// An empty rejected token removes whatever is stored.
	if err := ts.Save(ctx, "alice", "p", &xoauth2.Token{AccessToken: "any-access", Expiry: authorizerNow.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := ts.InvalidateAccessToken(ctx, "alice", "p", ""); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != "" {
		t.Fatalf("after invalidating any token: stored %q, want none", got)
	}
}

// failingDeleteStore is an objstore.Store whose Delete fails while fail is set.
type failingDeleteStore struct {
	objstore.Store
	fail atomic.Bool
}

func (s *failingDeleteStore) Delete(ctx context.Context, key string, ifMatch objstore.Version) error {
	if s.fail.Load() {
		return errors.New("delete failed")
	}
	return s.Store.Delete(ctx, key, ifMatch)
}

func TestAuthorizerInvalidateFailure(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	store := &failingDeleteStore{Store: objstore.NewMemory()}
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, store, "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	stale, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}

	// The rejected token cannot be removed: it must not be used again.
	store.fail.Store(true)
	auth.Invalidate(stale)
	if tok, err := auth.Token(); err == nil {
		t.Fatalf("Token = %v, want an error while the rejected token cannot be removed", tok.AccessToken)
	}
	if calls := idp.refreshCalls(); calls != 0 {
		t.Fatalf("refresh calls = %d, want 0", calls)
	}

	// Once it can be, the next call removes it and refreshes.
	store.fail.Store(false)
	tok, err := auth.Token()
	if err != nil || tok.AccessToken != "access-refreshed" {
		t.Fatalf("Token = %v, %v, want access-refreshed", tok, err)
	}
	if calls := idp.refreshCalls(); calls != 1 {
		t.Fatalf("refresh calls = %d, want 1", calls)
	}
}

func TestAuthorizerContextAndTokenType(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "mac")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")

	stale, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := authorizationHeader(ctx, auth); err != nil || got != "MAC stale-access" {
		t.Fatalf("Authorization = %q, %v, want MAC stale-access", got, err)
	}

	// The refresh uses the request's context, not the Authorizer's.
	auth.Invalidate(stale)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := authorizationHeader(cancelled, auth); err == nil {
		t.Fatalf("Authorization with a cancelled context = %q, want an error", got)
	}
	if calls := idp.refreshCalls(); calls != 0 {
		t.Fatalf("refresh calls = %d, want 0", calls)
	}
}

// newAPIServer returns a server that rejects every request not authorized
// with access-refreshed, and echoes the body of those that are.
func newAPIServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var rejected atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer access-refreshed" {
			rejected.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &rejected
}

func TestAuthorizerTransport(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	srv, rejected := newAPIServer(t)
	client := &http.Client{Transport: auth.Transport(nil)}

	// The stale token is rejected, refreshed, and the request is sent again,
	// body included.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, bytes.NewReader([]byte("hello")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("got %v %q, want 200 hello", resp.Status, body)
	}
	if req.Header.Get("Authorization") != "" {
		t.Errorf("the caller's request was modified: %v", req.Header)
	}
	if got, calls := rejected.Load(), idp.refreshCalls(); got != 1 || calls != 1 {
		t.Errorf("rejected %d, refresh calls %d, want 1 and 1", got, calls)
	}
}

func TestAuthorizerTransportUnreplayableBody(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	srv, _ := newAPIServer(t)
	client := &http.Client{Transport: auth.Transport(nil)}

	// A body without GetBody cannot be sent again: the 401 is returned, but
	// the token is invalidated, so the next request succeeds.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, io.NopCloser(strings.NewReader("once")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %v, want 401", resp.Status)
	}
	if calls := idp.refreshCalls(); calls != 0 {
		t.Fatalf("refresh calls = %d, want 0", calls)
	}
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second request: got %v, want 200", resp.Status)
	}
	if calls := idp.refreshCalls(); calls != 1 {
		t.Fatalf("refresh calls = %d, want 1", calls)
	}
}

// blockingGetStore is an objstore.Store whose first Get of key, once it has
// read the stored value, closes entered and waits for release, so that a test
// can change what is stored, or the Authorizer's state, while a token call is
// in flight. Other Gets are not blocked. The blocked Get is released when the
// test ends, if the test has not released it, so that it does not leak.
type blockingGetStore struct {
	objstore.Store
	key         string
	calls       atomic.Int64
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
}

func newBlockingGetStore(t *testing.T, key string) *blockingGetStore {
	s := &blockingGetStore{
		Store:   objstore.NewMemory(),
		key:     key,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	t.Cleanup(s.unblock)
	return s
}

// unblock releases the blocked Get; it may be called more than once.
func (s *blockingGetStore) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *blockingGetStore) Get(ctx context.Context, key string) ([]byte, objstore.Version, error) {
	data, ver, err := s.Store.Get(ctx, key)
	if key == s.key && s.calls.Add(1) == 1 {
		close(s.entered)
		<-s.release
	}
	return data, ver, err
}

// tokenResult is the outcome of a Token call made by a goroutine, which
// reports it to the test rather than calling t.Errorf itself, since that
// goroutine may outlive the test.
type tokenResult struct {
	tok *xoauth2.Token
	err error
}

func TestAuthorizerInvalidateBeforeInFlightCommit(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	accStore := newBlockingGetStore(t, (&oauth2.TokenStore{}).AccessTokenKey("p", "alice"))
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, accStore, "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")

	done1 := make(chan tokenResult, 1)
	go func() {
		tok, err := auth.Token()
		done1 <- tokenResult{tok, err}
	}()
	<-accStore.entered

	stale, err := auth.Token()
	if err != nil || stale.AccessToken != "stale-access" {
		t.Fatalf("Token 2 = %v, %v, want stale-access", stale, err)
	}
	auth.Invalidate(stale)
	accStore.unblock()
	// The in-flight call loaded the stale token before it was rejected: it
	// must not return it.
	if r := <-done1; r.err != nil || r.tok.AccessToken != "access-refreshed" {
		t.Fatalf("in-flight Token = %v, %v, want access-refreshed", r.tok, r.err)
	}

	tok, err := auth.Token()
	if err != nil || tok.AccessToken != "access-refreshed" {
		t.Fatalf("Token after race = %v, %v, want access-refreshed", tok, err)
	}
	if calls := idp.refreshCalls(); calls != 1 {
		t.Fatalf("refresh calls = %d, want 1", calls)
	}
}

func TestAuthorizerRefreshBeforeInFlightCommit(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	accStore := newBlockingGetStore(t, (&oauth2.TokenStore{}).AccessTokenKey("p", "alice"))
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, accStore, "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")

	done1 := make(chan tokenResult, 1)
	go func() {
		tok, err := auth.Token()
		done1 <- tokenResult{tok, err}
	}()
	<-accStore.entered

	stale, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}
	auth.Invalidate(stale)

	refreshed, err := auth.Token()
	if err != nil || refreshed.AccessToken != "access-refreshed" {
		t.Fatalf("Token 3 = %v, %v, want access-refreshed", refreshed, err)
	}
	accStore.unblock()

	if r := <-done1; r.err != nil || r.tok.AccessToken != "access-refreshed" {
		t.Fatalf("in-flight Token = %v, %v, want access-refreshed", r.tok, r.err)
	}
	tok, err := auth.Token()
	if err != nil || tok.AccessToken != "access-refreshed" {
		t.Fatalf("Token after race = %v, %v, want access-refreshed", tok, err)
	}
	if calls := idp.refreshCalls(); calls != 1 {
		t.Fatalf("refresh calls = %d, want 1", calls)
	}
}

func TestAuthorizerLateInvalidateOfOlderToken(t *testing.T) {
	ctx := t.Context()
	mgr, idp := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	idp.setRefreshedAccess(func(n int) string { return fmt.Sprintf("access-refreshed-%d", n) })

	older, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}
	auth.Invalidate(older)
	newer, err := auth.Token()
	if err != nil || newer.AccessToken != "access-refreshed-1" {
		t.Fatalf("Token = %v, %v, want access-refreshed-1", newer, err)
	}

	// The newer token is rejected too, and then a late 401 for the older
	// one arrives: it must not displace the rejection of the newer one,
	// which is the one stored.
	auth.Invalidate(newer)
	auth.Invalidate(older)
	tok, err := auth.Token()
	if err != nil || tok.AccessToken != "access-refreshed-2" {
		t.Fatalf("Token = %v, %v, want access-refreshed-2: the rejected token was used again", tok, err)
	}
	if calls := idp.refreshCalls(); calls != 2 {
		t.Fatalf("refresh calls = %d, want 2", calls)
	}
}

func TestAuthorizerReissuedRejectedToken(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, objstore.NewMemory(), "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")

	stale, err := auth.Token()
	if err != nil {
		t.Fatal(err)
	}
	auth.Invalidate(stale)
	refreshed, err := auth.Token()
	if err != nil || refreshed.AccessToken != "access-refreshed" {
		t.Fatalf("Token = %v, %v, want access-refreshed", refreshed, err)
	}

	// The provider issues the rejected token again on every refresh: it must
	// not be returned.
	auth.Invalidate(refreshed)
	if tok, err := auth.Token(); err == nil {
		t.Fatalf("Token = %v, want an error since every token obtained was rejected", tok.AccessToken)
	}
}

// rejectingStore is an objstore.Store that, whenever an access token for key
// is read or written, reports it as rejected to auth, as if a server rejected
// every token while it is being obtained.
type rejectingStore struct {
	objstore.Store
	key  string
	auth atomic.Pointer[oauth2.Authorizer]
}

func (s *rejectingStore) reject(key string, data []byte) {
	auth := s.auth.Load()
	if key != s.key || auth == nil {
		return
	}
	var cached oauth2.CachedAccessToken
	if json.Unmarshal(data, &cached) != nil || len(cached.AccessToken) == 0 {
		return
	}
	auth.Invalidate(&xoauth2.Token{AccessToken: string(cached.AccessToken)})
}

func (s *rejectingStore) Get(ctx context.Context, key string) ([]byte, objstore.Version, error) {
	data, ver, err := s.Store.Get(ctx, key)
	if err == nil {
		s.reject(key, data)
	}
	return data, ver, err
}

func (s *rejectingStore) Put(ctx context.Context, key string, data []byte, opts objstore.PutOptions) (objstore.Version, error) {
	ver, err := s.Store.Put(ctx, key, data, opts)
	if err == nil {
		s.reject(key, data)
	}
	return ver, err
}

func TestAuthorizerTokenAttemptsExhausted(t *testing.T) {
	ctx := t.Context()
	mgr, _ := newRefreshTestManager(t)
	store := &rejectingStore{
		Store: objstore.NewMemory(),
		key:   (&oauth2.TokenStore{}).AccessTokenKey("p", "alice"),
	}
	ts := newAuthorizerStore(t, oauth2.AccessTokenFile, store, "Bearer")
	auth := ts.Authorizer(ctx, mgr, "alice", "p")
	store.auth.Store(auth)

	tok, err := auth.Token()
	if err == nil || !strings.Contains(err.Error(), "was rejected each of the 3 times") {
		t.Fatalf("Token = %v, %v, want an error after 3 attempts", tok, err)
	}
}
