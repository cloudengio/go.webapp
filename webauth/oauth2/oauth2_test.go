// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
)

type mockIDP struct {
	mu           sync.Mutex
	server       *httptest.Server
	requirePKCE  bool
	requireBasic bool
	clientID     string
	clientSecret string
	codes        map[string]issuedCode
	refreshCount int
	// refreshedAccess, if set, returns the access token issued by the nth
	// refresh, in place of access-refreshed.
	refreshedAccess func(n int) string
	// tokenForms records the form of every token request.
	tokenForms []url.Values
	// verifySecret, if set, replaces the comparison of client_secret
	// against clientSecret.
	verifySecret func(secret string) error
}

type issuedCode struct {
	redirectURI   string
	codeChallenge string
}

func newMockIDP(t *testing.T, clientID, clientSecret string, requirePKCE, requireBasic bool) *mockIDP {
	t.Helper()
	idp := &mockIDP{
		requirePKCE:  requirePKCE,
		requireBasic: requireBasic,
		clientID:     clientID,
		clientSecret: clientSecret,
		codes:        make(map[string]issuedCode),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", idp.handleAuthorize)
	mux.HandleFunc("POST /token", idp.handleToken)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (m *mockIDP) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != m.clientID {
		http.Error(w, "invalid client_id", http.StatusBadRequest)
		return
	}
	challenge := q.Get("code_challenge")
	if m.requirePKCE && (challenge == "" || q.Get("code_challenge_method") != "S256") {
		http.Error(w, "pkce required", http.StatusBadRequest)
		return
	}
	if !m.requirePKCE && challenge != "" {
		http.Error(w, "unexpected pkce challenge", http.StatusBadRequest)
		return
	}
	redirectURI := q.Get("redirect_uri")
	code := "auth-code-" + q.Get("state")

	m.mu.Lock()
	m.codes[code] = issuedCode{
		redirectURI:   redirectURI,
		codeChallenge: challenge,
	}
	m.mu.Unlock()

	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	tq := target.Query()
	tq.Set("code", code)
	tq.Set("state", q.Get("state"))
	target.RawQuery = tq.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound) //nolint:gosec // G710: mock IDP redirects to test client redirect_uri.
}

func (m *mockIDP) checkClientAuth(r *http.Request) (int, string) {
	cid, csec, hasBasic := r.BasicAuth()
	if m.requireBasic {
		if !hasBasic || cid != m.clientID || csec != m.clientSecret {
			return http.StatusUnauthorized, "basic auth required"
		}
		if r.PostForm.Get("client_secret") != "" {
			return http.StatusBadRequest, "client_secret must not be in body"
		}
		return 0, ""
	}
	if hasBasic {
		if cid != m.clientID || csec != m.clientSecret {
			return http.StatusUnauthorized, "invalid basic auth"
		}
		return 0, ""
	}
	if r.PostForm.Get("client_id") != m.clientID {
		return http.StatusUnauthorized, "invalid client params"
	}
	if m.verifySecret != nil {
		if err := m.verifySecret(r.PostForm.Get("client_secret")); err != nil {
			return http.StatusUnauthorized, "invalid client secret: " + err.Error()
		}
		return 0, ""
	}
	if r.PostForm.Get("client_secret") != m.clientSecret {
		return http.StatusUnauthorized, "invalid client params"
	}
	return 0, ""
}

func (m *mockIDP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.tokenForms = append(m.tokenForms, r.PostForm)
	m.mu.Unlock()
	if status, msg := m.checkClientAuth(r); status != 0 {
		http.Error(w, msg, status)
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		m.handleAuthCodeGrant(w, r)
	case "refresh_token":
		m.handleRefreshGrant(w, r)
	default:
		http.Error(w, "unsupported grant_type", http.StatusBadRequest)
	}
}

func (m *mockIDP) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := r.PostForm.Get("code")
	m.mu.Lock()
	issued, ok := m.codes[code]
	delete(m.codes, code)
	m.mu.Unlock()
	if !ok {
		http.Error(w, "unknown code", http.StatusBadRequest)
		return
	}
	if issued.redirectURI != "" && r.PostForm.Get("redirect_uri") != issued.redirectURI {
		http.Error(w, "redirect_uri mismatch", http.StatusBadRequest)
		return
	}
	if errMsg := m.verifyPKCE(issued.codeChallenge, r.PostForm.Get("code_verifier")); errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	writeTokenJSON(w, "access-1", "refresh-1")
}

func (m *mockIDP) verifyPKCE(challenge, verifier string) string {
	if !m.requirePKCE {
		if verifier != "" {
			return "unexpected code_verifier"
		}
		return ""
	}
	sum := sha256.Sum256([]byte(verifier))
	gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if gotChallenge != challenge {
		return "pkce verifier mismatch"
	}
	return ""
}

// setRefreshedAccess sets refreshedAccess.
func (m *mockIDP) setRefreshedAccess(fn func(n int) string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshedAccess = fn
}

func (m *mockIDP) handleRefreshGrant(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("refresh_token") != "refresh-1" {
		http.Error(w, "invalid refresh_token", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.refreshCount++
	access := "access-refreshed"
	if m.refreshedAccess != nil {
		access = m.refreshedAccess(m.refreshCount)
	}
	m.mu.Unlock()
	writeTokenJSON(w, access, "refresh-1")
}

func writeTokenJSON(w http.ResponseWriter, access, refresh string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    3600,
	})
}

func TestMemoryStateStore(t *testing.T) {
	ctx := t.Context()
	store := oauth2.NewMemoryStateStore(oauth2.WithMaxPendingStates(2))
	future := time.Now().Add(time.Minute)
	if err := store.Save(ctx, "a", oauth2.AuthState{Provider: "google", ExpiresAt: future}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "b", oauth2.AuthState{Provider: "schwab", ExpiresAt: future}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "c", oauth2.AuthState{Provider: "github", ExpiresAt: future}); !errors.Is(err, oauth2.ErrStateStoreFull) {
		t.Fatalf("expected ErrStateStoreFull, got %v", err)
	}
	got, err := store.Consume(ctx, "a")
	if err != nil || got.Provider != "google" {
		t.Fatalf("Consume(a) = %+v, err=%v", got, err)
	}
	if _, err := store.Consume(ctx, "a"); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on replay, got %v", err)
	}

	if err := store.Save(ctx, "expired", oauth2.AuthState{Provider: "google", ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(ctx, "expired"); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}
}

func TestStateStoreLocalStoreAndTraversal(t *testing.T) {
	ctx := t.Context()
	st := newLocalStore(t)

	store := oauth2.NewStateStore(st, oauth2.WithStatePrefix("states"))

	// Path traversal characters in state must stay safely hashed inside states/.
	state := "../../escape-attempt"
	want := oauth2.AuthState{
		Provider:    "schwab",
		Verifier:    "ver",
		RedirectURL: "https://127.0.0.1:8443/callback",
		ExpiresAt:   time.Now().Add(time.Minute),
	}
	if err := store.Save(ctx, state, want); err != nil {
		t.Fatal(err)
	}

	got, err := store.Consume(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != want.Provider || got.Verifier != want.Verifier || got.RedirectURL != want.RedirectURL {
		t.Errorf("Consume() = %+v, want %+v", got, want)
	}
	if _, err := store.Consume(ctx, state); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Errorf("expected ErrInvalidState on replay, got %v", err)
	}
}

func TestStateStoreSweep(t *testing.T) {
	ctx := t.Context()
	st := newLocalStore(t)
	store := oauth2.NewStateStore(st, oauth2.WithStatePrefix("states"))
	live := oauth2.AuthState{
		Provider:    "schwab",
		Verifier:    "ver",
		RedirectURL: "https://127.0.0.1:8443/callback",
		ExpiresAt:   time.Now().Add(time.Minute),
	}

	if err := store.Save(ctx, "short", oauth2.AuthState{Provider: "schwab", ExpiresAt: time.Now().Add(15 * time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "live", live); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	swept, err := store.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if swept != 1 {
		t.Errorf("Sweep() = %d, want 1", swept)
	}
	if _, err := store.Consume(ctx, "short"); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Errorf("expected ErrInvalidState after Sweep, got %v", err)
	}
	if _, err := store.Consume(ctx, "live"); err != nil {
		t.Errorf("expected live entry to remain after Sweep, got %v", err)
	}
	lister, ok := st.(objstore.Lister)
	if !ok {
		t.Fatal("expected localstore to implement objstore.Lister")
	}
	for k, err := range lister.List(ctx, "states") {
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("expected all state objects removed, found %s", k)
	}
}

func TestMultiProviderServerFlow(t *testing.T) {
	googleIDP := newMockIDP(t, "g-id", "g-secret", true, false)
	schwabIDP := newMockIDP(t, "s-id", "s-secret", false, true)

	var (
		mu      sync.Mutex
		results = make(map[string]*oauth2.Result)
		lastErr error
	)

	// Start proxy/auth server after wiring URL using a late-bound handler.
	var authMux http.Handler
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMux.ServeHTTP(w, r)
	}))
	defer appSrv.Close()

	pkceFalse := false
	cfg := oauth2.Config{
		RedirectBaseURL:  appSrv.URL,
		AllowedRedirects: []string{"http://app.local:3000/done"},
		Providers: map[string]oauth2.ProviderConfig{
			"google": {
				Provider:     "google",
				ClientID:     "g-id",
				ClientSecret: "g-secret",
				AuthURL:      googleIDP.server.URL + "/authorize",
				TokenURL:     googleIDP.server.URL + "/token",
				AuthStyle:    oauth2.AuthStyleInParams,
				Scopes:       []string{"openid", "email"},
				AuthParams:   map[string]string{"access_type": "offline"},
			},
			"schwab": {
				Provider:     "schwab",
				ClientID:     "s-id",
				ClientSecret: "s-secret",
				AuthURL:      schwabIDP.server.URL + "/authorize",
				TokenURL:     schwabIDP.server.URL + "/token",
				AuthStyle:    oauth2.AuthStyleInHeader,
				PKCE:         &pkceFalse,
			},
		},
	}

	mgr, err := oauth2.NewManager(t.Context(), cfg,
		oauth2.WithInsecureStateCookie(true),
		oauth2.WithResultHandler(func(w http.ResponseWriter, _ *http.Request, res *oauth2.Result) {
			mu.Lock()
			results[res.Provider] = res
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "logged-in:"+res.Provider+":"+res.RedirectTo)
		}),
		oauth2.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, _ string, err error) {
			mu.Lock()
			lastErr = err
			mu.Unlock()
			http.Error(w, err.Error(), http.StatusBadRequest)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	authMux = mgr.Handler()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}

	assertGetBody(t, client, appSrv.URL+"/oauth2/login/google?redirect="+url.QueryEscape("/dashboard"), "logged-in:google:/dashboard")
	assertGetBody(t, client, appSrv.URL+"/oauth2/login/schwab", "logged-in:schwab:")

	mu.Lock()
	gRes := results["google"]
	sRes := results["schwab"]
	mu.Unlock()

	assertInitialResult(t, "google", gRes)
	assertInitialResult(t, "schwab", sRes)
	assertRefreshAndClient(t, mgr, "schwab", sRes.Token)

	// Untrusted redirect is rejected.
	badRedir, err := client.Get(appSrv.URL + "/oauth2/login/google?redirect=" + url.QueryEscape("https://evil.example/phish"))
	if err != nil {
		t.Fatal(err)
	}
	_ = badRedir.Body.Close()
	if badRedir.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 on untrusted redirect, got %d", badRedir.StatusCode)
	}
	mu.Lock()
	gotErr := lastErr
	mu.Unlock()
	if !errors.Is(gotErr, oauth2.ErrInvalidRedirect) {
		t.Errorf("expected ErrInvalidRedirect, got %v", gotErr)
	}
}

func assertGetBody(t *testing.T, client *http.Client, targetURL, wantBody string) {
	t.Helper()
	resp, err := client.Get(targetURL) //nolint:gosec // G107: local httptest server URL.
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != wantBody {
		t.Fatalf("GET %s: status=%d body=%q, want %q", targetURL, resp.StatusCode, string(body), wantBody)
	}
}

func assertInitialResult(t *testing.T, provider string, res *oauth2.Result) {
	t.Helper()
	if res == nil || res.Token.AccessToken != "access-1" || res.Token.RefreshToken != "refresh-1" {
		t.Fatalf("unexpected %s result: %+v", provider, res)
	}
}

func assertRefreshAndClient(t *testing.T, mgr *oauth2.Manager, provider string, tok *xoauth2.Token) {
	t.Helper()
	// Verify Refresh preserves provider AuthStyle (e.g., Basic auth for Schwab).
	refreshed, err := mgr.Refresh(t.Context(), provider, tok)
	if err != nil {
		t.Fatalf("Refresh(%s) failed: %v", provider, err)
	}
	if refreshed.AccessToken != "access-refreshed" {
		t.Fatalf("refreshed.AccessToken = %q", refreshed.AccessToken)
	}
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access-refreshed" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer apiSrv.Close()

	apiClient, err := mgr.Client(t.Context(), provider, refreshed)
	if err != nil {
		t.Fatal(err)
	}
	apiResp, err := apiClient.Get(apiSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK {
		t.Errorf("api status = %d", apiResp.StatusCode)
	}
}

func TestSecurityStateMixupCookieAndErrorCallback(t *testing.T) {
	googleIDP := newMockIDP(t, "g-id", "g-secret", true, false)
	schwabIDP := newMockIDP(t, "s-id", "s-secret", false, true)

	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "http://127.0.0.1:8080",
		Providers: map[string]oauth2.ProviderConfig{
			"google": {
				Provider:     "google",
				ClientID:     "g-id",
				ClientSecret: "g-secret",
				AuthURL:      googleIDP.server.URL + "/authorize",
				TokenURL:     googleIDP.server.URL + "/token",
				AuthStyle:    oauth2.AuthStyleInParams,
			},
			"schwab": {
				Provider:     "schwab",
				ClientID:     "s-id",
				ClientSecret: "s-secret",
				AuthURL:      schwabIDP.server.URL + "/authorize",
				TokenURL:     schwabIDP.server.URL + "/token",
			},
		},
	}, oauth2.WithStateStore(newLocalStore(t), oauth2.WithStatePrefix("oauth2-states")),
		oauth2.WithInsecureStateCookie(true))
	if err != nil {
		t.Fatal(err)
	}

	handler := mgr.Handler()

	// 1. Provider mix-up on CompleteAuth.
	sess, err := mgr.BeginAuth(t.Context(), "google")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CompleteAuth(t.Context(), sess.State, "some-code", "schwab"); !errors.Is(err, oauth2.ErrProviderMismatch) {
		t.Errorf("expected ErrProviderMismatch, got %v", err)
	}

	// 2. Missing browser cookie when login started via HTTP login endpoint.
	loginReq := httptest.NewRequest(http.MethodGet, "/oauth2/login/google", nil)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("login status = %d", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")

	cbNoCookie := httptest.NewRequest(http.MethodGet, "/oauth2/callback/google?code=c&state="+url.QueryEscape(state), nil)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, cbNoCookie)
	if cbRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when browser cookie missing, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	// 3. OAuth2 authorization error query parameter consumes state and returns 400.
	sess2, err := mgr.BeginAuth(t.Context(), "google")
	if err != nil {
		t.Fatal(err)
	}
	errCB := httptest.NewRequest(http.MethodGet, "/oauth2/callback?error=access_denied&error_description=user+cancelled&state="+url.QueryEscape(sess2.State), nil)
	errRec := httptest.NewRecorder()
	handler.ServeHTTP(errRec, errCB)
	if errRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 on access_denied, got %d", errRec.Code)
	}
	if _, err := mgr.CompleteAuth(t.Context(), sess2.State, "c", ""); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Errorf("expected state to be consumed after error callback, got %v", err)
	}
}

func TestEphemeralCLILoopbackFlow(t *testing.T) {
	idp := newMockIDP(t, "cli-id", "cli-secret", true, false)

	ch := make(chan *oauth2.Result, 1)
	var mgr *oauth2.Manager
	var err error

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mgr.CallbackHandler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	mgr, err = oauth2.NewManager(t.Context(), oauth2.Config{
		Providers: map[string]oauth2.ProviderConfig{
			"google": {
				Provider:     "google",
				ClientID:     "cli-id",
				ClientSecret: "cli-secret",
				AuthURL:      idp.server.URL + "/authorize",
				TokenURL:     idp.server.URL + "/token",
				AuthStyle:    oauth2.AuthStyleInParams,
			},
		},
	}, oauth2.WithResultHandler(func(w http.ResponseWriter, _ *http.Request, res *oauth2.Result) {
		ch <- res
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	if err != nil {
		t.Fatal(err)
	}

	session, err := mgr.BeginAuth(t.Context(), "google",
		oauth2.WithRedirectURL(srv.URL+"/oauth2/callback"),
		oauth2.WithScopes("profile"),
		oauth2.WithAuthParams(map[string]string{"login_hint": "alice@example.com"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(session.AuthURL, "login_hint=alice%40example.com") {
		t.Fatalf("missing auth param in AuthURL: %s", session.AuthURL)
	}

	// Simulate user opening session.AuthURL in system browser; IDP redirects back to srv.
	resp, err := http.Get(session.AuthURL) //nolint:gosec // G107: local httptest mock server URL.
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CLI callback status = %d", resp.StatusCode)
	}

	select {
	case res := <-ch:
		if res.Provider != "google" || res.Token.AccessToken != "access-1" {
			t.Fatalf("unexpected CLI result: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for CLI token")
	}
}
