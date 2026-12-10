// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/oauth2"
)

func noRedirectClient(jar http.CookieJar) *http.Client {
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// getLocation issues a GET for target and returns the Location of the
// resulting redirect.
func getLocation(t *testing.T, client *http.Client, target string) *url.URL {
	t.Helper()
	resp, err := client.Get(target) //nolint:gosec // G107: local httptest server URL.
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET %s: status %d, want a redirect", target, resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// codeFor follows authURL to the mock IDP and returns the code and state
// that it redirects back with.
func codeFor(t *testing.T, authURL string) (code, state string) {
	t.Helper()
	loc := getLocation(t, noRedirectClient(nil), authURL)
	return loc.Query().Get("code"), loc.Query().Get("state")
}

func mockProvider(idp *mockIDP, secret string) oauth2.ProviderConfig {
	return oauth2.ProviderConfig{
		ClientID:     idp.clientID,
		ClientSecret: secret,
		AuthURL:      idp.server.URL + "/authorize",
		TokenURL:     idp.server.URL + "/token",
		AuthStyle:    oauth2.AuthStyleInParams,
	}
}

func TestPrefixValidation(t *testing.T) {
	prov := map[string]oauth2.ProviderConfig{"g": {Provider: "google", ClientID: "cid"}}
	for _, tc := range []struct{ login, callback string }{
		{"/auth", "/auth"},
		{"/auth/", "/auth"},
		{"/", "/"},
		{"/a/{x}", "/cb"},
		{"/login", "/cb/{$}"},
		{"/log in", "/cb"},
	} {
		cfg := oauth2.Config{LoginPrefix: tc.login, CallbackPrefix: tc.callback, Providers: prov}
		if err := cfg.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
			t.Errorf("%q/%q: Validate: got %v, want ErrInvalidConfig", tc.login, tc.callback, err)
		}
		if _, err := oauth2.NewManager(t.Context(), cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
			t.Errorf("%q/%q: NewManager: got %v, want ErrInvalidConfig", tc.login, tc.callback, err)
		}
	}
	// A root callback prefix is fine provided the login prefix differs.
	cfg := oauth2.Config{LoginPrefix: "/login", CallbackPrefix: "/", Providers: prov}
	m, err := oauth2.NewManager(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m.Handler() == nil {
		t.Fatal("nil handler")
	}
}

func TestStateStoreFullStatus(t *testing.T) {
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "https://app.example",
		State:           oauth2.StateConfig{MaxPending: 2},
		Providers:       map[string]oauth2.ProviderConfig{"g": {Provider: "google", ClientID: "cid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := mgr.Handler()
	for i, want := range []int{http.StatusFound, http.StatusFound, http.StatusServiceUnavailable} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/g", nil))
		if rec.Code != want {
			t.Errorf("login %d: status %d, want %d (%s)", i, rec.Code, want, rec.Body.String())
		}
	}
}

func TestCompleteAuthRejectsBrowserBoundState(t *testing.T) {
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "https://app.example",
		Providers:       map[string]oauth2.ProviderConfig{"g": {Provider: "google", ClientID: "cid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/g", nil))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if _, err := mgr.CompleteAuth(t.Context(), state, "code", "g"); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Fatalf("CompleteAuth on a browser bound state: got %v, want ErrInvalidState", err)
	}
}

// TestOneLoginPerBrowser covers a second login started in the same browser
// superseding the first, and the removal of the binding cookie by the
// callback.
func TestOneLoginPerBrowser(t *testing.T) {
	idp := newMockIDP(t, "g-id", "g-secret", true, false)
	var authMux http.Handler
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMux.ServeHTTP(w, r)
	}))
	defer appSrv.Close()

	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: appSrv.URL,
		State:           oauth2.StateConfig{MaxPending: 1},
		Providers:       map[string]oauth2.ProviderConfig{"google": mockProvider(idp, "g-secret")},
	}, oauth2.WithInsecureStateCookie(true),
		oauth2.WithResultHandler(func(w http.ResponseWriter, _ *http.Request, res *oauth2.Result) {
			_, _ = io.WriteString(w, "ok:"+res.RedirectTo)
		}))
	if err != nil {
		t.Fatal(err)
	}
	authMux = mgr.Handler()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := noRedirectClient(jar)
	appURL, _ := url.Parse(appSrv.URL)

	// Repeated logins from the same browser each discard the previous one,
	// so they neither accumulate cookies nor fill the store (max_pending: 1).
	first := getLocation(t, client, appSrv.URL+"/oauth2/login/google?redirect=/first")
	second := getLocation(t, client, appSrv.URL+"/oauth2/login/google?redirect=/second")
	if n := len(jar.Cookies(appURL)); n != 1 {
		t.Fatalf("got %d binding cookies, want 1", n)
	}
	// A different browser is refused while the store is full.
	if resp, err := http.Get(appSrv.URL + "/oauth2/login/google"); err != nil || resp.StatusCode != http.StatusServiceUnavailable { //nolint:gosec // G107: local httptest server URL.
		t.Fatalf("login from another browser: %v %v, want 503", resp.StatusCode, err)
	}

	get := func(target string) (int, string, []string) {
		resp, err := client.Get(target) //nolint:gosec // G107: local httptest server URL.
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body), resp.Header.Values("Set-Cookie")
	}

	// The superseded login fails and leaves the newer login's cookie alone.
	status, _, setCookies := get(getLocation(t, client, first.String()).String())
	if status != http.StatusBadRequest || len(setCookies) != 0 {
		t.Fatalf("superseded login: status %d, Set-Cookie %v", status, setCookies)
	}
	status, body, setCookies := get(getLocation(t, client, second.String()).String())
	if status != http.StatusOK || body != "ok:/second" {
		t.Fatalf("callback: status %d body %q", status, body)
	}
	removal := strings.Join(setCookies, "\n")
	if !strings.Contains(removal, "Path=/") || !strings.Contains(removal, "Max-Age=0") {
		t.Errorf("binding cookie not removed at Path=/: %q", removal)
	}
	if cookies := jar.Cookies(appURL); len(cookies) != 0 {
		t.Errorf("binding cookie remains: %v", cookies)
	}
}

func TestRedirectDotSegments(t *testing.T) {
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL:  "https://app.example",
		AllowedRedirects: []string{"https://app.example/app/"},
		Providers:        map[string]oauth2.ProviderConfig{"g": {Provider: "google", ClientID: "cid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for target, ok := range map[string]bool{
		"https://app.example/app":          true,
		"https://app.example/app/home":     true,
		"https://app.example/app/../admin": false,
		"https://app.example/application":  false,
		"https://other.example/app/home":   false,
	} {
		_, err := mgr.BeginAuth(t.Context(), "g", oauth2.WithRedirectTo(target))
		if got := err == nil; got != ok {
			t.Errorf("%v: allowed %v, want %v (err %v)", target, got, ok, err)
		}
	}
}

func TestTokenParamsOnExchangeAndRefresh(t *testing.T) {
	idp := newMockIDP(t, "cid", "secret", true, false)
	prov := mockProvider(idp, "secret")
	// grant_type must not be overridden by token_params.
	prov.TokenParams = map[string]string{"audience": "api", "grant_type": "evil"}
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		Providers: map[string]oauth2.ProviderConfig{"p": prov},
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.BeginAuth(t.Context(), "p", oauth2.WithRedirectURL("http://127.0.0.1:9/cb"))
	if err != nil {
		t.Fatal(err)
	}
	code, state := codeFor(t, sess.AuthURL)
	res, err := mgr.CompleteAuth(t.Context(), state, code, "p")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Refresh(t.Context(), "p", res.Token); err != nil {
		t.Fatal(err)
	}
	idp.mu.Lock()
	forms := idp.tokenForms
	idp.mu.Unlock()
	if len(forms) != 2 {
		t.Fatalf("got %d token requests, want 2", len(forms))
	}
	for i, grant := range []string{"authorization_code", "refresh_token"} {
		if got := forms[i].Get("audience"); got != "api" {
			t.Errorf("%s: audience %q, want api", grant, got)
		}
		if got := forms[i].Get("grant_type"); got != grant {
			t.Errorf("grant_type %q, want %q", got, grant)
		}
	}
}

func TestConfigOptionsFromYAML(t *testing.T) {
	const spec = `
redirect_base_url: http://127.0.0.1:8080
redirect_query_param: next
http_timeout: 5s
state:
  cookie_name: my_state
  insecure_cookie: true
  max_pending: 1
presets:
  corp:
    provider: okta
    endpoint_vars:
      domain: corp.okta.com
    scopes: [openid]
providers:
  work:
    provider: corp
    client_id: cid
    client_secret: sec
`
	cfg, err := oauth2.ParseYAML([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, want := len(cfg.Options()), 6; got != want {
		t.Errorf("got %d options, want %d", got, want)
	}
	mgr, err := oauth2.NewManager(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := mgr.Endpoint("work")
	if got, want := ep.AuthURL, "https://corp.okta.com/oauth2/default/v1/authorize"; got != want {
		t.Errorf("auth url %q, want %q", got, want)
	}

	h := mgr.Handler()
	rec := httptest.NewRecorder()
	// An untrusted redirect under the default parameter name is ignored.
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/work?redirect=https://evil.example&next=/home", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login status %d: %s", rec.Code, rec.Body.String())
	}
	ck := rec.Header().Get("Set-Cookie")
	if !strings.HasPrefix(ck, "my_state=") || strings.Contains(ck, "Secure") {
		t.Errorf("unexpected binding cookie %q", ck)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/work", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("second login: status %d, want 503 (max_pending: 1)", rec.Code)
	}

	// browser_binding: false disables the binding cookie.
	cfg, err = oauth2.ParseYAML([]byte(`
redirect_base_url: http://127.0.0.1:8080
state:
  browser_binding: false
providers:
  g: {provider: google, client_id: cid}
`))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err = oauth2.NewManager(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/g", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("status %d, Set-Cookie %q, want a redirect without a cookie", rec.Code, rec.Header().Get("Set-Cookie"))
	}

	// Cookie names are validated.
	cfg.State.CookieName = "bad name"
	if err := cfg.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("invalid cookie name: got %v", err)
	}
}

// TestStateStoreFSSingleUse covers single use for concurrent consumers of a
// StateStore backed by a local file system, and that a state consumed by one
// StateStore cannot then be consumed by another sharing the same storage.
func TestStateStoreFSSingleUse(t *testing.T) {
	ctx := t.Context()
	root := newLocalStore(t)
	a := oauth2.NewStateStore(root, oauth2.WithStatePrefix("s"))
	b := oauth2.NewStateStore(root, oauth2.WithStatePrefix("s"))
	for i := range 10 {
		state := "state-" + string(rune('a'+i))
		if err := a.Save(ctx, state, oauth2.AuthState{Provider: "p"}); err != nil {
			t.Fatal(err)
		}
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			wins int
		)
		for range 8 {
			wg.Go(func() {
				if _, err := a.Consume(ctx, state); err == nil {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("%v consumed %d times", state, wins)
		}
		if _, err := b.Consume(ctx, state); !errors.Is(err, oauth2.ErrInvalidState) {
			t.Fatalf("%v consumed again by a second store: %v", state, err)
		}
	}
}

func TestMultiReplicaRequiresGlobalStateStore(t *testing.T) {
	ctx := t.Context()
	cfg := oauth2.Config{
		RedirectBaseURL: "https://app.example.com",
		State:           oauth2.StateConfig{MultiReplica: true},
		Providers: map[string]oauth2.ProviderConfig{
			"g": {Provider: "google", ClientID: "gid"},
		},
	}

	// Default memory store has ScopeProcess.
	if _, err := oauth2.NewManager(ctx, cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("memory store with MultiReplica: got %v, want ErrInvalidConfig", err)
	}

	// Local store has ScopeHost.
	if _, err := oauth2.NewManager(ctx, cfg, oauth2.WithStateStore(newLocalStore(t))); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("localstore with MultiReplica: got %v, want ErrInvalidConfig", err)
	}

	// Store advertising ScopeGlobal succeeds.
	globalStore := &scopeOverrideStore{Store: newLocalStore(t), scope: objstore.ScopeGlobal}
	mgr, err := oauth2.NewManager(ctx, cfg, oauth2.WithStateStore(globalStore))
	if err != nil {
		t.Fatalf("global store with MultiReplica: %v", err)
	}
	if id, ok := mgr.ClientID("g"); !ok || id != "gid" {
		t.Errorf("ClientID(g) = (%q, %v), want (%q, true)", id, ok, "gid")
	}
	if id, ok := mgr.ClientID("missing"); ok || id != "" {
		t.Errorf("ClientID(missing) = (%q, %v), want (%q, false)", id, ok, "")
	}
}

type scopeOverrideStore struct {
	objstore.Store
	scope objstore.Scope
}

func (s *scopeOverrideStore) Scope() objstore.Scope { return s.scope }
