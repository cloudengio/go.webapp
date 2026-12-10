// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/file/objstore"
	"cloudeng.io/file/objstore/localstore"
	"cloudeng.io/webapp/webauth/oauth2"
	xoauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
	"gopkg.in/yaml.v3"
)

func newLocalStore(t *testing.T) objstore.Store {
	t.Helper()
	st, err := localstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestPresetsMatchXOAuth2Endpoints(t *testing.T) {
	for name, want := range map[string]xoauth2.Endpoint{
		"amazon":         endpoints.Amazon,
		"apple":          endpoints.Apple,
		"dropbox":        endpoints.Dropbox,
		"github":         endpoints.GitHub,
		"gitlab":         endpoints.GitLab,
		"google":         endpoints.Google,
		"microsoft":      endpoints.AzureAD("common"),
		"microsoft-live": endpoints.Microsoft,
		"slack":          endpoints.Slack,
		"spotify":        endpoints.Spotify,
	} {
		mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
			Providers: map[string]oauth2.ProviderConfig{
				"p": {Provider: name, ClientID: "cid", ClientSecret: "secret"},
			},
		})
		if err != nil {
			t.Fatalf("%v: %v", name, err)
		}
		got, _ := mgr.Endpoint("p")
		if got.AuthURL != want.AuthURL || got.TokenURL != want.TokenURL {
			t.Errorf("%v: got %v %v, want %v %v", name, got.AuthURL, got.TokenURL, want.AuthURL, want.TokenURL)
		}
	}
}

func TestEndpointVars(t *testing.T) {
	endpoint := func(p oauth2.ProviderConfig) (xoauth2.Endpoint, error) {
		p.ClientID = "cid"
		mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{Providers: map[string]oauth2.ProviderConfig{"p": p}})
		if err != nil {
			return xoauth2.Endpoint{}, err
		}
		ep, _ := mgr.Endpoint("p")
		return ep, nil
	}
	for _, tc := range []struct {
		cfg  oauth2.ProviderConfig
		want string
	}{
		{oauth2.ProviderConfig{Provider: "microsoft"}, endpoints.AzureAD("common").AuthURL},
		{oauth2.ProviderConfig{Provider: "microsoft", EndpointVars: map[string]string{"tenant": "contoso.onmicrosoft.com"}},
			endpoints.AzureAD("contoso.onmicrosoft.com").AuthURL},
		{oauth2.ProviderConfig{Provider: "okta", EndpointVars: map[string]string{"domain": "corp.okta.com"}},
			"https://corp.okta.com/oauth2/default/v1/authorize"},
		{oauth2.ProviderConfig{Provider: "okta", EndpointVars: map[string]string{"domain": "corp.okta.com", "authorization_server": "aus1"}},
			"https://corp.okta.com/oauth2/aus1/v1/authorize"},
		{oauth2.ProviderConfig{Provider: "auth0", EndpointVars: map[string]string{"domain": "corp.us.auth0.com"}},
			"https://corp.us.auth0.com/authorize"},
	} {
		ep, err := endpoint(tc.cfg)
		if err != nil {
			t.Errorf("%+v: %v", tc.cfg, err)
			continue
		}
		if ep.AuthURL != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.cfg, ep.AuthURL, tc.want)
		}
	}

	for _, p := range []oauth2.ProviderConfig{
		{Provider: "okta"}, // domain is required.
		{Provider: "microsoft", EndpointVars: map[string]string{"tenant": "evil.com/x"}},
		{Provider: "auth0", EndpointVars: map[string]string{"domain": "user@evil.com"}},
	} {
		if _, err := endpoint(p); !errors.Is(err, oauth2.ErrInvalidConfig) {
			t.Errorf("%+v: got %v, want ErrInvalidConfig", p, err)
		}
	}
	if _, err := endpoint(oauth2.ProviderConfig{Provider: "okta"}); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Errorf("missing endpoint variable not named in %v", err)
	}
}

// formPostManager returns a Manager and its handler for a mock provider
// that uses response_mode form_post, along with a query mode provider.
func formPostManager(t *testing.T, idp *mockIDP, onResult func(*oauth2.Result), onError func(error)) *oauth2.Manager {
	t.Helper()
	fp := mockProvider(idp, idp.clientSecret)
	fp.ResponseMode = oauth2.ResponseModeFormPost
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "https://app.example",
		Providers: map[string]oauth2.ProviderConfig{
			"fp":    fp,
			"query": mockProvider(idp, idp.clientSecret),
		},
	}, oauth2.WithResultHandler(func(w http.ResponseWriter, _ *http.Request, res *oauth2.Result) {
		onResult(res)
		w.WriteHeader(http.StatusOK)
	}), oauth2.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, _ string, err error) {
		onError(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
	}))
	if err != nil {
		t.Fatal(err)
	}
	return mgr
}

// startLogin runs the login handler for provider and returns the authorization
// URL and binding cookie.
func startLogin(t *testing.T, h http.Handler, provider string) (*url.URL, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth2/login/"+provider, nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login %v: status %d: %s", provider, rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login %v: got %d cookies", provider, len(cookies))
	}
	return loc, cookies[0]
}

func postCallback(h http.Handler, provider string, form url.Values, ck *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth2/callback/"+provider, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if ck != nil {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// assertFormPostCookieRemoved checks that a form_post binding cookie is
// removed with the attributes it was set with.
func assertFormPostCookieRemoved(t *testing.T, removed []*http.Cookie) {
	t.Helper()
	if len(removed) != 1 || removed[0].MaxAge >= 0 ||
		removed[0].SameSite != http.SameSiteNoneMode || !removed[0].Secure || removed[0].Path != "/" {
		t.Errorf("form_post binding cookie removal: %+v", removed)
	}
}

func TestFormPostCallback(t *testing.T) {
	idp := newMockIDP(t, "cid", "secret", true, false)
	var (
		result  *oauth2.Result
		lastErr error
	)
	mgr := formPostManager(t, idp, func(r *oauth2.Result) { result = r }, func(err error) { lastErr = err })
	h := mgr.Handler()

	authURL, ck := startLogin(t, h, "fp")
	if got := authURL.Query().Get("response_mode"); got != "form_post" {
		t.Errorf("response_mode %q, want form_post", got)
	}
	if ck.SameSite != http.SameSiteNoneMode || !ck.Secure {
		t.Errorf("form_post binding cookie must be SameSite=None and Secure: %+v", ck)
	}
	code, state := codeFor(t, authURL.String())
	form := url.Values{"code": {code}, "state": {state}, "user": {`{"name":{"firstName":"A"}}`}}
	rec := postCallback(h, "fp", form, ck)
	if rec.Code != http.StatusOK {
		t.Fatalf("form_post callback: status %d: %s", rec.Code, rec.Body.String())
	}
	assertFormPostCookieRemoved(t, rec.Result().Cookies())
	if result == nil || result.Token.AccessToken != "access-1" || result.CallbackValues.Get("user") == "" {
		t.Fatalf("unexpected result %+v", result)
	}
	if result.CallbackValues.Has("code") || result.CallbackValues.Has("state") {
		t.Errorf("CallbackValues includes code or state: %v", result.CallbackValues)
	}

	// Without the binding cookie the callback fails.
	authURL, _ = startLogin(t, h, "fp")
	code, state = codeFor(t, authURL.String())
	if rec := postCallback(h, "fp", url.Values{"code": {code}, "state": {state}}, nil); rec.Code != http.StatusBadRequest || !errors.Is(lastErr, oauth2.ErrInvalidState) {
		t.Errorf("callback without cookie: status %d, err %v", rec.Code, lastErr)
	}

	// A POST callback for a query mode provider is rejected.
	authURL, ck = startLogin(t, h, "query")
	code, state = codeFor(t, authURL.String())
	if rec := postCallback(h, "query", url.Values{"code": {code}, "state": {state}}, ck); rec.Code != http.StatusBadRequest || !errors.Is(lastErr, oauth2.ErrInvalidState) {
		t.Errorf("POST callback for query provider: status %d, err %v", rec.Code, lastErr)
	}

}

func TestFormPostConfiguration(t *testing.T) {
	idp := newMockIDP(t, "cid", "secret", true, false)

	// form_post cannot be used with an insecure state cookie.
	fp := mockProvider(idp, "secret")
	fp.ResponseMode = oauth2.ResponseModeFormPost
	if _, err := oauth2.NewManager(t.Context(), oauth2.Config{
		Providers: map[string]oauth2.ProviderConfig{"fp": fp},
	}, oauth2.WithInsecureStateCookie(true)); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("form_post with insecure cookie: got %v, want ErrInvalidConfig", err)
	}

	// POST callbacks are not accepted when no provider uses form_post.
	mgr, err := oauth2.NewManager(t.Context(), oauth2.Config{
		RedirectBaseURL: "https://app.example",
		Providers:       map[string]oauth2.ProviderConfig{"query": mockProvider(idp, "secret")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := postCallback(mgr.Handler(), "query", url.Values{}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST without form_post providers: status %d, want 405", rec.Code)
	}
}

func newP256KeyPEM(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// verifyES256 verifies an ES256 JWT and returns its header and claims.
func verifyES256(token string, pub *ecdsa.PublicKey) (header, claims map[string]any, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("not a JWT: %q", token)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, nil, fmt.Errorf("bad signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, nil, fmt.Errorf("signature verification failed")
	}
	for i, dst := range []*map[string]any{&header, &claims} {
		data, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(data, dst); err != nil {
			return nil, nil, err
		}
	}
	return header, claims, nil
}

// appleSecretVerifier returns a function that verifies the client secrets
// generated for TestClientSecretJWT and records them in secrets.
func appleSecretVerifier(pub *ecdsa.PublicKey, secrets *[]string) func(string) error {
	return func(secret string) error {
		header, claims, err := verifyES256(secret, pub)
		if err != nil {
			return err
		}
		if header["kid"] != "ABC123DEFG" || header["alg"] != "ES256" {
			return fmt.Errorf("unexpected header %v", header)
		}
		if claims["iss"] != "TEAM123456" || claims["sub"] != "com.example.service" || claims["aud"] != "https://appleid.apple.com" {
			return fmt.Errorf("unexpected claims %v", claims)
		}
		iat, exp := claims["iat"].(float64), claims["exp"].(float64)
		if exp-iat != (15 * time.Minute).Seconds() {
			return fmt.Errorf("unexpected lifetime %v", exp-iat)
		}
		*secrets = append(*secrets, secret)
		return nil
	}
}

func TestClientSecretJWT(t *testing.T) {
	key, keyPEM := newP256KeyPEM(t)
	ctx := keys.ContextWithKey(t.Context(), keys.NewInfo("", "apple-key", keyPEM))

	idp := newMockIDP(t, "com.example.service", "", true, false)
	var secrets []string
	idp.verifySecret = appleSecretVerifier(&key.PublicKey, &secrets)

	cfg, err := oauth2.ParseYAML(fmt.Appendf(nil, `
providers:
  apple:
    provider: apple
    client_id: com.example.service
    auth_url: %[1]s/authorize
    token_url: %[1]s/token
    client_secret_jwt:
      key: {key_id: apple-key}
      kid: ABC123DEFG
      issuer: TEAM123456
      ttl: 15m
`, idp.server.URL))
	if err != nil {
		t.Fatal(err)
	}
	// The key must be in the context's key store.
	if _, err := oauth2.NewManager(t.Context(), cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("missing key: got %v, want ErrInvalidConfig", err)
	}
	mgr, err := oauth2.NewManager(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.BeginAuth(ctx, "apple", oauth2.WithRedirectURL("https://app.example/cb"))
	if err != nil {
		t.Fatal(err)
	}
	code, state := codeFor(t, sess.AuthURL)
	res, err := mgr.CompleteAuth(ctx, state, code, "apple")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Refresh(ctx, "apple", res.Token); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 2 || secrets[0] != secrets[1] {
		t.Errorf("expected the same cached JWT for both requests, got %d secrets", len(secrets))
	}

	// The generated secret replaces any static secret and the preset's
	// response_mode is form_post.
	if !strings.Contains(sess.AuthURL, "response_mode=form_post") {
		t.Errorf("apple auth URL lacks response_mode=form_post: %v", sess.AuthURL)
	}
}

// TestClientKeyWithClientSecretJWT covers Sign in with Apple configured from
// a key store: the client_id comes from a client_key entry with no token, and
// must become the generated JWT's sub claim.
func TestClientKeyWithClientSecretJWT(t *testing.T) {
	key, keyPEM := newP256KeyPEM(t)
	idp := newMockIDP(t, "com.example.service", "", true, false)
	var secrets []string
	idp.verifySecret = appleSecretVerifier(&key.PublicKey, &secrets)

	cfg, err := oauth2.ParseYAML(fmt.Appendf(nil, `
providers:
  apple:
    provider: apple
    client_key: {key_id: apple-client}
    auth_url: %[1]s/authorize
    token_url: %[1]s/token
    client_secret_jwt:
      key: {key_id: apple-key}
      kid: ABC123DEFG
      issuer: TEAM123456
      ttl: 15m
`, idp.server.URL))
	if err != nil {
		t.Fatal(err)
	}
	newCtx := func(clientSecret []byte) context.Context {
		ks := keys.NewInMemoryKeyStore()
		ks.Add(keys.NewInfo("", "apple-key", keyPEM))
		ks.Add(oauth2.NewClientKeyInfo("", "apple-client", "com.example.service", clientSecret))
		return keys.ContextWithKeyStore(t.Context(), ks)
	}

	ctx := newCtx(nil)
	mgr, err := oauth2.NewManager(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.BeginAuth(ctx, "apple", oauth2.WithRedirectURL("https://app.example/cb"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sess.AuthURL, "client_id=com.example.service") {
		t.Errorf("auth URL lacks the key store's client_id: %v", sess.AuthURL)
	}
	code, state := codeFor(t, sess.AuthURL)
	if _, err := mgr.CompleteAuth(ctx, state, code, "apple"); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 1 {
		t.Errorf("got %d verified client secret JWTs, want 1", len(secrets))
	}

	// A static secret in the client_key entry conflicts with the generated one.
	if _, err := oauth2.NewManager(newCtx([]byte("static")), cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("client_key token with client_secret_jwt: got %v, want ErrInvalidConfig", err)
	}

	// A client_secret_jwt in a custom preset is inherited by a provider
	// that sets only client_key.
	cfg, err = oauth2.ParseYAML(fmt.Appendf(nil, `
presets:
  corp-apple:
    provider: apple
    auth_url: %[1]s/authorize
    token_url: %[1]s/token
    client_secret_jwt:
      key: {key_id: apple-key}
      kid: ABC123DEFG
      issuer: TEAM123456
      ttl: 15m
providers:
  apple:
    provider: corp-apple
    client_key: {key_id: apple-client}
`, idp.server.URL))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err = oauth2.NewManager(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err = mgr.BeginAuth(ctx, "apple", oauth2.WithRedirectURL("https://app.example/cb"))
	if err != nil {
		t.Fatal(err)
	}
	code, state = codeFor(t, sess.AuthURL)
	if _, err := mgr.CompleteAuth(ctx, state, code, "apple"); err != nil {
		t.Fatalf("inherited client_secret_jwt: %v", err)
	}
	if len(secrets) != 2 {
		t.Errorf("got %d verified client secret JWTs, want 2", len(secrets))
	}
}

func TestClientSecretValidation(t *testing.T) {
	// Incomplete client_secret_jwt configurations are rejected.
	for _, jc := range []oauth2.ClientSecretJWTConfig{
		{Issuer: "T"},
		{Key: keys.KeySpec{ID: "apple-key"}},
		{Key: keys.KeySpec{ID: "apple-key"}, Issuer: "T", TTL: time.Second},
	} {
		p := oauth2.ProviderConfig{Provider: "apple", ClientID: "cid", ClientSecretJWT: &jc}
		if err := p.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
			t.Errorf("%+v: got %v, want ErrInvalidConfig", jc, err)
		}
	}
	both := oauth2.ProviderConfig{Provider: "google", ClientID: "cid", ClientSecret: "s",
		ClientSecretKey: &keys.KeySpec{ID: "k"}}
	if err := both.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("client_secret and client_secret_key: got %v, want ErrInvalidConfig", err)
	}
	for _, bad := range []oauth2.ProviderConfig{
		{Provider: "google", ClientKey: &keys.KeySpec{}},
		{Provider: "google", ClientID: "cid", ClientKey: &keys.KeySpec{ID: "k"}},
		{Provider: "google", ClientSecret: "s", ClientKey: &keys.KeySpec{ID: "k"}},
		{Provider: "google", ClientKey: &keys.KeySpec{ID: "k"}, ClientSecretKey: &keys.KeySpec{ID: "s"}},
	} {
		if err := bad.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
			t.Errorf("%+v: got %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func TestClientKeyFormat(t *testing.T) {
	const keyYAML = `
- key_id: schwab-oauth
  user: trader
  token: "secret-from-keyinfo\n"
  extra:
    client_id: cid-from-keyinfo
- key_id: pkce-public
  extra:
    client_id: public-cid
- key_id: missing-extra
  token: only-secret
`
	var ks keys.InMemoryKeyStore
	if err := yaml.Unmarshal([]byte(keyYAML), &ks); err != nil {
		t.Fatalf("yaml.Unmarshal InMemoryKeyStore: %v", err)
	}

	constructed := oauth2.NewClientKeyInfo("u", "built", "built-cid", []byte("built-secret"))
	data, err := json.Marshal(constructed)
	if err != nil {
		t.Fatal(err)
	}
	var roundTripped keys.Info
	if err := json.Unmarshal(data, &roundTripped); err != nil {
		t.Fatal(err)
	}
	cid, sec, err := oauth2.ClientCredentialsFromKeyInfo(roundTripped)
	if err != nil || cid != "built-cid" || string(sec) != "built-secret" {
		t.Fatalf("ClientCredentialsFromKeyInfo = (%q, %q, %v)", cid, sec, err)
	}

	missingInfo, _ := ks.Get("", "missing-extra")
	if _, _, err := oauth2.ClientCredentialsFromKeyInfo(missingInfo); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("missing extra: got %v, want ErrInvalidConfig", err)
	}

	pubInfo, _ := ks.Get("", "pkce-public")
	pubID, pubSec, err := oauth2.ClientCredentialsFromKeyInfo(pubInfo)
	if err != nil || pubID != "public-cid" || len(pubSec) != 0 {
		t.Errorf("pkce-public = (%q, %q, %v)", pubID, pubSec, err)
	}
}

func TestClientKeyFlow(t *testing.T) {
	const keyYAML = `
- key_id: schwab-oauth
  user: trader
  token: "secret-from-keyinfo\n"
  extra:
    client_id: cid-from-keyinfo
`
	var ks keys.InMemoryKeyStore
	if err := yaml.Unmarshal([]byte(keyYAML), &ks); err != nil {
		t.Fatalf("yaml.Unmarshal InMemoryKeyStore: %v", err)
	}

	idp := newMockIDP(t, "cid-from-keyinfo", "secret-from-keyinfo", false, true)
	provYAML := fmt.Sprintf(`
providers:
  schwab:
    provider: schwab
    auth_url: %s/authorize
    token_url: %s/token
    client_key:
      key_id: schwab-oauth
      user: trader
`, idp.server.URL, idp.server.URL)

	cfg, err := oauth2.ParseYAML([]byte(provYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oauth2.NewManager(context.Background(), cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("expected error without keystore, got %v", err)
	}

	ctx := keys.ContextWithKeyStore(t.Context(), &ks)
	mgr, err := oauth2.NewManager(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.BeginAuth(ctx, "schwab", oauth2.WithRedirectURL("http://127.0.0.1:9/cb"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sess.AuthURL, "client_id=cid-from-keyinfo") {
		t.Fatalf("AuthURL missing client_id from key_info: %s", sess.AuthURL)
	}
	code, state := codeFor(t, sess.AuthURL)
	res, err := mgr.CompleteAuth(ctx, state, code, "schwab")
	if err != nil {
		t.Fatal(err)
	}
	if res.Token.AccessToken == "" {
		t.Errorf("expected access token, got empty")
	}
}

func TestClientCredentialsConfigYAML(t *testing.T) {
	const rawYAML = `
client_id: cli-client-id
client_secret: cli-client-secret
`
	var creds oauth2.ClientCredentialsConfig
	parser := cmdyaml.NewParser(cmdyaml.WithStrictFields(true))
	if err := parser.Parse(&creds, []byte(rawYAML)); err != nil {
		t.Fatalf("Parse YAML: %v", err)
	}
	if err := creds.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if s := creds.String(); strings.Contains(s, "cli-client-secret") || !strings.Contains(s, "****") {
		t.Errorf("String() did not redact secret: %q", s)
	}

	ki, err := creds.KeyInfo("alice")
	if err != nil {
		t.Fatalf("KeyInfo: %v", err)
	}
	assertKeyInfoCreds(t, ki, "alice", "cli-client-id", "cli-client-id", "cli-client-secret")

	kiNamed, err := creds.KeyInfoWithID("alice", "schwab-oauth")
	if err != nil {
		t.Fatalf("KeyInfoWithID: %v", err)
	}
	assertKeyInfoCreds(t, kiNamed, "alice", "schwab-oauth", "cli-client-id", "cli-client-secret")

	// The key infos hold their own copies of the secret.
	creds.Clear()
	if want := make([]byte, len("cli-client-secret")); !bytes.Equal(creds.ClientSecret, want) {
		t.Errorf("Clear did not zero the client secret: %q", []byte(creds.ClientSecret))
	}
	assertKeyInfoCreds(t, kiNamed, "alice", "schwab-oauth", "cli-client-id", "cli-client-secret")

	if _, err := (oauth2.ClientCredentialsConfig{ClientSecret: keys.TokenBytes("only")}).KeyInfo("alice"); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Errorf("expected ErrInvalidConfig for missing client_id, got %v", err)
	}
}

func TestClientCredentialsConfigJSON(t *testing.T) {
	const rawJSON = `{"key_id":"google-oauth","client_id":"g-id","client_secret":"g-sec"}`
	var fromJSON oauth2.ClientCredentialsConfig
	if err := json.Unmarshal([]byte(rawJSON), &fromJSON); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	ki, err := fromJSON.KeyInfo("bob")
	if err != nil {
		t.Fatalf("KeyInfo from JSON: %v", err)
	}
	assertKeyInfoCreds(t, ki, "bob", "google-oauth", "g-id", "g-sec")
}

func assertKeyInfoCreds(t *testing.T, ki keys.Info, wantUser, wantKeyID, wantCID, wantSecret string) {
	t.Helper()
	if ki.User != wantUser || ki.ID != wantKeyID {
		t.Errorf("KeyInfo metadata = (%q, %q), want (%q, %q)", ki.User, ki.ID, wantUser, wantKeyID)
	}
	cid, sec, err := oauth2.ClientCredentialsFromKeyInfo(ki)
	if err != nil || cid != wantCID || string(sec) != wantSecret {
		t.Errorf("ClientCredentialsFromKeyInfo = (%q, %q, %v), want (%q, %q, nil)", cid, sec, err, wantCID, wantSecret)
	}
}

func TestClientSecretKey(t *testing.T) {
	idp := newMockIDP(t, "cid", "from-key-store", false, true)
	prov := mockProvider(idp, "")
	prov.AuthStyle = oauth2.AuthStyleInHeader
	pkce := false
	prov.PKCE = &pkce
	prov.ClientSecretKey = &keys.KeySpec{ID: "oauth-secret"}
	cfg := oauth2.Config{Providers: map[string]oauth2.ProviderConfig{"p": prov}}

	if _, err := oauth2.NewManager(context.Background(), cfg); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("missing key: got %v, want ErrInvalidConfig", err)
	}
	ctx := keys.ContextWithKey(t.Context(), keys.NewInfo("", "oauth-secret", []byte("from-key-store\n")))
	mgr, err := oauth2.NewManager(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.BeginAuth(ctx, "p", oauth2.WithRedirectURL("http://127.0.0.1:9/cb"))
	if err != nil {
		t.Fatal(err)
	}
	code, state := codeFor(t, sess.AuthURL)
	if _, err := mgr.CompleteAuth(ctx, state, code, "p"); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryStateStoreSweepsWhenFull(t *testing.T) {
	ctx := t.Context()
	store := oauth2.NewMemoryStateStore(oauth2.WithMaxPendingStates(1))
	if err := store.Save(ctx, "expiring", oauth2.AuthState{ExpiresAt: time.Now().Add(15 * time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "blocked", oauth2.AuthState{ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, oauth2.ErrStateStoreFull) {
		t.Fatalf("expected ErrStateStoreFull while unexpired, got %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	// The store is full, but the only entry has now expired.
	if err := store.Save(ctx, "new", oauth2.AuthState{ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("Save after expiry: %v", err)
	}
	if _, err := store.Consume(ctx, "expiring"); !errors.Is(err, oauth2.ErrInvalidState) {
		t.Errorf("expired entry not removed: %v", err)
	}
}
