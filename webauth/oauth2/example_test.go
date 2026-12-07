// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"cloudeng.io/webapp/webauth/oauth2"
)

func ExampleNewManager() {
	// Multiple providers can be configured in a single server configuration.
	const spec = `
redirect_base_url: http://127.0.0.1:8080
providers:
  google:
    provider: google
    client_id: google-client-id
    client_secret: google-client-secret
    scopes: [openid, email]
    auth_params:
      access_type: offline
  schwab:
    provider: schwab
    client_id: schwab-app-key
    client_secret: schwab-app-secret
    redirect_url: https://127.0.0.1:8443/oauth2/callback/schwab
`
	cfg, err := oauth2.ParseYAML([]byte(spec))
	if err != nil {
		panic(err)
	}

	mgr, err := oauth2.NewManager(cfg, oauth2.WithInsecureStateCookie(true))
	if err != nil {
		panic(err)
	}

	fmt.Println("providers:", mgr.Providers())

	// Inspect the login redirect generated for Google vs Schwab.
	handler := mgr.Handler()

	recGoogle := httptest.NewRecorder()
	handler.ServeHTTP(recGoogle, httptest.NewRequest(http.MethodGet, "/oauth2/login/google", nil))
	fmt.Println("google login status:", recGoogle.Code)

	recSchwab := httptest.NewRecorder()
	handler.ServeHTTP(recSchwab, httptest.NewRequest(http.MethodGet, "/oauth2/login/schwab", nil))
	fmt.Println("schwab login status:", recSchwab.Code)

	// Or initiate a CLI flow programmatically with an ephemeral loopback redirect.
	sess, err := mgr.BeginAuth(context.Background(), "google", oauth2.WithRedirectURL("http://127.0.0.1:54321/callback"))
	if err != nil {
		panic(err)
	}
	fmt.Println("session provider:", sess.Provider, "has state:", sess.State != "")

	// Output:
	// providers: [google schwab]
	// google login status: 302
	// schwab login status: 302
	// session provider: google has state: true
}
