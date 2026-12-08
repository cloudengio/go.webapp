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
	// Multiple providers can be configured in a single server configuration,
	// along with the Manager's own options.
	const spec = `
redirect_base_url: http://127.0.0.1:8080
state:
  insecure_cookie: true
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
  work:
    provider: microsoft
    client_id: ms-client-id
    client_secret: ms-client-secret
    endpoint_vars:
      tenant: contoso.onmicrosoft.com
    scopes: [openid, offline_access]
`
	cfg, err := oauth2.ParseYAML([]byte(spec))
	if err != nil {
		panic(err)
	}

	mgr, err := oauth2.NewManager(context.Background(), cfg)
	if err != nil {
		panic(err)
	}

	fmt.Println("providers:", mgr.Providers())
	ep, _ := mgr.Endpoint("work")
	fmt.Println("work token url:", ep.TokenURL)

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
	// providers: [google schwab work]
	// work token url: https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token
	// google login status: 302
	// schwab login status: 302
	// session provider: google has state: true
}
