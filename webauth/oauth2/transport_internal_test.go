// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"net/http"
	"strings"
	"testing"
)

// TestTokenTransportMatchesNonCanonicalURLs covers token URLs that net/url
// re-serializes differently, here because of a non-ASCII endpoint variable.
func TestTokenTransportMatchesNonCanonicalURLs(t *testing.T) {
	const raw = "https://login.example.com/{tenant}/token"
	vars := map[string]string{"tenant": "tënant"}
	expanded, err := expandEndpointVars("token_url", raw, vars)
	if err != nil {
		t.Fatal(err)
	}
	if canonicalURL(expanded) == expanded {
		t.Fatalf("test setup: %q is already canonical", expanded)
	}
	ep, err := resolveEndpoint(ProviderConfig{
		AuthURL:      "https://login.example.com/{tenant}/authorize",
		TokenURL:     raw,
		EndpointVars: vars,
	})
	if err != nil {
		t.Fatal(err)
	}
	tt := &tokenTransport{tokenURL: ep.TokenURL}
	// golang.org/x/oauth2 creates token requests in the same way.
	req, err := http.NewRequest(http.MethodPost, ep.TokenURL, strings.NewReader("grant_type=x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !tt.isTokenRequest(req) {
		t.Errorf("token request for %q not recognized", ep.TokenURL)
	}
	req.URL = nil
	if tt.isTokenRequest(req) {
		t.Error("request without a URL recognized as a token request")
	}
}

func TestIsStateKey(t *testing.T) {
	if !isStateKey(stateKey("some-state")) {
		t.Error("stateKey output rejected")
	}
	for _, k := range []string{"", "../../etc/passwd", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 64) + "/"} {
		if isStateKey(k) {
			t.Errorf("%q accepted", k)
		}
	}
}
