// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// maxTokenRequestBody bounds the token request bodies read by tokenTransport.
const maxTokenRequestBody = 1 << 20

// tokenTransport adds provider specific parameters to the form encoded
// requests that golang.org/x/oauth2 sends to a token endpoint, for both code
// exchange and refresh, since golang.org/x/oauth2 offers no way of adding
// parameters to refresh requests. All other requests are passed through
// unchanged, so the transport can also underlie API clients.
type tokenTransport struct {
	base     http.RoundTripper
	tokenURL string
	// params are added to token requests that do not already set them.
	params map[string]string
	// secret, if non-nil, supplies the client_secret for every token request.
	secret func() (string, error)
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.isTokenRequest(req) {
		return t.base.RoundTrip(req)
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxTokenRequestBody+1))
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("oauth2: read token request: %w", err)
	}
	if len(body) > maxTokenRequestBody {
		return nil, fmt.Errorf("oauth2: token request body too large")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("oauth2: parse token request: %w", err)
	}
	for k, v := range t.params {
		if !form.Has(k) {
			form.Set(k, v)
		}
	}
	if t.secret != nil {
		s, err := t.secret()
		if err != nil {
			return nil, err
		}
		form.Set("client_secret", s)
	}
	encoded := form.Encode()
	clone := req.Clone(req.Context())
	clone.Body = io.NopCloser(strings.NewReader(encoded))
	clone.ContentLength = int64(len(encoded))
	clone.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader([]byte(encoded))), nil
	}
	return t.base.RoundTrip(clone)
}

func (t *tokenTransport) isTokenRequest(req *http.Request) bool {
	if req.Method != http.MethodPost || req.Body == nil || req.URL == nil || req.URL.String() != t.tokenURL {
		return false
	}
	mt, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	return err == nil && mt == "application/x-www-form-urlencoded"
}
