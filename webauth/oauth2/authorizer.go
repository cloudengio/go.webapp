// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"

	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/net/http/httpauth"
	xoauth2 "golang.org/x/oauth2"
)

var (
	_ httpauth.Authorizer = (*Authorizer)(nil)
	_ xoauth2.TokenSource = (*Authorizer)(nil)
)

// Authorizer authorizes outbound requests with the access tokens of a user
// for a provider, obtained from a TokenStore, refreshing them when they expire
// or when a server rejects them, see Invalidate. It implements
// httpauth.Authorizer and xoauth2.TokenSource, and Transport returns an
// http.RoundTripper that uses it and handles rejected tokens itself.
type Authorizer struct {
	ctx      context.Context
	store    *TokenStore
	mgr      *Manager
	user     string
	provider string

	mu sync.Mutex
	// gen is incremented whenever current or rejected changes, so that a
	// token call, which uses the store without holding mu, can tell whether
	// the token it obtained is out of date.
	gen     uint64
	current *xoauth2.Token // the token last obtained, nil if there is none
	// rejected holds the access tokens rejected since current was last
	// obtained, to remove from the store. It is a set rather than a single
	// token, since a late rejection of an older token must not displace that
	// of the one that is stored.
	rejected []string
}

// Authorizer returns an Authorizer for user and provider backed by s and mgr.
// ctx is used by Token, which has no context of its own, for every load, save,
// invalidation and refresh that it makes, and so must not be canceled while
// the Authorizer is in use. WithAuthorization and Transport use the context of
// their request instead.
func (s *TokenStore) Authorizer(ctx context.Context, mgr *Manager, user, provider string) *Authorizer {
	return &Authorizer{
		ctx:      ctx,
		store:    s,
		mgr:      mgr,
		user:     user,
		provider: provider,
	}
}

// Invalidate reports that a server rejected tok, for example with a 401
// Unauthorized response, so that the next Token or WithAuthorization call
// obtains a new one. The rejected token is removed from the TokenStore by
// that next call, and only if the store still holds it.
//
// It does nothing if tok has already been replaced, so that when several
// requests made with the same token are rejected, the token is refreshed once
// rather than once for each of them.
func (a *Authorizer) Invalidate(tok *xoauth2.Token) {
	if tok == nil || tok.AccessToken == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != nil && a.current.AccessToken != tok.AccessToken {
		return
	}
	if a.current == nil && slices.Contains(a.rejected, tok.AccessToken) {
		// Already pending: nothing changes, so token calls in flight, which
		// noted gen after tok was added, may still commit what they obtain.
		return
	}
	a.current = nil
	a.rejected = append(a.rejected, tok.AccessToken)
	a.gen++
}

// Token returns a valid OAuth 2.0 token, refreshing it via the TokenStore when
// it has expired or been invalidated. It uses the context given to
// TokenStore.Authorizer.
func (a *Authorizer) Token() (*xoauth2.Token, error) {
	return a.token(a.ctx)
}

// WithAuthorization sets the Authorization header of req to a valid token,
// as described by Token, using ctx for any refresh.
func (a *Authorizer) WithAuthorization(ctx context.Context, req *http.Request) error {
	tok, err := a.token(ctx)
	if err != nil {
		return err
	}
	tok.SetAuthHeader(req)
	return nil
}

// maxTokenAttempts bounds how many times token obtains a token from the store
// when each one it obtains has been rejected.
const maxTokenAttempts = 3

// token returns a copy of the current token if it is valid, and otherwise
// removes any rejected token from the store and obtains one from it. The lock
// is not held while the store is used, so that a refresh does not hold up
// Invalidate or the callers that already have a valid token; concurrent
// refreshes are coordinated by the store's lease. A token known to have been
// rejected is never returned: another is obtained instead, up to
// maxTokenAttempts times, after which an error is returned. So a provider that
// keeps issuing a rejected token causes up to maxTokenAttempts refreshes for
// every call until a token it issues is accepted.
func (a *Authorizer) token(ctx context.Context) (*xoauth2.Token, error) {
	for attempt := 1; ; attempt++ {
		tok, retry, err := a.tokenOnce(ctx)
		if !retry {
			return tok, err
		}
		if attempt == maxTokenAttempts {
			return nil, fmt.Errorf("oauth2: access token for %q was rejected each of the %d times it was obtained", a.provider, attempt)
		}
	}
}

// tokenOnce implements token, reporting retry if the token it obtained has
// been rejected, either while it was obtaining it or before, should the store
// or the provider return a rejected token again. Since gen is noted before the
// store is used and checked after, the token is committed as current only if
// nothing changed meanwhile; otherwise the newer current token is preferred.
func (a *Authorizer) tokenOnce(ctx context.Context) (tok *xoauth2.Token, retry bool, err error) {
	now := a.store.now()
	a.mu.Lock()
	if cur := a.current; cur != nil && unexpired(cur.Expiry, now) {
		ret := *cur
		a.mu.Unlock()
		return &ret, false, nil
	}
	rejected, gen := slices.Clone(a.rejected), a.gen
	a.mu.Unlock()

	for _, r := range rejected {
		if err := a.store.InvalidateAccessToken(ctx, a.user, a.provider, r); err != nil {
			// The rejected token may still be stored and would be returned
			// again, so fail and try again on the next call.
			return nil, false, fmt.Errorf("oauth2: failed to invalidate rejected access token for %q: %w", a.provider, err)
		}
	}
	cached, err := a.store.AccessToken(ctx, a.mgr, a.user, a.provider)
	if cached == nil {
		return nil, false, err
	}
	defer cached.Clear()
	if err != nil {
		// The token was refreshed but could not be saved: use it regardless.
		ctxlog.Warn(ctx, "oauth2: using a refreshed token that could not be saved", "provider", a.provider, "error", err)
	}
	tok = cached.ToOAuth2Token()

	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case slices.Contains(a.rejected, tok.AccessToken):
		// Rejected while it was being obtained, or obtained again, unchanged,
		// after being rejected: it must not be used.
		return nil, true, nil
	case a.gen == gen:
		a.rejected = nil
		a.current = tok
		a.gen++
	case a.current != nil && unexpired(a.current.Expiry, now):
		ret := *a.current
		return &ret, false, nil
	}
	ret := *tok
	return &ret, false, nil
}

// Transport returns an http.RoundTripper that authorizes each request using a,
// and sends it using base, or http.DefaultTransport if base is nil. When a
// response is 401 Unauthorized, it invalidates the token that was rejected,
// see Invalidate, and sends the request once more with a new token, unless
// its body cannot be sent again because req.GetBody is nil. The request is not
// modified: a clone of it is sent.
//
// Since every 401 response invalidates the token used, a server that rejects
// even newly issued tokens, for example because consent was revoked or the
// token lacks a scope it requires, causes a refresh for every request; callers
// should stop sending requests that keep failing this way.
func (a *Authorizer) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &authTransport{auth: a, base: base}
}

type authTransport struct {
	auth *Authorizer
	base http.RoundTripper
}

// maxDrainBytes bounds how much of a 401 response body is read, so that its
// connection can be reused, before the request is retried.
const maxDrainBytes = 4096

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, tok, err := t.send(req, req.Body)
	if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	t.auth.Invalidate(tok)
	body := req.Body
	if body != nil && body != http.NoBody {
		if req.GetBody == nil {
			return resp, nil
		}
		if body, err = req.GetBody(); err != nil {
			return resp, nil //nolint:nilerr // the 401 response is returned as it was received.
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	resp.Body.Close()
	resp, _, err = t.send(req, body)
	return resp, err
}

// send sends a clone of req, with body, authorized with a valid token, and
// returns that token. As an http.RoundTripper must, it closes body if it
// fails before sending it.
func (t *authTransport) send(req *http.Request, body io.ReadCloser) (*http.Response, *xoauth2.Token, error) {
	tok, err := t.auth.token(req.Context())
	if err != nil {
		if body != nil {
			body.Close()
		}
		return nil, nil, err
	}
	clone := req.Clone(req.Context())
	clone.Body = body
	tok.SetAuthHeader(clone)
	resp, err := t.base.RoundTrip(clone)
	return resp, tok, err
}
