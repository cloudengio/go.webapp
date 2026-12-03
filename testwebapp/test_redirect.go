// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package testwebapp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrRedirectUnexpectedError    = errors.New("redirect unexpected error")
	ErrRedirectPathNotFound       = errors.New("redirect path not found")
	ErrRedirectTargetMismatch     = errors.New("redirect target mismatch")
	ErrRedirectStatusCodeMismatch = errors.New("redirect status code mismatch")
)

// RedirectSpec represents a specification for a redirect test.
type RedirectSpec struct {
	URL    string `yaml:"url" json:"url"`
	Target string `yaml:"target" json:"target"`
	Code   int    `yaml:"code" json:"code"`
}

// String implements fmt.Stringer, returning the YAML representation of the spec.
func (s RedirectSpec) String() string {
	return marshalYAMLString(s)
}

// RedirectTest can be used to validate redirects for a set of URLs.
type RedirectTest struct {
	specs []RedirectSpec
}

// NewRedirectTest creates a new RedirectTest. The client's CheckRedirect will
// be overridden to stop at the first redirect so that each hop can be inspected.
func NewRedirectTest(redirects ...RedirectSpec) *RedirectTest {
	return &RedirectTest{specs: redirects}
}

func (r RedirectTest) Run(ctx context.Context, client *http.Client) error {
	client = ClientNoRedirect(client)
	return runSpecs(ctx, "redirect", r.specs, func(ctx context.Context, spec RedirectSpec) error {
		return r.verify(ctx, spec, client)
	})
}

func (r RedirectTest) verify(ctx context.Context, spec RedirectSpec, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, "GET", spec.URL, nil)
	if err != nil {
		return fmt.Errorf("error: %v: %w", err, ErrRedirectUnexpectedError)
	}
	resp, err := client.Do(req) //nolint:gosec // G704 is too restrictive here
	if err != nil {
		return fmt.Errorf("error: %v: %w", err, ErrRedirectUnexpectedError)
	}
	defer resp.Body.Close()
	if resp.StatusCode != spec.Code {
		return fmt.Errorf("redirect code: %v, want: %v: %w", resp.StatusCode, spec.Code, ErrRedirectStatusCodeMismatch)
	}
	if resp.Header.Get("Location") != spec.Target {
		return fmt.Errorf("location: %v, want: %v: %w", resp.Header.Get("Location"), spec.Target, ErrRedirectTargetMismatch)
	}
	return nil
}

// ClientNoRedirect returns a copy of the given client that does not follow redirects.
func ClientNoRedirect(client *http.Client) *http.Client {
	cpy := newClient(client)
	cpy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return cpy
}

// ClientMaxRedirects returns a copy of the given client that follows up to maxRedirects redirects.
func ClientMaxRedirects(client *http.Client, maxRedirects int) *http.Client {
	cpy := newClient(client)
	cpy.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return cpy
}
