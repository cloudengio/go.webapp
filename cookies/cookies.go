// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cookies

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	// MaxCookieSize is the 4 KiB per-cookie size that RFC 6265 (section 6.1)
	// requires browsers to support, measured over the cookie's name, value and
	// attributes. Some browsers apply their limit to the name and value only,
	// so checking the whole serialized cookie against it is deliberately
	// conservative.
	MaxCookieSize = 4096
	// DefaultCookieSizeMargin is the safety margin subtracted from MaxCookieSize
	// to avoid browsers silently ignoring cookies near the 4 KiB limit.
	DefaultCookieSizeMargin = 256
	// MaxSafeCookieSize is the maximum serialized cookie size allowed by
	// CheckSize (MaxCookieSize - DefaultCookieSizeMargin).
	MaxSafeCookieSize = MaxCookieSize - DefaultCookieSizeMargin
)

// ErrCookieTooLarge is returned when a serialized cookie exceeds the allowed
// maximum size.
var ErrCookieTooLarge = errors.New("cookie size exceeds limit")

// CheckSize returns ErrCookieTooLarge if the serialized form of ck (as written in
// a Set-Cookie header) exceeds MaxSafeCookieSize (4096 - 256 bytes). It also
// returns an error if ck is nil or has an invalid or empty name.
func CheckSize(ck *http.Cookie) error {
	return CheckSizeWithMargin(ck, DefaultCookieSizeMargin)
}

// CheckSizeWithMargin returns ErrCookieTooLarge if the serialized form of ck
// exceeds MaxCookieSize - margin. It returns an error if ck is nil, has an
// invalid or empty name, or if margin is negative or >= MaxCookieSize.
func CheckSizeWithMargin(ck *http.Cookie, margin int) error {
	if ck == nil {
		return errors.New("nil cookie")
	}
	if margin < 0 || margin >= MaxCookieSize {
		return fmt.Errorf("invalid cookie size margin %d", margin)
	}
	serialized := ck.String()
	if serialized == "" {
		return fmt.Errorf("invalid or empty cookie name %q", ck.Name)
	}
	limit := MaxCookieSize - margin
	if len(serialized) > limit {
		return fmt.Errorf("%w: cookie %q serialized size %d exceeds %d bytes", ErrCookieTooLarge, ck.Name, len(serialized), limit)
	}
	return nil
}

// T represents a named cookie. It is primarily intended to document
// and track the use of cookies in a web application.
type T string

// Secure represents a named cookie that is set 'securely'.
// It is primarily intended to document and track the use of cookies in a
// web application.
type Secure string

func readAndClearCookie(rw http.ResponseWriter, r *http.Request, name string) (string, bool) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	val := cookie.Value
	cookie.MaxAge = -1
	cookie.Value = ""
	http.SetCookie(rw, cookie)
	return val, true
}

func setCookieChecked(rw http.ResponseWriter, ck *http.Cookie) error {
	if err := CheckSize(ck); err != nil {
		return err
	}
	http.SetCookie(rw, ck)
	return nil
}

func prepareSecureCookie(name string, ck *http.Cookie) {
	ck.Name = name
	ck.HttpOnly = true
	ck.Secure = true
	ck.SameSite = http.SameSiteStrictMode
}

// Set sets the supplied cookie with the name of the cookie specified
// in the receiver. It overwrites the Name in ck.
// All other fields in ck are used as specified.
func (c T) Set(rw http.ResponseWriter, ck *http.Cookie) { //nolint:gosec // G124: false positive
	ck.Name = string(c)
	http.SetCookie(rw, ck)
}

// SetChecked sets the supplied cookie like Set after verifying its serialized
// size via CheckSize. If CheckSize returns an error, the cookie is not written
// to rw, but ck's Name has still been overwritten.
func (c T) SetChecked(rw http.ResponseWriter, ck *http.Cookie) error { //nolint:gosec // G124: false positive, T preserves caller-supplied cookie attributes.
	if ck == nil {
		return errors.New("nil cookie")
	}
	ck.Name = string(c)
	return setCookieChecked(rw, ck)
}

// ReadAndClear reads a cookie and requests its removal by setting
// its MaxAge to -1 and its value to an empty string.
func (c T) ReadAndClear(rw http.ResponseWriter, r *http.Request) (string, bool) {
	return readAndClearCookie(rw, r, string(c))
}

// Read reads the cookie from the request and returns its value.
// If the cookie is not present, it returns an empty string and false.
func (c T) Read(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(string(c))
	if err != nil {
		return "", false
	}
	return cookie.Value, true
}

// Set sets the supplied cookie securely with the name of the cookie specified
// in the receiver and secure values for
// HttpOnly, Secure and SameSite (true, true, SameSiteStrictMode).
// All other fields in ck are used as specified.
func (c Secure) Set(rw http.ResponseWriter, ck *http.Cookie) {
	prepareSecureCookie(string(c), ck)
	http.SetCookie(rw, ck)
}

// SetChecked sets the supplied cookie securely like Set after verifying its
// serialized size via CheckSize. If CheckSize returns an error, the cookie is
// not written to rw, but ck's Name, HttpOnly, Secure and SameSite fields have
// still been overwritten.
func (c Secure) SetChecked(rw http.ResponseWriter, ck *http.Cookie) error {
	if ck == nil {
		return errors.New("nil cookie")
	}
	prepareSecureCookie(string(c), ck)
	return setCookieChecked(rw, ck)
}

// ReadAndClear reads a cookie and requests its removal by setting
// its MaxAge to -1 and its value to an empty string.
func (c Secure) ReadAndClear(rw http.ResponseWriter, r *http.Request) (string, bool) {
	return readAndClearCookie(rw, r, string(c))
}

// Read reads the cookie from the request and returns its value.
// If the cookie is not present, it returns an empty string and false.
func (c Secure) Read(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(string(c))
	if err != nil {
		return "", false
	}
	return cookie.Value, true
}

// ScopeAndDuration represents the scope and duration settings for cookies.
type ScopeAndDuration struct {
	Domain   string        `yaml:"domain" doc:"cookie domain"`
	Path     string        `yaml:"path" doc:"cookie path"`
	Duration time.Duration `yaml:"duration" doc:"cookie duration"`
}

// SetDefaults uses the supplied values as defaults for ScopeAndDuration if the
// current values are not already set.
func (d ScopeAndDuration) SetDefaults(domain, path string, duration time.Duration) ScopeAndDuration {
	if d.Domain == "" {
		d.Domain = domain
	}
	if d.Path == "" {
		d.Path = path
	}
	if d.Duration == 0 {
		d.Duration = duration
	}
	return d
}

// Cookie returns a new http.Cookie with the specified value and the
// scope and duration settings from the ScopeAndDuration receiver.
// Secure and HttpOnly are set to true, and SameSite is set to Strict mode.
func (d ScopeAndDuration) Cookie(value string) *http.Cookie {
	return &http.Cookie{
		Domain:   d.Domain,
		Path:     d.Path,
		Expires:  time.Now().Add(d.Duration),
		Value:    value,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}
