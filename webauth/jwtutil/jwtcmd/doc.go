// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package jwtcmd provides the configuration and command implementations
// shared by programs that protect a local web server with JWT cookies: the
// YAML configuration of the cookie issuer and verifier, loading of the
// signing and verification keys, creation of key pairs (jwt create) and a
// temporary server that issues a cookie to a browser (jwt issuer).
//
// Keys are held in the cloudeng.io/cmdutil/keys key store carried by the
// context. Keychain access is through the keychain filesystems stored in the
// context by cloudeng.io/cmdutil/keys/keyscmd (for example by
// cloudeng.io/macos/cmdutil.WithKeychainFS), so that this package does not
// depend on any particular keychain implementation.
//
// A server verifies the cookies with the validator returned by
// VerifierConfig.NewCookieValidator, typically by way of
// cloudeng.io/webapp/websec.WithJWTCookie:
//
//	cv, err := cfg.JWTVerifier.NewCookieValidator(ctx)
//	...
//	handler := websec.NewLocalhostHandler(next,
//	    websec.WithAllowedHosts(hosts...),
//	    websec.WithJWTCookie(cv.Name(), cv))
package jwtcmd
