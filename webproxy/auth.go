// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"cloudeng.io/net/http/httpauth"
	"github.com/things-go/go-socks5"
)

// HTTPAuthenticator authorizes inbound HTTP or HTTPS CONNECT proxy requests
// using any authentication scheme (for example Proxy-Authorization Basic,
// Bearer, Digest, Negotiate/SPNEGO, or TLS peer certificates via r.TLS).
type HTTPAuthenticator = httpauth.Authenticator

// HTTPAuthenticatorFunc is a function adapter implementing HTTPAuthenticator.
type HTTPAuthenticatorFunc = httpauth.AuthenticatorFunc

// SOCKS5Authenticator authenticates inbound SOCKS5 connections for any RFC 1928
// authentication method (for example username/password RFC 1929, GSSAPI, or
// custom private-use methods 0x80..0xFE).
type SOCKS5Authenticator = socks5.Authenticator
