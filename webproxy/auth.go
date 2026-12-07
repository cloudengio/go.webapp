// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import "github.com/things-go/go-socks5"

// SOCKS5Authenticator authenticates inbound SOCKS5 connections for any RFC 1928
// authentication method (for example username/password RFC 1929, GSSAPI, or
// custom private-use methods 0x80..0xFE).
type SOCKS5Authenticator = socks5.Authenticator
