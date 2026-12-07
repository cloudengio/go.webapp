// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package oauth2 implements configurable 3-legged OAuth 2.0 authorization code
// flows for one or more providers served from a single HTTP server or local
// CLI login listener.
//
// It builds on golang.org/x/oauth2 and adds:
//   - Multi-provider configuration (YAML/JSON/Go) with built-in presets loaded
//     from an embedded YAML file using the exact same Config/ProviderConfig
//     schema as user configuration (supporting google, schwab, github,
//     microsoft, and arbitrary custom OAuth 2.0 services).
//   - Automatic PKCE (S256) by default where supported, with per-provider
//     opt-out for providers such as Charles Schwab that do not use PKCE.
//   - Cryptographically random single-use state tokens layered over
//     cloudeng.io/file.ObjectFS with JSON encoding, SHA-256 safe keys, TTL
//     enforcement, optional SameSite=Lax browser-cookie binding, and
//     provider-mixup protection.
//   - Unified HTTP handlers (login initiation and callback) plus programmatic
//     BeginAuth/CompleteAuth and token-refresh helpers suitable for CLI login
//     workflows and web servers alike.
package oauth2
