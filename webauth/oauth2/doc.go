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
//     schema as user configuration: amazon, apple, auth0, dropbox, github,
//     gitlab, google, microsoft (identity platform v2.0, per tenant),
//     microsoft-live, okta, schwab, slack and spotify, plus arbitrary custom
//     OAuth 2.0 services and custom presets.
//   - Support for providers' idiosyncrasies: endpoint URLs parameterized by
//     tenant or domain (endpoint_vars), form_post callbacks (response_mode),
//     client secrets generated as signed JWTs (client_secret_jwt, as used by
//     Sign in with Apple), client credentials held in a key store
//     (client_key in key_info format, or client_secret_key) and extra token
//     endpoint parameters (token_params) that are sent on both code exchange
//     and refresh.
//   - Automatic PKCE (S256) by default where supported, with per-provider
//     opt-out for providers such as Charles Schwab that do not use PKCE.
//   - Cryptographically random single-use state tokens, stored in memory or
//     in a cloudeng.io/file/objstore.Store under SHA-256 derived names with TTL
//     enforcement, browser-cookie binding (one pending login per browser),
//     and provider-mixup protection.
//   - Unified HTTP handlers (login initiation and callback) plus programmatic
//     BeginAuth/CompleteAuth and TokenStore/token-refresh helpers suitable for
//     CLI login workflows and web servers alike.
//
// # Configuration
//
// A Config is typically read from YAML using ParseYAML; NewManager applies
// the Options implied by the Config (see Config.Options) before any passed
// to it explicitly. The complete format is:
//
//	redirect_base_url: https://app.example.com   # default redirect_uri base
//	login_prefix: /oauth2/login                  # default
//	callback_prefix: /oauth2/callback            # default, must differ from login_prefix
//	state_ttl: 10m                               # default
//	allowed_redirects: [https://app.example.com/home]
//	redirect_query_param: redirect               # default; "" disables
//	http_timeout: 30s                            # default
//	state:
//	  cookie_name: oauth2_state                  # default binding cookie name
//	  browser_binding: true                      # default
//	  insecure_cookie: false                     # true for http://127.0.0.1 only
//	  max_pending: 10000                         # default, in-memory store
//	  prefix: oauth2-states                      # for WithStateStore
//	  multi_replica: false                       # require ScopeGlobal state store
//	presets:                                     # custom presets
//	  corp-okta:
//	    provider: okta
//	    endpoint_vars: {domain: corp.okta.com}
//	providers:
//	  google:
//	    provider: google
//	    client_key: {key_id: google-oauth}       # key_info with extra.client_id + token
//	    scopes: [openid, email]
//	    auth_params: {access_type: offline}
//	  work:
//	    provider: microsoft
//	    client_id: <id>
//	    client_secret_key: {key_id: ms-oauth-secret}
//	    endpoint_vars: {tenant: contoso.onmicrosoft.com}
//	    scopes: [openid, offline_access]
//	  apple:
//	    provider: apple
//	    client_id: com.example.service
//	    scopes: [name, email]
//	    client_secret_jwt:
//	      key: {key_id: apple-signing-key}       # the .p8 key, PEM encoded
//	      kid: ABC123DEFG                        # Apple's Key ID
//	      issuer: TEAM123456                     # Apple's Team ID
//	  okta:
//	    provider: corp-okta
//	    client_id: <id>
//	    client_secret: <secret>                  # prefer client_key or client_secret_key
//	    token_params: {audience: api://default}
//
// Keys named by client_key, client_secret_key, and client_secret_jwt are
// obtained from the cloudeng.io/cmdutil/keys key store carried by the context
// passed to NewManager. When using client_key, each entry in the key store
// uses the key_info format defined by ClientKeyExtra:
//
//	key_id: google-oauth
//	user: default            # optional
//	token: <client_secret>   # optional for public PKCE clients
//	extra:
//	  client_id: <client_id>
package oauth2
