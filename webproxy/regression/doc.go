// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package regression runs black-box and wire-level regression tests against
// cloudeng.io/webapp/webproxy using widely deployed external client tools:
//
//   - curl (libcurl): HTTP_PROXY, HTTPS_PROXY (CONNECT passthrough and MITM
//     with custom CA verification), ALL_PROXY=socks5h:// (remote DNS and
//     username/password auth), NO_PROXY bypass, Proxy-Authorization (407)
//     and hop-by-hop header stripping, concurrent/keep-alive transfers, and
//     content-type/body/size denials.
//   - wget (GNU Wget): independent client coverage for http_proxy, https_proxy,
//     no_proxy, --proxy-user/--proxy-password, and MITM CA verification.
//   - openssl (OpenSSL 3+ s_client -proxy): independent TLS-over-CONNECT
//     tunneling and MITM leaf certificate verification (subject/SANs/issuer).
//   - proxychains4 (proxychains-ng): transparent LD_PRELOAD/DYLD interception of
//     non-proxy-aware TCP/DNS clients through webproxy's SOCKS5 server using a
//     generated proxychains.conf with proxy_dns.
//   - python3 (stdlib sockets / urllib, plus PySocks/requests when installed):
//     RFC 1928/1929 SOCKS5 wire handshake tests (NO AUTH rejection,
//     USERNAME/PASSWORD auth, ATYP IPv4/domain/IPv6, BIND/UDP ASSOCIATE
//     rejection), HTTP/1.1 request smuggling / Host-mismatch rejection, chunked
//     streaming byte-limit cutoff, and SSRF/rebind protection checks.
//
// Note on cerberauth/proxyaudit: proxyaudit targets reverse proxies and API
// gateways (HTTP response caching, CORS, security headers) rather than forward
// HTTP_PROXY/HTTPS_PROXY/SOCKS5 proxies, so it is not used here.
//
// # Running and CI Configuration
//
// Tests look for external binaries on PATH after prepending
// $WEBPROXY_REGRESSION_PREFIX/bin if WEBPROXY_REGRESSION_PREFIX is set. Missing
// or incapable tools cause a test to fail when WEBPROXY_REGRESSION=require and
// skip otherwise. When WEBPROXY_REGRESSION is unset, tools default to required
// if WEBPROXY_REGRESSION_PREFIX is set and optional otherwise (so plain
// `go test ./...` skips cleanly on developer workstations or Windows runners
// without the full toolset). All regression tests skip under `go test -short`.
//
// On self-hosted runners built by citools/github-runners:
//
//   - Linux (Ubuntu): apt-get install -y curl wget openssl proxychains4 python3
//   - macOS: brew install curl wget openssl@3 proxychains-ng python@3
//     (note that Homebrew openssl@3 and curl are keg-only; add their bin
//     directories or symlink into WEBPROXY_REGRESSION_PREFIX/bin).
//
// Example CI invocation:
//
//	WEBPROXY_REGRESSION=require go test -race -count=1 ./webproxy/regression/...
package regression
