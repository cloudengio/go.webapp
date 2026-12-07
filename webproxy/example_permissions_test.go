// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy_test

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/webapp/webproxy"
)

// policyConfigFromNetACLs merges one or more permissions.NetworkACLConfigs
// (for example from Config.NetworkACLs or Decision.NetACLs) into a
// webproxy.PolicyConfig. Proxy-only HTTP response filtering fields such as
// AllowContentTypes and MaxResponseBytes can then be layered on top.
func policyConfigFromNetACLs(acls ...permissions.NetworkACLConfig) webproxy.PolicyConfig {
	merged := permissions.MergeNetworkACLs(acls...)
	return webproxy.PolicyConfig{
		AllowDomains:     merged.Domains.Allow,
		DenyDomains:      merged.Domains.Deny,
		AllowIPs:         merged.IPs.Allow,
		DenyIPs:          merged.IPs.Deny,
		AllowPorts:       merged.Ports.Allow,
		DenyPorts:        merged.Ports.Deny,
		AllowURLPrefixes: merged.URLs.AllowPrefixes,
		DenyURLPrefixes:  merged.URLs.DenyPrefixes,
		AllowURLRegexps:  merged.URLs.AllowRegexps,
		DenyURLRegexps:   merged.URLs.DenyRegexps,
		AllowPrivateIPs:  merged.IPs.AllowPrivate,
		AllowRawIPs:      merged.IPs.AllowRaw,
		AllowAll:         merged.Domains.AllowAll || merged.IPs.AllowAll,
	}
}

func ExamplePolicyConfig_permissions() {
	const spec = `
network:
  baseline:
    ips:
      deny:
        - 198.51.100.0/24
      allow_private: false
      allow_raw: false
    ports:
      allow: [443]
      deny: [22, 25]
  docs:
    domains:
      allow:
        - pkg.go.dev
        - '*.golang.org'
      deny:
        - admin.golang.org
    urls:
      allow_prefixes:
        - https://pkg.go.dev/
        - https://proxy.golang.org/
      deny_prefixes:
        - https://pkg.go.dev/-/admin

permissions:
  shared-egress:
    - netacl('baseline')

apply_permissions:
  shared-egress: [fetch-docs]

allow:
  - name: fetch-docs
    match:
      command: '^fetch-docs\b'
    permissions:
      - env_new()
      - netacl('docs')
`
	ctx := context.Background()
	cfg, err := permissions.ParseYAML([]byte(spec))
	if err != nil {
		panic(err)
	}

	// Compile and evaluate a command action, or read static ACLs with
	// cfg.NetworkACLs("fetch-docs"). Note: MergeNetworkACLs preserves
	// AllowAll by clearing scoped allowlists; avoid mixing an IP allowlist
	// (IPs.Allow) with domain allowlists that resolve to IPs outside it.
	permPolicy, err := cfg.Compile(ctx, permissions.DefaultRegistry(), permissions.UnsupportedFuncs())
	if err != nil {
		panic(err)
	}
	dec, err := permPolicy.CheckAction(ctx, []string{"fetch-docs"}, nil)
	if err != nil || !dec.Allowed() {
		panic(fmt.Sprintf("action denied: allowed=%v err=%v", dec.Allowed(), err))
	}

	proxyCfg := policyConfigFromNetACLs(dec.NetACLs()...)
	// Layer proxy-specific HTTP response inspection settings not modeled in
	// cmdutil/permissions.
	proxyCfg.AllowContentTypes = []string{"text/html", "application/json"}
	proxyCfg.MaxResponseBytes = 4 << 20
	proxyCfg.SniffContentType = true

	srv, err := webproxy.NewServer(ctx, proxyCfg)
	if err != nil {
		panic(err)
	}

	pol := srv.Policy()
	fmt.Println("pkg.go.dev:443 target:", pol.CheckTarget("pkg.go.dev", 443) == nil)
	fmt.Println("pkg.go.dev url allowed:", pol.CheckURL("https://pkg.go.dev/net/http") == nil)
	fmt.Println("admin url blocked:", pol.CheckURL("https://pkg.go.dev/-/admin") != nil)
	fmt.Println("port 22 blocked:", pol.CheckTarget("pkg.go.dev", 22) != nil)
	fmt.Println("raw IP blocked:", pol.CheckTarget("93.184.216.34", 443) != nil)

	// Output:
	// pkg.go.dev:443 target: true
	// pkg.go.dev url allowed: true
	// admin url blocked: true
	// port 22 blocked: true
	// raw IP blocked: true
}
