// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy_test

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"cloudeng.io/webapp/webproxy"
)

func TestPolicyDomains(t *testing.T) {
	p, err := webproxy.NewPolicy(webproxy.PolicyConfig{
		AllowDomains: []string{
			"exact.example.com",
			"*.wild.example.com",
			".suffix.example.com",
			"bücher.example",
		},
		DenyDomains: []string{
			"blocked.wild.example.com",
			"*.evil.suffix.example.com",
		},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	for _, tc := range []struct {
		host    string
		wantErr error
	}{
		{"exact.example.com", nil},
		{"EXACT.EXAMPLE.COM.", nil},
		{"sub.exact.example.com", webproxy.ErrNotAllowed},
		{"wild.example.com", webproxy.ErrNotAllowed},
		{"a.wild.example.com", nil},
		{"a.b.wild.example.com", nil},
		{"blocked.wild.example.com", webproxy.ErrDenied},
		{"suffix.example.com", nil},
		{"sub.suffix.example.com", nil},
		{"x.evil.suffix.example.com", webproxy.ErrDenied},
		{"xn--bcher-kva.example", nil},
		{"bücher.example", nil},
		{"other.example.com", webproxy.ErrNotAllowed},
	} {
		err := p.CheckDomain(tc.host)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("CheckDomain(%q): unexpected error %v", tc.host, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("CheckDomain(%q): got %v, want %v", tc.host, err, tc.wantErr)
		}
	}

	// Overly broad wildcard public suffixes must be rejected.
	for _, bad := range []string{"*.com", ".co.uk", "*."} {
		if _, err := webproxy.NewPolicy(webproxy.PolicyConfig{AllowDomains: []string{bad}}); !errors.Is(err, webproxy.ErrInvalidPolicy) {
			t.Errorf("NewPolicy(%q): expected ErrInvalidPolicy, got %v", bad, err)
		}
	}
}

func TestPolicyIPsAndSSRF(t *testing.T) {
	p, err := webproxy.NewPolicy(webproxy.PolicyConfig{
		AllowIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"},
		DenyIPs:  []string{"93.184.216.100"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	for _, tc := range []struct {
		ip      string
		wantErr error
	}{
		{"93.184.216.34", nil},
		{"93.184.216.100", webproxy.ErrDenied},
		{"1.1.1.1", webproxy.ErrNotAllowed},
		{"2606:2800:220:1::1", nil},
		{"2001:db8::1", webproxy.ErrDenied},
		{"127.0.0.1", webproxy.ErrDenied},
		{"::1", webproxy.ErrDenied},
		{"::ffff:127.0.0.1", webproxy.ErrDenied},
		{"10.0.0.1", webproxy.ErrDenied},
		{"172.16.5.4", webproxy.ErrDenied},
		{"192.168.1.1", webproxy.ErrDenied},
		{"169.254.169.254", webproxy.ErrDenied},
		{"fe80::1", webproxy.ErrDenied},
		{"0.0.0.0", webproxy.ErrDenied},
		{"224.0.0.1", webproxy.ErrDenied},
	} {
		addr := netip.MustParseAddr(tc.ip)
		err := p.CheckIP(addr)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("CheckIP(%s): unexpected error %v", tc.ip, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("CheckIP(%s): got %v, want %v", tc.ip, err, tc.wantErr)
		}
	}

	// Domain-only allowlist rejects literal IPs unless AllowRawIPs is true.
	domOnly, err := webproxy.NewPolicy(webproxy.PolicyConfig{
		AllowDomains: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := domOnly.CheckTarget("93.184.216.34", 443); !errors.Is(err, webproxy.ErrNotAllowed) {
		t.Errorf("expected ErrNotAllowed for literal IP under domain-only allowlist, got %v", err)
	}
}

func TestPolicyPortsURLsAndContent(t *testing.T) {
	p, err := webproxy.NewPolicy(webproxy.PolicyConfig{
		AllowAll:          true,
		AllowPorts:        []int{80, 443, 8080},
		DenyPorts:         []int{8080},
		AllowURLPrefixes:  []string{"https://api.example.com/"},
		DenyURLRegexps:    []string{`/admin(/|$)`},
		AllowContentTypes: []string{"application/json", "image/*"},
		DenyContentTypes:  []string{"image/svg+xml"},
		AllowBodyRegexps:  []string{`"ok":\s*true`},
		DenyBodyRegexps:   []string{`SECRET`},
		MaxResponseBytes:  1024,
		SniffContentType:  true,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	assertPolicyErr(t, "CheckPort(443)", p.CheckPort(443), nil)
	assertPolicyErr(t, "CheckPort(8080)", p.CheckPort(8080), webproxy.ErrDenied)
	assertPolicyErr(t, "CheckPort(22)", p.CheckPort(22), webproxy.ErrNotAllowed)

	assertPolicyErr(t, "CheckURL allowed", p.CheckURL("https://api.example.com/v1/users"), nil)
	assertPolicyErr(t, "CheckURL denied", p.CheckURL("https://api.example.com/admin/keys"), webproxy.ErrDenied)
	assertPolicyErr(t, "CheckURL other", p.CheckURL("https://other.example.com/v1/users"), webproxy.ErrNotAllowed)

	for _, tc := range []struct {
		ct      string
		len     int64
		wantErr error
	}{
		{"application/json; charset=utf-8", 100, nil},
		{"image/svg+xml", 100, webproxy.ErrDenied},
		{"image/png", 100, nil},
		{"text/html", 100, webproxy.ErrNotAllowed},
		{"application/json", 2048, webproxy.ErrDenied},
	} {
		resp := &http.Response{
			Header:        http.Header{"Content-Type": []string{tc.ct}},
			ContentLength: tc.len,
		}
		assertPolicyErr(t, tc.ct, p.CheckResponseHeaders(resp), tc.wantErr)
	}

	assertPolicyErr(t, "body valid", p.InspectBody([]byte(`{"ok": true}`)), nil)
	assertPolicyErr(t, "body secret", p.InspectBody([]byte(`{"ok": true, "secret": "SECRET"}`)), webproxy.ErrDenied)
	assertPolicyErr(t, "body mismatch", p.InspectBody([]byte(`{"ok": false}`)), webproxy.ErrNotAllowed)
}

func assertPolicyErr(t *testing.T, label string, got, want error) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("%s: unexpected error %v", label, got)
		}
		return
	}
	if !errors.Is(got, want) {
		t.Errorf("%s: got %v, want %v", label, got, want)
	}
}
