// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Package webproxy provides an egress HTTP, HTTPS (CONNECT), and SOCKS5 proxy
// that enforces allow and deny policies across domains, IP addresses/CIDRs,
// ports, URLs, content types, and fetched response bodies.
package webproxy

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"cloudeng.io/net/netutil"
	"cloudeng.io/webapp/ipacl"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var (
	// ErrDenied is returned when a target, IP, URL, content type, or payload is
	// explicitly denied or blocked by SSRF protection.
	ErrDenied = errors.New("webproxy: access denied by policy")
	// ErrNotAllowed is returned when an allowlist is configured and the target,
	// IP, URL, content type, or payload does not match it.
	ErrNotAllowed = errors.New("webproxy: target not in allowlist")
	// ErrInvalidPolicy is returned when a PolicyConfig contains invalid rules.
	ErrInvalidPolicy = errors.New("webproxy: invalid policy configuration")
)

const defaultMaxInspectBytes int64 = 1 << 20 // 1 MiB

// PolicyConfig defines allow and deny rules enforced by a Policy.
//
// Precedence: explicit deny rules (and SSRF blocks unless AllowPrivateIPs is
// true) always override allow rules. When an allowlist for a dimension
// (domains, IPs, ports, URLs, content types, or body regexps) is non-empty,
// requests/responses must match at least one allow rule for that dimension.
type PolicyConfig struct {
	// AllowDomains and DenyDomains accept exact hostnames ("api.example.com"),
	// subdomain wildcards ("*.example.com", matching subdomains only), or
	// suffix rules (".example.com", matching both apex and subdomains).
	AllowDomains []string `yaml:"allow_domains,omitempty"`
	DenyDomains  []string `yaml:"deny_domains,omitempty"`

	// AllowIPs and DenyIPs accept IP addresses or CIDR prefixes.
	AllowIPs []string `yaml:"allow_ips,omitempty"`
	DenyIPs  []string `yaml:"deny_ips,omitempty"`

	// AllowPorts and DenyPorts restrict destination TCP ports (1..65535).
	AllowPorts []int `yaml:"allow_ports,omitempty"`
	DenyPorts  []int `yaml:"deny_ports,omitempty"`

	// AllowURLPrefixes and DenyURLPrefixes match full URL strings (e.g.
	// "https://api.example.com/v1/") for plain HTTP and MITM HTTPS requests.
	AllowURLPrefixes []string `yaml:"allow_url_prefixes,omitempty"`
	DenyURLPrefixes  []string `yaml:"deny_url_prefixes,omitempty"`

	// AllowURLRegexps and DenyURLRegexps match full URL strings for plain HTTP
	// and MITM HTTPS requests.
	AllowURLRegexps []string `yaml:"allow_url_regexps,omitempty"`
	DenyURLRegexps  []string `yaml:"deny_url_regexps,omitempty"`

	// AllowContentTypes and DenyContentTypes match normalized MIME media types
	// (e.g. "application/json" or "image/*") on plain HTTP and MITM HTTPS
	// responses.
	AllowContentTypes []string `yaml:"allow_content_types,omitempty"`
	DenyContentTypes  []string `yaml:"deny_content_types,omitempty"`

	// AllowBodyRegexps and DenyBodyRegexps match fetched response bodies for
	// plain HTTP and MITM HTTPS responses (up to MaxInspectBytes).
	AllowBodyRegexps []string `yaml:"allow_body_regexps,omitempty"`
	DenyBodyRegexps  []string `yaml:"deny_body_regexps,omitempty"`

	// MaxResponseBytes rejects plain HTTP and MITM HTTPS responses whose
	// Content-Length or read size exceeds this limit (0 means unlimited).
	MaxResponseBytes int64 `yaml:"max_response_bytes,omitempty"`

	// MaxInspectBytes caps how many bytes are buffered when AllowBodyRegexps or
	// DenyBodyRegexps are configured (defaults to 1 MiB when <= 0).
	MaxInspectBytes int64 `yaml:"max_inspect_bytes,omitempty"`

	// SniffContentType runs http.DetectContentType on up to the first 512 bytes
	// of response bodies when content-type rules are configured, catching
	// mismatched or missing Content-Type headers.
	SniffContentType bool `yaml:"sniff_content_type,omitempty"`

	// AllowPrivateIPs disables the default SSRF protection that blocks
	// loopback, private (RFC 1918/4193), link-local (including 169.254.0.0/16),
	// multicast, and unspecified IP addresses.
	AllowPrivateIPs bool `yaml:"allow_private_ips,omitempty"`

	// AllowRawIPs permits literal IP targets when AllowDomains is non-empty and
	// the IP is not explicitly matched by AllowIPs.
	AllowRawIPs bool `yaml:"allow_raw_ips,omitempty"`

	// AllowAll permits connections when neither AllowDomains nor AllowIPs is
	// configured (subject to deny lists and SSRF protections). When false and
	// AllowDomains/AllowIPs are both empty, only requests when at least one
	// deny rule is configured—or when AllowAll is explicitly set—are allowed.
	AllowAll bool `yaml:"allow_all,omitempty"`
}

// Policy is an immutable, concurrency-safe compiled policy snapshot.
type Policy struct {
	allowDomains *domainTrie
	denyDomains  *domainTrie
	hasAllowDom  bool

	allowIPs *ipacl.ACL
	denyIPs  *ipacl.ACL

	allowPorts map[int]struct{}
	denyPorts  map[int]struct{}

	allowURLPrefixes []string
	denyURLPrefixes  []string
	allowURLRegexps  []*regexp.Regexp
	denyURLRegexps   []*regexp.Regexp

	allowContentTypes []mediaTypeRule
	denyContentTypes  []mediaTypeRule

	allowBodyRegexps []*regexp.Regexp
	denyBodyRegexps  []*regexp.Regexp

	maxResponseBytes int64
	maxInspectBytes  int64
	sniffContentType bool
	allowPrivateIPs  bool
	allowRawIPs      bool
	allowAll         bool
}

// NewPolicy compiles cfg into an immutable Policy.
func NewPolicy(cfg PolicyConfig) (*Policy, error) {
	if cfg.MaxResponseBytes < 0 || cfg.MaxInspectBytes < 0 {
		return nil, fmt.Errorf("%w: byte limits cannot be negative", ErrInvalidPolicy)
	}
	maxInspect := cfg.MaxInspectBytes
	if maxInspect == 0 {
		maxInspect = defaultMaxInspectBytes
	}

	p := &Policy{
		allowDomains:     newDomainTrie(),
		denyDomains:      newDomainTrie(),
		hasAllowDom:      len(cfg.AllowDomains) > 0,
		allowPorts:       make(map[int]struct{}, len(cfg.AllowPorts)),
		denyPorts:        make(map[int]struct{}, len(cfg.DenyPorts)),
		allowURLPrefixes: slices.Clone(cfg.AllowURLPrefixes),
		denyURLPrefixes:  slices.Clone(cfg.DenyURLPrefixes),
		maxResponseBytes: cfg.MaxResponseBytes,
		maxInspectBytes:  maxInspect,
		sniffContentType: cfg.SniffContentType,
		allowPrivateIPs:  cfg.AllowPrivateIPs,
		allowRawIPs:      cfg.AllowRawIPs,
		allowAll:         cfg.AllowAll,
	}

	if err := p.compileDomains(cfg.AllowDomains, cfg.DenyDomains); err != nil {
		return nil, err
	}
	if err := p.compileIPs(cfg.AllowIPs, cfg.DenyIPs); err != nil {
		return nil, err
	}
	if err := p.compilePorts(cfg.AllowPorts, cfg.DenyPorts); err != nil {
		return nil, err
	}
	if err := p.compileRegexpsAndTypes(cfg); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) compileDomains(allow, deny []string) error {
	for _, d := range allow {
		if err := p.allowDomains.insertPattern(d); err != nil {
			return err
		}
	}
	for _, d := range deny {
		if err := p.denyDomains.insertPattern(d); err != nil {
			return err
		}
	}
	return nil
}

func (p *Policy) compileIPs(allow, deny []string) error {
	var err error
	if p.allowIPs, err = buildIPACL("allow", allow); err != nil {
		return err
	}
	if p.denyIPs, err = buildIPACL("deny", deny); err != nil {
		return err
	}
	return nil
}

func buildIPACL(kind string, addrs []string) (*ipacl.ACL, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	normalized := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		// Unmap IPv4-mapped IPv6 literals/prefixes so they match addr.Unmap().
		if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			normalized = append(normalized, netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).String())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4In6() {
			normalized = append(normalized, addr.Unmap().String())
			continue
		}
		normalized = append(normalized, raw)
	}
	acl, err := ipacl.NewACL(normalized...)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s IP: %w", ErrInvalidPolicy, kind, err)
	}
	return acl, nil
}

func (p *Policy) compilePorts(allow, deny []int) error {
	for _, port := range allow {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("%w: invalid allow port %d", ErrInvalidPolicy, port)
		}
		p.allowPorts[port] = struct{}{}
	}
	for _, port := range deny {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("%w: invalid deny port %d", ErrInvalidPolicy, port)
		}
		p.denyPorts[port] = struct{}{}
	}
	return nil
}

func (p *Policy) compileRegexpsAndTypes(cfg PolicyConfig) error {
	var err error
	if p.allowURLRegexps, err = compileRegexpList("allow_url_regexps", cfg.AllowURLRegexps); err != nil {
		return err
	}
	if p.denyURLRegexps, err = compileRegexpList("deny_url_regexps", cfg.DenyURLRegexps); err != nil {
		return err
	}
	if p.allowBodyRegexps, err = compileRegexpList("allow_body_regexps", cfg.AllowBodyRegexps); err != nil {
		return err
	}
	if p.denyBodyRegexps, err = compileRegexpList("deny_body_regexps", cfg.DenyBodyRegexps); err != nil {
		return err
	}
	if p.allowContentTypes, err = parseMediaTypeRules("allow_content_types", cfg.AllowContentTypes); err != nil {
		return err
	}
	if p.denyContentTypes, err = parseMediaTypeRules("deny_content_types", cfg.DenyContentTypes); err != nil {
		return err
	}
	return nil
}

func compileRegexpList(field string, patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, pat := range patterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid regexp in %s (%q): %w", ErrInvalidPolicy, field, pat, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// PolicyStore holds a Policy snapshot that can be swapped atomically for hot
// reloads without blocking concurrent proxy requests.
type PolicyStore struct {
	cur atomic.Pointer[Policy]
}

// NewPolicyStore creates a PolicyStore initialized with p.
func NewPolicyStore(p *Policy) (*PolicyStore, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: policy cannot be nil", ErrInvalidPolicy)
	}
	ps := &PolicyStore{}
	ps.cur.Store(p)
	return ps, nil
}

// Get returns the current active Policy snapshot.
func (s *PolicyStore) Get() *Policy {
	return s.cur.Load()
}

// Reload compiles cfg and atomically replaces the active Policy snapshot.
func (s *PolicyStore) Reload(cfg PolicyConfig) error {
	next, err := NewPolicy(cfg)
	if err != nil {
		return err
	}
	s.cur.Store(next)
	return nil
}

// CanonicalHost normalizes a DNS hostname to lowercase ASCII punycode with no
// trailing dot.
func CanonicalHost(host string) (string, error) {
	h := netutil.TrimIPv6(strings.TrimSpace(host))
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || strings.ContainsAny(h, "/\\ \t\r\n:*") {
		return "", fmt.Errorf("%w: invalid host %q", ErrDenied, host)
	}
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("%w: invalid host %q: %v", ErrDenied, host, err)
	}
	return ascii, nil
}

// CheckPort verifies that port is within 1..65535 and allowed by port rules.
func (p *Policy) CheckPort(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrDenied, port)
	}
	if _, denied := p.denyPorts[port]; denied {
		return fmt.Errorf("%w: port %d is denied", ErrDenied, port)
	}
	if len(p.allowPorts) > 0 {
		if _, allowed := p.allowPorts[port]; !allowed {
			return fmt.Errorf("%w: port %d is not in allowlist", ErrNotAllowed, port)
		}
	}
	return nil
}

// CheckDomain verifies a non-IP hostname against domain allow and deny lists.
func (p *Policy) CheckDomain(host string) error {
	ascii, err := CanonicalHost(host)
	if err != nil {
		return err
	}
	if p.denyDomains.match(ascii) {
		return fmt.Errorf("%w: domain %q is denied", ErrDenied, ascii)
	}
	if p.hasAllowDom {
		if !p.allowDomains.match(ascii) {
			return fmt.Errorf("%w: domain %q is not in allowlist", ErrNotAllowed, ascii)
		}
		return nil
	}
	if p.allowIPs == nil && !p.allowAll && !p.hasAnyDenyRules() {
		return fmt.Errorf("%w: no allowlist or allow_all enabled for %q", ErrNotAllowed, ascii)
	}
	return nil
}

func (p *Policy) hasAnyDenyRules() bool {
	return !p.denyDomains.empty() ||
		p.denyIPs != nil ||
		len(p.denyPorts) > 0 ||
		len(p.denyURLPrefixes) > 0 ||
		len(p.denyURLRegexps) > 0 ||
		len(p.denyContentTypes) > 0 ||
		len(p.denyBodyRegexps) > 0
}

// CheckTarget checks host and port prior to DNS resolution (or directly against
// IP rules when host is a literal IP address).
func (p *Policy) CheckTarget(host string, port int) error {
	if err := p.CheckPort(port); err != nil {
		return err
	}
	cleanHost := netutil.TrimIPv6(strings.TrimSpace(host))
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		return p.checkLiteralIP(addr)
	}
	return p.CheckDomain(host)
}

func (p *Policy) checkLiteralIP(addr netip.Addr) error {
	if err := p.CheckIP(addr); err != nil {
		return err
	}
	if p.hasAllowDom && p.allowIPs == nil && !p.allowRawIPs {
		return fmt.Errorf("%w: raw IP target %s disallowed by domain-only allowlist", ErrNotAllowed, addr.Unmap())
	}
	return nil
}

// CheckIP verifies addr against default SSRF protections and IP allow/deny
// lists.
func (p *Policy) CheckIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrDenied)
	}
	addr = addr.Unmap()
	if !p.allowPrivateIPs && !netutil.IsPublicIP(addr) {
		return fmt.Errorf("%w: non-public IP %s blocked", ErrDenied, addr)
	}
	if p.denyIPs != nil && p.denyIPs.Contains(addr) {
		return fmt.Errorf("%w: IP %s is denied", ErrDenied, addr)
	}
	if p.allowIPs != nil {
		if !p.allowIPs.Contains(addr) {
			return fmt.Errorf("%w: IP %s is not in allowlist", ErrNotAllowed, addr)
		}
		return nil
	}
	if !p.hasAllowDom && !p.allowAll && !p.hasAnyDenyRules() {
		return fmt.Errorf("%w: no allowlist or allow_all enabled for %s", ErrNotAllowed, addr)
	}
	return nil
}

// CheckURL evaluates full URL prefix and regexp rules against rawURL.
func (p *Policy) CheckURL(rawURL string) error {
	for _, pfx := range p.denyURLPrefixes {
		if strings.HasPrefix(rawURL, pfx) {
			return fmt.Errorf("%w: URL %q matches denied prefix %q", ErrDenied, rawURL, pfx)
		}
	}
	for _, re := range p.denyURLRegexps {
		if re.MatchString(rawURL) {
			return fmt.Errorf("%w: URL %q matches denied pattern", ErrDenied, rawURL)
		}
	}
	if len(p.allowURLPrefixes) > 0 || len(p.allowURLRegexps) > 0 {
		for _, pfx := range p.allowURLPrefixes {
			if strings.HasPrefix(rawURL, pfx) {
				return nil
			}
		}
		for _, re := range p.allowURLRegexps {
			if re.MatchString(rawURL) {
				return nil
			}
		}
		return fmt.Errorf("%w: URL %q did not match URL allowlist", ErrNotAllowed, rawURL)
	}
	return nil
}

// CheckResponseHeaders checks Content-Length against MaxResponseBytes and
// Content-Type against content-type rules.
func (p *Policy) CheckResponseHeaders(resp *http.Response) error {
	if p.maxResponseBytes > 0 && resp.ContentLength > p.maxResponseBytes {
		return fmt.Errorf("%w: response Content-Length %d exceeds max %d", ErrDenied, resp.ContentLength, p.maxResponseBytes)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		// If SniffContentType is enabled, deferral to InspectBodyPrefix handles
		// missing headers; otherwise enforce allowlist immediately.
		if !p.sniffContentType && len(p.allowContentTypes) > 0 {
			return fmt.Errorf("%w: response missing Content-Type", ErrNotAllowed)
		}
		return nil
	}
	return p.checkMediaType(ct)
}

// InspectBodyPrefix checks a sniffed media type (if SniffContentType is true or
// declaredType is empty) when content-type rules are configured.
func (p *Policy) InspectBodyPrefix(declaredType string, prefix []byte) error {
	if !p.hasContentTypeRules() {
		return nil
	}
	if declaredType == "" {
		return p.checkMediaType(http.DetectContentType(prefix))
	}
	if !p.sniffContentType {
		return nil
	}
	mt, _, err := mime.ParseMediaType(http.DetectContentType(prefix))
	if err != nil {
		return nil
	}
	if err := p.checkDeniedMediaType(mt); err != nil {
		return err
	}
	// Generic WHATWG fallback types (text/plain, application/octet-stream) do
	// not override an already-allowed declared structured type such as
	// application/json; specific sniffed types (e.g. text/html) still must pass.
	if mt != "text/plain" && mt != "application/octet-stream" {
		return p.checkMediaType(mt)
	}
	return nil
}

// InspectBody checks a fetched response body against MaxResponseBytes and body
// regexp rules.
func (p *Policy) InspectBody(body []byte) error {
	if p.maxResponseBytes > 0 && int64(len(body)) > p.maxResponseBytes {
		return fmt.Errorf("%w: response size %d exceeds max %d", ErrDenied, len(body), p.maxResponseBytes)
	}
	for _, re := range p.denyBodyRegexps {
		if re.Match(body) {
			return fmt.Errorf("%w: response body matches denied pattern", ErrDenied)
		}
	}
	if len(p.allowBodyRegexps) > 0 {
		for _, re := range p.allowBodyRegexps {
			if re.Match(body) {
				return nil
			}
		}
		return fmt.Errorf("%w: response body did not match body allowlist", ErrNotAllowed)
	}
	return nil
}

func (p *Policy) hasContentTypeRules() bool {
	return len(p.allowContentTypes) > 0 || len(p.denyContentTypes) > 0
}

func (p *Policy) needsBodyBuffering() bool {
	return len(p.allowBodyRegexps) > 0 || len(p.denyBodyRegexps) > 0
}

func (p *Policy) needsPrefixSniff() bool {
	return p.hasContentTypeRules() && p.sniffContentType
}

func (p *Policy) checkMediaType(raw string) error {
	if !p.hasContentTypeRules() {
		return nil
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil {
		if len(p.allowContentTypes) > 0 {
			return fmt.Errorf("%w: unparseable Content-Type %q", ErrNotAllowed, raw)
		}
		return nil
	}
	if err := p.checkDeniedMediaType(mt); err != nil {
		return err
	}
	if len(p.allowContentTypes) > 0 {
		for _, rule := range p.allowContentTypes {
			if rule.matches(mt) {
				return nil
			}
		}
		return fmt.Errorf("%w: content type %q is not in allowlist", ErrNotAllowed, mt)
	}
	return nil
}

func (p *Policy) checkDeniedMediaType(mt string) error {
	for _, rule := range p.denyContentTypes {
		if rule.matches(mt) {
			return fmt.Errorf("%w: content type %q is denied", ErrDenied, mt)
		}
	}
	return nil
}

type mediaTypeRule struct {
	typ     string
	subtype string // "*" matches any subtype of typ
}

func parseMediaTypeRules(field string, values []string) ([]mediaTypeRule, error) {
	rules := make([]mediaTypeRule, 0, len(values))
	for _, v := range values {
		mt, _, err := mime.ParseMediaType(v)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid media type in %s (%q): %w", ErrInvalidPolicy, field, v, err)
		}
		typ, sub, ok := strings.Cut(mt, "/")
		if !ok || typ == "" || sub == "" {
			return nil, fmt.Errorf("%w: invalid media type in %s (%q)", ErrInvalidPolicy, field, v)
		}
		rules = append(rules, mediaTypeRule{typ: typ, subtype: sub})
	}
	return rules, nil
}

func (r mediaTypeRule) matches(mt string) bool {
	typ, sub, ok := strings.Cut(mt, "/")
	if !ok {
		return false
	}
	if r.typ != typ {
		return false
	}
	return r.subtype == "*" || r.subtype == sub
}

type domainNode struct {
	children   map[string]*domainNode
	exact      bool
	subdomains bool
}

type domainTrie struct {
	root *domainNode
}

func newDomainTrie() *domainTrie {
	return &domainTrie{root: &domainNode{}}
}

func (t *domainTrie) empty() bool {
	return len(t.root.children) == 0 && !t.root.exact && !t.root.subdomains
}

func (t *domainTrie) insertPattern(raw string) error {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return fmt.Errorf("%w: empty domain rule", ErrInvalidPolicy)
	}

	var exact, subdomains bool
	var base string
	switch {
	case strings.HasPrefix(s, "*."):
		subdomains = true
		base = s[2:]
	case strings.HasPrefix(s, "."):
		exact = true
		subdomains = true
		base = s[1:]
	default:
		exact = true
		base = s
	}

	ascii, err := CanonicalHost(base)
	if err != nil {
		return fmt.Errorf("%w: invalid domain rule %q: %w", ErrInvalidPolicy, raw, err)
	}
	if subdomains {
		if suffix, icann := publicsuffix.PublicSuffix(ascii); icann && suffix == ascii {
			return fmt.Errorf("%w: wildcard domain rule %q matches public suffix %q", ErrInvalidPolicy, raw, ascii)
		}
	}

	curr := t.root
	rem := ascii
	for {
		idx := strings.LastIndexByte(rem, '.')
		var label string
		if idx < 0 {
			label = rem
		} else {
			label = rem[idx+1:]
		}
		if curr.children == nil {
			curr.children = make(map[string]*domainNode)
		}
		next := curr.children[label]
		if next == nil {
			next = &domainNode{}
			curr.children[label] = next
		}
		curr = next
		if idx < 0 {
			break
		}
		rem = rem[:idx]
	}
	curr.exact = curr.exact || exact
	curr.subdomains = curr.subdomains || subdomains
	return nil
}

func (t *domainTrie) match(asciiHost string) bool {
	curr := t.root
	rem := asciiHost
	for {
		idx := strings.LastIndexByte(rem, '.')
		var label string
		if idx < 0 {
			label = rem
		} else {
			label = rem[idx+1:]
		}
		next := curr.children[label]
		if next == nil {
			return false
		}
		curr = next
		if idx < 0 {
			return curr.exact
		}
		if curr.subdomains {
			return true
		}
		rem = rem[:idx]
	}
}
