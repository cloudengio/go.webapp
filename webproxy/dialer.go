// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"cloudeng.io/net/netutil"
)

// DialFunc dials a concrete network address (already validated by PolicyDialer).
type DialFunc = netutil.DialFunc

// LookupFunc resolves host into IP addresses (defaults to net.Resolver.LookupNetIP).
type LookupFunc = netutil.LookupFunc

// PolicyDialer resolves hostnames once, validates the target and every
// resolved IP against the active Policy (including SSRF protections), and
// dials the validated IP addresses directly to prevent DNS rebinding.
type PolicyDialer struct {
	core *netutil.PolicyDialer
}

type dialPolicyAdapter struct {
	p *Policy
}

func wrapDialPolicy(p *Policy) netutil.DialPolicy {
	if p == nil {
		return nil
	}
	return dialPolicyAdapter{p: p}
}

func (a dialPolicyAdapter) CheckTarget(_ string, host string, port int) error {
	return a.p.CheckTarget(host, port)
}

func (a dialPolicyAdapter) CheckDomain(host string) error {
	return a.p.CheckDomain(host)
}

func (a dialPolicyAdapter) CheckIP(ip netip.Addr) error {
	return a.p.CheckIP(ip)
}

// NewPolicyDialer returns a PolicyDialer backed by store.
func NewPolicyDialer(store *PolicyStore, resolver *net.Resolver, dial DialFunc, timeout time.Duration) *PolicyDialer {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return newPolicyDialerWithLookup(store, resolver.LookupNetIP, dial, timeout)
}

func newPolicyDialerWithLookup(store *PolicyStore, lookup LookupFunc, dial DialFunc, timeout time.Duration) *PolicyDialer {
	opts := []netutil.PolicyDialerOption{
		netutil.WithDialPolicyFunc(func() netutil.DialPolicy {
			if store == nil {
				return nil
			}
			return wrapDialPolicy(store.Get())
		}),
		netutil.WithDialTimeout(timeout),
		netutil.WithCanonicalizeHost(CanonicalHost),
	}
	if lookup != nil {
		opts = append(opts, netutil.WithLookupFunc(lookup))
	}
	if dial != nil {
		opts = append(opts, netutil.WithDialFunc(dial))
	}
	return &PolicyDialer{core: netutil.NewPolicyDialer(opts...)}
}

// DialContext validates network and address against the current Policy and
// dials a validated IP address directly.
func (d *PolicyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.core.DialContext(ctx, network, address)
	if err != nil {
		return nil, mapNetutilPolicyErr(err)
	}
	return conn, nil
}

// ResolveAndCheck validates host against the current Policy (without DNS lookup
// if denied) and returns all resolved IP addresses after verifying every one
// passes Policy.CheckIP.
func (d *PolicyDialer) ResolveAndCheck(ctx context.Context, p *Policy, host string) ([]netip.Addr, error) {
	addrs, err := d.core.ResolveAndCheck(ctx, wrapDialPolicy(p), "tcp", host)
	if err != nil {
		return nil, mapNetutilPolicyErr(err)
	}
	return addrs, nil
}

func (d *PolicyDialer) resolveCheckedIPs(ctx context.Context, p *Policy, network, host string) ([]netip.Addr, error) {
	addrs, err := d.core.ResolveCheckedIPs(ctx, wrapDialPolicy(p), network, host)
	if err != nil {
		return nil, mapNetutilPolicyErr(err)
	}
	return addrs, nil
}

func (d *PolicyDialer) dialValidatedAddrs(ctx context.Context, network string, addrs []netip.Addr, port int) (net.Conn, error) {
	return d.core.DialValidatedAddrs(ctx, network, addrs, port)
}

func mapNetutilPolicyErr(err error) error {
	if errors.Is(err, netutil.ErrPolicyDenied) && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotAllowed) {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	return err
}
