// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"context"
	"log"
	"net"
	"net/netip"

	"cloudeng.io/logging/ctxlog"
	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

type (
	socksDeniedErrKey struct{}
	socksAddrsKey     struct{}
)

type socksResolver struct {
	baseCtx context.Context
	policy  *PolicyStore
	dialer  *PolicyDialer
}

func (r *socksResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	p := r.policy.Get()
	resolveCtx := ctx
	if r.baseCtx != nil {
		resolveCtx = r.baseCtx
	}
	addrs, err := r.dialer.ResolveAndCheck(resolveCtx, p, name)
	if err != nil {
		// Defer policy rejections to socksRuleSet.Allow so go-socks5 replies
		// with RepRuleFailure instead of RepHostUnreachable.
		return context.WithValue(ctx, socksDeniedErrKey{}, err), nil, nil
	}
	return context.WithValue(ctx, socksAddrsKey{}, addrs), addrs[0].AsSlice(), nil
}

type socksRuleSet struct {
	baseCtx context.Context
	policy  *PolicyStore
	metrics proxyMetrics
}

func (rs *socksRuleSet) Allow(ctx context.Context, req *socks5.Request) (context.Context, bool) {
	logCtx := rs.baseCtx
	if logCtx == nil {
		logCtx = ctx
	}
	if req.Command != statute.CommandConnect {
		rs.metrics.denied(logCtx)
		ctxlog.Warn(logCtx, "webproxy: socks5 unsupported command blocked", "command", req.Command)
		return ctx, false
	}
	if err, ok := ctx.Value(socksDeniedErrKey{}).(error); ok && err != nil {
		rs.metrics.denied(logCtx)
		ctxlog.Warn(logCtx, "webproxy: socks5 request blocked", "target", req.RawDestAddr.String(), "error", err)
		return ctx, false
	}

	p := rs.policy.Get()
	port := req.RawDestAddr.Port
	if err := p.CheckPort(port); err != nil {
		rs.metrics.denied(logCtx)
		ctxlog.Warn(logCtx, "webproxy: socks5 port blocked", "target", req.RawDestAddr.String(), "error", err)
		return ctx, false
	}

	if req.RawDestAddr.FQDN == "" {
		addr, ok := netip.AddrFromSlice(req.RawDestAddr.IP)
		if !ok {
			rs.metrics.denied(logCtx)
			return ctx, false
		}
		if err := p.checkLiteralIP(addr); err != nil {
			rs.metrics.denied(logCtx)
			ctxlog.Warn(logCtx, "webproxy: socks5 IP blocked", "ip", addr.String(), "error", err)
			return ctx, false
		}
		ctx = context.WithValue(ctx, socksAddrsKey{}, []netip.Addr{addr.Unmap()})
	}

	rs.metrics.allowed(logCtx)
	ctxlog.Info(logCtx, "webproxy: socks5 CONNECT allowed", "target", req.RawDestAddr.String())
	return ctx, true
}

func newSOCKSServer(ctx context.Context, store *PolicyStore, dialer *PolicyDialer, authMethods []SOCKS5Authenticator, metrics proxyMetrics) *socks5.Server {
	resolver := &socksResolver{
		baseCtx: ctx,
		policy:  store,
		dialer:  dialer,
	}
	rules := &socksRuleSet{
		baseCtx: ctx,
		policy:  store,
		metrics: metrics,
	}
	opts := []socks5.Option{
		socks5.WithResolver(resolver),
		socks5.WithRule(rules),
		socks5.WithLogger(socks5.NewLogger(log.New(ctxlogWriter{ctx: ctx}, "socks5: ", 0))),
		socks5.WithDialAndRequest(func(dialCtx context.Context, network, addr string, req *socks5.Request) (net.Conn, error) {
			if addrs, ok := dialCtx.Value(socksAddrsKey{}).([]netip.Addr); ok && len(addrs) > 0 {
				return dialer.dialValidatedAddrs(dialCtx, network, addrs, req.DestAddr.Port)
			}
			// Fallback if an AddressRewriter or custom caller bypassed Resolve/Allow IP attachment.
			return dialer.DialContext(dialCtx, network, addr)
		}),
	}
	if len(authMethods) > 0 {
		opts = append(opts, socks5.WithAuthMethods(authMethods))
	}
	return socks5.NewServer(opts...)
}

type ctxlogWriter struct {
	ctx context.Context
}

func (w ctxlogWriter) Write(p []byte) (int, error) {
	ctxlog.Debug(w.ctx, string(p))
	return len(p), nil
}
