// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"cloudeng.io/net/http/httpauth"
	"cloudeng.io/net/netutil"
	"cloudeng.io/sync/errgroup"
	"cloudeng.io/webapp"
	"github.com/things-go/go-socks5"
)

type proxyMetrics struct {
	allowed webapp.CounterInc
	denied  webapp.CounterInc
	errors  webapp.CounterInc
}

func noopCounter(context.Context) {}

type serverOptions struct {
	policy        *Policy
	resolver      *net.Resolver
	lookup        LookupFunc
	dialFunc      DialFunc
	dialTimeout   time.Duration
	shutdownGrace time.Duration
	httpAuth      httpauth.Authenticator
	socksAuths    []SOCKS5Authenticator
	mitm          *MITMConfig
	metrics       proxyMetrics
}

// Option configures a Server.
type Option func(*serverOptions)

// WithPolicy supplies a pre-compiled Policy directly instead of compiling a
// PolicyConfig in NewServer.
func WithPolicy(p *Policy) Option {
	return func(o *serverOptions) {
		o.policy = p
	}
}

// WithResolver overrides the DNS resolver used by PolicyDialer.
func WithResolver(r *net.Resolver) Option {
	return func(o *serverOptions) {
		o.resolver = r
	}
}

// WithLookupFunc overrides the DNS lookup function used by PolicyDialer.
func WithLookupFunc(fn LookupFunc) Option {
	return func(o *serverOptions) {
		o.lookup = fn
	}
}

// WithDialFunc overrides the underlying TCP dialer used after PolicyDialer
// validates destination IPs.
func WithDialFunc(fn DialFunc) Option {
	return func(o *serverOptions) {
		o.dialFunc = fn
	}
}

// WithDialTimeout sets the timeout for DNS resolution and upstream TCP dialing
// (defaults to 10s).
func WithDialTimeout(d time.Duration) Option {
	return func(o *serverOptions) {
		if d > 0 {
			o.dialTimeout = d
		}
	}
}

// WithShutdownGrace sets the graceful HTTP server shutdown timeout (defaults
// to 5s).
func WithShutdownGrace(d time.Duration) Option {
	return func(o *serverOptions) {
		if d > 0 {
			o.shutdownGrace = d
		}
	}
}

// WithHTTPAuthenticator configures authentication for the HTTP and HTTPS
// CONNECT proxy listener using any scheme supported by auth.
func WithHTTPAuthenticator(auth httpauth.Authenticator) Option {
	return func(o *serverOptions) {
		o.httpAuth = auth
	}
}

// WithSOCKS5Authenticators configures authentication methods for the SOCKS5
// listener (for example socks5.UserPassAuthenticator or custom RFC 1928
// methods). When omitted, no-auth (0x00) is enabled.
func WithSOCKS5Authenticators(auths ...SOCKS5Authenticator) Option {
	return func(o *serverOptions) {
		for _, a := range auths {
			if a != nil {
				o.socksAuths = append(o.socksAuths, a)
			}
		}
	}
}

// WithMITM enables optional TLS interception on HTTPS CONNECT tunnels.
func WithMITM(cfg MITMConfig) Option {
	return func(o *serverOptions) {
		cpy := cfg
		o.mitm = &cpy
	}
}

// WithMetrics registers counters for allowed, denied, and errored proxy
// requests.
func WithMetrics(allowed, denied, errs webapp.CounterInc) Option {
	return func(o *serverOptions) {
		if allowed != nil {
			o.metrics.allowed = allowed
		}
		if denied != nil {
			o.metrics.denied = denied
		}
		if errs != nil {
			o.metrics.errors = errs
		}
	}
}

// Server runs filtering HTTP/HTTPS (CONNECT) and SOCKS5 proxy servers backed by
// a shared PolicyStore and PolicyDialer.
type Server struct {
	store         *PolicyStore
	dialer        *PolicyDialer
	http          *httpHandler
	socks         *socks5.Server
	mitm          *mitmManager
	shutdownGrace time.Duration
}

// NewServer constructs a Server from cfg and opts.
func NewServer(ctx context.Context, cfg PolicyConfig, opts ...Option) (*Server, error) {
	o := serverOptions{
		dialTimeout:   10 * time.Second,
		shutdownGrace: 5 * time.Second,
		metrics: proxyMetrics{
			allowed: noopCounter,
			denied:  noopCounter,
			errors:  noopCounter,
		},
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	policy := o.policy
	if policy == nil {
		var err error
		policy, err = NewPolicy(cfg)
		if err != nil {
			return nil, err
		}
	}
	store, err := NewPolicyStore(policy)
	if err != nil {
		return nil, err
	}

	lookup := o.lookup
	if lookup == nil && o.resolver != nil {
		lookup = o.resolver.LookupNetIP
	}
	dialer := newPolicyDialerWithLookup(store, lookup, o.dialFunc, o.dialTimeout)
	hh := newHTTPHandler(store, dialer, o.httpAuth, o.mitm, o.metrics)

	var mm *mitmManager
	if o.mitm != nil {
		mm, err = newMITMManager(ctx, *o.mitm, hh)
		if err != nil {
			return nil, err
		}
		hh.mitm = mm
	}

	ss := newSOCKSServer(ctx, store, dialer, o.socksAuths, o.metrics)

	return &Server{
		store:         store,
		dialer:        dialer,
		http:          hh,
		socks:         ss,
		mitm:          mm,
		shutdownGrace: o.shutdownGrace,
	}, nil
}

// Policy returns the active compiled Policy snapshot.
func (s *Server) Policy() *Policy {
	return s.store.Get()
}

// ReloadPolicy compiles cfg and atomically swaps the active Policy snapshot.
func (s *Server) ReloadPolicy(cfg PolicyConfig) error {
	return s.store.Reload(cfg)
}

// HTTPHandler returns the http.Handler suitable for HTTP_PROXY and HTTPS_PROXY.
func (s *Server) HTTPHandler() http.Handler {
	return s.http
}

// SOCKSServer returns the underlying SOCKS5 server suitable for ALL_PROXY.
func (s *Server) SOCKSServer() *socks5.Server {
	return s.socks
}

// DialContext exposes the underlying PolicyDialer for callers that wish to
// enforce the same egress policy directly.
func (s *Server) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.dialer.DialContext(ctx, network, addr)
}

// Serve runs the HTTP proxy on httpLn (if non-nil) and the SOCKS5 proxy on
// socksLn (if non-nil) until ctx is cancelled or a listener fails.
func (s *Server) Serve(ctx context.Context, httpLn, socksLn net.Listener) error {
	g, gCtx := errgroup.WithContext(ctx)
	if s.mitm != nil {
		g.Go(func() error {
			return s.mitm.serve(gCtx, s.shutdownGrace)
		})
	}
	if httpLn != nil {
		srv := webapp.NewHTTPServerOnly(gCtx, httpLn.Addr().String(), s.http)
		g.Go(func() error {
			return webapp.ServeWithShutdown(gCtx, httpLn, srv, s.shutdownGrace)
		})
	}
	if socksLn != nil {
		g.Go(func() error {
			return serveSOCKS(gCtx, s.socks, socksLn)
		})
	}
	err := g.Wait()
	if s.mitm != nil {
		s.mitm.close()
	}
	s.http.transport.CloseIdleConnections()
	return err
}

// ListenAndServe binds TCP listeners for non-empty httpAddr and socksAddr and
// serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, httpAddr, socksAddr string) error {
	var httpLn, socksLn net.Listener
	if httpAddr != "" {
		ap, err := netutil.ParseAddrDefaultPort(httpAddr, "8080")
		if err != nil {
			return err
		}
		httpLn, err = net.Listen("tcp", netutil.HTTPServerAddr(ap))
		if err != nil {
			return err
		}
	}
	if socksAddr != "" {
		ap, err := netutil.ParseAddrDefaultPort(socksAddr, "1080")
		if err != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			return err
		}
		socksLn, err = net.Listen("tcp", netutil.HTTPServerAddr(ap))
		if err != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			return err
		}
	}
	return s.Serve(ctx, httpLn, socksLn)
}

func serveSOCKS(ctx context.Context, srv *socks5.Server, ln net.Listener) error {
	var closeOnce sync.Once
	closeLn := func() { _ = ln.Close() }
	defer closeOnce.Do(closeLn)

	stop := context.AfterFunc(ctx, func() {
		closeOnce.Do(closeLn)
	})
	defer stop()

	err := srv.Serve(ln)
	if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
