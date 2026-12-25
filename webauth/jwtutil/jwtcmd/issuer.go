// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webappcmd"
	"cloudeng.io/webapp/webauth/jwtutil"
	"cloudeng.io/webapp/websec"
)

// IssuerFlags are the flags of the jwt issuer command.
type IssuerFlags struct {
	Address       string `subcmd:"address,127.0.0.1:0,'loopback listen address for the authentication server (defaults to 127.0.0.1 on an ephemeral port)'"`
	OneShot       bool   `subcmd:"one-shot,false,shut down the server after the first cookie is issued"`
	OpenBrowser   bool   `subcmd:"open-browser,true,automatically open the authentication URL in the default browser"`
	FixedURLPath  string `subcmd:"fixed-url-path,,'fixed URL path for the authentication server (overrides the random path)'"`
	IssueRedirect bool   `subcmd:"issue-redirect,true,automatically issue a redirect after setting the authentication cookie"`
	webappcmd.ServerTLSFlags
}

// IssuerOption configures RunIssuer.
type IssuerOption func(*issuerOptions)

type issuerOptions struct {
	subject      string
	redirect     string
	organization string
	out          io.Writer
	openLink     func(string) error
	ready        func(string)
	signer       jwtutil.Signer
}

// WithDefaultSubject sets the subject of issued JWTs when neither the
// configuration's jwt_subject nor the signing key's user is set.
func WithDefaultSubject(subject string) IssuerOption {
	return func(o *issuerOptions) {
		o.subject = subject
	}
}

// WithDefaultRedirect sets the URL to redirect to after setting the cookie
// when the configuration's redirect is not set, typically the URL of the
// web server that the cookie is for, see ServerURL.
func WithDefaultRedirect(url string) IssuerOption {
	return func(o *issuerOptions) {
		o.redirect = url
	}
}

// WithTLSOrganization sets the organization of a self-signed certificate.
func WithTLSOrganization(org string) IssuerOption {
	return func(o *issuerOptions) {
		o.organization = org
	}
}

// WithIssuerOutput sets the writer that the authentication URL and other
// messages are written to, os.Stdout by default.
func WithIssuerOutput(w io.Writer) IssuerOption {
	return func(o *issuerOptions) {
		o.out = w
	}
}

// WithOpenLink sets the function used to open the authentication URL in a
// browser, webapp.OpenLink by default.
func WithOpenLink(fn func(url string) error) IssuerOption {
	return func(o *issuerOptions) {
		o.openLink = fn
	}
}

// WithReady sets a function that is called with the authentication URL once
// the server is listening.
func WithReady(fn func(url string)) IssuerOption {
	return func(o *issuerOptions) {
		o.ready = fn
	}
}

// WithSigner sets the signer used to sign the JWTs, in place of
// cfg.SigningKey, which then need not be set. It allows for keys that are
// not in the key store in the context, such as those held in a KMS.
func WithSigner(signer jwtutil.Signer) IssuerOption {
	return func(o *issuerOptions) {
		o.signer = signer
	}
}

// RunIssuer runs a temporary server, on the loopback address fv.Address,
// that sets a JWT cookie as configured by cfg in any browser that visits its
// authentication URL, a random path under /auth/ unless fv.FixedURLPath is
// set. The JWT is signed with cfg.SigningKey from the key store in ctx, or
// with the signer supplied by WithSigner.
// Only requests from loopback clients, with a Host header that names a
// loopback host and the server's port, and that were not initiated
// cross-site are served (see websec.NewLocalhostHandler); in particular
// this defends against DNS rebinding.
// The server uses TLS when cfg.TLSCerts, merged with fv's TLS flags, enables
// it; a self-signed certificate cached in a keychain item uses the read/write
// keychain filesystem in ctx (see keyscmd.ReadWriteKeychainFSFromContext).
// Unless configured otherwise, a self-signed certificate uses ECDSA P-256,
// rather than the ML-DSA-65 default of webappcmd.ServerTLSConfig, since
// browsers do not yet support ML-DSA certificates.
//
// Only GET requests issue a cookie, and speculative prefetch and prerender
// requests are refused, so that neither consumes a OneShot server.
//
// Before serving, RunIssuer creates a cookie to check that it is within the
// size that browsers accept (see cookies.CheckSize), since a browser silently
// drops a cookie that is too large. It returns when ctx is canceled or, with
// fv.OneShot, once a cookie has been issued.
func RunIssuer(ctx context.Context, cfg IssuerConfig, fv IssuerFlags, opts ...IssuerOption) error {
	o := issuerOptions{out: os.Stdout, openLink: webapp.OpenLink}
	for _, opt := range opts {
		opt(&o)
	}
	addr := cmp.Or(fv.Address, "127.0.0.1:0")
	if err := websec.ValidateLoopbackListen(addr); err != nil {
		return err
	}
	if err := cfg.validate(o.signer == nil); err != nil {
		return fmt.Errorf("invalid jwt issuer configuration: %w", err)
	}
	subject := cmp.Or(cfg.Subject, cfg.SigningKey.User, o.subject)
	cs, err := newCheckedCookieSigner(ctx, cfg, o.signer, subject)
	if err != nil {
		return err
	}
	authPath, err := authURLPath(fv.FixedURLPath)
	if err != nil {
		return err
	}
	redirect := ""
	if fv.IssueRedirect {
		redirect = cmp.Or(cfg.Redirect, o.redirect)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}
	defer func() { _ = ln.Close() }()
	tlsCfg, err := issuerTLSConfig(ctx, cfg.TLSCerts.Merge(fv.ServerTLSFlags), o.organization, ln.Addr())
	if err != nil {
		return err
	}

	// Canceling serveCtx, rather than ctx, shuts the server down once a
	// cookie has been issued with OneShot. Requests use ctx (see
	// BaseContext) so that the request that issued the cookie, which is
	// allowed to complete by the graceful shutdown, is not itself canceled.
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	issue := newIssueHandler(cs, subject, redirect, func() {
		if fv.OneShot {
			stop()
		}
	})
	srv, err := newIssuerServer(ctx, ln.Addr(), onlyPath(authPath, issue), tlsCfg)
	if err != nil {
		return err
	}
	o.announce(ctx, ServerURL(ln.Addr().String(), tlsCfg != nil)+authPath, redirect, fv.OpenBrowser)
	err = serveIssuer(serveCtx, ln, srv)
	if err == nil && fv.OneShot && ctx.Err() == nil {
		fmt.Fprintln(o.out, "Authentication cookie issued. Server stopped.") //nolint:errcheck
	}
	return err
}

// announce prints the authentication URL, opens it in a browser if
// requested and reports it to the WithReady function, if any.
func (o issuerOptions) announce(ctx context.Context, authURL, redirect string, openBrowser bool) {
	fmt.Fprintf(o.out, "\nAuthentication URL (visit in browser to set JWT cookie):\n  %s\n\n", authURL) //nolint:errcheck
	if redirect != "" {
		fmt.Fprintf(o.out, "After setting the cookie, you will be redirected to:\n  %s\n\n", redirect) //nolint:errcheck
	}
	if openBrowser && o.openLink != nil {
		if err := o.openLink(authURL); err != nil {
			ctxlog.Warn(ctx, "failed to open the authentication URL in a browser", "url", authURL, "error", err)
		}
	}
	if o.ready != nil {
		o.ready(authURL)
	}
}

// serveIssuer serves srv on ln, using TLS if srv.TLSConfig is set, until
// ctx is canceled.
func serveIssuer(ctx context.Context, ln net.Listener, srv *http.Server) error {
	var err error
	if srv.TLSConfig != nil {
		err = webapp.ServeTLSWithShutdown(ctx, ln, srv, issuerShutdownGrace)
	} else {
		err = webapp.ServeWithShutdown(ctx, ln, srv, issuerShutdownGrace)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		// Shutdown waits for connections that have been opened but not yet
		// used, such as those a browser or http.Transport opens in advance,
		// for up to 5 seconds, longer than the grace period. They carry no
		// request, so close them rather than report an error.
		_ = srv.Close()
		err = nil
	}
	return err
}

// newIssuerServer returns the issuer's http.Server for h, listening on
// addr, see localhostOnly. Requests use ctx as their base context.
func newIssuerServer(ctx context.Context, addr net.Addr, h http.Handler, tlsCfg *tls.Config) (*http.Server, error) {
	handler, err := localhostOnly(h, addr)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}, nil
}

// localhostOnly wraps h so that it only serves requests from loopback
// clients whose Host header names a loopback host (localhost, 127.0.0.1 or
// ::1) and the port of addr, and that were not initiated cross-site. The
// Host check defends against DNS rebinding: listening on a loopback address
// alone does not stop a malicious web page, whose domain has been re-pointed
// to 127.0.0.1, from obtaining a cookie for its own origin.
func localhostOnly(h http.Handler, addr net.Addr) (http.Handler, error) {
	_, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, fmt.Errorf("failed to determine the port of %s: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port in %s: %w", addr, err)
	}
	return websec.NewLocalhostHandler(h, websec.WithAllowedPorts(port)), nil
}

// onlyPath returns a handler that serves h at path, with or without a
// trailing slash, and nothing else.
func onlyPath(path string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path && r.URL.Path != path+"/" {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// newCheckedCookieSigner returns the cookie signer for cfg, using signer if
// it is not nil and cfg.SigningKey otherwise, after creating a cookie for
// subject to check that its size is acceptable to browsers.
func newCheckedCookieSigner(ctx context.Context, cfg IssuerConfig, signer jwtutil.Signer, subject string) (*jwtutil.CookieSigner, error) {
	var cs *jwtutil.CookieSigner
	var err error
	if signer != nil {
		cs, err = cfg.NewCookieSignerFor(signer)
		if err != nil {
			return nil, fmt.Errorf("failed to create a JWT cookie signer: %w", err)
		}
	} else {
		cs, err = cfg.NewCookieSigner(ctx, cfg.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create a JWT cookie signer for key %v: %w", cfg.SigningKey, err)
		}
	}
	token, err := cs.NewToken(subject, nil)
	if err != nil {
		return nil, err
	}
	if _, err := cs.Cookie(ctx, token); err != nil {
		return nil, fmt.Errorf("the JWT cookie cannot be issued: %w", err)
	}
	return cs, nil
}

// newIssueHandler returns a handler that sets a JWT cookie for subject and
// then redirects to redirect, if set, and calls issued.
func newIssueHandler(cs *jwtutil.CookieSigner, subject, redirect string, issued func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if isPrefetch(r) {
			// A browser discards a prefetch that fails and then makes the
			// real request when the user visits the URL, so refusing it
			// means that a prefetch neither receives a cookie nor, with
			// OneShot, shuts the server down.
			http.Error(w, "prefetch not supported", http.StatusServiceUnavailable)
			return
		}
		if err := cs.Issue(r.Context(), w, subject, nil); err != nil {
			ctxlog.Error(r.Context(), "failed to issue a JWT cookie", "error", err)
			http.Error(w, "failed to issue token", http.StatusInternalServerError)
			return
		}
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusSeeOther)
		} else {
			_, _ = io.WriteString(w, "JWT cookie issued.\n")
		}
		issued()
	})
}

// isPrefetch reports whether r is a speculative prefetch or prerender
// request rather than a navigation by the user.
func isPrefetch(r *http.Request) bool {
	for _, h := range []string{"Sec-Purpose", "Purpose", "X-Moz", "X-Purpose"} {
		v := strings.ToLower(r.Header.Get(h))
		if strings.Contains(v, "prefetch") || strings.Contains(v, "prerender") || strings.Contains(v, "preview") {
			return true
		}
	}
	return false
}

func authURLPath(fixed string) (string, error) {
	if fixed != "" {
		if !strings.HasPrefix(fixed, "/") {
			return "", fmt.Errorf("fixed URL path %q must start with /", fixed)
		}
		return fixed, nil
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("failed to generate a random URL path: %w", err)
	}
	return "/auth/" + hex.EncodeToString(rnd[:]), nil
}

func issuerTLSConfig(ctx context.Context, cfg webappcmd.ServerTLSConfig, org string, addr net.Addr) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, fmt.Errorf("failed to determine the host of %s: %w", addr, err)
	}
	opts := []webappcmd.ServerTLSOption{
		webappcmd.WithServerTLSHosts(host),
		// The issuer is only ever visited by a browser, and browsers do
		// not yet support ML-DSA certificates, the default otherwise.
		webappcmd.WithServerTLSDefaultAlgorithm(webapp.SelfSignedKeyECDSAP256),
	}
	if org != "" {
		opts = append(opts, webappcmd.WithServerTLSOrganization(org))
	}
	if kfs, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx); ok {
		opts = append(opts, webappcmd.WithServerTLSKeychain(kfs))
	}
	tlsCfg, err := cfg.TLSConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to configure TLS: %w", err)
	}
	return tlsCfg, nil
}

// issuerShutdownGrace is how long the issuer's server is given to complete
// in-flight requests when it is shut down.
const issuerShutdownGrace = 2 * time.Second

// ServerURL returns the base URL, without a trailing slash, of a server
// listening on listenAddr, using https if tls is true. It is intended for
// the loopback addresses that local servers such as RunIssuer listen on,
// eg. "127.0.0.1:8080", "localhost:8080" or "[::1]:8080", which are used
// as given. The only rewriting is of an address with no host, such as
// ":8080", whose host is taken to be 127.0.0.1. listenAddr is not
// validated: in particular a wildcard address such as "0.0.0.0:8080" or
// "[::]:8080" is returned unchanged, which is not a URL that a browser
// can connect to. listenAddr should be the address the server is actually
// listening on, eg. net.Listener.Addr().String(), rather than a configured
// address with port 0.
func ServerURL(listenAddr string, tls bool) string {
	scheme := "http://"
	if tls {
		scheme = "https://"
	}
	if strings.HasPrefix(listenAddr, ":") {
		return scheme + "127.0.0.1" + listenAddr
	}
	return scheme + listenAddr
}
