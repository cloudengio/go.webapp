// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webapp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/net/http/httptracing"
)

// HTTPClientOption is used to configure an HTTP client.
type HTTPClientOption func(o *httpClientOptions)

// WithCustomCAPEMFile configures the HTTP client to use the specified
// custom CA PEM data as a root CA.
func WithCustomCAPEMFile(caPEMFile string) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.caPEMFile = caPEMFile
	}
}

// WithCustomCAPool configures the HTTP client to use the specified
// custom CA pool. It takes precedence over WithCustomCAPEMFile.
func WithCustomCAPool(caPool *x509.CertPool) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.caPool = caPool
	}
}

// WithTracingTransport configures the HTTP client to use a tracing
// round tripper with the specified options.
func WithTracingTransport(to ...httptracing.TraceRoundtripOption) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.tracingOpts = slices.Clone(to)
	}
}

// WithDNSServer configures the HTTP client to send all of its DNS
// resolution requests to the DNS server at the specified address, rather
// than using the system's default resolver. addr may be a bare IP address,
// in which case the standard DNS port (53) is used, or an address that
// includes an explicit port.
func WithDNSServer(addr string) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.dnsResolverAddr = addr
	}
}

// WithTLSPolicy configures the HTTP client to use the specified TLS policy.
func WithTLSPolicy(policy TLSPolicy) HTTPClientOption {
	return func(o *httpClientOptions) {
		o.tlsPolicy = policy
	}
}

type httpClientOptions struct {
	caPEMFile       string
	caPool          *x509.CertPool
	tracingOpts     []httptracing.TraceRoundtripOption
	dnsResolverAddr string
	tlsPolicy       TLSPolicy
}

// NewHTTPClient creates a new HTTP client configured according to the specified options.
// TLSPolicyTransitional is used unless WithTLSPolicy is specified.
func NewHTTPClient(ctx context.Context, opts ...HTTPClientOption) (*http.Client, error) {
	options := &httpClientOptions{}
	for _, opt := range opts {
		opt(options)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, // overridden by the policy.
		}}
	if err := options.tlsPolicy.applyClient(transport.TLSClientConfig); err != nil {
		return nil, err
	}
	if options.caPool != nil {
		ctxlog.Logger(ctx).Warn("services.NewHTTPClient: using custom root CA pool")
		transport.TLSClientConfig.RootCAs = options.caPool
	} else if caPEMFile := options.caPEMFile; caPEMFile != "" {
		ctxlog.Logger(ctx).Warn("services.NewHTTPClient: using custom root CA pool containing", "ca", caPEMFile)
		rootCAs, err := certPool(caPEMFile)
		if err != nil {
			return nil, fmt.Errorf("failed to obtain cert pool containing %v: %w", caPEMFile, err)
		}
		transport.TLSClientConfig.RootCAs = rootCAs
	}

	if dnsServerAddr := options.dnsResolverAddr; dnsServerAddr != "" {
		if _, _, err := net.SplitHostPort(dnsServerAddr); err != nil {
			dnsServerAddr = net.JoinHostPort(dnsServerAddr, "53")
		}
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, dnsServerAddr)
			},
		}
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			Resolver:  resolver,
		}
		transport.DialContext = dialer.DialContext
	}

	httpClient := &http.Client{
		Transport: transport,
	}
	if len(options.tracingOpts) > 0 {
		trt := httptracing.NewTracingRoundTripper(httpClient.Transport, options.tracingOpts...)
		httpClient.Transport = trt
	}
	return httpClient, nil
}

func certPool(pemFile string) (*x509.CertPool, error) {
	rootCAs := x509.NewCertPool()
	certs, err := os.ReadFile(pemFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA file %q: %w", pemFile, err)
	}
	// Append the custom certs to the system pool
	if ok := rootCAs.AppendCertsFromPEM(certs); !ok {
		return nil, fmt.Errorf("no certs appended from %q", pemFile)
	}
	return rootCAs, nil
}
