// Copyright 2020 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package devtest

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"

	"cloudeng.io/net/http/httpfs"
	"cloudeng.io/webapp/internal/selfsigned"
)

// NewSelfSignedCertUsingMkcert uses mkcert (https://github.com/FiloSottile/mkcert) to
// create certificates. If mkcert --install has been run then these certificates will
// be trusted by the browser and other local applications.
func NewSelfSignedCertUsingMkcert(certFile, keyFile string, hosts ...string) error {
	if len(certFile) == 0 || len(keyFile) == 0 {
		return fmt.Errorf("both the crt and key files must be specified")
	}
	if len(hosts) == 0 {
		return fmt.Errorf("at least one host must be specified")
	}
	args := []string{"--cert-file", certFile, "--key-file", keyFile}
	args = append(args, hosts...)
	out, err := exec.Command("mkcert", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to create certificates: %v\nOutput: %s", err, out)
	}
	return nil
}

type selfSignedCertOptions struct {
	ips  []string
	dns  []string
	key  crypto.PrivateKey
	orgs []string
}

// SelfSignedOption represents an option to NewSelfSignedCert.
type SelfSignedOption func(ssc *selfSignedCertOptions)

// CertDNSHosts specifies the set of dns host names to use in the
// generated certificate.
func CertDNSHosts(hosts ...string) SelfSignedOption {
	return func(ssc *selfSignedCertOptions) {
		ssc.dns = hosts
	}
}

// CertIPAddresses specifies the set of ip addresses to use in the
// generated certificate.
func CertIPAddresses(ips ...string) SelfSignedOption {
	return func(ssc *selfSignedCertOptions) {
		ssc.ips = ips
	}
}

// CertIPAddresses specifies that all local IPs be used in the generated
// certificate.
func CertAllIPAddresses() SelfSignedOption {
	return func(ssc *selfSignedCertOptions) {
		ssc.ips = allIPS()
	}
}

// CertPrivateKey specifies the private key to use for the certificate.
func CertPrivateKey(key crypto.PrivateKey) SelfSignedOption {
	return func(ssc *selfSignedCertOptions) {
		ssc.key = key
	}
}

// CertOrganizations specifies that the organization to be used in the generated
// certificate.
func CertOrganizations(orgs ...string) SelfSignedOption {
	return func(ssc *selfSignedCertOptions) {
		ssc.orgs = orgs
	}
}

func (opts *selfSignedCertOptions) setDefaults() error {
	if opts.key == nil {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return err
		}
		opts.key = priv
	}

	if len(opts.dns) == 0 {
		opts.dns = []string{"localhost"}
	}

	if len(opts.ips) == 0 {
		opts.ips = []string{"127.0.0.1"}
	}

	if len(opts.orgs) == 0 {
		opts.orgs = []string{"cloudeng llc"}
	}
	return nil
}

// NewSelfSignedCert creates a self signed certificate. Default values for
// the supported options are:
//   - an ML-DSA-65 private key will be generated and used.
//   - "localhost" and "127.0.0.1" are used for the DNS and IP addresses
//     included in the certificate.
//   - certificates are valid from time.Now() and for 5 days.
//   - the organization is 'cloudeng llc'.
func NewSelfSignedCert(certFile, keyFile string, options ...SelfSignedOption) error {
	opts := selfSignedCertOptions{}
	for _, fn := range options {
		fn(&opts)
	}
	if err := opts.setDefaults(); err != nil {
		return err
	}
	signer, ok := opts.key.(crypto.Signer)
	if !ok {
		return fmt.Errorf("private key %T does not implement crypto.Signer", opts.key)
	}
	ips := make([]net.IP, len(opts.ips))
	for i, ip := range opts.ips {
		ips[i] = net.ParseIP(ip)
		if ips[i] == nil {
			return fmt.Errorf("failed to parse IP address %q", ip)
		}
	}
	now := time.Now()
	_, certPEM, keyPEM, err := selfsigned.CreateCert(signer, true, opts.dns, ips, opts.orgs, now, now.Add(time.Hour*24*5))
	if err != nil {
		return err
	}
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil { //nolint:gosec // certFile is caller-configured.
		return fmt.Errorf("failed to write certificate %v: %w", certFile, err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil { //nolint:gosec // keyFile is caller-configured.
		return fmt.Errorf("failed to write private key %v: %w", keyFile, err)
	}
	return nil
}

func allIPS() []string {
	var all []string
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			switch addr.(type) {
			case *net.IPNet:
			case *net.IPAddr:
			default:
				continue
			}
			all = append(all, addr.String())
		}
	}
	return all
}

// CertPoolForTesting returns a new x509.CertPool containing the certs
// in the specified pem files. If no pem files are specified nil it
// will return the system cert pool.
// It is intended for testing purposes only.
func CertPoolForTesting(pemFiles ...string) (*x509.CertPool, error) {
	return certPoolForTesting(nil, pemFiles...)
}

// CertPoolWithSystemRootsForTesting returns a new x509.CertPool containing the
// system root certs and the certs in the specified pem files.  If no pem files
// are specified it will return a cert pool with just the system roots.
// It is intended for testing purposes only.
func CertPoolWithSystemRootsForTesting(pemFiles ...string) (*x509.CertPool, error) {
	sysPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load system cert pool: %w", err)
	}
	return certPoolForTesting(sysPool, pemFiles...)
}

func certPoolForTesting(pool *x509.CertPool, pemFiles ...string) (*x509.CertPool, error) {
	if len(pemFiles) == 0 {
		if pool == nil {
			return x509.SystemCertPool()
		}
		return pool, nil
	}
	rootCAs := pool
	if rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}
	for _, pemFile := range pemFiles {
		if len(pemFile) == 0 {
			continue
		}
		certs, err := os.ReadFile(pemFile)
		if err != nil {
			return nil, fmt.Errorf("failed to append %q to RootCAs: %v", pemFile, err)
		}

		// Append our cert to the system pool
		if ok := rootCAs.AppendCertsFromPEM(certs); !ok {
			return nil, fmt.Errorf("no certs appended")
		}
	}
	return rootCAs, nil
}

// DownloadCertChain downloads the certificate chain from the given URLs
// and returns the parsed certificates. It uses an insecure HTTP client
// since the certs may not be trusted yet.
func DownloadCertChain(ctx context.Context, urls ...string) ([]*x509.Certificate, error) {
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // bootstrapping trust anchor, cert cannot be verified before download
			},
		},
	}
	var certs []*x509.Certificate
	fs := httpfs.New(client)
	for _, url := range urls {
		data, err := fs.ReadFileCtx(ctx, url)
		if err != nil {
			return nil, fmt.Errorf("failed to download cert from %q: %w", url, err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("failed to decode PEM from %q: no block found", url)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate from %q: %w", url, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// WriteCertChainToPEMFile writes the given certificates to a PEM file at
// the specified path.
func WriteCertChainToPEMFile(certs []*x509.Certificate, pemFile string) error {
	var pemData []byte
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		pemBlock := &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}
		pemData = append(pemData, pem.EncodeToMemory(pemBlock)...)
	}
	return os.WriteFile(pemFile, pemData, 0600)
}
