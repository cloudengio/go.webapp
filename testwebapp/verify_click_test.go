// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package testwebapp_test

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloudeng.io/webapp"
	"cloudeng.io/webapp/devtest/chromedputil"
	"cloudeng.io/webapp/testwebapp"
)

func tlsTestServer(t *testing.T) (srvURL string, cert *x509.Certificate) {
	t.Helper()
	cfg, err := webapp.TLSConfigUsingSelfSignedCert(t.Context(), nil, "")
	if err != nil {
		t.Fatalf("create self-signed TLS config: %v", err)
	}
	x509Cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1 id="title">Secure Page</h1></body></html>`)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, x509Cert
}

func TestNavigationSpecString(t *testing.T) {
	chromedputil.SkipTestsIfNoChromeForTesting(t)

	spec := testwebapp.NavigationSpec{
		URL:               "http://example.com",
		Selectors:         []string{"#title", "#body"},
		Action:            testwebapp.SelectorActionClick,
		SequentialActions: true,
	}
	got := spec.String()
	for _, want := range []string{"url: http://example.com", "#title", "#body", "action: click", "sequential_actions: true"} {
		if !strings.Contains(got, want) {
			t.Errorf("String() = %q, want it to contain %q", got, want)
		}
	}
}

func TestWithSuppressedCertErrorsFor(t *testing.T) {
	chromedputil.SkipTestsIfNoChromeForTesting(t)

	srvURL, cert := tlsTestServer(t)

	t.Run("NavigationSucceeds", func(t *testing.T) {
		ct := testwebapp.NewNavigationTest(
			[]testwebapp.NavigationSpec{
				{URL: srvURL, Selectors: []string{"#title"}},
			},
			testwebapp.WithSuppressedCertErrorsFor(cert),
		)
		if err := ct.Run(t.Context()); err != nil {
			t.Fatalf("expected success with suppressed cert errors, got: %v", err)
		}
	})

	t.Run("NavigationFailsWithoutSuppressedCertErrors", func(t *testing.T) {
		ct := testwebapp.NewNavigationTest(
			[]testwebapp.NavigationSpec{
				{URL: srvURL, Selectors: []string{"#title"}},
			},
			testwebapp.WithElementTimeout(3*time.Second),
		)
		err := ct.Run(t.Context())
		if err == nil {
			t.Fatal("expected failure without suppressed cert errors")
		}
		if !errors.Is(err, testwebapp.ErrNavigateUnexpectedError) {
			t.Errorf("expected ErrNavigateUnexpectedError, got: %v", err)
		}
	})
}

func TestClick(t *testing.T) {
	chromedputil.SkipTestsIfNoChromeForTesting(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `
			<html>
				<body>
					<button id="btn1">Button 1</button>
					<div id="result"></div>
					<script>
						document.getElementById('btn1').addEventListener('click', () => {
							const btn2 = document.createElement('button');
							btn2.id = 'btn2';
							btn2.textContent = 'Button 2';
							btn2.addEventListener('click', () => {
								document.getElementById('result').textContent = 'success';
							});
							document.body.appendChild(btn2);
						});
					</script>
				</body>
			</html>
		`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Run("SuccessSequentialClick", func(t *testing.T) {
		ct := testwebapp.NewNavigationTest([]testwebapp.NavigationSpec{
			{
				URL:               srv.URL,
				Selectors:         []string{"#btn1", "#btn2"},
				Action:            testwebapp.SelectorActionClick,
				SequentialActions: true,
			},
		})
		if err := ct.Run(t.Context()); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
	})

	t.Run("SuccessParallelWait", func(t *testing.T) {
		// btn1 is present from page load; no ordering dependency so parallel is fine.
		ct := testwebapp.NewNavigationTest([]testwebapp.NavigationSpec{
			{
				URL:       srv.URL,
				Selectors: []string{"#btn1", "#result"},
			},
		})
		if err := ct.Run(t.Context()); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
	})

	t.Run("FailureElementNotFound", func(t *testing.T) {
		ct := testwebapp.NewNavigationTest([]testwebapp.NavigationSpec{
			{
				URL:       srv.URL,
				Selectors: []string{"#btn1", "#nonexistent"},
				Action:    testwebapp.SelectorActionClick,
			},
		}, testwebapp.WithElementTimeout(2*time.Second))
		err := ct.Run(t.Context())
		if err == nil {
			t.Fatal("expected failure, got nil")
		}
		if !errors.Is(err, testwebapp.ErrNavigateElementNotFound) {
			t.Errorf("expected ErrNavigateElementNotFound, got %v", err)
		}
	})
}
