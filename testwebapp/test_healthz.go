// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package testwebapp

// HealthzTest can be used to validate /healthz endpoints.
import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"cloudeng.io/logging/ctxlog"
)

// HealthzTest can be used to validate /healthz endpoints.
type HealthzTest struct {
	specs []HealthzSpec
}

type HealthzSpec struct {
	URL             string        `yaml:"url" json:"url"`
	Interval        time.Duration `yaml:"interval" json:"interval"`
	Timeout         time.Duration `yaml:"timeout" json:"timeout"`
	NumHealthChecks int           `yaml:"num_health_checks" json:"num_health_checks"`
}

// String implements fmt.Stringer, returning the YAML representation of the spec.
func (s HealthzSpec) String() string {
	return marshalYAMLString(s)
}

func NewHealthzTest(specs ...HealthzSpec) *HealthzTest {
	return &HealthzTest{
		specs: specs,
	}
}

func (h HealthzTest) Run(ctx context.Context, client *http.Client) error {
	client = newClient(client)
	return runSpecs(ctx, "healthz", h.specs, func(ctx context.Context, spec HealthzSpec) error {
		return h.run(ctx, spec, client)
	})
}

func (h HealthzTest) run(ctx context.Context, spec HealthzSpec, client *http.Client) error {
	if spec.NumHealthChecks == 0 {
		spec.NumHealthChecks = 1
	}
	if spec.Interval == 0 {
		spec.Interval = time.Second
	}
	if spec.Timeout == 0 {
		spec.Timeout = time.Second * 10
	}
	for i := 0; i < spec.NumHealthChecks; i++ {
		if err := h.checkOnce(ctx, spec, client, i+1); err != nil {
			return err
		}
		if i < spec.NumHealthChecks-1 {
			timer := time.NewTimer(spec.Interval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("healthz: %v: %w", spec.URL, ctx.Err())
			}
		}
	}
	return nil
}

func (h HealthzTest) checkOnce(ctx context.Context, spec HealthzSpec, client *http.Client, attempt int) error {
	ctxlog.Info(ctx, "healthz: checking", "url", spec.URL, "attempt", attempt)
	reqCtx, reqCancel := context.WithTimeout(ctx, spec.Timeout)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, "GET", spec.URL, nil)
	if err != nil {
		return fmt.Errorf("healthz: creating request: %w", err)
	}

	resp, err := client.Do(req) //nolint:gosec // G704 is too restrictive here
	if err != nil {
		return fmt.Errorf("healthz: performing request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("healthz: reading response body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: unexpected status code: %d, body: %s", resp.StatusCode, body)
	}
	if string(body) != "ok\n" {
		return fmt.Errorf("healthz: unexpected body: %q", string(body))
	}
	ctxlog.Info(ctx, "healthz: check successful", "url", spec.URL, "attempt", attempt)
	return nil
}
