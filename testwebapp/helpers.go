// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package testwebapp

import (
	"context"
	"fmt"
	"net/http"

	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/sync/errgroup"
	"gopkg.in/yaml.v3"
)

func marshalYAMLString(v any) string {
	out, err := yaml.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(out)
}

func newClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	cpy := *client
	return &cpy
}

func runSpecs[S any](ctx context.Context, name string, specs []S, fn func(context.Context, S) error) error {
	ctxlog.Info(ctx, name+": starting", "num_specs", len(specs))
	if len(specs) == 0 {
		return nil
	}
	var g errgroup.T
	for _, spec := range specs {
		g.Go(func() error {
			if err := fn(ctx, spec); err != nil {
				ctxlog.Error(ctx, name, "spec", spec, "success", false, "error", err)
				return fmt.Errorf("%v: %w", spec, err)
			}
			ctxlog.Info(ctx, name, "spec", spec, "success", true)
			return nil
		})
	}
	return g.Wait()
}
