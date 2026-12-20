// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package devserver

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// TestWatcherEndsAfterExit checks that the goroutine reading the dev
// server's output finishes once the dev server exits, even though Close
// is never called.
func TestWatcherEndsAfterExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ds := NewServer(ctx, t.TempDir(), "sh", "-c", `echo "  ➜  Local:   http://localhost:5173/"`)
	if _, err := ds.StartAndWaitForURL(ctx, nil, NewViteURLExtractor(nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ds.closer.(*urlWatcher).done:
	case <-time.After(5 * time.Second):
		t.Fatal("output watcher still running after the dev server exited")
	}
}
