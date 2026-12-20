// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package devserver_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudeng.io/webapp/devserver"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// viteBanner is written in a single burst, as vite does; the URL is on
// the fourth line.
const viteBanner = `\n  VITE v6.4.6  ready in 181 ms\n\n  ➜  Local:   http://localhost:5173/\n  ➜  Network: http://172.16.3.225:5173/\n`

func startSh(t *testing.T, script string) (*devserver.DevServer, context.Context) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	ds := devserver.NewServer(ctx, t.TempDir(), "sh", "-c", script)
	t.Cleanup(func() {
		cancel()
		ds.Close()
	})
	return ds, ctx
}

func TestStartAndWaitForURLBurst(t *testing.T) {
	for i := range 20 {
		// A subtest per iteration, so that its cleanup stops each dev server
		// before the next one is started.
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			// exec replaces the shell so that cancelling ctx kills the sleep.
			ds, ctx := startSh(t, `printf '`+viteBanner+`'; echo to-stderr >&2; exec sleep 30`)
			var out lockedBuffer
			u, err := ds.StartAndWaitForURL(ctx, &out, devserver.NewViteURLExtractor(nil))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := u.String(), "http://localhost:5173/"; got != want {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestStartAndWaitForURLForwardsOutput(t *testing.T) {
	ds, ctx := startSh(t, `printf '`+viteBanner+`'; echo to-stderr >&2; exec sleep 30`)
	var out lockedBuffer
	if _, err := ds.StartAndWaitForURL(ctx, &out, devserver.NewViteURLExtractor(nil)); err != nil {
		t.Fatal(err)
	}
	// stdout after the URL line, and stderr, are forwarded asynchronously.
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := out.String()
		if strings.Contains(s, "Network: http://172.16.3.225:5173/") && strings.Contains(s, "to-stderr") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("output not forwarded: %q", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartAndWaitForURLExitBeforeURL(t *testing.T) {
	ds, ctx := startSh(t, `echo "vite: command not found" >&2; exit 127`)
	var out lockedBuffer
	_, err := ds.StartAndWaitForURL(ctx, &out, devserver.NewViteURLExtractor(nil))
	if err == nil || !strings.Contains(err.Error(), "exited before reporting a URL") {
		t.Fatalf("expected early exit error, got %v", err)
	}
	if !strings.Contains(out.String(), "vite: command not found") {
		t.Errorf("expected stderr to be forwarded, got %q", out.String())
	}
}

func TestStartAndWaitForURLExitAfterURL(t *testing.T) {
	ds, ctx := startSh(t, `printf '`+viteBanner+`'`)
	u, err := ds.StartAndWaitForURL(ctx, nil, devserver.NewViteURLExtractor(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := u.String(), "http://localhost:5173/"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// waitWithin returns the result of ds.Wait, failing the test if the dev
// server has not exited within d.
func waitWithin(t *testing.T, ds *devserver.DevServer, d time.Duration) error {
	t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- ds.Wait() }()
	select {
	case err := <-ch:
		return err
	case <-time.After(d):
		t.Fatalf("dev server still running after %v", d)
		return nil
	}
}

func TestStartAndWaitForURLKillsOnExtractorError(t *testing.T) {
	ds, ctx := startSh(t, `echo "bad url line"; exec sleep 30`)
	errBad := errors.New("bad url")
	_, err := ds.StartAndWaitForURL(ctx, nil, func([]byte) (*url.URL, error) {
		return nil, errBad
	})
	if !errors.Is(err, errBad) {
		t.Fatalf("got %v, want %v", err, errBad)
	}
	if err := waitWithin(t, ds, 5*time.Second); err == nil {
		t.Errorf("Wait: got nil, want the error from killing the dev server")
	}
}

func TestStartAndWaitForURLKillsOnCancel(t *testing.T) {
	// The dev server's own context outlives the one used to wait for it.
	ds, _ := startSh(t, `exec sleep 30`)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := ds.StartAndWaitForURL(ctx, nil, devserver.NewViteURLExtractor(nil))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want %v", err, context.DeadlineExceeded)
	}
	if err := waitWithin(t, ds, 5*time.Second); err == nil {
		t.Errorf("Wait: got nil, want the error from killing the dev server")
	}
}

func TestStartAndWaitForURLOnce(t *testing.T) {
	ds, ctx := startSh(t, `printf '`+viteBanner+`'`)
	if err := ds.Wait(); err == nil {
		t.Errorf("Wait before start: got nil, want an error")
	}
	if _, err := ds.StartAndWaitForURL(ctx, nil, devserver.NewViteURLExtractor(nil)); err != nil {
		t.Fatal(err)
	}
	if err := waitWithin(t, ds, 5*time.Second); err != nil {
		t.Errorf("Wait: %v", err)
	}
	if _, err := ds.StartAndWaitForURL(ctx, nil, devserver.NewViteURLExtractor(nil)); err == nil || !strings.Contains(err.Error(), "already been started") {
		t.Errorf("second start: got %v, want an already started error", err)
	}
}

func TestStartAndWaitForURLLongLine(t *testing.T) {
	// A line longer than bufio's default 64KiB limit precedes the URL.
	ds, ctx := startSh(t, `head -c 200000 /dev/zero | tr '\0' x; echo; printf '`+viteBanner+`'; exec sleep 30`)
	u, err := ds.StartAndWaitForURL(ctx, nil, devserver.NewViteURLExtractor(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := u.String(), "http://localhost:5173/"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}
