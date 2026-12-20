// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package devserver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"sync"
	"sync/atomic"
)

// DevServer represents a development server, such as provided
// by webpack or vite that serves UI content with live reload
// capabilities.
type DevServer struct {
	cmd     *exec.Cmd
	closer  io.Closer
	started atomic.Bool
	exited  chan struct{} // closed once the process has exited or failed to start
	exitErr error         // the result of starting and waiting for the process
}

// maxLineSize is the longest line of dev server output that is passed to a
// URLExtractor; longer lines end the search for a URL.
const maxLineSize = 1 << 20

// URLExtractor parses each line of output from the dev server looking
// for a URL to which requests can be proxied.
// If a URL is successfully extracted it is returned with a nil error.
// If the line does not contain a URL, then a nil URL and a nil error
// are returned.
// If the line should contain a URL but it cannot be extracted
// then a nil URL and a non-nil error should be returned.
type URLExtractor func(line []byte) (*url.URL, error)

// NewServer creates a new DevServer that will run binary with args in dir.
// The process is killed when ctx is cancelled. It is started by
// StartAndWaitForURL, which describes how its output is handled.
func NewServer(ctx context.Context, dir, binary string, args ...string) *DevServer {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	ds := &DevServer{
		cmd:    cmd,
		exited: make(chan struct{}),
	}
	return ds
}

// StartAndWaitForURL starts the dev server and waits until a URL is extracted
// from its output using the supplied URLExtractor function. The dev server's
// stdout and stderr are forwarded to writer, if non-nil, but only stdout is
// passed to the extractor. The context can be used to cancel the wait
// operation. If the context is cancelled, or the dev server exits, before a
// URL is extracted an error is returned. If the context is cancelled or the
// extractor returns an error, the dev server is killed. Wait reports when
// the dev server exits. StartAndWaitForURL may be called only once.
func (ds *DevServer) StartAndWaitForURL(ctx context.Context, writer io.Writer, extractor URLExtractor) (*url.URL, error) {
	if !ds.started.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("dev server %q in %q has already been started", ds.cmd.String(), ds.cmd.Dir)
	}
	if writer == nil {
		writer = io.Discard
	}
	out := &syncWriter{w: writer}
	watcher := newURLWatcher(out, extractor)
	ds.cmd.Stdout = watcher
	ds.cmd.Stderr = out
	ds.closer = watcher
	if err := ds.cmd.Start(); err != nil {
		_ = watcher.Close()
		ds.exitErr = fmt.Errorf("failed to start dev server %q in %q: %w", ds.cmd.String(), ds.cmd.Dir, err)
		close(ds.exited)
		return nil, ds.exitErr
	}
	go func() {
		err := ds.cmd.Wait()
		// Wait returns once all of stdout has been written to the watcher,
		// so closing it now loses nothing and lets its goroutine finish.
		_ = watcher.Close()
		ds.exitErr = err
		close(ds.exited)
	}()
	fail := func(err error) (*url.URL, error) {
		_ = ds.cmd.Process.Kill()
		return nil, err
	}
	select {
	case <-ctx.Done():
		return fail(ctx.Err())
	case res := <-watcher.result:
		if res.err != nil {
			return fail(res.err)
		}
		return res.url, nil
	case <-ds.exited:
		// The dev server may have printed a URL just before exiting, so
		// wait for all of its output to be processed before giving up.
		<-watcher.done
		select {
		case res := <-watcher.result:
			return res.url, res.err
		default:
		}
		err := ds.exitErr
		if err == nil {
			err = errors.New("exit status 0")
		}
		return nil, fmt.Errorf("dev server %q in %q exited before reporting a URL: %w", ds.cmd.String(), ds.cmd.Dir, err)
	}
}

// Wait waits for the dev server started by StartAndWaitForURL to exit and
// returns the error, if any, from starting or waiting for it, as for
// exec.Cmd.Wait. It may be called more than once, and returns an error at
// once if the dev server was never started.
func (ds *DevServer) Wait() error {
	if !ds.started.Load() {
		return fmt.Errorf("dev server %q in %q has not been started", ds.cmd.String(), ds.cmd.Dir)
	}
	<-ds.exited
	return ds.exitErr
}

type urlResult struct {
	url *url.URL
	err error
}

// urlWatcher is an io.WriteCloser that forwards the lines written to it
// and passes each one to a URLExtractor until a URL, or an error, is
// extracted. Lines are processed as they are read so that none are lost,
// however quickly the dev server writes them.
type urlWatcher struct {
	*io.PipeWriter
	result chan urlResult
	done   chan struct{}
}

func newURLWatcher(forward io.Writer, extractor URLExtractor) *urlWatcher {
	pr, pw := io.Pipe()
	w := &urlWatcher{
		PipeWriter: pw,
		result:     make(chan urlResult, 1),
		done:       make(chan struct{}),
	}
	go func() {
		defer close(w.done)
		found := false
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), maxLineSize)
		for sc.Scan() {
			line := sc.Bytes()
			// Copy rather than append to avoid writing into the scanner's buffer.
			buf := make([]byte, len(line)+1)
			copy(buf, line)
			buf[len(line)] = '\n'
			forward.Write(buf) //nolint:errcheck
			if found {
				continue
			}
			if u, err := extractor(line); u != nil || err != nil {
				found = true
				w.result <- urlResult{url: u, err: err}
			}
		}
		// Keep draining after a scan error (e.g. an overlong line) so
		// that the dev server never blocks writing to its stdout.
		_, _ = io.Copy(forward, pr)
	}()
	return w
}

// syncWriter serializes writes from the dev server's stdout and stderr.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// Close closes the stdout from the dev server process and
// will prevent any further output from being processed or forwarded
// to the writer supplied to StartAndWaitForURL.
func (ds *DevServer) Close() {
	if ds.closer != nil {
		ds.closer.Close()
	}
}
