// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webhooks_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/webapp/webhooks"
)

// streamRecorder is an http.ResponseWriter + http.Flusher that writes to an
// io.PipeWriter and signals when headers are flushed so tests can synchronize
// without TCP sockets.
type streamRecorder struct {
	header  http.Header
	pw      *io.PipeWriter
	started chan struct{}
	once    sync.Once
	code    atomic.Int64
}

func (s *streamRecorder) Header() http.Header { return s.header }

func (s *streamRecorder) WriteHeader(code int) {
	s.code.Store(int64(code))
	s.once.Do(func() { close(s.started) })
}

func (s *streamRecorder) Write(p []byte) (int, error) {
	if s.code.Load() == 0 {
		s.WriteHeader(http.StatusOK)
	}
	return s.pw.Write(p)
}

func (s *streamRecorder) Flush() {
	s.once.Do(func() { close(s.started) })
}

// stream is a streaming request served in a goroutine of its own.
type stream struct {
	rec    *streamRecorder
	pr     *io.PipeReader
	lines  *bufio.Reader
	cancel context.CancelFunc
	done   chan struct{}
}

// startStream serves a GET of target with handler in a goroutine and returns
// once the response has started. The request is ended, and waited for, when
// the test is cleaned up, or earlier by stop.
func startStream(t *testing.T, handler http.HandlerFunc, target string) *stream {
	t.Helper()
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	s := &stream{
		rec:    &streamRecorder{header: make(http.Header), pw: pw, started: make(chan struct{})},
		pr:     pr,
		lines:  bufio.NewReader(pr),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		defer pw.Close()
		handler(s.rec, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
	}()
	<-s.rec.started
	t.Cleanup(s.stop)
	return s
}

// stop ends the request, unblocking any write to the pipe, and waits for the
// handler to return.
func (s *stream) stop() {
	s.cancel()
	s.pr.Close()
	<-s.done
}

func (s *stream) read(t *testing.T, label string) webhooks.Delivery {
	t.Helper()
	line, err := s.lines.ReadBytes('\n')
	if err != nil {
		t.Fatalf("%s read: %v", label, err)
	}
	var d webhooks.Delivery
	if err := json.Unmarshal(line, &d); err != nil {
		t.Fatalf("%s unmarshal: %v", label, err)
	}
	return d
}

func postWebhookWithEvent(t *testing.T, handler http.HandlerFunc, event string, body []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/webhook", bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", event)
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("post: got status %d, want %d", w.Code, http.StatusAccepted)
	}
}

func checkDelivery(t *testing.T, label string, d webhooks.Delivery, event string, payload []byte) {
	t.Helper()
	if got := d.Headers.Get("X-GitHub-Event"); got != event {
		t.Errorf("%s event header = %q, want %q", label, got, event)
	}
	if !bytes.Equal(d.Payload, payload) {
		t.Errorf("%s payload = %s, want %s", label, d.Payload, payload)
	}
}

func TestMonitorNonConsumingAndExclusiveReads(t *testing.T) {
	ctx := t.Context()
	var readCount atomic.Int64
	relay := webhooks.NewRelay(ctx, webhooks.NoopValidator,
		webhooks.WithExclusiveReads(true),
		webhooks.WithCounters(nil, nil, func(context.Context) { readCount.Add(1) }),
	)
	defer relay.Stop(context.Background())
	handler := relay.HandlerWithMonitor("/api/webhook", "/api/wait", "/api/monitor")

	// An exclusive consuming reader, and two monitors despite exclusive reads.
	consumer := startStream(t, handler, "/api/wait?stream=1")
	m1 := startStream(t, handler, "/api/monitor")
	m2 := startStream(t, handler, "/api/monitor?mode=received")

	payload := []byte(`{"action":"opened"}`)
	postWebhookWithEvent(t, handler, "pull_request", payload)

	checkDelivery(t, "consumer", consumer.read(t, "consumer"), "pull_request", payload)
	checkDelivery(t, "monitor1", m1.read(t, "monitor1"), "pull_request", payload)
	checkDelivery(t, "monitor2", m2.read(t, "monitor2"), "pull_request", payload)

	// The read counter is incremented after the delivery is written, so it is
	// checked once the consumer has returned.
	consumer.stop()
	if got := readCount.Load(); got != 1 {
		t.Errorf("readCounter = %d, want 1 (monitors must not increment consumer readCounter)", got)
	}
}

func TestMonitorConsumedMode(t *testing.T) {
	ctx := t.Context()
	relay := webhooks.NewRelay(ctx, webhooks.NoopValidator)
	defer relay.Stop(context.Background())
	handler := relay.HandlerWithMonitor("/api/webhook", "/api/wait", "/api/monitor")

	received := startStream(t, handler, "/api/monitor?mode=received")
	consumed := startStream(t, handler, "/api/monitor?mode=consumed")

	first, second := []byte(`{"n":1}`), []byte(`{"n":2}`)
	postWebhookWithEvent(t, handler, "push", first)
	checkDelivery(t, "received", received.read(t, "received"), "push", first)

	// Nothing has been consumed yet: a consumer takes the first webhook, and
	// only then is it sent to the consumed monitor.
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodGet, "/api/wait", nil).WithContext(ctx))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), first) {
		t.Fatalf("consumer: got %d %s, want 200 %s", w.Code, w.Body.Bytes(), first)
	}
	checkDelivery(t, "consumed", consumed.read(t, "consumed"), "push", first)

	// The second webhook is received but never consumed.
	postWebhookWithEvent(t, handler, "push", second)
	checkDelivery(t, "received", received.read(t, "received"), "push", second)
	consumed.cancel()
	<-consumed.done
	if line, err := consumed.lines.ReadBytes('\n'); !errors.Is(err, io.EOF) {
		t.Errorf("consumed monitor was sent an unconsumed webhook: %s, %v", line, err)
	}
}

func TestMonitorAdmission(t *testing.T) {
	ctx := t.Context()
	relay := webhooks.NewRelay(ctx, webhooks.NoopValidator,
		webhooks.WithMaxMonitors(1),
		webhooks.WithMonitorQueueSize(4),
	)
	defer relay.Stop(context.Background())
	monHandler := relay.MonitorHandler().ServeHTTP

	for _, tc := range []struct {
		method, target string
		want           int
	}{
		{http.MethodPost, "/api/monitor", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/monitor?mode=other", http.StatusBadRequest},
	} {
		w := httptest.NewRecorder()
		monHandler(w, httptest.NewRequest(tc.method, tc.target, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.target, w.Code, tc.want)
		}
	}

	m1 := startStream(t, monHandler, "/api/monitor")

	// A second monitor is rejected with 429.
	w := httptest.NewRecorder()
	monHandler(w, httptest.NewRequest(http.MethodGet, "/api/monitor", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("second monitor: got %d, want 429", w.Code)
	}

	// Once the first monitor leaves, a new one is admitted.
	m1.stop()
	m2 := startStream(t, monHandler, "/api/monitor?mode=consumed")
	if got := m2.rec.code.Load(); got != http.StatusOK {
		t.Errorf("replacement monitor: got %d, want 200", got)
	}
}

func TestMonitorDefaultLimit(t *testing.T) {
	relay := webhooks.NewRelay(t.Context(), webhooks.NoopValidator)
	defer relay.Stop(context.Background())
	monHandler := relay.MonitorHandler().ServeHTTP
	for range webhooks.DefaultMaxMonitors {
		startStream(t, monHandler, "/api/monitor")
	}
	w := httptest.NewRecorder()
	monHandler(w, httptest.NewRequest(http.MethodGet, "/api/monitor", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("monitor %d: got %d, want 429", webhooks.DefaultMaxMonitors+1, w.Code)
	}
}

// TestMonitorDisconnectReleasesResources checks that a monitor that leaves
// with webhooks still buffered for it does not leave a goroutine behind.
func TestMonitorDisconnectReleasesResources(t *testing.T) {
	relay := webhooks.NewRelay(t.Context(), webhooks.NoopValidator, webhooks.WithMaxMonitors(-1))
	defer relay.Stop(context.Background())
	handler := relay.HandlerWithMonitor("/api/webhook", "/api/wait", "/api/monitor")

	before := runtime.NumGoroutine()
	for range 10 {
		m := startStream(t, handler, "/api/monitor")
		// The monitor is never read from: the first webhook blocks its write
		// and the others are buffered for it.
		for range 3 {
			postWebhookWithEvent(t, handler, "push", []byte(`{}`))
		}
		m.stop()
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines: got %d, want at most %d", runtime.NumGoroutine(), before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMonitorRelayStop(t *testing.T) {
	relay := webhooks.NewRelay(t.Context(), webhooks.NoopValidator)
	m := startStream(t, relay.MonitorHandler().ServeHTTP, "/api/monitor")
	relay.Stop(context.Background())
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor did not end when the relay stopped")
	}
}
