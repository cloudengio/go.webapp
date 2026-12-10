// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webhooks_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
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
	code    int
}

func newStreamRecorder() (*streamRecorder, *io.PipeReader) {
	pr, pw := io.Pipe()
	return &streamRecorder{
		header:  make(http.Header),
		pw:      pw,
		started: make(chan struct{}),
	}, pr
}

func (s *streamRecorder) Header() http.Header { return s.header }

func (s *streamRecorder) WriteHeader(code int) {
	s.code = code
	s.once.Do(func() { close(s.started) })
}

func (s *streamRecorder) Write(p []byte) (int, error) {
	if s.code == 0 {
		s.WriteHeader(http.StatusOK)
	}
	return s.pw.Write(p)
}

func (s *streamRecorder) Flush() {
	s.once.Do(func() { close(s.started) })
}

func postWebhookWithEvent(t *testing.T, handler func(http.ResponseWriter, *http.Request), event string, body []byte) {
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

func TestMonitorNonConsumingAndExclusiveReads(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var readCount atomic.Int64
	relay := webhooks.NewRelay(ctx, webhooks.NoopValidator,
		webhooks.WithExclusiveReads(true),
		webhooks.WithCounters(nil, nil, func(context.Context) { readCount.Add(1) }),
	)
	defer relay.Stop(context.Background())
	handler := relay.HandlerWithMonitor("/api/webhook", "/api/wait", "/api/monitor")

	// Start an exclusive consuming reader.
	consRec, consPR := newStreamRecorder()
	consCtx, consCancel := context.WithCancel(ctx)
	defer consCancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer consRec.pw.Close()
		req := httptest.NewRequest(http.MethodGet, "/api/wait?stream=1", nil).WithContext(consCtx)
		handler(consRec, req)
	}()
	<-consRec.started

	// Start two concurrent passive monitors despite WithExclusiveReads(true).
	m1Rec, m1PR := newStreamRecorder()
	m1Ctx, m1Cancel := context.WithCancel(ctx)
	defer m1Cancel()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer m1Rec.pw.Close()
		req := httptest.NewRequest(http.MethodGet, "/api/monitor", nil).WithContext(m1Ctx)
		handler(m1Rec, req)
	}()
	<-m1Rec.started

	m2Rec, m2PR := newStreamRecorder()
	m2Ctx, m2Cancel := context.WithCancel(ctx)
	defer m2Cancel()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer m2Rec.pw.Close()
		req := httptest.NewRequest(http.MethodGet, "/api/monitor", nil).WithContext(m2Ctx)
		handler(m2Rec, req)
	}()
	<-m2Rec.started

	payload := []byte(`{"action":"opened"}`)
	postWebhookWithEvent(t, handler, "pull_request", payload)

	readDelivery := func(pr *io.PipeReader, label string) webhooks.Delivery {
		t.Helper()
		line, err := bufio.NewReader(pr).ReadBytes('\n')
		if err != nil {
			t.Fatalf("%s read: %v", label, err)
		}
		var d webhooks.Delivery
		if err := json.Unmarshal(line, &d); err != nil {
			t.Fatalf("%s unmarshal: %v", label, err)
		}
		return d
	}

	consD := readDelivery(consPR, "consumer")
	m1D := readDelivery(m1PR, "monitor1")
	m2D := readDelivery(m2PR, "monitor2")

	for label, d := range map[string]webhooks.Delivery{"consumer": consD, "monitor1": m1D, "monitor2": m2D} {
		if got := d.Headers.Get("X-GitHub-Event"); got != "pull_request" {
			t.Errorf("%s event header = %q, want pull_request", label, got)
		}
		if !bytes.Equal(d.Payload, payload) {
			t.Errorf("%s payload = %s, want %s", label, d.Payload, payload)
		}
	}

	if got := readCount.Load(); got != 1 {
		t.Errorf("readCounter = %d, want 1 (monitors must not increment consumer readCounter)", got)
	}

	consCancel()
	m1Cancel()
	m2Cancel()
	wg.Wait()
}

func TestMonitorMaxMonitorsAndMethodCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relay := webhooks.NewRelay(ctx, webhooks.NoopValidator,
		webhooks.WithMaxMonitors(1),
		webhooks.WithMonitorQueueSize(4),
	)
	defer relay.Stop(context.Background())
	monHandler := relay.MonitorHandler()

	// POST is rejected with 405.
	wMethod := httptest.NewRecorder()
	monHandler.ServeHTTP(wMethod, httptest.NewRequest(http.MethodPost, "/api/monitor", nil))
	if wMethod.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/monitor: got %d, want 405", wMethod.Code)
	}

	// Admit first monitor.
	m1Rec, m1PR := newStreamRecorder()
	m1Ctx, m1Cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer m1Rec.pw.Close()
		monHandler.ServeHTTP(m1Rec, httptest.NewRequest(http.MethodGet, "/api/monitor", nil).WithContext(m1Ctx))
	}()
	<-m1Rec.started
	_ = m1PR

	// Second monitor is rejected with 429.
	wReject := httptest.NewRecorder()
	monHandler.ServeHTTP(wReject, httptest.NewRequest(http.MethodGet, "/api/monitor", nil))
	if wReject.Code != http.StatusTooManyRequests {
		t.Errorf("second monitor: got %d, want 429", wReject.Code)
	}

	// Once first monitor leaves, a new monitor is admitted.
	m1Cancel()
	<-done

	m2Rec, _ := newStreamRecorder()
	m2Ctx, m2Cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer m2Cancel()
	go func() {
		defer m2Rec.pw.Close()
		monHandler.ServeHTTP(m2Rec, httptest.NewRequest(http.MethodGet, "/api/monitor", nil).WithContext(m2Ctx))
	}()
	<-m2Rec.started
	if m2Rec.code != http.StatusOK {
		t.Errorf("replacement monitor: got %d, want 200", m2Rec.code)
	}
}
