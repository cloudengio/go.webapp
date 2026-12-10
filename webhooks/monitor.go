// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webhooks

import (
	"fmt"
	"net/http"
	"sync/atomic"

	"cloudeng.io/sync/patterns"
)

// MonitorMode selects which webhooks a monitor is sent, see
// Relay.MonitorWebhooks. A monitor chooses its mode with the mode query
// parameter, whose values are given by MonitorMode.String.
type MonitorMode int

const (
	// MonitorReceived sends a monitor every webhook that the relay accepts,
	// whether or not a reader ever consumes it. It is the default.
	MonitorReceived MonitorMode = iota
	// MonitorConsumed sends a monitor only the webhooks that have been sent
	// to a reader, as they are sent.
	MonitorConsumed
)

// String returns the value of the mode query parameter for m.
func (m MonitorMode) String() string {
	switch m {
	case MonitorReceived:
		return "received"
	case MonitorConsumed:
		return "consumed"
	}
	return fmt.Sprintf("MonitorMode(%d)", int(m))
}

// monitorModeFor returns the mode a monitor asks for with the mode query
// parameter, MonitorReceived if it does not ask for one.
func monitorModeFor(req *http.Request) (MonitorMode, error) {
	switch v := req.URL.Query().Get("mode"); v {
	case "", "received":
		return MonitorReceived, nil
	case "consumed":
		return MonitorConsumed, nil
	default:
		return 0, fmt.Errorf("unsupported monitor mode %q: use received or consumed", v)
	}
}

// DefaultMaxMonitors is the number of concurrent monitors admitted when
// WithMaxMonitors is not used.
const DefaultMaxMonitors = 4

// monitors are the subscribers to the webhooks that are received and those
// that are consumed, and the number of them that are connected.
type monitors struct {
	max      int // <= 0 for no limit
	size     int // per monitor buffer size
	active   atomic.Int64
	received *patterns.PubSub[delivery]
	consumed *patterns.PubSub[delivery]
}

func newMonitors(opts options) *monitors {
	size := opts.monitorQueueSize
	if size <= 0 {
		size = opts.size
	}
	return &monitors{
		max:      opts.maxMonitors,
		size:     int(size),
		received: patterns.NewPubSub[delivery](),
		consumed: patterns.NewPubSub[delivery](),
	}
}

// admit reports whether another monitor may connect, counting it if so. Each
// admitted monitor must call release when it is done.
func (m *monitors) admit() bool {
	for {
		n := m.active.Load()
		if m.max > 0 && n >= int64(m.max) {
			return false
		}
		if m.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (m *monitors) release() {
	m.active.Add(-1)
}

// pubsub returns the webhooks to send a monitor in the given mode.
func (m *monitors) pubsub(mode MonitorMode) *patterns.PubSub[delivery] {
	if mode == MonitorConsumed {
		return m.consumed
	}
	return m.received
}

// close ends every monitor's subscription.
func (m *monitors) close() {
	m.received.Close()
	m.consumed.Close()
}
