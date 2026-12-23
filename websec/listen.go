// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package websec

import (
	"fmt"
	"net"
	"strings"
)

// ValidateLoopbackListen returns an error unless addr, a host:port listen
// address, names a loopback host: localhost or a loopback IP address such
// as 127.0.0.1 or ::1. An empty host, which listens on every interface, is
// rejected.
func ValidateLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("listen address %q must be a loopback address (localhost, 127.0.0.1 or ::1)", addr)
}
