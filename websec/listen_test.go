// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package websec_test

import (
	"testing"

	"cloudeng.io/webapp/websec"
)

func TestValidateLoopbackListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.1:8080", "127.1.2.3:80", "[::1]:8080", "localhost:0", "LocalHost:1"} {
		if err := websec.ValidateLoopbackListen(addr); err != nil {
			t.Errorf("%q: unexpected error: %v", addr, err)
		}
	}
	for _, addr := range []string{":8080", "0.0.0.0:80", "[::]:80", "192.168.1.1:80", "example.com:80", "127.0.0.1", "localhost"} {
		if err := websec.ValidateLoopbackListen(addr); err == nil {
			t.Errorf("%q: expected an error", addr)
		}
	}
}
