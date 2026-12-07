// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cloudeng.io/webapp/webproxy"
)

const cTCPProbeSource = `
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s <host> <port> <path>\n", argv[0]);
		return 2;
	}
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	int rc = getaddrinfo(argv[1], argv[2], &hints, &res);
	if (rc != 0 || res == NULL) {
		fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc));
		return 3;
	}
	int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (fd < 0) {
		perror("socket");
		freeaddrinfo(res);
		return 4;
	}
	if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
		perror("connect");
		close(fd);
		freeaddrinfo(res);
		return 5;
	}
	freeaddrinfo(res);

	char req[512];
	int n = snprintf(req, sizeof(req),
		"GET %s HTTP/1.0\r\nHost: %s:%s\r\n\r\n", argv[3], argv[1], argv[2]);
	if (n <= 0 || send(fd, req, (size_t)n, 0) != n) {
		perror("send");
		close(fd);
		return 6;
	}
	char buf[4096];
	ssize_t r;
	while ((r = recv(fd, buf, sizeof(buf), 0)) > 0) {
		fwrite(buf, 1, (size_t)r, stdout);
	}
	close(fd);
	return 0;
}
`

func compileNonSIPProbe(t *testing.T) (binPath string, ok bool) {
	t.Helper()
	var cc string
	for _, candidate := range []string{"cc", "clang", "gcc"} {
		if path, err := exec.LookPath(candidate); err == nil {
			cc = path
			break
		}
	}
	if cc == "" {
		return "", false
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "probe.c")
	bin := filepath.Join(dir, "probe")
	if err := os.WriteFile(src, []byte(cTCPProbeSource), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), cc, "-O2", src, "-o", bin).CombinedOutput() //nolint:gosec // G204: compiles test fixture probe.
	if err != nil {
		t.Logf("failed to compile C probe with %s: %v\n%s", cc, err, out)
		return "", false
	}
	return bin, true
}

func writeProxychainsConf(t *testing.T, socksAddr, user, pass string) string {
	t.Helper()
	host, port, _ := strings.Cut(socksAddr, ":")
	line := fmt.Sprintf("socks5 %s %s", host, port)
	if user != "" {
		line = fmt.Sprintf("socks5 %s %s %s %s", host, port, user, pass)
	}
	// Do not configure localnet exclusions so loopback upstream and proxy_dns
	// synthetic addresses always route through the SOCKS5 proxy under test.
	conf := fmt.Sprintf("strict_chain\nproxy_dns\ntcp_read_time_out 5000\ntcp_connect_time_out 5000\n\n[ProxyList]\n%s\n", line)
	path := filepath.Join(t.TempDir(), "proxychains.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProxychains4SOCKS5(t *testing.T) {
	requireTools(t, "proxychains4")
	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithSOCKS5Authenticators(socksUserPassAuth("alice", "secret")),
	)

	probeBin, hasProbe := compileNonSIPProbe(t)
	if !hasProbe {
		// Fall back to a non-SIP dynamically linked HTTP client. On macOS, SIP
		// strips DYLD_INSERT_LIBRARIES from /usr/bin/* binaries.
		for _, candidate := range []string{"wget", "curl"} {
			if path, err := exec.LookPath(candidate); err == nil {
				if runtime.GOOS != "darwin" || !strings.HasPrefix(path, "/usr/bin/") {
					probeBin = path
					break
				}
			}
		}
		if probeBin == "" {
			t.Skip("no C compiler or non-SIP dynamic client available for proxychains4 injection")
		}
	}

	goodConf := writeProxychainsConf(t, p.socks, "alice", "secret")
	var out string
	if hasProbe {
		out, _ = mustRunCmd(t, nil, "proxychains4", "-f", goodConf, probeBin, "allowed.example", up.port, "/ok")
	} else {
		out, _ = mustRunCmd(t, nil, "proxychains4", "-f", goodConf, probeBin, "-qO-", "http://allowed.example:"+up.port+"/ok")
	}
	if !strings.Contains(out, `{"status":"ok"}`) {
		t.Fatalf("proxychains4 allowed GET output missing body:\n%s", out)
	}

	// Blocked domain must fail connect() through SOCKS5.
	if hasProbe {
		if _, _, err := runCmd(t, nil, "proxychains4", "-f", goodConf, probeBin, "blocked.example", up.port, "/ok"); err == nil {
			t.Fatal("expected proxychains4 connect to blocked.example to fail")
		}
		badConf := writeProxychainsConf(t, p.socks, "alice", "wrong")
		if _, _, err := runCmd(t, nil, "proxychains4", "-f", badConf, probeBin, "allowed.example", up.port, "/ok"); err == nil {
			t.Fatal("expected proxychains4 connect with wrong SOCKS5 credentials to fail")
		}
	}
}
