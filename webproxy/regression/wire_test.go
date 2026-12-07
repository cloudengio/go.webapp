// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package regression

import (
	"os/exec"
	"strings"
	"testing"

	"cloudeng.io/webapp/webproxy"
)

const pythonWireTests = `
import socket
import struct
import sys

def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)

def socks5_auth_connect(host, port, user, password, cmd, atyp, dst, dst_port):
    with socket.create_connection((host, port), timeout=5) as s:
        # Offer NO AUTH (0x00) and USER/PASS (0x02).
        s.sendall(b"\x05\x02\x00\x02")
        ver, method = recv_exact(s, 2)
        assert ver == 5, f"bad socks version {ver}"
        if user is None:
            # Expect rejection when server requires auth or method selected.
            return ("method", method)
        assert method == 2, f"expected method 2 (user/pass), got {method}"

        u = user.encode("utf-8")
        p = password.encode("utf-8")
        s.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
        aver, status = recv_exact(s, 2)
        assert aver == 1
        if status != 0:
            return ("auth", status)

        if atyp == 1:
            addr_bytes = socket.inet_aton(dst)
        elif atyp == 3:
            d = dst.encode("ascii")
            addr_bytes = bytes([len(d)]) + d
        elif atyp == 4:
            addr_bytes = socket.inet_pton(socket.AF_INET6, dst)
        else:
            raise ValueError(atyp)

        req = bytes([5, cmd, 0, atyp]) + addr_bytes + struct.pack("!H", dst_port)
        s.sendall(req)
        hdr = recv_exact(s, 4)
        rep = hdr[1]
        ratyp = hdr[3]
        if ratyp == 1:
            recv_exact(s, 6)
        elif ratyp == 3:
            ln = recv_exact(s, 1)[0]
            recv_exact(s, ln + 2)
        elif ratyp == 4:
            recv_exact(s, 18)
        if rep != 0:
            return ("reply", rep)

        if cmd == 1:
            s.sendall(f"GET /ok HTTP/1.0\r\nHost: {dst}:{dst_port}\r\n\r\n".encode("ascii"))
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            return ("ok", data.decode("utf-8", errors="replace"))
        return ("rep0", rep)

def http_raw(host, port, payload):
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(payload)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", errors="replace")

mode = sys.argv[1]
proxy_host, proxy_port_s = sys.argv[2].split(":")
proxy_port = int(proxy_port_s)
up_port = int(sys.argv[3])

if mode == "socks5":
    # 1. Server with authenticator must reject NO AUTH-only greeting with 0xFF.
    with socket.create_connection((proxy_host, proxy_port), timeout=5) as s:
        s.sendall(b"\x05\x01\x00")
        ver, method = recv_exact(s, 2)
        assert (ver, method) == (5, 0xFF), f"expected (5, 0xFF), got {(ver, method)}"

    # 2. Bad password fails RFC 1929 auth.
    res = socks5_auth_connect(proxy_host, proxy_port, "alice", "wrong", 1, 3, "allowed.example", up_port)
    assert res[0] == "auth" and res[1] != 0, f"expected auth failure, got {res}"

    # 3. ATYP=3 domain connect succeeds.
    res = socks5_auth_connect(proxy_host, proxy_port, "alice", "secret", 1, 3, "allowed.example", up_port)
    assert res[0] == "ok" and '{"status":"ok"}' in res[1], f"ATYP=3 failed: {res}"

    # 4. ATYP=1 IPv4 literal (127.0.0.1) denied when AllowPrivateIPs=false/policy denies raw IP.
    res = socks5_auth_connect(proxy_host, proxy_port, "alice", "secret", 1, 1, "127.0.0.1", up_port)
    assert res[0] == "reply" and res[1] != 0, f"expected IPv4 raw IP denial, got {res}"

    # 5. ATYP=4 IPv6 ::1 SSRF denied.
    res = socks5_auth_connect(proxy_host, proxy_port, "alice", "secret", 1, 4, "::1", up_port)
    assert res[0] == "reply" and res[1] != 0, f"expected ::1 SSRF denial, got {res}"

    # 6. Unsupported commands BIND (2) and UDP ASSOCIATE (3) must be rejected.
    for cmd in (2, 3):
        res = socks5_auth_connect(proxy_host, proxy_port, "alice", "secret", cmd, 3, "allowed.example", up_port)
        assert res[0] == "reply" and res[1] != 0, f"expected cmd {cmd} rejection, got {res}"

elif mode == "socks5-ssrf":
    for atyp, addr in ((1, "127.0.0.1"), (1, "169.254.169.254"), (4, "::1")):
        res = socks5_auth_connect(proxy_host, proxy_port, "alice", "secret", 1, atyp, addr, up_port)
        assert res[0] == "reply" and res[1] != 0, f"expected SSRF block for {addr}, got {res}"

elif mode == "http-wire":
    # 1. RFC 9112 §3.2.2: absolute-form target authority must win over mismatched Host header
    #    (or reject with 400); evil.example must never reach upstream or become target.
    r1 = http_raw(proxy_host, proxy_port,
        f"GET http://allowed.example:{up_port}/echo-headers HTTP/1.1\r\nHost: evil.example:{up_port}\r\nConnection: close\r\n\r\n".encode())
    assert ("400 Bad Request" in r1) or (f'"host":"allowed.example:{up_port}"' in r1 and "evil.example" not in r1), f"host mismatch leaked: {r1!r}"

    # 1b. Duplicate Host headers must be rejected with 400.
    r1b = http_raw(proxy_host, proxy_port,
        f"GET http://allowed.example:{up_port}/ok HTTP/1.1\r\nHost: allowed.example:{up_port}\r\nHost: evil.example:{up_port}\r\nConnection: close\r\n\r\n".encode())
    assert r1b.startswith("HTTP/1.1 400 "), f"duplicate Host not 400: {r1b[:80]!r}"

    # 2. Relative URI on forward proxy rejected with 400.
    r2 = http_raw(proxy_host, proxy_port,
        f"GET /ok HTTP/1.1\r\nHost: allowed.example:{up_port}\r\nConnection: close\r\n\r\n".encode())
    assert r2.startswith("HTTP/1.1 400 "), f"relative URI not 400: {r2[:80]!r}"

    # 3. CL.TE smuggling attempt on a persistent connection: Transfer-Encoding: chunked
    #    takes precedence per RFC 9112 and strips Content-Length upstream, so the pipelined
    #    /admin request cannot bypass policy; it either returns 400 or is blocked (403).
    smug = (
        f"POST http://allowed.example:{up_port}/ok HTTP/1.1\r\n"
        f"Host: allowed.example:{up_port}\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n\r\n"
        f"0\r\n\r\nGET http://allowed.example:{up_port}/admin HTTP/1.1\r\nHost: allowed.example:{up_port}\r\nConnection: close\r\n\r\n"
    ).encode()
    r3 = http_raw(proxy_host, proxy_port, smug)
    assert '{"admin":true}' not in r3, f"smuggling probe bypassed policy: {r3!r}"
    assert ("400 Bad Request" in r3) or ("403 Forbidden" in r3), f"expected 400 or 403 for smuggled /admin: {r3!r}"

    # 4. Chunked streaming response exceeding MaxResponseBytes (1024) must not deliver all 3072 'a' bytes.
    r4 = http_raw(proxy_host, proxy_port,
        f"GET http://allowed.example:{up_port}/chunked-big HTTP/1.1\r\nHost: allowed.example:{up_port}\r\nConnection: close\r\n\r\n".encode())
    assert r4.count("a") <= 1024, f"chunked stream leaked {r4.count('a')} bytes (> 1024)"
else:
    raise SystemExit(f"unknown mode {mode}")
`

func TestPythonRFC1928SOCKS5Wire(t *testing.T) {
	requireTools(t, "python3")
	up := startHTTPUpstream(t)
	auth := webproxy.WithSOCKS5Authenticators(socksUserPassAuth("alice", "secret"))

	pAllow := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowPrivateIPs: true,
	}, webproxy.WithLookupFunc(loopbackLookup), auth)
	mustRunCmd(t, nil, "python3", "-c", pythonWireTests, "socks5", pAllow.socks, up.port)

	pSSRF := startProxy(t, webproxy.PolicyConfig{
		AllowAll:        true,
		AllowPrivateIPs: false,
	}, webproxy.WithLookupFunc(loopbackLookup), auth)
	mustRunCmd(t, nil, "python3", "-c", pythonWireTests, "socks5-ssrf", pSSRF.socks, up.port)
}

func TestPythonHTTPWireSmugglingAndStreaming(t *testing.T) {
	requireTools(t, "python3")
	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:      []string{"allowed.example"},
		AllowIPs:          []string{"127.0.0.1"},
		AllowPrivateIPs:   true,
		DenyURLRegexps:    []string{`/admin`},
		AllowContentTypes: []string{"application/json"},
		SniffContentType:  true,
		MaxResponseBytes:  1024,
	}, webproxy.WithLookupFunc(loopbackLookup))

	mustRunCmd(t, nil, "python3", "-c", pythonWireTests, "http-wire", p.httpAddr, up.port)
}

func TestPythonPySocksRequests(t *testing.T) {
	requireTools(t, "python3")
	// Exercise PySocks + requests when installed in the Python environment;
	// skip only this optional subtest when third-party modules are absent.
	if err := exec.CommandContext(t.Context(), "python3", "-c", "import socks, requests").Run(); err != nil {
		t.Skipf("optional python3 modules requests/PySocks not installed: %v", err)
	}

	up := startHTTPUpstream(t)
	p := startProxy(t, webproxy.PolicyConfig{
		AllowDomains:    []string{"allowed.example"},
		AllowIPs:        []string{"127.0.0.1"},
		AllowPrivateIPs: true,
		DenyURLRegexps:  []string{`/admin`},
	},
		webproxy.WithLookupFunc(loopbackLookup),
		webproxy.WithHTTPAuthenticator(basicHTTPAuth("alice", "secret")),
		webproxy.WithSOCKS5Authenticators(socksUserPassAuth("alice", "secret")),
	)

	script := `
import os, requests
proxies_http = {"http": os.environ["TEST_HTTP_PROXY"], "https": os.environ["TEST_HTTP_PROXY"]}
r = requests.get(os.environ["TEST_URL_OK"], proxies=proxies_http, timeout=5)
assert r.status_code == 200 and r.text == '{"status":"ok"}', (r.status_code, r.text)
r2 = requests.get(os.environ["TEST_URL_ADMIN"], proxies=proxies_http, timeout=5)
assert r2.status_code == 403, r2.status_code
proxies_socks = {"http": os.environ["TEST_SOCKS_PROXY"], "https": os.environ["TEST_SOCKS_PROXY"]}
r3 = requests.get(os.environ["TEST_URL_OK"], proxies=proxies_socks, timeout=5)
assert r3.status_code == 200 and r3.text == '{"status":"ok"}', (r3.status_code, r3.text)
`
	env := []string{
		"TEST_HTTP_PROXY=http://alice:secret@" + p.httpAddr,
		"TEST_SOCKS_PROXY=socks5h://alice:secret@" + p.socks,
		"TEST_URL_OK=http://allowed.example:" + up.port + "/ok",
		"TEST_URL_ADMIN=http://allowed.example:" + up.port + "/admin",
	}
	out, stderr := mustRunCmd(t, env, "python3", "-c", script)
	if strings.TrimSpace(out) != "" || strings.TrimSpace(stderr) != "" {
		t.Logf("python requests/PySocks stdout=%q stderr=%q", out, stderr)
	}
}
