// Copyright (c) 2015-2024 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package internode

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// setLocalHostStubs makes host locality deterministic for the tests: this
// host's interfaces are pretended to be {10.42.0.1}, "myhost.local" resolves to
// that address (a same-host peer addressed by a routable name), and every other
// name fails to resolve (so it is treated as a remote peer). IP literals resolve
// to themselves.
func setLocalHostStubs(t *testing.T) {
	t.Helper()
	origLookup, origLocal := lookupHostIPs, localInterfaceIPs
	t.Cleanup(func() { lookupHostIPs, localInterfaceIPs = origLookup, origLocal })

	localInterfaceIPs = func() map[string]struct{} { return map[string]struct{}{"10.42.0.1": {}} }
	lookupHostIPs = func(host string) ([]net.IP, error) {
		if ip := net.ParseIP(host); ip != nil {
			return []net.IP{ip}, nil
		}
		switch host {
		case "myhost.local":
			return []net.IP{net.ParseIP("10.42.0.1")}, nil
		case "mixed.local":
			// One local and one remote address: the dialer may pick either.
			return []net.IP{net.ParseIP("10.42.0.1"), net.ParseIP("192.168.1.5")}, nil
		case "loopback-and-local.local":
			return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.42.0.1")}, nil
		case "empty.local":
			return nil, nil
		}
		return nil, fmt.Errorf("no such host: %s", host)
	}
}

// endpoints exercised by both transports: grid downgrades http->ws / https->wss
// before dialing, and the REST client dials http/https directly, so the policy
// must treat the ws/wss aliases identically to http/https.
var policyCases = []struct {
	name    string
	remote  string
	refused bool // expected result under the strict policy (MINIO_INTERNODE_ALLOW_PLAINTEXT=off)
}{
	{name: "https routable allowed", remote: "https://192.168.1.5:9000", refused: false},
	{name: "wss routable allowed", remote: "wss://192.168.1.5:9000", refused: false},
	{name: "http loopback ipv4 allowed", remote: "http://127.0.0.1:9000", refused: false},
	{name: "http loopback ipv4 range allowed", remote: "http://127.5.6.7:9000", refused: false},
	{name: "http loopback ipv6 allowed", remote: "http://[::1]:9000", refused: false},
	{name: "http localhost allowed", remote: "http://localhost:9000", refused: false},
	{name: "ws loopback allowed", remote: "ws://127.0.0.1:9000", refused: false},
	{name: "http same-host routable allowed", remote: "http://myhost.local:9000", refused: false},
	{name: "http same-host name with only local addresses allowed", remote: "http://loopback-and-local.local:9000", refused: false},
	{name: "http name with one remote address refused", remote: "http://mixed.local:9000", refused: true},
	{name: "http name resolving to nothing refused", remote: "http://empty.local:9000", refused: true},
	{name: "http routable refused", remote: "http://192.168.1.5:9000", refused: true},
	{name: "http routable dns-name refused", remote: "http://minio-2.internal:9000", refused: true},
	{name: "ws routable refused", remote: "ws://10.0.0.4:9000", refused: true},
}

// TestRefusePlaintextToken checks the strict policy
// (MINIO_INTERNODE_ALLOW_PLAINTEXT=off), where the refused column applies.
func TestRefusePlaintextToken(t *testing.T) {
	setLocalHostStubs(t)
	t.Setenv(EnvInternodeAllowPlaintext, "off")
	for _, tt := range policyCases {
		t.Run(tt.name, func(t *testing.T) {
			if got := RefusePlaintextTokenURL(tt.remote); got != tt.refused {
				t.Fatalf("RefusePlaintextTokenURL(%q) = %v, want %v", tt.remote, got, tt.refused)
			}
		})
	}
}

func TestRefusePlaintextTokenOptInValues(t *testing.T) {
	setLocalHostStubs(t)
	remote := "http://192.168.1.5:9000" // routable plaintext: refused under the strict policy
	tests := []struct {
		val     string
		refused bool
	}{
		{val: "on", refused: false},
		{val: "true", refused: false},
		{val: "1", refused: false},
		{val: "off", refused: true},
		{val: "false", refused: true},
		{val: "disabled", refused: true},
		{val: "maybe", refused: true}, // unparseable: fails closed
		{val: "", refused: false},     // empty counts as unset (the default)
		{val: "  ", refused: false},   // so does whitespace only
	}
	for _, tt := range tests {
		t.Run(tt.val, func(t *testing.T) {
			t.Setenv(EnvInternodeAllowPlaintext, tt.val)
			if got := RefusePlaintextTokenURL(remote); got != tt.refused {
				t.Fatalf("opt-in=%q: RefusePlaintextTokenURL(%q) = %v, want %v", tt.val, remote, got, tt.refused)
			}
		})
	}
}

// TestOptInRestoresOriginalBehavior asserts that enabling the opt-in makes the
// guard a no-op: it never refuses any endpoint, which is bug-identical to the
// original code path prior to the hardening (the transports dialed every
// http/https/ws/wss remote unconditionally). This guarantees an operator who
// sets MINIO_INTERNODE_ALLOW_PLAINTEXT gets exactly the pre-fix behavior.
func TestOptInRestoresOriginalBehavior(t *testing.T) {
	setLocalHostStubs(t)
	t.Setenv(EnvInternodeAllowPlaintext, "on")
	for _, tt := range policyCases {
		t.Run(tt.name, func(t *testing.T) {
			if RefusePlaintextTokenURL(tt.remote) {
				t.Fatalf("with opt-in enabled, %q must not be refused (original behavior), but it was", tt.remote)
			}
		})
	}
}

// TestDefaultAllowsPlaintext asserts that with MINIO_INTERNODE_ALLOW_PLAINTEXT
// unset nothing is refused, so an existing http:// cluster keeps working after
// an upgrade, while PlaintextOffHost still flags the off-host plaintext peers
// so the server can warn about them.
func TestDefaultAllowsPlaintext(t *testing.T) {
	setLocalHostStubs(t)
	t.Setenv(EnvInternodeAllowPlaintext, "")
	os.Unsetenv(EnvInternodeAllowPlaintext)
	for _, tt := range policyCases {
		t.Run(tt.name, func(t *testing.T) {
			if RefusePlaintextTokenURL(tt.remote) {
				t.Fatalf("with the default policy, %q must not be refused, but it was", tt.remote)
			}
			// Under the strict policy exactly the off-host plaintext peers are
			// refused, so PlaintextOffHost must match the refused column.
			if got := PlaintextOffHost(tt.remote); got != tt.refused {
				t.Fatalf("PlaintextOffHost(%q) = %v, want %v", tt.remote, got, tt.refused)
			}
		})
	}
}

func TestRefusePlaintextTokenFailsClosed(t *testing.T) {
	if !RefusePlaintextToken(nil) {
		t.Fatal("nil URL must fail closed (refused)")
	}
	// An unparseable endpoint must also fail closed.
	if !RefusePlaintextTokenURL("http://[::1") {
		t.Fatal("unparseable endpoint must fail closed (refused)")
	}
}

// TestDefaultSkipsResolution asserts that the default policy decides without
// resolving the peer, so a grid dial does not pay for a DNS lookup.
func TestDefaultSkipsResolution(t *testing.T) {
	origLookup := lookupHostIPs
	t.Cleanup(func() { lookupHostIPs = origLookup })
	lookups := 0
	lookupHostIPs = func(host string) ([]net.IP, error) {
		lookups++
		return nil, fmt.Errorf("no such host: %s", host)
	}
	t.Setenv(EnvInternodeAllowPlaintext, "") // empty counts as unset
	if RefusePlaintextTokenURL("http://minio-2.internal:9000") {
		t.Fatal("default policy must not refuse plaintext")
	}
	if lookups != 0 {
		t.Fatalf("default policy resolved the peer %d time(s), want 0", lookups)
	}
}

// TestAllowPlaintextSettingReportsParseError asserts that an unparseable value
// selects the strict policy and reports why, so the startup check can say that
// the value was not recognized rather than claiming it was "off".
func TestAllowPlaintextSettingReportsParseError(t *testing.T) {
	t.Setenv(EnvInternodeAllowPlaintext, "maybe")
	if allow, err := AllowPlaintextSetting(); allow || err == nil {
		t.Fatalf("AllowPlaintextSetting() = %v, %v; want false and a parse error", allow, err)
	}
	t.Setenv(EnvInternodeAllowPlaintext, "off")
	if allow, err := AllowPlaintextSetting(); allow || err != nil {
		t.Fatalf("AllowPlaintextSetting() = %v, %v; want false, nil", allow, err)
	}
}

// fakeConn is a net.Conn that reports a chosen remote address and records
// whether anything was written on it.
type fakeConn struct {
	net.Conn // nil: only the methods below are used
	remote   net.Addr
	written  int
	closed   bool
}

func (c *fakeConn) RemoteAddr() net.Addr             { return c.remote }
func (c *fakeConn) Write(b []byte) (int, error)      { c.written += len(b); return len(b), nil }
func (c *fakeConn) Close() error                     { c.closed = true; return nil }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }

// TestGuardPlaintextDial checks that under the strict policy the guard decides
// on the address the connection actually reached, not on the peer's name: a
// name the policy would accept ("localhost") is refused when the dialer (for
// example through its own DNS cache) connects off-host, and a name that does
// not resolve here is accepted when the dialer connects on-host. By default,
// and for TLS, the dialer is returned unwrapped.
func TestGuardPlaintextDial(t *testing.T) {
	setLocalHostStubs(t)
	mustParse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	tests := []struct {
		name        string
		mode        string
		remote      string
		reached     net.Addr
		wantGuarded bool
		wantRefused bool
	}{
		{name: "strict localhost name, off-host connection", mode: "off", remote: "http://localhost:9000", reached: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9000}, wantGuarded: true, wantRefused: true},
		{name: "strict unresolvable name, loopback connection", mode: "off", remote: "http://minio-0.invalid:9000", reached: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9000}, wantGuarded: true},
		{name: "strict own interface address", mode: "off", remote: "ws://myhost.local:9000", reached: &net.TCPAddr{IP: net.ParseIP("10.42.0.1"), Port: 9000}, wantGuarded: true},
		{name: "strict non-IP remote address fails closed", mode: "off", remote: "http://localhost:9000", reached: nil, wantGuarded: true, wantRefused: true},
		{name: "strict tls is not guarded", mode: "off", remote: "https://192.0.2.10:9000", reached: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9000}},
		{name: "default is not guarded", mode: "", remote: "http://192.0.2.10:9000", reached: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9000}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvInternodeAllowPlaintext, tt.mode)
			conn := &fakeConn{remote: tt.reached}
			base := func(ctx context.Context, network, address string) (net.Conn, error) { return conn, nil }
			dial, guarded, err := GuardPlaintextDial(mustParse(tt.remote), base)
			if err != nil {
				t.Fatalf("GuardPlaintextDial() error = %v", err)
			}
			if guarded != tt.wantGuarded {
				t.Fatalf("guarded = %v, want %v", guarded, tt.wantGuarded)
			}
			got, err := dial(context.Background(), "tcp", "ignored:9000")
			if tt.wantRefused {
				if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
					t.Fatalf("dial error = %v, want the plaintext refusal", err)
				}
				if !conn.closed || got != nil {
					t.Fatal("a refused connection must be closed and not returned")
				}
				return
			}
			if err != nil || got != conn {
				t.Fatalf("dial = %v, %v; want the connection", got, err)
			}
		})
	}
}

// TestGuardPlaintextDialFailsClosed asserts that a nil URL and an unknown
// scheme are refused whatever the setting.
func TestGuardPlaintextDialFailsClosed(t *testing.T) {
	t.Setenv(EnvInternodeAllowPlaintext, "")
	if _, _, err := GuardPlaintextDial(nil, nil); err == nil {
		t.Fatal("nil URL must fail closed")
	}
	if _, _, err := GuardPlaintextDial(&url.URL{Scheme: "ftp", Host: "x"}, nil); err == nil {
		t.Fatal("unknown scheme must fail closed")
	}
}

// TestRefusalMessagesAgree asserts that the runtime refusal gives the same
// advice as the startup check (AllowPlaintextHint).
func TestRefusalMessagesAgree(t *testing.T) {
	if msg := PlaintextRefusedError("http://x:9000").Error(); !strings.Contains(msg, AllowPlaintextHint()) {
		t.Fatalf("refusal %q does not contain the shared hint %q", msg, AllowPlaintextHint())
	}
	if !strings.Contains(AllowPlaintextHint(), "unset "+EnvInternodeAllowPlaintext+" or set it to on") {
		t.Fatalf("hint = %q", AllowPlaintextHint())
	}
}

// TestLocalAddressesFollowInterfaceChanges asserts that the set of this
// host's addresses is read again once localAddrsTTL has passed, so an address
// that has moved off this host (a pod's address reassigned, say) stops
// counting as local, and a new one starts to.
func TestLocalAddressesFollowInterfaceChanges(t *testing.T) {
	origAddrs, origNow := interfaceAddrs, now
	t.Cleanup(func() {
		interfaceAddrs, now = origAddrs, origNow
		localAddrs.Lock()
		localAddrs.ips = nil
		localAddrs.Unlock()
	})
	localAddrs.Lock()
	localAddrs.ips = nil
	localAddrs.Unlock()

	current := "10.42.0.1"
	reads := 0
	interfaceAddrs = func() ([]net.Addr, error) {
		reads++
		return []net.Addr{&net.IPNet{IP: net.ParseIP(current), Mask: net.CIDRMask(24, 32)}}, nil
	}
	clock := time.Unix(1_800_000_000, 0)
	now = func() time.Time { return clock }

	first := &net.TCPAddr{IP: net.ParseIP("10.42.0.1"), Port: 9000}
	second := &net.TCPAddr{IP: net.ParseIP("10.42.0.2"), Port: 9000}
	if err := checkLocalAddr(first); err != nil {
		t.Fatalf("before the change: %v", err)
	}

	// The address moves. Within the cache interval the last read is reused.
	current = "10.42.0.2"
	clock = clock.Add(localAddrsTTL / 2)
	if err := checkLocalAddr(first); err != nil {
		t.Fatalf("within the cache interval: %v", err)
	}
	if reads != 1 {
		t.Fatalf("read the interface addresses %d times within the cache interval, want 1", reads)
	}

	// Once the interval has passed the addresses are read again.
	clock = clock.Add(localAddrsTTL)
	if err := checkLocalAddr(first); err == nil {
		t.Fatal("an address that has left this host still counts as local")
	}
	if err := checkLocalAddr(second); err != nil {
		t.Fatalf("the host's new address: %v", err)
	}
}
