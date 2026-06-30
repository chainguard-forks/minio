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
	"fmt"
	"net"
	"testing"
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
		if host == "myhost.local" {
			return []net.IP{net.ParseIP("10.42.0.1")}, nil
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
	refused bool // expected result when the opt-in is NOT set
}{
	{name: "https routable allowed", remote: "https://192.168.1.5:9000", refused: false},
	{name: "wss routable allowed", remote: "wss://192.168.1.5:9000", refused: false},
	{name: "http loopback ipv4 allowed", remote: "http://127.0.0.1:9000", refused: false},
	{name: "http loopback ipv4 range allowed", remote: "http://127.5.6.7:9000", refused: false},
	{name: "http loopback ipv6 allowed", remote: "http://[::1]:9000", refused: false},
	{name: "http localhost allowed", remote: "http://localhost:9000", refused: false},
	{name: "ws loopback allowed", remote: "ws://127.0.0.1:9000", refused: false},
	{name: "http same-host routable allowed", remote: "http://myhost.local:9000", refused: false},
	{name: "http routable refused", remote: "http://192.168.1.5:9000", refused: true},
	{name: "http routable dns-name refused", remote: "http://minio-2.internal:9000", refused: true},
	{name: "ws routable refused", remote: "ws://10.0.0.4:9000", refused: true},
}

func TestRefusePlaintextToken(t *testing.T) {
	setLocalHostStubs(t)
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
	remote := "http://192.168.1.5:9000" // routable plaintext: refused by default
	tests := []struct {
		val     string
		refused bool
	}{
		{val: "on", refused: false},
		{val: "true", refused: false},
		{val: "1", refused: false},
		{val: "off", refused: true},
		{val: "false", refused: true},
		{val: "maybe", refused: true},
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

func TestRefusePlaintextTokenFailsClosed(t *testing.T) {
	if !RefusePlaintextToken(nil) {
		t.Fatal("nil URL must fail closed (refused)")
	}
	// An unparseable endpoint must also fail closed.
	if !RefusePlaintextTokenURL("http://[::1") {
		t.Fatal("unparseable endpoint must fail closed (refused)")
	}
}
