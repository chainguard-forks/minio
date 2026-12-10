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

package cmd

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/chainguard-forks/minio/internal/internode"
)

// internodeTestPools builds endpoint pools from raw endpoint URLs. The remote
// hosts are in TEST-NET-1 (RFC 5737), so they are never this host.
func internodeTestPools(t *testing.T, raw ...string) EndpointServerPools {
	t.Helper()
	var eps Endpoints
	for _, r := range raw {
		u, err := url.Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		eps = append(eps, Endpoint{URL: u})
	}
	return EndpointServerPools{{Endpoints: eps}}
}

func TestCheckInternodePlaintext(t *testing.T) {
	plaintext := internodeTestPools(t,
		"http://127.0.0.1:9000/d1", // this host: never counted or refused
		"http://192.0.2.10:9000/d1",
		"http://192.0.2.10:9000/d2", // same host as above: counted once
		"http://192.0.2.11:9000/d1",
	)
	tlsOnly := internodeTestPools(t,
		"https://192.0.2.10:9000/d1",
		"https://192.0.2.11:9000/d1",
	)

	tests := []struct {
		name        string
		mode        string
		pools       EndpointServerPools
		wantWarning string // substring; empty means no warning
		wantErr     string // substring; empty means no error
	}{
		{
			name:        "default warns about off-host plaintext peers",
			mode:        "",
			pools:       plaintext,
			wantWarning: "2 internode peer(s) on other hosts use plaintext http://",
		},
		{
			name:  "default with TLS endpoints is silent",
			mode:  "",
			pools: tlsOnly,
		},
		{
			name:    "strict refuses off-host plaintext peers",
			mode:    "off",
			pools:   plaintext,
			wantErr: internode.EnvInternodeAllowPlaintext + "=off forbids",
		},
		{
			name:    "unparseable value says so instead of naming =off",
			mode:    "maybe",
			pools:   plaintext,
			wantErr: `MINIO_INTERNODE_ALLOW_PLAINTEXT="maybe" is not a recognized value`,
		},
		{
			name:  "strict with TLS endpoints starts",
			mode:  "off",
			pools: tlsOnly,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, tt.mode)
			warning, err := checkInternodePlaintext(tt.pools)
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "=off forbids") && tt.mode != "off" {
					t.Fatalf("error names =off although the value was %q: %v", tt.mode, err)
				}
			case err != nil:
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantWarning == "" {
				if warning != "" {
					t.Fatalf("unexpected warning %q", warning)
				}
				return
			}
			if !strings.Contains(warning, tt.wantWarning) || !strings.Contains(warning, internode.EnvInternodeAllowPlaintext+"=off") {
				t.Fatalf("warning = %q, want it to contain %q and name the setting", warning, tt.wantWarning)
			}
		})
	}
}

// TestCheckInternodePlaintextSkipsLocalEndpoints asserts that the strict
// policy does not resolve this server's own endpoints again. .invalid names
// never resolve (RFC 6761), like a StatefulSet pod name not yet in DNS: a
// fresh lookup would count this host as another one and stop the server. An
// endpoint of another server process on this host (same name, other port) is
// skipped too.
func TestCheckInternodePlaintextSkipsLocalEndpoints(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	pools := internodeTestPools(t,
		"http://minio-0.minio.invalid:9000/d1",
		"http://minio-0.minio.invalid:9000/d2",
		"http://minio-0.minio.invalid:9001/d1", // another process on this host
	)
	pools[0].Endpoints[0].IsLocal = true
	pools[0].Endpoints[1].IsLocal = true
	if _, err := checkInternodePlaintext(pools); err != nil {
		t.Fatalf("strict check refused this server's own endpoints: %v", err)
	}

	// Another host is still checked, and refused when it cannot be shown to
	// be on this host.
	pools = append(pools, internodeTestPools(t, "http://minio-1.minio.invalid:9000/d1")...)
	if _, err := checkInternodePlaintext(pools); err == nil {
		t.Fatal("strict check accepted a plaintext endpoint on another host")
	}
}

// TestAppendInternodePlaintextWarning asserts that the startup warning reaches
// the warnings that serverMain prints, after the ones already collected, and
// that the strict refusal comes back as an error.
func TestAppendInternodePlaintextWarning(t *testing.T) {
	plaintext := internodeTestPools(t, "http://192.0.2.10:9000/d1")

	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	got, err := appendInternodePlaintextWarning([]string{"earlier"}, plaintext)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0] != "earlier" || !strings.Contains(got[1], "1 internode peer(s) on other hosts use plaintext http://") {
		t.Fatalf("warnings = %q, want the earlier one followed by the plaintext warning", got)
	}

	got, err = appendInternodePlaintextWarning([]string{"earlier"}, internodeTestPools(t, "https://192.0.2.10:9000/d1"))
	if err != nil || len(got) != 1 {
		t.Fatalf("TLS endpoints: warnings = %q, err = %v; want no new warning", got, err)
	}

	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	if _, err := appendInternodePlaintextWarning(nil, plaintext); err == nil || !strings.Contains(err.Error(), internode.AllowPlaintextHint()) {
		t.Fatalf("strict: error = %v, want the refusal with the shared hint", err)
	}
}

// TestCheckInternodePlaintextChecksSharedNameOffHost asserts that another
// endpoint under this server's host name is still checked when that name also
// resolves to an address on another host. Endpoint setup counts a host as
// local when any one of its addresses is, so without this such a peer got no
// startup warning (default) and no refusal (strict). A name that resolves only
// to this host, or does not resolve yet, is still skipped.
func TestCheckInternodePlaintextChecksSharedNameOffHost(t *testing.T) {
	orig := internodeLookupIP
	t.Cleanup(func() { internodeLookupIP = orig })

	pools := func() EndpointServerPools {
		p := internodeTestPools(t,
			"http://minio-0.minio.invalid:9000/d1",
			"http://minio-0.minio.invalid:9001/d1", // same name, another port
		)
		p[0].Endpoints[0].IsLocal = true
		return p
	}
	tests := []struct {
		name        string
		mode        string
		resolves    []net.IP
		lookupErr   error
		wantWarning bool
		wantErr     bool
	}{
		{name: "strict refuses a shared name that also resolves off-host", mode: "off", resolves: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.10")}, wantErr: true},
		{name: "default warns about a shared name that also resolves off-host", mode: "", resolves: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.10")}, wantWarning: true},
		{name: "strict skips a shared name that resolves only to this host", mode: "off", resolves: []net.IP{net.ParseIP("127.0.0.1")}},
		{name: "default skips a shared name that resolves only to this host", mode: "", resolves: []net.IP{net.ParseIP("127.0.0.1")}},
		{name: "strict skips a shared name that does not resolve yet", mode: "off", lookupErr: errors.New("no such host")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, tt.mode)
			internodeLookupIP = func(string) ([]net.IP, error) { return tt.resolves, tt.lookupErr }
			warning, err := checkInternodePlaintext(pools())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error: %v", err, tt.wantErr)
			}
			if (warning != "") != tt.wantWarning {
				t.Fatalf("warning = %q, want a warning: %v", warning, tt.wantWarning)
			}
		})
	}
}

// TestCheckInternodePlaintextResolvesSharedNameOnce asserts that one check
// decides everything about a shared host name from a single lookup. DNS that
// returns a different subset of its records on each lookup could otherwise
// show an off-host address to the decision "does this name leave the host"
// and hide it from the decision "is this endpoint refused (strict) or counted
// in the warning (default)", so the peer would be skipped. The stub answers
// the first lookup with an address on another host and every later one with
// this host only. The host is an IP literal on this host, so a lookup made
// outside the stub sees this host only as well: any decision not taken from
// the first answer would accept the peer.
func TestCheckInternodePlaintextResolvesSharedNameOnce(t *testing.T) {
	orig := internodeLookupIP
	t.Cleanup(func() { internodeLookupIP = orig })

	pools := func() EndpointServerPools {
		p := internodeTestPools(t,
			"http://127.0.0.1:9000/d1",
			"http://127.0.0.1:9001/d1", // same name, another port
		)
		p[0].Endpoints[0].IsLocal = true
		return p
	}
	tests := []struct {
		name        string
		mode        string
		wantWarning bool
		wantErr     bool
	}{
		{name: "strict refuses from the first answer", mode: "off", wantErr: true},
		{name: "default warns from the first answer", mode: "", wantWarning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, tt.mode)
			lookups := 0
			internodeLookupIP = func(string) ([]net.IP, error) {
				lookups++
				if lookups == 1 {
					return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.10")}, nil
				}
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			warning, err := checkInternodePlaintext(pools())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error: %v", err, tt.wantErr)
			}
			if (warning != "") != tt.wantWarning {
				t.Fatalf("warning = %q, want a warning: %v", warning, tt.wantWarning)
			}
			if lookups != 1 {
				t.Fatalf("the shared name was resolved %d times, want once", lookups)
			}
		})
	}
}

// TestCheckInternodePlaintextSkipsOwnEndpointOffHostName asserts that this
// server's own endpoints are skipped on IsLocal alone, without a lookup, even
// when their name also resolves to an address on another host. Without that
// skip the shared-name check would apply to the server's own endpoint, find
// the off-host address and refuse (strict) or warn about (default) the
// server itself. No other endpoint shares the name, so nothing else skips it.
func TestCheckInternodePlaintextSkipsOwnEndpointOffHostName(t *testing.T) {
	orig := internodeLookupIP
	t.Cleanup(func() { internodeLookupIP = orig })

	for _, mode := range []string{"off", ""} {
		t.Run("mode="+mode, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, mode)
			lookups := 0
			internodeLookupIP = func(string) ([]net.IP, error) {
				lookups++
				return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.10")}, nil
			}
			pools := internodeTestPools(t,
				"http://minio-0.minio.invalid:9000/d1",
				"http://minio-0.minio.invalid:9000/d2",
			)
			pools[0].Endpoints[0].IsLocal = true
			pools[0].Endpoints[1].IsLocal = true
			warning, err := checkInternodePlaintext(pools)
			if err != nil {
				t.Fatalf("check refused this server's own endpoints: %v", err)
			}
			if warning != "" {
				t.Fatalf("check warned about this server's own endpoints: %q", warning)
			}
			if lookups != 0 {
				t.Fatalf("this server's own endpoints were resolved %d times, want none", lookups)
			}
		})
	}
}
