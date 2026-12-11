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

package grid

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/chainguard-forks/minio/internal/internode"
)

// recordConn is a net.Conn that reports a chosen remote address, records what
// is written on it and answers every read with EOF, so a WebSocket handshake
// on it fails once the request has been written.
type recordConn struct {
	remote  net.Addr
	written strings.Builder
}

func (c *recordConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recordConn) Write(b []byte) (int, error)      { return c.written.Write(b) }
func (c *recordConn) Close() error                     { return nil }
func (c *recordConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *recordConn) RemoteAddr() net.Addr             { return c.remote }
func (c *recordConn) SetDeadline(time.Time) error      { return nil }
func (c *recordConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordConn) SetWriteDeadline(time.Time) error { return nil }

// TestConnectWSPlaintextPolicy asserts that the grid dialer applies the
// internode plaintext policy to the address each connection actually reaches,
// before the handshake carrying the token is written. The dialer here stands
// in for one with its own DNS cache, so the name in the URL and the address
// connected to can disagree. 192.0.2.10 is in TEST-NET-1 (RFC 5737), so it is
// never one of this host's addresses.
func TestConnectWSPlaintextPolicy(t *testing.T) {
	offHost := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9000}
	loopback := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9000}

	tests := []struct {
		name        string
		mode        string
		remote      string
		reached     net.Addr
		wantRefused bool
	}{
		{name: "strict refuses an off-host peer", mode: "off", remote: "http://192.0.2.10:9000", reached: offHost, wantRefused: true},
		{name: "strict refuses a local name that reached another host", mode: "off", remote: "http://localhost:9000", reached: offHost, wantRefused: true},
		{name: "strict allows a connection that reached this host", mode: "off", remote: "http://minio-0.invalid:9000", reached: loopback},
		{name: "default allows an off-host peer", mode: "", remote: "http://192.0.2.10:9000", reached: offHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, tt.mode)
			conn := &recordConn{remote: tt.reached}
			dials := 0
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				dials++
				return conn, nil
			}
			_, err := ConnectWS(dial, func() string { return "test-token" }, nil)(context.Background(), tt.remote)
			if dials != 1 {
				t.Fatalf("dialed %d time(s), want 1", dials)
			}
			if tt.wantRefused {
				if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
					t.Fatalf("error = %v, want the plaintext refusal", err)
				}
				if got := conn.written.String(); got != "" {
					t.Fatalf("wrote %q on a refused connection; the token must never reach the wire", got)
				}
				return
			}
			if err != nil && strings.Contains(err.Error(), "refusing to send") {
				t.Fatalf("refused: %v", err)
			}
			if got := conn.written.String(); !strings.Contains(got, "Bearer test-token") {
				t.Fatalf("wrote %q, want the handshake with the token", got)
			}
		})
	}
}

// TestConnectWSUnknownSchemeFailsClosed asserts that a remote whose scheme
// the policy does not know is refused by the plaintext guard, without
// dialing, whatever the setting. The WebSocket dialer would also reject an
// ftp:// URL on its own, so the test checks for the guard's refusal, not just
// for any error.
func TestConnectWSUnknownSchemeFailsClosed(t *testing.T) {
	for _, mode := range []string{"", "off"} {
		t.Run("mode="+mode, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, mode)
			dials := 0
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				dials++
				return nil, io.EOF
			}
			_, err := ConnectWS(dial, func() string { return "test-token" }, nil)(context.Background(), "ftp://192.0.2.10:9000")
			if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
				t.Fatalf("error = %v, want the plaintext refusal", err)
			}
			if dials != 0 {
				t.Fatalf("dialed %d time(s) for an unknown scheme, want 0", dials)
			}
		})
	}
}
