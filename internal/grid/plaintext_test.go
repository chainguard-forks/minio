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
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/chainguard-forks/minio/internal/internode"
)

// TestConnectWSPlaintextPolicy asserts that the grid dialer applies the
// internode plaintext policy before it generates the token or dials: under the
// strict policy an off-host http:// peer is refused without a connection
// attempt, and by default the dial goes ahead as before. 192.0.2.10 is in
// TEST-NET-1 (RFC 5737), so it is never one of this host's addresses.
func TestConnectWSPlaintextPolicy(t *testing.T) {
	const remote = "http://192.0.2.10:9000"
	errDialed := errors.New("test dialer: not connecting")

	tests := []struct {
		mode        string
		wantRefused bool
	}{
		{mode: "off", wantRefused: true},
		{mode: "", wantRefused: false},
	}
	for _, tt := range tests {
		t.Run("mode="+tt.mode, func(t *testing.T) {
			t.Setenv(internode.EnvInternodeAllowPlaintext, tt.mode)
			dials, tokens := 0, 0
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				dials++
				return nil, errDialed
			}
			auth := func() string {
				tokens++
				return "test-token"
			}
			_, err := ConnectWS(dial, auth, nil)(context.Background(), remote)
			if tt.wantRefused {
				if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
					t.Fatalf("error = %v, want the plaintext refusal", err)
				}
				if dials != 0 || tokens != 0 {
					t.Fatalf("dialed %d time(s) and generated %d token(s); want neither before the refusal", dials, tokens)
				}
				return
			}
			if dials != 1 {
				t.Fatalf("dialed %d time(s), want 1 (default policy allows plaintext)", dials)
			}
		})
	}
}
