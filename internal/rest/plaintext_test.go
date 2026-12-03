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

package rest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chainguard-forks/minio/internal/internode"
)

// The remote addresses below are in TEST-NET-1 (RFC 5737), so they are never
// one of this host's addresses and are never actually reached: the recording
// dialer refuses everything that is not loopback.
const (
	offHostPeer  = "http://192.0.2.10:9000"
	offHostProxy = "http://192.0.2.20:3128"
)

// recordingTransport returns an *http.Transport whose dialer records every
// address it is asked to dial, connects only to loopback (the test server)
// and fails at once for anything else.
func recordingTransport(proxy func(*http.Request) (*url.URL, error)) (*http.Transport, func() []string) {
	var (
		mu     sync.Mutex
		dialed []string
	)
	var d net.Dialer
	tr := &http.Transport{
		Proxy: proxy,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			if !strings.HasPrefix(addr, "127.0.0.1:") {
				return nil, errors.New("test dialer: refusing non-loopback address " + addr)
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	return tr, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), dialed...)
	}
}

func dialedOffHost(addrs []string) []string {
	var off []string
	for _, a := range addrs {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			off = append(off, a)
		}
	}
	return off
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func testAuth() string { return "test-token" }

func call(t *testing.T, c *Client) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc, err := c.Call(ctx, "/test", nil, nil, 0)
	if rc != nil {
		rc.Close()
	}
	return err
}

// TestStrictRefusesOffHostPlaintext asserts that under the strict policy the
// client refuses to send the token to an off-host http:// peer without ever
// dialing it.
func TestStrictRefusesOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	tr, dialed := recordingTransport(nil)
	c := NewClient(mustURL(t, offHostPeer), tr, testAuth)
	if err := call(t, c); err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
		t.Fatalf("Call() error = %v, want the plaintext refusal", err)
	}
	if got := dialed(); len(got) != 0 {
		t.Fatalf("the off-host peer was dialed (%v); the token must be refused before any connection", got)
	}
}

// TestDefaultAllowsOffHostPlaintext asserts that the default policy keeps the
// pre-existing behaviour: the client dials the http:// peer.
func TestDefaultAllowsOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	tr, dialed := recordingTransport(nil)
	c := NewClient(mustURL(t, offHostPeer), tr, testAuth)
	if err := call(t, c); err != nil && strings.Contains(err.Error(), "refusing to send") {
		t.Fatalf("default policy refused the peer: %v", err)
	}
	if got := dialedOffHost(dialed()); len(got) != 1 || got[0] != "192.0.2.10:9000" {
		t.Fatalf("dialed %v, want the peer 192.0.2.10:9000", got)
	}
}

// TestStrictRefusesPlaintextViaOffHostProxy asserts that a same-host peer is
// refused under the strict policy when the transport would send the plaintext
// request (token included) to a proxy on another host. The direct route to
// the same peer still works.
func TestStrictRefusesPlaintextViaOffHostProxy(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	// Direct: the loopback peer is on this host, so the token may be sent.
	direct, _ := recordingTransport(nil)
	if err := call(t, NewClient(mustURL(t, srv.URL), direct, testAuth)); err != nil {
		t.Fatalf("direct call to loopback peer: %v", err)
	}
	if gotAuth != "Bearer test-token" {
		t.Fatalf("server saw Authorization %q, want the bearer token", gotAuth)
	}

	// Via an off-host proxy: refused before anything is dialed.
	viaProxy, dialed := recordingTransport(http.ProxyURL(mustURL(t, offHostProxy)))
	err := call(t, NewClient(mustURL(t, srv.URL), viaProxy, testAuth))
	if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
		t.Fatalf("Call() via off-host proxy error = %v, want the plaintext refusal", err)
	}
	if got := dialed(); len(got) != 0 {
		t.Fatalf("dialed %v; the token must be refused before connecting to the proxy", got)
	}
}

// TestStrictRefusesRedirectToOffHostPlaintext asserts that under the strict
// policy the client does not follow a redirect from a permitted peer to an
// off-host http:// location.
func TestStrictRefusesRedirectToOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, offHostPeer+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	tr, dialed := recordingTransport(nil)
	err := call(t, NewClient(mustURL(t, srv.URL), tr, testAuth))
	if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
		t.Fatalf("Call() error = %v, want the plaintext refusal for the redirect", err)
	}
	if got := dialedOffHost(dialed()); len(got) != 0 {
		t.Fatalf("followed the redirect and dialed %v", got)
	}
}
