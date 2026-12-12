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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chainguard-forks/minio/internal/internode"
)

// The remote addresses below are in TEST-NET-1 (RFC 5737), so they are never
// one of this host's addresses. The test dialer never reaches them: it
// connects to a local sink instead and reports the off-host address as the
// connection's remote address, which is all the strict-policy guard looks at.
const (
	offHostPeer  = "http://192.0.2.10:9000"
	offHostProxy = "http://192.0.2.20:3128"
)

// sink is a local listener standing in for every off-host address. It records
// all bytes received, so a test can tell whether the token reached the wire.
type sink struct {
	t    *testing.T
	ln   net.Listener
	mu   sync.Mutex
	cond *sync.Cond // signaled, under mu, when a connection is accepted or finishes, or Accept fails
	got  bytes.Buffer

	dialed    int   // connections the test dialer made to the sink
	accepted  int   // connections the sink accepted
	open      int   // accepted connections still being read
	acceptErr error // why the sink stopped accepting, once it has
}

func newSink(t *testing.T) *sink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{t: t, ln: ln}
	s.cond = sync.NewCond(&s.mu)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				s.mu.Lock()
				s.acceptErr = err
				s.cond.Broadcast()
				s.mu.Unlock()
				return
			}
			s.mu.Lock()
			s.accepted++
			s.open++
			s.cond.Broadcast()
			s.mu.Unlock()
			go func() {
				defer func() {
					s.mu.Lock()
					s.open--
					s.cond.Broadcast()
					s.mu.Unlock()
				}()
				defer c.Close()
				// Read the request head, then hang up.
				buf := make([]byte, 4096)
				for {
					c.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, err := c.Read(buf)
					s.mu.Lock()
					s.got.Write(buf[:n])
					done := bytes.Contains(s.got.Bytes(), []byte("\r\n\r\n"))
					s.mu.Unlock()
					if err != nil || done {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// connected records that the test dialer made a connection to the sink. The
// sink may accept it later; received waits for that.
func (s *sink) connected() {
	s.mu.Lock()
	s.dialed++
	s.mu.Unlock()
}

// received returns everything the sink has been sent, once it has accepted
// every connection the test dialer made to it and every connection it
// accepted has finished. A connection made to the sink by any other dialer,
// such as a transport's own dialer reaching a sink that stands in for a proxy
// on 127.0.0.1, counts only once the sink has accepted it. If the sink stops
// accepting before it has every connection the test dialer made to it, the
// test fails, since bytes sent on the others would go unseen.
func (s *sink) received() string {
	s.t.Helper()
	got, err := s.wait()
	if err != nil {
		s.t.Fatal(err)
	}
	return got
}

// wait is received without the test: it returns an error where received
// fails the test.
func (s *sink) wait() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for (s.accepted < s.dialed && s.acceptErr == nil) || s.open > 0 {
		s.cond.Wait()
	}
	if s.accepted < s.dialed {
		return "", fmt.Errorf("the sink stopped accepting with %d of %d connections accepted: %w", s.accepted, s.dialed, s.acceptErr)
	}
	return s.got.String(), nil
}

// TestSinkStopsWaitingWhenAcceptFails asserts that the sink reports a
// connection the test dialer made to it but that it never accepted, rather
// than waiting for it forever or returning without its bytes.
func TestSinkStopsWaitingWhenAcceptFails(t *testing.T) {
	s := newSink(t)
	s.connected() // a connection the sink will never accept
	s.ln.Close()  // Accept fails from now on
	done := make(chan error, 1)
	go func() {
		_, err := s.wait()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "0 of 1 connections accepted") {
			t.Fatalf("wait() error = %v, want the sink to report the connection it never accepted", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wait() still waits for a connection the sink can no longer accept")
	}
}

// remoteConn reports remote as its remote address.
type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }

// testTransport returns an *http.Transport whose dialer records every address
// it is asked to dial. Loopback addresses are dialed for real; any other
// address is connected to the sink, reported as the address asked for. route,
// if set, picks the address actually connected to, as a dialer with its own
// DNS cache might; it may also fail the dial.
func testTransport(t *testing.T, s *sink, proxy func(*http.Request) (*url.URL, error), route func(addr string) (string, error)) (*http.Transport, func() []string) {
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
			if route != nil {
				var err error
				if addr, err = route(addr); err != nil {
					return nil, err
				}
			}
			if strings.HasPrefix(addr, "127.0.0.1:") {
				return d.DialContext(ctx, network, addr)
			}
			remote, err := net.ResolveTCPAddr("tcp", addr)
			if err != nil {
				t.Fatalf("test dialer: %q is not an IP:port: %v", addr, err)
			}
			c, err := d.DialContext(ctx, network, s.ln.Addr().String())
			if err != nil {
				return nil, err
			}
			s.connected()
			return remoteConn{Conn: c, remote: remote}, nil
		},
	}
	return tr, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), dialed...)
	}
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
		io.Copy(io.Discard, rc)
		rc.Close()
	}
	return err
}

func wantRefusal(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "refusing to send the internode auth token") {
		t.Fatalf("Call() error = %v, want the plaintext refusal", err)
	}
}

func wantNothingSent(t *testing.T, s *sink) {
	t.Helper()
	if got := s.received(); got != "" {
		t.Fatalf("an off-host address was sent %q; the token must never reach it", got)
	}
}

// tokenServer is a loopback peer that records the Authorization header of the
// last request.
func tokenServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, func() string) {
	t.Helper()
	var gotAuth atomic.Value
	gotAuth.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		if h != nil {
			h(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() string { return gotAuth.Load().(string) }
}

// TestStrictRefusesOffHostPlaintext asserts that under the strict policy the
// client refuses to send the token to an off-host http:// peer: the
// connection is dropped before anything is written on it.
func TestStrictRefusesOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	s := newSink(t)
	tr, _ := testTransport(t, s, nil, nil)
	wantRefusal(t, call(t, NewClient(mustURL(t, offHostPeer), tr, testAuth)))
	wantNothingSent(t, s)
}

// TestDefaultAllowsOffHostPlaintext asserts that the default policy keeps the
// pre-existing behavior: the token goes to the http:// peer.
func TestDefaultAllowsOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	s := newSink(t)
	tr, dialed := testTransport(t, s, nil, nil)
	if err := call(t, NewClient(mustURL(t, offHostPeer), tr, testAuth)); err != nil && strings.Contains(err.Error(), "refusing to send") {
		t.Fatalf("default policy refused the peer: %v", err)
	}
	if got := dialed(); len(got) != 1 || got[0] != "192.0.2.10:9000" {
		t.Fatalf("dialed %v, want the peer 192.0.2.10:9000", got)
	}
	if got := s.received(); !strings.Contains(got, "Bearer test-token") {
		t.Fatalf("the peer was sent %q, want the request with the token", got)
	}
}

// TestDefaultLeavesTransportAlone asserts that the default policy uses the
// caller's transport as is, so connections stay pooled with every other
// client of that transport.
func TestDefaultLeavesTransportAlone(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	tr := &http.Transport{}
	c := NewClient(mustURL(t, offHostPeer), tr, testAuth)
	if c.httpClient.Transport != tr || c.httpClient.CheckRedirect != nil {
		t.Fatal("the default policy must not replace the transport or the redirect policy")
	}
}

// TestDefaultProxyErrorKeepsItsMessage asserts that a proxy that cannot be
// worked out is reported as itself, not as a plaintext refusal, by default.
func TestDefaultProxyErrorKeepsItsMessage(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	badProxy := func(*http.Request) (*url.URL, error) { return nil, errors.New("bad proxy configuration") }
	tr, _ := testTransport(t, newSink(t), badProxy, nil)
	err := call(t, NewClient(mustURL(t, offHostPeer), tr, testAuth))
	if err == nil || strings.Contains(err.Error(), "refusing to send") || !strings.Contains(err.Error(), "bad proxy configuration") {
		t.Fatalf("Call() error = %v, want the proxy error and no plaintext refusal", err)
	}
}

// TestStrictChecksDialedAddress asserts that the strict policy judges the
// address the connection reached, not the peer's name: a peer named
// "localhost" that the dialer (with its own DNS cache, say) connects to
// off-host is refused before the token is written.
func TestStrictChecksDialedAddress(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	s := newSink(t)
	tr, _ := testTransport(t, s, nil, func(string) (string, error) { return "192.0.2.10:9000", nil })
	wantRefusal(t, call(t, NewClient(mustURL(t, "http://localhost:9000"), tr, testAuth)))
	wantNothingSent(t, s)
}

// TestStrictRetriesAfterFailedLookup asserts that the strict policy decides
// on each connection, not once per client. The client used to decide once, at
// construction, so a lookup that failed then (a pod name not yet in DNS)
// refused a same-host peer for the client's lifetime.
//
// The same client makes three calls. The first fails to resolve. The second
// reaches another host and must be refused by the guard, which shows the
// guard is in force on this client (without it, the call would merely fail
// against the sink and the test would prove nothing). The third reaches this
// host and must succeed, which a decision cached at construction would refuse.
func TestStrictRetriesAfterFailedLookup(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	srv, gotAuth := tokenServer(t, nil)
	var attempts atomic.Int32
	route := func(addr string) (string, error) {
		switch attempts.Add(1) {
		case 1:
			return "", &net.DNSError{Err: "no such host", Name: "minio-0.invalid", IsNotFound: true}
		case 2:
			return "192.0.2.10:9000", nil
		default:
			return srv.Listener.Addr().String(), nil
		}
	}
	s := newSink(t)
	tr, _ := testTransport(t, s, nil, route)
	// .invalid never resolves (RFC 6761), like a pod name not yet in DNS.
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := NewClient(mustURL(t, "http://minio-0.invalid:"+port), tr, testAuth)
	err := call(t, c)
	if err == nil || strings.Contains(err.Error(), "refusing to send") {
		t.Fatalf("first call: error = %v, want the lookup failure and no plaintext refusal", err)
	}
	wantRefusal(t, call(t, c))
	wantNothingSent(t, s)
	if err := call(t, c); err != nil {
		t.Fatalf("third call, once the name resolves to this host: %v", err)
	}
	if got := gotAuth(); got != "Bearer test-token" {
		t.Fatalf("peer saw Authorization %q, want the bearer token", got)
	}
}

// TestStrictRefusesPlaintextViaOffHostProxy asserts that a same-host peer is
// refused under the strict policy when the transport would send the plaintext
// request (token included) to a proxy on another host. The direct route to
// the same peer still works.
func TestStrictRefusesPlaintextViaOffHostProxy(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	srv, gotAuth := tokenServer(t, nil)

	// Direct: the loopback peer is on this host, so the token may be sent.
	direct, _ := testTransport(t, newSink(t), nil, nil)
	if err := call(t, NewClient(mustURL(t, srv.URL), direct, testAuth)); err != nil {
		t.Fatalf("direct call to loopback peer: %v", err)
	}
	if got := gotAuth(); got != "Bearer test-token" {
		t.Fatalf("server saw Authorization %q, want the bearer token", got)
	}

	// Via an off-host proxy: refused before anything is written to it.
	s := newSink(t)
	viaProxy, _ := testTransport(t, s, http.ProxyURL(mustURL(t, offHostProxy)), nil)
	wantRefusal(t, call(t, NewClient(mustURL(t, srv.URL), viaProxy, testAuth)))
	wantNothingSent(t, s)
}

// TestStrictRefusesPlaintextViaLocalProxy asserts that under the strict
// policy a client for an http:// peer does not send the request through a
// proxy, even one on this host: the dial check would see the proxy's local
// address, and the proxy would forward the token in cleartext to a peer that
// may be on another host. The default policy still uses the proxy.
func TestStrictRefusesPlaintextViaLocalProxy(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	proxy := newSink(t) // listens on 127.0.0.1, so the dial check passes it
	viaProxy, _ := testTransport(t, newSink(t), http.ProxyURL(mustURL(t, "http://"+proxy.ln.Addr().String())), nil)
	wantRefusal(t, call(t, NewClient(mustURL(t, offHostPeer), viaProxy, testAuth)))
	wantNothingSent(t, proxy)

	t.Setenv(internode.EnvInternodeAllowPlaintext, "")
	proxy = newSink(t)
	viaProxy, _ = testTransport(t, newSink(t), http.ProxyURL(mustURL(t, "http://"+proxy.ln.Addr().String())), nil)
	call(t, NewClient(mustURL(t, offHostPeer), viaProxy, testAuth))
	if got := proxy.received(); !strings.Contains(got, "Bearer test-token") {
		t.Fatalf("default policy: the proxy was sent %q, want the request with the token", got)
	}
}

// TestStrictRefusesRedirectToOffHostPlaintext asserts that under the strict
// policy the client does not send the token on after a redirect from a
// permitted peer to an off-host http:// location.
func TestStrictRefusesRedirectToOffHostPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	srv, _ := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, offHostPeer+"/elsewhere", http.StatusTemporaryRedirect)
	})
	s := newSink(t)
	tr, _ := testTransport(t, s, nil, nil)
	wantRefusal(t, call(t, NewClient(mustURL(t, srv.URL), tr, testAuth)))
	wantNothingSent(t, s)
}

// TestStrictRefusesHTTPSRedirectToPlaintext asserts that under the strict
// policy an https:// client does not follow a redirect to http://, which
// net/http would send the token on to in cleartext.
func TestStrictRefusesHTTPSRedirectToPlaintext(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, offHostPeer+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	s := newSink(t)
	tr, _ := testTransport(t, s, nil, nil)
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	wantRefusal(t, call(t, NewClient(mustURL(t, srv.URL), tr, testAuth)))
	wantNothingSent(t, s)
}

// roundTripFunc is a RoundTripper that is not an *http.Transport, so the
// client cannot wrap its dialer.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestStrictOtherRoundTripperChecksEachRequest asserts that with a transport
// whose dialer cannot be wrapped, the strict policy still refuses an off-host
// plaintext peer, and still allows one on this host.
func TestStrictOtherRoundTripperChecksEachRequest(t *testing.T) {
	t.Setenv(internode.EnvInternodeAllowPlaintext, "off")
	var sent atomic.Int32
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	wantRefusal(t, call(t, NewClient(mustURL(t, offHostPeer), rt, testAuth)))
	if sent.Load() != 0 {
		t.Fatal("the off-host request reached the RoundTripper")
	}
	if err := call(t, NewClient(mustURL(t, "http://127.0.0.1:9000"), rt, testAuth)); err != nil {
		t.Fatalf("loopback peer: %v", err)
	}
}
