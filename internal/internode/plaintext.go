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

// Package internode holds policy shared by the server-to-server (internode)
// transports of a MinIO cluster: the grid WebSocket connection and the REST
// clients (storage, peer, lock). Every internode request carries an
// "Authorization: Bearer <token>" header that authenticates privileged
// cluster APIs, so the policy for when that token may cross a plaintext
// connection lives here, once, and is enforced identically by each transport.
package internode

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chainguard-forks/minio/internal/config"
	"github.com/minio/pkg/v3/env"
)

// EnvInternodeAllowPlaintext controls whether the internode bearer token may be
// sent to a peer on another host over a plaintext (non-TLS) connection.
//
// It defaults to on, so existing distributed clusters that run over http://
// keep working after an upgrade: this fork only makes drop-in changes, and
// refusing by default would stop such a cluster from starting. The server logs
// a startup warning instead (see PlaintextOffHost). Setting it to off (or
// false/0/disabled) turns on the strict policy: the token never leaves the host
// in cleartext and a misconfigured cluster fails at startup. A value that
// cannot be parsed also selects the strict policy. An empty value (as templated
// compose files and Helm values often produce) counts as unset. Peers on this
// host are always allowed, whatever the setting.
const EnvInternodeAllowPlaintext = "MINIO_INTERNODE_ALLOW_PLAINTEXT"

// RefusePlaintextToken reports whether the internode bearer token must NOT be
// transmitted to u. A plaintext scheme (http/ws) downgrades the connection to
// cleartext, where an on-path attacker on the internode network can capture
// and replay the token against privileged cluster APIs. It is refused unless:
//
//   - the scheme is already secure (https/wss), or
//   - EnvInternodeAllowPlaintext is on, which is the default, or
//   - the peer is on this host (every address it resolves to is loopback or
//     one of this host's own interface addresses): traffic is routed locally
//     and never leaves the machine, so there is no on-path position from which
//     to capture it.
//
// RefusePlaintextToken decides from the peer's URL, resolving its name under
// the strict policy. The transports use GuardPlaintextDial instead, which
// checks the address actually dialed; RefusePlaintextToken serves the startup
// check and transports whose dialer cannot be wrapped.
//
// A nil URL, and any unknown or missing scheme, fails closed (refused).
func RefusePlaintextToken(u *url.URL) bool {
	return refusePlaintextToken(u, isLocalHost)
}

// refusePlaintextToken is RefusePlaintextToken with the test for "is this
// host name on this host" supplied by the caller. onHost is called only when
// the policy needs it, so the default policy never resolves the peer.
func refusePlaintextToken(u *url.URL, onHost func(host string) bool) bool {
	if u == nil {
		return true
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		// Secure transport; the token is encrypted on the wire.
		return false
	case "http", "ws":
		// Plaintext transport. Allowed by default; under the strict policy
		// (EnvInternodeAllowPlaintext=off) allowed only for peers on this host.
		// The setting is read first so the default mode never pays for a DNS
		// lookup on every dial.
		if allowPlaintext() {
			return false
		}
		return !onHost(u.Hostname())
	default:
		// Unknown or missing scheme: fail closed rather than assume it is safe.
		return true
	}
}

// DialFunc is the signature of net.Dialer.DialContext, which both internode
// transports use to open their TCP connections.
type DialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// GuardPlaintextDial returns the dialer an internode transport must use for a
// connection that will carry the bearer token to u, and whether it wrapped
// dial with the strict-policy check.
//
//   - For a secure scheme (https/wss), and for a plaintext scheme (http/ws)
//     under the default policy, it returns dial unchanged, so the default mode
//     costs nothing extra per dial.
//   - For a plaintext scheme under the strict policy
//     (EnvInternodeAllowPlaintext=off) it returns a dialer that checks the
//     address each new connection actually reached, before the caller writes
//     anything on it. A connection whose remote address is not loopback or one
//     of this host's own addresses is closed and refused. Checking the
//     connected address, rather than resolving the peer's name separately,
//     means the decision always applies to the address that was dialed, even
//     when the dialer resolves names through its own cache, and a name that
//     does not resolve simply fails to connect. When the transport routes the
//     request through a proxy, the dialed address is the proxy's, which says
//     nothing about where the proxy forwards the token, so a transport must
//     refuse proxies itself (the REST client does).
//   - A nil URL, and any unknown or missing scheme, fails closed with an error.
//
// A nil dial means a plain net.Dialer when a guard is needed.
func GuardPlaintextDial(u *url.URL, dial DialFunc) (DialFunc, bool, error) {
	if u == nil {
		return nil, false, PlaintextRefusedError("")
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return dial, false, nil
	case "http", "ws":
		if allowPlaintext() {
			return dial, false, nil
		}
	default:
		return nil, false, PlaintextRefusedError(u.String())
	}
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	remote := u.String()
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if err := checkLocalAddr(conn.RemoteAddr()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w (%v)", PlaintextRefusedError(remote), err)
		}
		return conn, nil
	}, true, nil
}

// checkLocalAddr returns nil when addr, the remote address of a connection,
// is loopback or one of this host's own interface addresses, and an error
// saying where the connection goes otherwise. An address that is not an IP
// fails closed.
func checkLocalAddr(addr net.Addr) error {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case nil:
	default:
		if host, _, err := net.SplitHostPort(a.String()); err == nil {
			ip = net.ParseIP(host)
		}
	}
	if ip == nil {
		return fmt.Errorf("the connection's remote address %v is not an IP address on this host", addr)
	}
	if !isLocalIP(ip) {
		return fmt.Errorf("the connection reached %s, which is not on this host", ip)
	}
	return nil
}

// PlaintextRefusedError builds the error both internode transports return when
// the policy refuses an endpoint, so the guidance lives in one place.
func PlaintextRefusedError(remote string) error {
	return fmt.Errorf("refusing to send the internode auth token to %q over a plaintext (non-TLS) connection: use a TLS (https://) endpoint or a peer on this host, or %s", remote, AllowPlaintextHint())
}

// AllowPlaintextHint is the advice, shared by the runtime refusal and the
// startup check, on how to allow plaintext internode connections again.
func AllowPlaintextHint() string {
	return fmt.Sprintf("unset %s or set it to on to allow plaintext internode on a trusted network", EnvInternodeAllowPlaintext)
}

// PlaintextOffHost reports whether remote is a plaintext (http/ws) endpoint
// on another host, whatever EnvInternodeAllowPlaintext says. The token sent to
// such a peer crosses the network in cleartext; the server uses this to warn at
// startup when the default allows it.
func PlaintextOffHost(remote string) bool {
	return PlaintextOffHostWith(remote, isLocalHost)
}

// PlaintextOffHostWith is PlaintextOffHost with the test for "is this host
// name on this host" supplied by the caller, such as LocalHostIPs over an
// answer the caller already has, so a check that needs the same name's
// addresses for more than one decision can resolve it once. onHost is called
// only for a plaintext scheme.
func PlaintextOffHostWith(remote string, onHost func(host string) bool) bool {
	u, err := url.Parse(remote)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return !onHost(u.Hostname())
	default:
		return false
	}
}

// RefusePlaintextTokenURL is RefusePlaintextToken for a raw endpoint string
// such as "http://host:9000". An unparseable endpoint fails closed (refused).
func RefusePlaintextTokenURL(remote string) bool {
	return RefusePlaintextTokenURLWith(remote, isLocalHost)
}

// RefusePlaintextTokenURLWith is RefusePlaintextTokenURL with the test for
// "is this host name on this host" supplied by the caller, as for
// PlaintextOffHostWith. onHost is called only under the strict policy for a
// plaintext scheme.
func RefusePlaintextTokenURLWith(remote string, onHost func(host string) bool) bool {
	u, err := url.Parse(remote)
	if err != nil {
		return true
	}
	return refusePlaintextToken(u, onHost)
}

// lookupHostIPs resolves host to its IP addresses. It is a package variable so
// tests can stub name resolution.
var lookupHostIPs = net.LookupIP

// localAddrsTTL is how long a read of this host's interface addresses is
// reused. The addresses can change while the server runs (a pod's address
// reassigned, say), so they are read again once this has passed; the short
// cache only bounds the cost when many connections are opened at once, such
// as when a peer comes back and every client reconnects.
const localAddrsTTL = 2 * time.Second

// interfaceAddrs and now are package variables so tests can stub the address
// source and the clock.
var (
	interfaceAddrs = net.InterfaceAddrs
	now            = time.Now
)

// localAddrs caches the last read of this host's interface addresses.
var localAddrs struct {
	sync.Mutex
	ips  map[string]struct{}
	read time.Time
}

// localInterfaceIPs returns the set of IP addresses currently assigned to
// this host's network interfaces, read at most localAddrsTTL ago. Traffic
// addressed to any of these IPs is routed locally and never leaves the
// machine. If the addresses cannot be read the set is empty, so only loopback
// counts as local (fails closed). It is a package variable so tests can stub
// the local address set.
var localInterfaceIPs = func() map[string]struct{} {
	localAddrs.Lock()
	defer localAddrs.Unlock()
	t := now()
	if age := t.Sub(localAddrs.read); localAddrs.ips != nil && age >= 0 && age < localAddrsTTL {
		return localAddrs.ips
	}
	ips := map[string]struct{}{}
	if addrs, err := interfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil {
				ips[ip.String()] = struct{}{}
			}
		}
	}
	localAddrs.ips, localAddrs.read = ips, t
	return ips
}

// isLocalHost reports whether host refers to this machine: "localhost", a
// loopback address, or a name/IP whose resolved addresses are all loopback or
// this host's own interface addresses. Traffic to such a host is routed
// locally and never exposes the token on the wire, so it is exempt from the
// plaintext refusal. This keeps single-host, multi-process deployments
// addressed by the host's own routable name working over http://.
//
// Every resolved address must be local, not just one: the dialer may connect
// to any of them, so a name that resolves to one local and one remote address
// is treated as remote. A host that cannot be resolved, or resolves to no
// addresses, is treated as non-local (fails closed).
func isLocalHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ips, err := lookupHostIPs(host)
	return LocalHostIPs(host, ips, err)
}

// LocalHostIPs is the decision isLocalHost makes, taken from an answer the
// caller already has: ips and lookupErr are what resolving host returned.
// "localhost" is local whatever the answer; otherwise every address must be
// loopback or one of this host's own, and a failed or empty answer is not
// local (fails closed).
func LocalHostIPs(host string, ips []net.IP, lookupErr error) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if lookupErr != nil {
		return false
	}
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isLocalIP(ip) {
			return false
		}
	}
	return true
}

// IsLocalIP reports whether ip is loopback or one of this host's own
// interface addresses, the test the strict policy applies to each connection.
func IsLocalIP(ip net.IP) bool {
	return isLocalIP(ip)
}

// isLocalIP reports whether ip is loopback or one of this host's own
// interface addresses.
func isLocalIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	_, ok := localInterfaceIPs()[ip.String()]
	return ok
}

// AllowPlaintextSetting reports whether plaintext (non-TLS) internode
// connections to peers on other hosts are allowed. Unset or empty means allowed
// (the default). A value that cannot be parsed returns false, so it selects the
// strict policy (fails closed), together with the parse error so callers can
// say why.
func AllowPlaintextSetting() (bool, error) {
	// env.Get trims the value and returns the default for an empty one, so an
	// empty or whitespace-only setting counts as unset.
	v := env.Get(EnvInternodeAllowPlaintext, "")
	if v == "" {
		return true, nil
	}
	// config.ParseBool is MinIO's canonical boolean-env parser (accepts
	// on/true/1/enabled and off/false/0/disabled and their variants).
	allow, err := config.ParseBool(v)
	if err != nil {
		return false, err
	}
	return allow, nil
}

// AllowPlaintext is AllowPlaintextSetting without the parse error: false means
// the strict policy applies.
func AllowPlaintext() bool {
	return allowPlaintext()
}

// allowPlaintext is AllowPlaintextSetting without the parse error.
func allowPlaintext() bool {
	allow, _ := AllowPlaintextSetting()
	return allow
}
