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
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"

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
// cannot be parsed also selects the strict policy. Peers on this host are
// always allowed, whatever the setting.
const EnvInternodeAllowPlaintext = "MINIO_INTERNODE_ALLOW_PLAINTEXT"

// RefusePlaintextToken reports whether the internode bearer token must NOT be
// transmitted to u. A plaintext scheme (http/ws) downgrades the connection to
// cleartext, where an on-path attacker on the internode network can capture
// and replay the token against privileged cluster APIs. It is refused unless:
//
//   - the scheme is already secure (https/wss), or
//   - the peer is on this host (loopback or one of this host's own interface
//     addresses) — traffic is routed locally and never leaves the machine, so
//     there is no on-path position from which to capture it, or
//   - EnvInternodeAllowPlaintext is on, which is the default.
//
// A nil URL, and any unknown or missing scheme, fails closed (refused).
func RefusePlaintextToken(u *url.URL) bool {
	if u == nil {
		return true
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		// Secure transport; the token is encrypted on the wire.
		return false
	case "http", "ws":
		// Plaintext transport; allowed only for peers on this host or when the
		// operator has explicitly opted in.
		if isLocalHost(u.Hostname()) {
			return false
		}
		return !allowPlaintext()
	default:
		// Unknown or missing scheme: fail closed rather than assume it is safe.
		return true
	}
}

// PlaintextRefusedError builds the error both internode transports return when
// RefusePlaintextToken refuses an endpoint, so the guidance lives in one place.
func PlaintextRefusedError(remote string) error {
	return fmt.Errorf("refusing to send the internode auth token to %q over a plaintext (non-TLS) connection: use a TLS (https://) endpoint, a loopback peer, or set %s=on to allow plaintext internode on a trusted network", remote, EnvInternodeAllowPlaintext)
}

// PlaintextOffHost reports whether remote is a plaintext (http/ws) endpoint
// on another host, whatever EnvInternodeAllowPlaintext says. The token sent to
// such a peer crosses the network in cleartext; the server uses this to warn at
// startup when the default allows it.
func PlaintextOffHost(remote string) bool {
	u, err := url.Parse(remote)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return !isLocalHost(u.Hostname())
	default:
		return false
	}
}

// RefusePlaintextTokenURL is RefusePlaintextToken for a raw endpoint string
// such as "http://host:9000". An unparseable endpoint fails closed (refused).
func RefusePlaintextTokenURL(remote string) bool {
	u, err := url.Parse(remote)
	if err != nil {
		return true
	}
	return RefusePlaintextToken(u)
}

// lookupHostIPs resolves host to its IP addresses. It is a package variable so
// tests can stub name resolution.
var lookupHostIPs = net.LookupIP

// localInterfaceIPs returns the set of IP addresses assigned to this host's
// network interfaces, computed once. Traffic addressed to any of these IPs is
// routed locally and never leaves the machine. It is a package variable so
// tests can stub the local address set.
var localInterfaceIPs = sync.OnceValue(func() map[string]struct{} {
	ips := map[string]struct{}{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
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
	return ips
})

// isLocalHost reports whether host refers to this machine: "localhost", a
// loopback address, or a name/IP that resolves to one of this host's own
// interface addresses. Traffic to such a host is routed locally and never
// exposes the token on the wire, so it is exempt from the plaintext refusal.
// This keeps single-host, multi-process deployments addressed by the host's own
// routable name working over http://. A host that cannot be resolved is treated
// as non-local (fails closed).
func isLocalHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ips, err := lookupHostIPs(host)
	if err != nil {
		return false
	}
	local := localInterfaceIPs()
	for _, ip := range ips {
		if ip.IsLoopback() {
			return true
		}
		if _, ok := local[ip.String()]; ok {
			return true
		}
	}
	return false
}

// allowPlaintext reports whether plaintext (non-TLS) internode connections to
// peers on other hosts are allowed. Unset means allowed (the default); an
// unrecognized value selects the strict policy (fails closed).
func allowPlaintext() bool {
	// config.ParseBool is MinIO's canonical boolean-env parser (accepts
	// on/true/1/enabled and off/false/0/disabled and their variants).
	v, err := config.ParseBool(env.Get(EnvInternodeAllowPlaintext, config.EnableOn))
	if err != nil {
		return false
	}
	return v
}
