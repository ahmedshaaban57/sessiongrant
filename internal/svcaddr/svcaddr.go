// Package svcaddr reads the address of a service: an IP address, a port and a
// protocol. TCP is written "10.20.0.15:443" or "[fd00:20::15]:443", UDP the
// same with "/udp" after it. The text is signed into each grant, so there is
// one way to write each address and Parse accepts nothing it does not know.
package svcaddr

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Addr is where a service listens.
type Addr struct {
	netip.AddrPort
	UDP bool
}

// String writes an address the way Parse reads it.
func (a Addr) String() string {
	if a.UDP {
		return a.AddrPort.String() + "/udp"
	}
	return a.AddrPort.String()
}

// Parse reads a service address. "/tcp" is allowed and is the default.
func Parse(s string) (Addr, error) {
	var a Addr
	host, proto, named := strings.Cut(s, "/")
	if named {
		switch proto {
		case "udp":
			a.UDP = true
		case "tcp":
		default:
			return Addr{}, fmt.Errorf("service address %q: the protocol must be tcp or udp", s)
		}
	}
	ap, err := netip.ParseAddrPort(host)
	switch {
	case err != nil:
		return Addr{}, fmt.Errorf("service address %q: need an IP address and a port", s)
	case ap.Port() == 0:
		return Addr{}, fmt.Errorf("service address %q: bad port", s)
	case ap.Addr().Zone() != "" || ap.Addr().Is4In6():
		// A zone means nothing on another machine, and ::ffff:10.0.0.1 is a
		// second way to write 10.0.0.1 that no packet carries.
		return Addr{}, fmt.Errorf("service address %q: need a plain IPv4 or IPv6 address", s)
	}
	a.AddrPort = ap
	return a, nil
}

// Usable reports why an address cannot be a service, for input from people.
func (a Addr) Usable() error {
	if ip := a.Addr(); ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("that address does not belong to one machine")
	}
	return nil
}

// Tunnel6Prefix holds the devices' IPv6 tunnel addresses.
var Tunnel6Prefix = netip.MustParsePrefix("fd53:6772:616e:7400::/96")

// Tunnel6 is the IPv6 tunnel address that goes with an IPv4 one: the same 32
// bits at the end of Tunnel6Prefix. Because it follows from the IPv4 address,
// which is assigned once, signed into the grant and never reused, it needs no
// assignment of its own.
func Tunnel6(v4 netip.Addr) netip.Addr {
	b, f := Tunnel6Prefix.Addr().As16(), v4.As4()
	copy(b[12:], f[:])
	return netip.AddrFrom16(b)
}
