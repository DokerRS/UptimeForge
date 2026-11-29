package checks

import (
	"net"
	"net/netip"
	"slices"
	"sync"
)

// A public address is not public for every point. From the point itself its
// own addresses lead inside: its WAN address is dialed over loopback past the
// router's firewall (LuCI, ssh, services on 0.0.0.0), the global IPv6 network
// it sits on holds the router and the NAS, the hub host's public address
// leads to the hub's own services, a split checker's VPN exit is the owner's
// node seen from inside the tunnel. A public run therefore also refuses
// every address and connected network of the machine it runs on (read anew
// for every run), and whatever its caller adds (Env.Deny): the point's
// public addresses as services see them, the operator's deny list.

// InternalFor reports whether a public run on a point may not connect to a:
// it is not public (IsPublicAddr) or lies in one of nets, the point's own
// addresses and networks. An address that carries an IPv4 address (mapped,
// NAT64, 6to4) is judged by that address as well.
func InternalFor(a netip.Addr, nets []netip.Prefix) bool {
	if !IsPublicAddr(a) {
		return true
	}
	a = a.WithZone("").Unmap()
	if inNets(a, nets) {
		return true
	}
	if v4, ok := embeddedV4(a); ok && inNets(v4, nets) {
		return true
	}
	return false
}

func inNets(a netip.Addr, nets []netip.Prefix) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// embeddedV4 is the IPv4 address a NAT64 or 6to4 address leads to.
func embeddedV4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case b[0] == 0x20 && b[1] == 0x02:
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// Connected networks wider than these are taken as this wide around the
// address: a misconfigured interface must not refuse the whole internet.
const (
	widestV4 = 16
	widestV6 = 48
)

var (
	ifaceMu        sync.RWMutex
	interfaceAddrs = net.InterfaceAddrs
)

// setInterfaceAddrs replaces the interface lister (tests); the returned func
// puts the previous one back.
func setInterfaceAddrs(f func() ([]net.Addr, error)) (undo func()) {
	ifaceMu.Lock()
	old := interfaceAddrs
	interfaceAddrs = f
	ifaceMu.Unlock()
	return func() {
		ifaceMu.Lock()
		interfaceAddrs = old
		ifaceMu.Unlock()
	}
}

// InterfaceNets is every address of this machine with the network it is
// on: each prefix's Addr is the machine's own address, and it contains the
// connected network. A listing that fails gives none.
func InterfaceNets() []netip.Prefix {
	ifaceMu.RLock()
	list := interfaceAddrs
	ifaceMu.RUnlock()
	addrs, err := list()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		var ip net.IP
		bits := -1
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
			bits, _ = v.Mask.Size()
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		widest := widestV6
		if addr.Is4() {
			widest = widestV4
		}
		if bits < 0 || bits > addr.BitLen() {
			bits = addr.BitLen()
		}
		out = append(out, netip.PrefixFrom(addr, max(bits, widest)))
	}
	return out
}

// HostPrefixes is each prefix's own address alone.
func HostPrefixes(nets []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(nets))
	for _, p := range nets {
		out = append(out, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
	}
	return out
}
