package checks

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// fakeInterfaces makes public runs see cidrs (address/mask, as
// net.InterfaceAddrs gives them) as this machine's own addresses.
func fakeInterfaces(t *testing.T, cidrs ...string) {
	t.Helper()
	var addrs []net.Addr
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	t.Cleanup(setInterfaceAddrs(func() ([]net.Addr, error) { return addrs, nil }))
}

func prefixes(t *testing.T, s ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// pointGuard is the guard publicGate gives a public tcp run on a point with
// the given extra internal networks.
func pointGuard(t *testing.T, deny []netip.Prefix) *dialGuard {
	t.Helper()
	env := &Env{Public: true, Deny: deny}
	if r, ok := publicGate(&Spec{Type: "tcp", TCP: &TCPParams{Address: "1.1.1.1:443"}}, env); !ok {
		t.Fatalf("gate refused: %+v", r)
	}
	return env.guard
}

// From a point, its own addresses are internal although they are globally
// routed: its WAN address (dialed over loopback past the router's firewall),
// the networks it sits on (a NAS on the same /64), what the "what is my
// address" services saw (a split checker's VPN exit) and the operator's deny
// list. An ordinary public address is still reachable.
func TestPublicGuardRefusesPointOwnNets(t *testing.T) {
	fakeInterfaces(t, "127.0.0.1/8", "::1/128", "81.2.69.10/24", "2a01:4f8:c0c:1234::5/64", "fe80::1/64")
	g := pointGuard(t, prefixes(t, "95.24.1.2/32", "185.71.64.0/22"))
	for _, a := range []string{
		"81.2.69.10:80",                // own WAN address
		"81.2.69.200:22",               // own IPv4 network
		"[2a01:4f8:c0c:1234::5]:443",   // own IPv6 address
		"[2a01:4f8:c0c:1234::1]:443",   // the router on the own /64
		"[::ffff:81.2.69.10]:80",       // own address, IPv4-mapped
		"[64:ff9b::5102:450a]:80",      // own address through NAT64
		"[2002:5102:450a::1]:80",       // own address through 6to4
		"95.24.1.2:443",                // the point's public address as services see it
		"185.71.65.9:443",              // the operator's deny list
		"10.0.0.1:80", "127.0.0.1:631", // not public at all
	} {
		if g.Allow(netip.MustParseAddrPort(a)) {
			t.Errorf("%s allowed", a)
		}
	}
	g = pointGuard(t, prefixes(t, "95.24.1.2/32", "185.71.64.0/22"))
	for _, a := range []string{"8.8.8.8:53", "81.2.70.1:80", "[2606:4700:4700::1111]:443", "95.24.1.3:443", "185.71.68.1:443"} {
		if !g.Allow(netip.MustParseAddrPort(a)) {
			t.Errorf("%s refused", a)
		}
	}
	if g.refused.Load() {
		t.Fatal("an allowed dial marked the run refused")
	}
}

// The interfaces are read for every run: an address the point got since is
// internal from its next run on.
func TestPublicGuardRereadsInterfaces(t *testing.T) {
	fakeInterfaces(t, "81.2.69.10/32")
	if !pointGuard(t, nil).Allow(netip.MustParseAddrPort("46.4.1.1:80")) {
		t.Fatal("refused before the address was the point's")
	}
	fakeInterfaces(t, "81.2.69.10/32", "46.4.1.1/32")
	if pointGuard(t, nil).Allow(netip.MustParseAddrPort("46.4.1.1:80")) {
		t.Fatal("the point's new address is allowed")
	}
}

// A connected network wider than a /16 (IPv6: /48) is taken as the /16
// around the address: a misconfigured /1 must not refuse the internet.
func TestPublicGuardClampsWideNetworks(t *testing.T) {
	fakeInterfaces(t, "81.2.69.10/1", "2a01:4f8::5/16")
	g := pointGuard(t, nil)
	for a, want := range map[string]bool{
		"81.2.1.1:80": false, "81.3.1.1:80": true, "8.8.8.8:53": true,
		"[2a01:4f8:0:1::1]:80": false, "[2a01:4f8:1::1]:80": true,
	} {
		if got := g.Allow(netip.MustParseAddrPort(a)); got != want {
			t.Errorf("%s: allowed %v, want %v", a, got, want)
		}
	}
}

// End to end: a public run to the point's own WAN address is refused before
// anything is sent, and says nothing about the address.
func TestPublicRunRefusesOwnAddress(t *testing.T) {
	fakeInterfaces(t, "81.2.69.10/24")
	r := publicRun(t, &Spec{Type: "tcp", TCP: &TCPParams{Address: "81.2.69.10:22"}})
	wantDown(t, r, "refused")
	if strings.Contains(r.Error, "81.2.69") {
		t.Fatalf("the refusal names the address: %q", r.Error)
	}
	r = Run(context.Background(), &Spec{ID: "d", Type: "tcp", TCP: &TCPParams{Address: "95.24.1.2:22"}},
		&Env{Public: true, Deny: prefixes(t, "95.24.1.2/32")})
	wantDown(t, r, "refused")
}

// xray's own dials are held to the same judgement: a server on the point's
// own address is refused.
func TestPublicXrayRefusesOwnAddress(t *testing.T) {
	fakeInterfaces(t, "81.2.69.10/24")
	link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@81.2.69.10:443?type=tcp&security=none#x"
	wantDown(t, publicRun(t, &Spec{Type: "xray", Xray: &XrayParams{Link: link, URL: "http://example.com/", HeavyEvery: -1}}), "refused")
}

// The pre-flight takes the same networks: a target on one of them is
// refused like a private one.
func TestPublicTargetForRefusesPointNets(t *testing.T) {
	nets := prefixes(t, "95.24.1.2/32", "185.71.64.0/22")
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("185.71.64.9")}, nil
	}
	for _, s := range []*Spec{
		{Type: "tcp", TCP: &TCPParams{Address: "95.24.1.2:22"}},
		{Type: "http", HTTP: &HTTPParams{URL: "http://panel.example/"}},
	} {
		if err := PublicTargetFor(context.Background(), s, resolve, nets); !IsAddrRefusal(err) {
			t.Errorf("%s: %v", s.Target(), err)
		}
	}
	if err := PublicTargetFor(context.Background(), &Spec{Type: "tcp", TCP: &TCPParams{Address: "95.24.1.3:22"}}, resolve, nets); err != nil {
		t.Fatal(err)
	}
}

func TestInternalFor(t *testing.T) {
	nets := prefixes(t, "81.2.69.0/24")
	for a, want := range map[string]bool{
		"81.2.69.1": true, "::ffff:81.2.69.1": true, "64:ff9b::5102:4501": true, "10.0.0.1": true,
		"81.2.70.1": false, "1.1.1.1": false, "2606:4700::1": false,
	} {
		if got := InternalFor(netip.MustParseAddr(a), nets); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
}
