package hub

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/geoip"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// NetworkLabels are the labels a checker gets from the network it connects
// from: the country, the autonomous system and a short operator name.
var NetworkLabels = []string{"country", "asn", "isp"}

// NetworkView is where an agent connects from. IP is for admins only: the API
// clears it for viewers.
type NetworkView struct {
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	ISP     string `json:"isp,omitempty"`
	// Reported: IP is what the agent said, not what the hub saw (the hub
	// sees a private address only, see AgentAddr).
	Reported bool      `json:"reported,omitempty"`
	At       time.Time `json:"at"`
	// Via is the network a checker's foreign traffic leaves from, when its
	// router sends it through a VPN: what global services see, while the
	// fields above are what domestic ones see (SetSplitNetwork).
	Via *NetworkView `json:"via,omitempty"`
}

// AgentAddr is the address an agent's network is judged by: where the
// connection comes from when that is a public address, else the public
// address the agent reports (its connection reached the hub through NAT or
// a proxy that hides the client), else the connection's address as it is.
// reported says the address is the agent's claim.
func AgentAddr(conn netip.Addr, reported string) (ip netip.Addr, claimed bool) {
	conn = conn.Unmap()
	if publicAddr(conn) {
		return conn, false
	}
	if r, err := netip.ParseAddr(reported); err == nil && publicAddr(r.Unmap()) {
		return r.Unmap(), true
	}
	return conn, false
}

type clientIPKey struct{}

// WithClientIP tells the agent endpoint the client's address when something in
// front of it (a trusted reverse proxy) knows better than RemoteAddr.
func WithClientIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip.Unmap())
}

// ClientIP is the address set by WithClientIP, otherwise RemoteAddr's.
func ClientIP(r *http.Request) netip.Addr {
	if ip, ok := r.Context().Value(clientIPKey{}).(netip.Addr); ok && ip.IsValid() {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

// networkLabels is the checker's label set for network n, or nil when it
// would not change. A field the databases did not know leaves its label as it
// is, and so does a label the admin set by hand.
func networkLabels(p *ProbeConfig, n geoip.Network) map[string]string {
	want := map[string]string{"country": n.Country, "asn": n.ASN, "isp": geoip.ShortISP(n.Org)}
	var out map[string]string
	for _, k := range NetworkLabels {
		v := want[k]
		if v == "" || p.Labels[k] == v || slices.Contains(p.LabelsLocked, k) {
			continue
		}
		if out == nil {
			out = maps.Clone(p.Labels)
		}
		out[k] = v
	}
	return out
}

// SetNetwork records where an agent connects from. A checker is labelled by
// it (country, asn, isp), and when that changes its labels it is reassigned:
// what it measured from the old network is dropped, so a line it reported
// there neither keeps an incident open nor counts towards a new one.
// A lookup that raced a reconnect from another address is ignored.
func (h *Hub) SetNetwork(probeID string, n geoip.Network) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[probeID]
	if p == nil || p.cfg.Virtual() {
		return
	}
	n.IP = n.IP.Unmap()
	if p.addr.IsValid() && n.IP.IsValid() && n.IP != p.addr {
		return
	}
	h.setNetwork(probeID, p, n, nil)
}

// SetSplitNetwork records a checker whose router sends foreign traffic
// through a VPN: domestic services saw it at local, global ones at global.
// It is labelled by local, which is what the country's sites see (a label
// the admin set by hand stays), and reassigned as SetNetwork does; global is
// kept as the network's Via. Our servers are matched to panel nodes by the
// address they connect from, so they are never split: they get whichever
// side that address is. A lookup for addresses the agent no longer reports
// is ignored.
func (h *Hub) SetSplitNetwork(probeID string, local, global geoip.Network) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[probeID]
	if p == nil || p.cfg.Virtual() {
		return
	}
	local.IP, global.IP = local.IP.Unmap(), global.IP.Unmap()
	if !p.cfg.Checker() {
		for _, n := range []geoip.Network{global, local} {
			if n.IP == p.addr {
				h.setNetwork(probeID, p, n, nil)
				return
			}
		}
		return
	}
	if !p.reports(local.IP) || !p.reports(global.IP) {
		return
	}
	h.setNetwork(probeID, p, local, p.view(global, time.Now()))
}

// reports says ip is where the agent connected from or one of the addresses
// it reported in its hello, or the agent's address is not known.
// Callers hold h.mu.
func (p *probe) reports(ip netip.Addr) bool {
	if !p.addr.IsValid() || !ip.IsValid() || ip == p.addr {
		return true
	}
	for _, r := range p.hello.PublicIPs {
		if a, err := netip.ParseAddr(r.IP); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

// view is network n as the probe shows it. Callers hold h.mu.
func (p *probe) view(n geoip.Network, now time.Time) *NetworkView {
	v := &NetworkView{Country: n.Country, ASN: n.ASN, Org: n.Org, ISP: geoip.ShortISP(n.Org), Reported: p.addrClaimed, At: now}
	if n.IP.IsValid() {
		v.IP = n.IP.String()
		v.Reported = v.Reported || p.addr.IsValid() && n.IP != p.addr // a domestic service's answer
	}
	return v
}

// setNetwork makes n (with via, nil when the network is not split) the
// probe's network and relabels a checker by n. Callers hold h.mu.
func (h *Hub) setNetwork(probeID string, p *probe, n geoip.Network, via *NetworkView) {
	now := time.Now()
	p.network = p.view(n, now)
	p.network.Via = via
	if !p.cfg.Checker() {
		return
	}
	labels := networkLabels(p.cfg, n)
	if labels == nil {
		return
	}
	h.setLabels(probeID, labels)
	for _, ch := range h.checks {
		delete(ch.state, probeID)
	}
	h.rebuild()
	h.evaluateAll(now)
}

// UnknownNetworks is the address of every online agent nothing is known about
// yet (no country, no ASN): connected while the geo databases were missing,
// or its lookup failed. The app looks them up again once a database arrives.
func (h *Hub) UnknownNetworks() map[string]netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]netip.Addr{}
	for id, p := range h.probes {
		if !p.online || p.cfg.Virtual() || !p.addr.IsValid() {
			continue
		}
		if n := p.network; n == nil || n.Country == "" && n.ASN == "" {
			out[id] = p.addr
		}
	}
	return out
}

// PublicIPs is what the agent's "what is my address" services answered at
// its last connect, for a lookup made again later (UnknownNetworks).
func (h *Hub) PublicIPs(probeID string) []proto.PublicIP {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.probes[probeID]; p != nil {
		return slices.Clone(p.hello.PublicIPs)
	}
	return nil
}

// setLabels gives one probe new labels. The config is copied, not changed in
// place: Config and Snapshot hand it out, and it is read without the lock.
// Callers hold h.mu.
func (h *Hub) setLabels(probeID string, labels map[string]string) {
	cfg := *h.cfg
	cfg.Probes = slices.Clone(h.cfg.Probes)
	for i := range cfg.Probes {
		pc := &cfg.Probes[i]
		if pc.ID == probeID {
			pc.Labels = labels
		}
		if p := h.probes[pc.ID]; p != nil {
			p.cfg = pc
		}
	}
	h.cfg = &cfg
}

// keepNetworkLabels puts a checker's network labels back on a new config: the
// app may compose it from a probe object saved before they were known.
// Callers hold h.mu.
func keepNetworkLabels(p *probe) {
	if !p.cfg.Checker() || p.network == nil {
		return
	}
	n := geoip.Network{Country: p.network.Country, ASN: p.network.ASN, Org: p.network.Org}
	if labels := networkLabels(p.cfg, n); labels != nil {
		p.cfg.Labels = labels
	}
}
