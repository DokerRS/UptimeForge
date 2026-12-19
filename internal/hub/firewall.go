package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// FirewallPolicy is the central firewall as the app compiled it: every
// enabled category's cleaned addresses and the defaults servers take.
type FirewallPolicy struct {
	Sets           []proto.FirewallSet
	LogOnlyPorts   []int
	Allow          []string
	ConfirmSeconds int
}

// FirewallView is a server's firewall: what it should have and what its
// agent last said it has.
type FirewallView struct {
	Enabled bool                  `json:"enabled"`
	Want    string                `json:"want,omitempty"` // version sent
	Status  *proto.FirewallStatus `json:"status,omitempty"`
	// Unsupported: the connected agent is too old to keep a firewall.
	Unsupported bool `json:"unsupported,omitempty"`
	// Ready is the connected agent's own check (proto.Hello.Firewall): "ok",
	// "ok-th", or why it cannot keep a firewall; empty from older agents.
	Ready string    `json:"ready,omitempty"`
	At    time.Time `json:"at,omitzero"` // when the status came
}

// parseAddrOrPrefix reads "1.2.3.4" or "1.2.3.0/24".
func parseAddrOrPrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// SetFirewallPolicy swaps the compiled lists in (nil: no firewall anywhere)
// and sends every server what changed for it.
func (h *Hub) SetFirewallPolicy(p *FirewallPolicy) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fwPolicy = p
	h.pushFirewalls()
}

// firewallFor is what probe p's agent should enforce; ok false: nothing
// is sent to it (a checker's or a proxy's machine is not ours to filter).
// Callers hold h.mu.
func (h *Hub) firewallFor(p *probe) (proto.Firewall, bool) {
	if p.cfg.Virtual() || p.cfg.Checker() {
		return proto.Firewall{}, false
	}
	pf, pol := p.cfg.Firewall, h.fwPolicy
	if pf == nil || !pf.Enabled || pol == nil {
		return proto.Firewall{Version: "off"}, true
	}
	fw := proto.Firewall{Enabled: true, LogOnlyPorts: pol.LogOnlyPorts, ConfirmSeconds: pol.ConfirmSeconds}
	if pf.LogOnlyPorts != nil {
		fw.LogOnlyPorts = *pf.LogOnlyPorts
	}
	fw.Allow = append(slices.Clone(pol.Allow), pf.Allow...)
	for _, s := range pol.Sets {
		if len(pf.Categories) == 0 || slices.Contains(pf.Categories, s.Name) {
			fw.Sets = append(fw.Sets, s)
		}
	}
	b, _ := json.Marshal(fw)
	sum := sha256.Sum256(b)
	fw.Version = hex.EncodeToString(sum[:8])
	return fw, true
}

// pushFirewalls sends each connected server its firewall when it differs
// from what was sent on this connection. Callers hold h.mu.
func (h *Hub) pushFirewalls() {
	for _, id := range h.probeOrder {
		h.pushFirewall(h.probes[id])
	}
}

func (h *Hub) pushFirewall(p *probe) {
	if p.conn == nil {
		return
	}
	if !slices.Contains(p.hello.Caps, proto.CapFirewall) {
		return // an older agent would drop it without a word
	}
	fw, ok := h.firewallFor(p)
	if !ok || fw.Version == p.fwSent {
		return
	}
	if fw.Version == "off" && p.fwSent == "" && (p.fwStatus == nil || !p.fwStatus.Applied) && !p.fwEver {
		// Never had one on this hub: an agent without nft is not bothered.
		// A table left from before a hub restart goes on the agent's report.
		return
	}
	msg, err := proto.Encode(proto.TypeFirewall, fw)
	if err != nil {
		return
	}
	if p.conn.send(msg) {
		p.fwSent = fw.Version
		p.fwEver = p.fwEver || fw.Enabled
	}
}

// firewallStatus takes an agent's report. A new revert or failure goes to
// the app's hook (a Telegram card); an agent that reports a table this hub
// no longer wants is told to remove it.
func (h *Hub) firewallStatus(id string, st proto.FirewallStatus) {
	h.mu.Lock()
	p := h.probes[id]
	if p == nil {
		h.mu.Unlock()
		return
	}
	prev := p.fwStatus
	p.fwStatus, p.fwAt = &st, time.Now()
	if st.Applied {
		p.fwEver = true
		if fw, ok := h.firewallFor(p); ok && !fw.Enabled && p.fwSent != "off" {
			p.fwSent = "" // a leftover table: send "off"
		}
	}
	h.pushFirewall(p)
	hook, name := h.fwHook, p.cfg.Name
	h.mu.Unlock()
	fresh := st.Reverted != "" && (prev == nil || prev.Reverted != st.Reverted) ||
		st.Error != "" && (prev == nil || prev.Error != st.Error)
	if hook != nil && fresh {
		hook(id, name, st)
	}
}

// OnFirewallProblem sets what is told of a server whose firewall failed to
// apply or reverted itself.
func (h *Hub) OnFirewallProblem(f func(id, name string, st proto.FirewallStatus)) {
	h.mu.Lock()
	h.fwHook = f
	h.mu.Unlock()
}

// OwnAddrs are the addresses no blocklist may cover: every agent's public
// address and every network address known for a probe.
func (h *Hub) OwnAddrs() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []netip.Addr
	add := func(s string) {
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	for _, p := range h.probes {
		if p.addr.IsValid() {
			out = append(out, p.addr.Unmap())
		}
		if n := p.network; n != nil {
			add(n.IP)
			if n.Via != nil {
				add(n.Via.IP)
			}
		}
		if p.exit != nil {
			add(p.exit.IP)
		}
	}
	return out
}

// FirewallPolicy is the policy in force (nil: none).
func (h *Hub) FirewallPolicy() *FirewallPolicy {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fwPolicy
}
