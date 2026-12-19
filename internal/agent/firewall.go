package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// FirewallTable is the only nftables table the agent ever writes: it is
// replaced whole in one transaction and deleted to turn the firewall off.
// Nothing outside it (the host's own rules, sshd allowlists) is touched.
const FirewallTable = "uptimeforge_fw"

var setName = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

// nftRun runs nft with args, script on stdin; replaced by tests.
type nftRun func(ctx context.Context, script string, args ...string) (string, error)

// errNoNft: the machine has no nft, so it has no table of ours either.
var errNoNft = errors.New("nft is not installed")

func execNft(ctx context.Context, script string, args ...string) (string, error) {
	path, err := exec.LookPath("nft")
	if err != nil {
		return "", errNoNft
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if script != "" {
		cmd.Stdin = strings.NewReader(script)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return "", fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, msg)
	}
	return string(out), nil
}

// firewall applies what the hub sends, one at a time, and reports back.
type firewall struct {
	mu      sync.Mutex
	nft     nftRun
	refuse  bool                                   // the agent's owner said no (UF_NO_FIREWALL)
	confirm func(ctx context.Context) error        // the hub is reachable from here
	hubIPs  func(ctx context.Context) []netip.Addr // the hub's addresses, always allowed
	send    func(proto.FirewallStatus)

	cur    proto.Firewall // in force (Enabled false: no table)
	status proto.FirewallStatus
	// probed: th is known; th: the kernel takes no inner-header payload
	// (@ih, Linux 5.16+), so signatures are found from the transport header.
	probed, th bool
}

// innerProbe is checked (nft -c, nothing is created) to learn whether the
// kernel takes inner-header payload matches.
const innerProbe = "table inet uf_probe {\n\tchain c {\n\t\tmeta l4proto udp @ih,0,8 0x13 drop\n\t}\n}\n"

// Readiness values of proto.Hello.Firewall.
const (
	FwReady   = "ok"            // nft works here
	FwReadyTH = "ok-th"         // nft works, signatures by the transport header (kernel < 5.16)
	FwNoNft   = "no nft"        // no nft binary
	FwNoPerm  = "no permission" // nft runs without CAP_NET_ADMIN
	FwRefused = "refused"       // UF_NO_FIREWALL
)

// probe learns, once, whether signatures may use @ih. Under f.mu.
func (f *firewall) probe(ctx context.Context) {
	if f.probed {
		return
	}
	_, err := f.nft(ctx, innerProbe, "-c", "-f", "-")
	if errors.Is(err, errNoNft) {
		return // nothing to learn; asked again once nft is there
	}
	f.probed, f.th = true, err != nil
}

// readiness says whether a firewall can be kept on this machine, without
// changing anything: nft present, allowed to talk to the kernel, @ih or not.
func (f *firewall) readiness(ctx context.Context) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse {
		return FwRefused
	}
	if _, err := f.nft(ctx, "", "list", "tables"); err != nil {
		switch {
		case errors.Is(err, errNoNft):
			return FwNoNft
		case strings.Contains(err.Error(), "not permitted"):
			return FwNoPerm
		}
		msg := err.Error()
		if len(msg) > 120 {
			msg = msg[:120]
		}
		return "error: " + msg
	}
	f.probe(ctx)
	if f.th {
		return FwReadyTH
	}
	return FwReady
}

// apply puts fw in force: checked first (nft -c), then swapped in in one
// transaction. Unless the hub is reached again within ConfirmSeconds the
// table is removed: a list that cuts the agent off undoes itself.
func (f *firewall) apply(ctx context.Context, fw proto.Firewall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fw.Version != "" && fw.Version == f.cur.Version && f.status.Error == "" && f.status.Reverted == "" {
		f.report(ctx)
		return
	}
	st := proto.FirewallStatus{Version: fw.Version}
	if f.refuse && fw.Enabled {
		st.Error = "refused: the agent runs with UF_NO_FIREWALL"
		f.status = st
		f.send(st)
		return
	}
	if !fw.Enabled {
		err := f.remove(ctx)
		if err != nil {
			st.Error = err.Error()
		}
		f.cur, f.status = fw, st
		f.send(st)
		return
	}
	allow := slices.Clone(fw.Allow)
	if f.hubIPs != nil {
		for _, ip := range f.hubIPs(ctx) {
			allow = append(allow, ip.String())
		}
	}
	f.probe(ctx)
	script, err := nftScript(fw, allow, f.th)
	if err == nil {
		_, err = f.nft(ctx, script, "-c", "-f", "-")
	}
	if err == nil {
		_, err = f.nft(ctx, script, "-f", "-")
	}
	if err != nil {
		st.Error = err.Error()
		st.Applied = f.status.Applied // the previous table, if any, is still in force
		st.Version = f.cur.Version
		f.status = st
		f.send(st)
		return
	}
	wait := time.Duration(fw.ConfirmSeconds) * time.Second
	if wait <= 0 {
		wait = time.Minute
	}
	if f.confirm != nil {
		if err := f.confirmWithin(ctx, wait); err != nil {
			rerr := f.remove(context.WithoutCancel(ctx))
			st.Reverted = "the hub was not reachable after applying: " + err.Error()
			if rerr != nil {
				st.Reverted += "; removing the table failed: " + rerr.Error()
			}
			f.cur, f.status = proto.Firewall{Version: fw.Version}, st
			f.send(st)
			return
		}
	}
	f.cur = fw
	st.Applied = true
	f.status = st
	f.report(ctx)
}

// confirmWithin retries the hub until it answers or wait runs out.
func (f *firewall) confirmWithin(ctx context.Context, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var last error
	for {
		c, cc := context.WithTimeout(ctx, 10*time.Second)
		last = f.confirm(c)
		cc()
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(3 * time.Second):
		}
	}
}

func (f *firewall) remove(ctx context.Context) error {
	// "add" first: deleting a table that is not there is an error.
	_, err := f.nft(ctx, "add table inet "+FirewallTable+"\ndelete table inet "+FirewallTable+"\n", "-f", "-")
	if errors.Is(err, errNoNft) {
		return nil
	}
	return err
}

// report sends the status with fresh counters. Callers hold f.mu.
func (f *firewall) report(ctx context.Context) {
	st := f.status
	if st.Applied {
		if out, err := f.nft(ctx, "", "-j", "list", "counters", "table", "inet", FirewallTable); err == nil {
			st.Counters = parseCounters(out)
		} else {
			// The table is gone (a reboot, someone's flush): put it back on
			// the next push.
			st.Applied, st.Error = false, "the table is gone: "+err.Error()
			f.cur.Version = ""
		}
	}
	f.status = st
	f.send(st)
}

// tick reports the counters while the firewall is on.
func (f *firewall) tick(ctx context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status.Applied {
		f.report(ctx)
	}
}

// signature is fixed bytes at a bit offset into the transport payload.
type signature struct {
	l4        string // tcp or udp
	off, bits int
	hex       string
}

// signatures are the payload matches behind FirewallSet.Match: fixed bytes
// at the start of the transport payload, so only plaintext protocol is
// seen (BitTorrent's MSE encryption is not, but its DHT and trackers,
// which find the peers, are).
var signatures = map[string][]signature{
	"bittorrent": {
		{"tcp", 0, 128, "0x13426974546f7272656e742070726f74"},   // \x13BitTorrent prot(ocol): the peer handshake
		{"udp", 160, 128, "0x13426974546f7272656e742070726f74"}, // the same inside uTP, after its 20-byte header
		{"udp", 0, 96, "0x64313a6164323a696432303a"},            // d1:ad2:id20: a DHT query
		{"udp", 0, 96, "0x64313a7264323a696432303a"},            // d1:rd2:id20: a DHT reply
		{"udp", 0, 96, "0x000004172710198000000000"},            // UDP tracker connect (magic, action 0)
		{"tcp", 0, 104, "0x474554202f616e6e6f756e6365"},         // GET /announce
		{"tcp", 0, 88, "0x474554202f736372617065"},              // GET /scrape
	},
}

// thLengths are the TCP header lengths (in 32-bit words) a kernel without
// @ih is matched at: 20 bytes (no options, Windows) and 32 (timestamps,
// Linux, macOS). Another length (SACK blocks in the first data) is missed.
var thLengths = []int{5, 8}

// sigRules are the nft matches of signatures name. With th the payload is
// found from the transport header: UDP's is 8 bytes, TCP's is read for
// each of thLengths.
func sigRules(name string, th bool) []string {
	var out []string
	for _, s := range signatures[name] {
		switch {
		case !th:
			out = append(out, fmt.Sprintf("meta l4proto %s @ih,%d,%d %s", s.l4, s.off, s.bits, s.hex))
		case s.l4 == "udp":
			out = append(out, fmt.Sprintf("meta l4proto udp @th,%d,%d %s", 64+s.off, s.bits, s.hex))
		default:
			for _, doff := range thLengths {
				out = append(out, fmt.Sprintf("tcp doff %d @th,%d,%d %s", doff, doff*32+s.off, s.bits, s.hex))
			}
		}
	}
	return out
}

// nftScript is the transaction that replaces the table: every address is
// checked again here, the hub is not trusted to have sent clean ones. th:
// signatures by the transport header (a kernel without @ih).
func nftScript(fw proto.Firewall, allow []string, th bool) (string, error) {
	var b strings.Builder
	t := FirewallTable
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\ntable inet %s {\n", t, t, t)
	a4, a6, err := split(allow)
	if err != nil {
		return "", fmt.Errorf("allow: %w", err)
	}
	writeSet(&b, "allow4", "ipv4_addr", a4)
	writeSet(&b, "allow6", "ipv6_addr", a6)
	var ports []string
	for _, p := range fw.LogOnlyPorts {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("log-only port %d", p)
		}
		ports = append(ports, strconv.Itoa(p))
	}
	seen := map[string]bool{}
	out := false
	for _, s := range fw.Sets {
		if !setName.MatchString(s.Name) || seen[s.Name] {
			return "", fmt.Errorf("bad set name %q", s.Name)
		}
		seen[s.Name] = true
		if s.Action != "drop" && s.Action != "log" {
			return "", fmt.Errorf("set %s: action %q", s.Name, s.Action)
		}
		switch s.Dir {
		case "", "in", "out", "both":
		default:
			return "", fmt.Errorf("set %s: direction %q", s.Name, s.Dir)
		}
		for _, p := range s.Ports {
			if p < 1 || p > 65535 {
				return "", fmt.Errorf("set %s: port %d", s.Name, p)
			}
		}
		if s.Match != "" && signatures[s.Match] == nil {
			return "", fmt.Errorf("set %s: no signatures %q", s.Name, s.Match)
		}
		// Every address on a port coming in would be a closed port, maybe
		// the one SSH listens on: not from a list.
		if s.AnyAddr && s.Match == "" && (s.In() || len(s.Ports) == 0) {
			return "", fmt.Errorf("set %s: every address takes outgoing ports only", s.Name)
		}
		out = out || s.Out()
		v4, _, err := split(s.V4)
		if err != nil {
			return "", fmt.Errorf("set %s: %w", s.Name, err)
		}
		_, v6, err := split(s.V6)
		if err != nil {
			return "", fmt.Errorf("set %s: %w", s.Name, err)
		}
		writeSet(&b, "s_"+s.Name+"_4", "ipv4_addr", v4)
		writeSet(&b, "s_"+s.Name+"_6", "ipv6_addr", v6)
		for _, k := range []string{"drop", "log", "odrop", "olog"} {
			fmt.Fprintf(&b, "\tcounter c_%s_%s {}\n", s.Name, k)
		}
	}
	// verdict: the counter and, for drop, the drop; o for outgoing.
	verdict := func(s proto.FirewallSet, o string) string {
		if s.Action == "drop" {
			return fmt.Sprintf("counter name \"c_%s_%sdrop\" drop", s.Name, o)
		}
		return fmt.Sprintf("counter name \"c_%s_%slog\"", s.Name, o)
	}
	portMatch := func(s proto.FirewallSet) string {
		if len(s.Ports) == 0 {
			return ""
		}
		ps := make([]string, len(s.Ports))
		for i, p := range s.Ports {
			ps[i] = strconv.Itoa(p)
		}
		return "meta l4proto { tcp, udp } th dport { " + strings.Join(ps, ", ") + " } "
	}
	// rules writes a set's address rules; dir is saddr (in) or daddr (out).
	rules := func(s proto.FirewallSet, dir, o string) {
		if s.Match != "" {
			return
		}
		if s.AnyAddr {
			fmt.Fprintf(&b, "\t\t%s%s\n", portMatch(s), verdict(s, o))
			return
		}
		for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
			fmt.Fprintf(&b, "\t\t%s%s %s @s_%s_%s %s\n", portMatch(s), fam[0], dir, s.Name, fam[1], verdict(s, o))
		}
	}
	// Signatures are looked for in every packet, connections already open
	// included: the handshake comes after the TCP one.
	sigs := func(in bool, o string) {
		for _, s := range fw.Sets {
			if s.Match != "" && (in && s.In() || !in && s.Out()) {
				for _, r := range sigRules(s.Match, th) {
					fmt.Fprintf(&b, "\t\t%s %s\n", r, verdict(s, o))
				}
			}
		}
	}
	// prerouting at mangle priority: after conntrack, before routing, so it
	// covers ports Docker publishes as well as the host's own.
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority -150; policy accept;\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n")
	sigs(true, "")
	b.WriteString("\t\tct state established,related accept\n")
	// Sets on every port (or their own) go first: an address that is also
	// in a log-only set must not be let through on 443 by it.
	first := func(s proto.FirewallSet) bool { return s.AllPorts || len(s.Ports) > 0 }
	for _, s := range fw.Sets {
		if s.In() && first(s) {
			rules(s, "saddr", "")
		}
	}
	if len(ports) > 0 {
		pl := strings.Join(ports, ", ")
		for _, s := range fw.Sets {
			if !s.In() || first(s) || s.Match != "" {
				continue
			}
			for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
				fmt.Fprintf(&b, "\t\tmeta l4proto { tcp, udp } th dport { %s } %s saddr @s_%s_%s counter name \"c_%s_log\" accept\n", pl, fam[0], s.Name, fam[1], s.Name)
			}
		}
	}
	for _, s := range fw.Sets {
		if s.In() && !first(s) {
			rules(s, "saddr", "")
		}
	}
	b.WriteString("\t}\n")
	if out {
		// What the host sends (output) and what its containers send through
		// it (forward) meet in one chain. The hub and the allow list are
		// never cut off: the confirmation needs the hub.
		b.WriteString("\tchain outbound {\n")
		b.WriteString("\t\tip daddr @allow4 accept\n\t\tip6 daddr @allow6 accept\n")
		sigs(false, "o")
		b.WriteString("\t\tct state established,related accept\n")
		for _, s := range fw.Sets {
			if s.Out() {
				rules(s, "daddr", "o")
			}
		}
		b.WriteString("\t}\n")
		b.WriteString("\tchain local_out {\n\t\ttype filter hook output priority -150; policy accept;\n\t\toif \"lo\" accept\n\t\tjump outbound\n\t}\n")
		b.WriteString("\tchain routed {\n\t\ttype filter hook forward priority -150; policy accept;\n\t\tjump outbound\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// split parses addresses and prefixes into IPv4 and IPv6 ones, masked.
func split(in []string) (v4, v6 []string, err error) {
	for _, s := range in {
		s = strings.TrimSpace(s)
		var p netip.Prefix
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var ip netip.Addr
			ip, err = netip.ParseAddr(s)
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%q is no address", s)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6, nil
}

func writeSet(b *strings.Builder, name, typ string, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n", name, typ)
	if len(elems) > 0 {
		b.WriteString("\t\telements = { ")
		for i, e := range elems {
			if i > 0 {
				b.WriteString(", ")
				if i%16 == 0 {
					b.WriteString("\n\t\t\t")
				}
			}
			b.WriteString(e)
		}
		b.WriteString(" }\n")
	}
	b.WriteString("\t}\n")
}

// parseCounters reads `nft -j list counters` into one counter per set.
func parseCounters(out string) []proto.FirewallCounter {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Table   string `json:"table"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	by := map[string]*proto.FirewallCounter{}
	var order []string
	for _, e := range doc.Nftables {
		c := e.Counter
		if c == nil || c.Table != FirewallTable || !strings.HasPrefix(c.Name, "c_") {
			continue
		}
		name := strings.TrimPrefix(c.Name, "c_")
		set, kind, ok := cutLast(name, "_")
		if !ok {
			continue
		}
		fc := by[set]
		if fc == nil {
			fc = &proto.FirewallCounter{Set: set}
			by[set] = fc
			order = append(order, set)
		}
		switch kind {
		case "drop":
			fc.Packets, fc.Bytes = c.Packets, c.Bytes
		case "log":
			fc.LogPackets, fc.LogBytes = c.Packets, c.Bytes
		case "odrop":
			fc.OutPackets, fc.OutBytes = c.Packets, c.Bytes
		case "olog":
			fc.OutLogPackets, fc.OutLogBytes = c.Packets, c.Bytes
		}
	}
	out2 := make([]proto.FirewallCounter, 0, len(order))
	for _, s := range order {
		out2 = append(out2, *by[s])
	}
	return out2
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// hubAddrs resolves the hub's host: its addresses are always allowed.
func hubAddrs(hub string) func(ctx context.Context) []netip.Addr {
	return func(ctx context.Context) []netip.Addr {
		u, err := url.Parse(hub)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			return []netip.Addr{ip.Unmap()}
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		if err != nil {
			return nil
		}
		for i := range addrs {
			addrs[i] = addrs[i].Unmap()
		}
		return addrs
	}
}

// hubReachable opens a new connection to the hub: the proof that a fresh
// table did not cut the agent off (the open WebSocket rides on conntrack).
func hubReachable(hub string, client func() *http.Client) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		u, err := url.Parse(hub)
		if err != nil {
			return err
		}
		switch u.Scheme {
		case "ws":
			u.Scheme = "http"
		case "wss":
			u.Scheme = "https"
		}
		u.Path, u.RawQuery = "/healthz", ""
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		c := client()
		if c == nil {
			c = http.DefaultClient
		}
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
		if ht, ok := c.Transport.(*http.Transport); ok {
			tr = ht.Clone()
			tr.DisableKeepAlives = true
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			return plainURLErr(err)
		}
		resp.Body.Close()
		return nil
	}
}
