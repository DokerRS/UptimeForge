package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

func TestNftScript(t *testing.T) {
	fw := proto.Firewall{Enabled: true, LogOnlyPorts: []int{443},
		Sets: []proto.FirewallSet{
			{Name: "abuse", Action: "drop", V4: []string{"203.0.113.0/24", "198.51.100.7"}, V6: []string{"2001:db8::/32"}},
			{Name: "gov", Action: "log", V4: []string{"192.0.2.1/24"}},
		}}
	s, err := nftScript(fw, []string{"10.2.0.7", "2001:db8::1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"add table inet uptimeforge_fw\ndelete table inet uptimeforge_fw\ntable inet uptimeforge_fw {",
		"set allow4 {", "elements = { 10.2.0.7/32 }", "elements = { 2001:db8::1/128 }",
		"set s_abuse_4 {", "elements = { 203.0.113.0/24, 198.51.100.7/32 }",
		"elements = { 192.0.2.0/24 }", // masked
		"type filter hook prerouting priority -150; policy accept;",
		"ct state established,related accept",
		`meta l4proto { tcp, udp } th dport { 443 } ip saddr @s_abuse_4 counter name "c_abuse_log" accept`,
		`ip saddr @s_abuse_4 counter name "c_abuse_drop" drop`,
		`ip6 saddr @s_abuse_6 counter name "c_abuse_drop" drop`,
		"\t\tip saddr @s_gov_4 counter name \"c_gov_log\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "s_gov_4 counter name \"c_gov_drop\" drop") {
		t.Error("a log-only set drops")
	}
	if i, j := strings.Index(s, "@allow4 accept"), strings.Index(s, "c_abuse_drop\" drop"); i < 0 || i > j {
		t.Error("allow does not come before the drops")
	}
	for _, bad := range []proto.Firewall{
		{Enabled: true, Sets: []proto.FirewallSet{{Name: "a; flush ruleset", Action: "drop"}}},
		{Enabled: true, Sets: []proto.FirewallSet{{Name: "a", Action: "accept"}}},
		{Enabled: true, Sets: []proto.FirewallSet{{Name: "a", Action: "drop", V4: []string{"1.2.3.4 } ; flush ruleset"}}}},
		{Enabled: true, LogOnlyPorts: []int{0}},
	} {
		if _, err := nftScript(bad, nil, false); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestParseCounters(t *testing.T) {
	out := `{"nftables": [{"metainfo": {"version": "1.0.9"}},
{"counter": {"family": "inet", "name": "c_abuse_drop", "table": "uptimeforge_fw", "handle": 3, "packets": 12, "bytes": 720}},
{"counter": {"family": "inet", "name": "c_abuse_log", "table": "uptimeforge_fw", "handle": 4, "packets": 3, "bytes": 180}},
{"counter": {"family": "inet", "name": "c_ru_gov_drop", "table": "uptimeforge_fw", "handle": 5, "packets": 1, "bytes": 60}},
{"counter": {"family": "inet", "name": "c_x_drop", "table": "other", "handle": 9, "packets": 99, "bytes": 99}}]}`
	got := parseCounters(out)
	if len(got) != 2 || got[0] != (proto.FirewallCounter{Set: "abuse", Packets: 12, Bytes: 720, LogPackets: 3, LogBytes: 180}) ||
		got[1] != (proto.FirewallCounter{Set: "ru_gov", Packets: 1, Bytes: 60}) {
		t.Fatalf("%+v", got)
	}
}

type fakeNft struct {
	mu      sync.Mutex
	calls   []string
	failChk bool
	table   bool
	noNft   bool // no binary
	noPerm  bool // no CAP_NET_ADMIN
	noInner bool // a kernel without @ih
	last    string
}

func (f *fakeNft) run(_ context.Context, script string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch {
	case f.noNft:
		return "", errNoNft
	case f.noPerm:
		return "", errors.New("nft list tables: exit status 1: Operation not permitted (you must be root)")
	case f.noInner && strings.Contains(script, "@ih"):
		return "", errors.New("Error: Could not process rule: Not supported")
	}
	if cmd == "-f -" {
		f.last = script
	}
	switch {
	case cmd == "-c -f -" && f.failChk:
		return "", errors.New("syntax error")
	case cmd == "-f -" && strings.Contains(script, "table inet uptimeforge_fw {"):
		f.table = true
	case cmd == "-f -":
		f.table = false
	case strings.HasPrefix(cmd, "-j list counters"):
		if !f.table {
			return "", errors.New("no such table")
		}
		return `{"nftables":[{"counter":{"name":"c_abuse_drop","table":"uptimeforge_fw","packets":5,"bytes":300}}]}`, nil
	}
	return "", nil
}

func newFW(n *fakeNft, confirm error) (*firewall, *[]proto.FirewallStatus) {
	var sent []proto.FirewallStatus
	return &firewall{nft: n.run, confirm: func(context.Context) error { return confirm },
		hubIPs: func(context.Context) []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.2.0.7")} },
		send:   func(st proto.FirewallStatus) { sent = append(sent, st) }}, &sent
}

var oneSet = proto.Firewall{Version: "v1", Enabled: true, ConfirmSeconds: 1, Sets: []proto.FirewallSet{{Name: "abuse", Action: "drop", V4: []string{"203.0.113.0/24"}}}}

func TestFirewallApplyAndConfirm(t *testing.T) {
	n := &fakeNft{}
	f, sent := newFW(n, nil)
	ctx := context.Background()
	f.apply(ctx, oneSet)
	last := (*sent)[len(*sent)-1]
	if !last.Applied || last.Version != "v1" || len(last.Counters) != 1 || last.Counters[0].Packets != 5 || !n.table {
		t.Fatalf("not applied: %+v", last)
	}
	// The same version again only reports.
	before := len(n.calls)
	f.apply(ctx, oneSet)
	for _, c := range n.calls[before:] {
		if c == "-f -" {
			t.Fatal("re-applied an unchanged firewall")
		}
	}
	// Off removes the table.
	f.apply(ctx, proto.Firewall{Version: "v2"})
	if n.table || (*sent)[len(*sent)-1].Applied {
		t.Fatal("table left in place")
	}
}

// A table after which the hub cannot be reached removes itself.
func TestFirewallRevertsWhenCutOff(t *testing.T) {
	n := &fakeNft{}
	f, sent := newFW(n, errors.New("timeout"))
	f.apply(context.Background(), oneSet)
	last := (*sent)[len(*sent)-1]
	if n.table || last.Applied || !strings.Contains(last.Reverted, "timeout") {
		t.Fatalf("not reverted: table %v, %+v", n.table, last)
	}
	// The hub sends it again: it is tried again, not skipped as applied.
	f.confirm = func(context.Context) error { return nil }
	f.apply(context.Background(), oneSet)
	if !n.table || !(*sent)[len(*sent)-1].Applied {
		t.Fatal("a reverted firewall was not retried")
	}
}

func TestFirewallCheckFailsKeepsPrevious(t *testing.T) {
	n := &fakeNft{}
	f, sent := newFW(n, nil)
	f.apply(context.Background(), oneSet)
	n.failChk = true
	next := oneSet
	next.Version = "v2"
	f.apply(context.Background(), next)
	last := (*sent)[len(*sent)-1]
	if !n.table || !last.Applied || last.Version != "v1" || !strings.Contains(last.Error, "syntax") {
		t.Fatalf("a failed check broke the table in force: %v %+v", n.table, last)
	}
}

func TestFirewallRefused(t *testing.T) {
	n := &fakeNft{}
	f, sent := newFW(n, nil)
	f.refuse = true
	f.apply(context.Background(), oneSet)
	if n.table || len(n.calls) != 0 || !strings.Contains((*sent)[0].Error, "UF_NO_FIREWALL") {
		t.Fatalf("refusal ignored: %v %+v", n.calls, *sent)
	}
}

// The table vanished (a reboot, a flush): the status says so and the next
// push of the same version applies it again.
func TestFirewallTableGone(t *testing.T) {
	n := &fakeNft{}
	f, sent := newFW(n, nil)
	f.apply(context.Background(), oneSet)
	n.table = false
	f.tick(context.Background())
	if last := (*sent)[len(*sent)-1]; last.Applied || !strings.Contains(last.Error, "gone") {
		t.Fatalf("%+v", last)
	}
	f.apply(context.Background(), oneSet)
	if !n.table {
		t.Fatal("not put back")
	}
}

// A set on every port drops on 443 too, and before any log-only rule, so an
// address also in a log-only set is not let through on 443 by it.
func TestNftScriptAllPorts(t *testing.T) {
	fw := proto.Firewall{Enabled: true, LogOnlyPorts: []int{443}, Sets: []proto.FirewallSet{
		{Name: "abuse", Action: "drop", V4: []string{"203.0.113.0/24"}},
		{Name: "gov", Action: "drop", AllPorts: true, V4: []string{"203.0.113.0/24"}},
	}}
	s, err := nftScript(fw, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "@s_gov_4 counter name \"c_gov_log\" accept") {
		t.Fatalf("an all-ports set got a log-only rule:\n%s", s)
	}
	gov, abuse443 := strings.Index(s, `ip saddr @s_gov_4 counter name "c_gov_drop" drop`), strings.Index(s, `th dport { 443 } ip saddr @s_abuse_4`)
	if gov < 0 || abuse443 < 0 || gov > abuse443 {
		t.Fatalf("the all-ports drop must come before the log-only rules:\n%s", s)
	}
}

// Outgoing sets match by destination in their own chain, hooked on output
// and forward; incoming ones stay by source; a table with no outgoing set
// adds no hook to what the host sends.
func TestNftScriptDirections(t *testing.T) {
	fw := proto.Firewall{Enabled: true, Sets: []proto.FirewallSet{
		{Name: "gov", Action: "drop", V4: []string{"203.0.113.0/24"}},
		{Name: "vk", Action: "drop", Dir: "out", V4: []string{"198.51.100.0/24"}},
		{Name: "abuse", Action: "log", Dir: "both", V6: []string{"2001:db8::/32"}},
		{Name: "smtp", Action: "drop", Dir: "out", Ports: []int{25, 465}, AnyAddr: true},
		{Name: "torrent", Action: "drop", Dir: "out", Match: "bittorrent"},
	}}
	s, err := nftScript(fw, []string{"10.2.0.7"}, false)
	if err != nil {
		t.Fatal(err)
	}
	pre, egress := s[strings.Index(s, "chain pre"):strings.Index(s, "chain outbound")], s[strings.Index(s, "chain outbound"):strings.Index(s, "chain local_out")]
	for _, want := range []string{`ip saddr @s_gov_4 counter name "c_gov_drop" drop`, `ip6 saddr @s_abuse_6 counter name "c_abuse_log"`} {
		if !strings.Contains(pre, want) {
			t.Errorf("incoming chain lacks %q", want)
		}
	}
	for _, want := range []string{
		`ip daddr @allow4 accept`,
		`ip daddr @s_vk_4 counter name "c_vk_odrop" drop`,
		`ip6 daddr @s_abuse_6 counter name "c_abuse_olog"`,
		`meta l4proto { tcp, udp } th dport { 25, 465 } counter name "c_smtp_odrop" drop`,
		`@ih,0,128 0x13426974546f7272656e742070726f74 counter name "c_torrent_odrop" drop`,
	} {
		if !strings.Contains(egress, want) {
			t.Errorf("outgoing chain lacks %q", want)
		}
	}
	if strings.Contains(pre, "s_vk_") || strings.Contains(pre, "c_torrent") || strings.Contains(egress, "s_gov_") {
		t.Errorf("a set leaked into the other direction:\n%s", s)
	}
	// Signatures come before the established accept: the handshake travels
	// on a connection that is already open.
	if strings.Index(egress, "c_torrent_odrop") > strings.Index(egress, "ct state established") {
		t.Errorf("signatures after the established accept:\n%s", egress)
	}
	for _, hook := range []string{"hook output", "hook forward"} {
		if !strings.Contains(s, hook) {
			t.Errorf("no %s", hook)
		}
	}
	if os.Getenv("UF_NFT_SCRIPT") != "" {
		os.WriteFile(os.Getenv("UF_NFT_SCRIPT"), []byte(s), 0o644)
	}

	in, _ := nftScript(proto.Firewall{Enabled: true, Sets: fw.Sets[:1]}, nil, false)
	if strings.Contains(in, "hook output") || strings.Contains(in, "hook forward") {
		t.Errorf("incoming sets only, yet an outgoing hook:\n%s", in)
	}

	for _, bad := range []proto.FirewallSet{
		{Name: "x", Action: "drop", Dir: "sideways"},
		{Name: "x", Action: "drop", Dir: "in", Ports: []int{22}, AnyAddr: true}, // would close SSH
		{Name: "x", Action: "drop", Dir: "out", AnyAddr: true},                  // every address, every port
		{Name: "x", Action: "drop", Dir: "out", Ports: []int{70000}},
		{Name: "x", Action: "drop", Dir: "out", Match: "skype"},
	} {
		if _, err := nftScript(proto.Firewall{Enabled: true, Sets: []proto.FirewallSet{bad}}, nil, false); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestSigRulesTransportHeader(t *testing.T) {
	ih := strings.Join(sigRules("bittorrent", false), "\n")
	th := strings.Join(sigRules("bittorrent", true), "\n")
	if strings.Contains(ih, "@th") || !strings.Contains(ih, "meta l4proto tcp @ih,0,128 0x13426974546f7272656e742070726f74") {
		t.Errorf("inner header rules:\n%s", ih)
	}
	for _, want := range []string{
		"tcp doff 5 @th,160,128 0x13426974546f7272656e742070726f74",       // the handshake after a 20-byte TCP header
		"tcp doff 8 @th,256,128 0x13426974546f7272656e742070726f74",       // and after one with timestamps
		"meta l4proto udp @th,224,128 0x13426974546f7272656e742070726f74", // uTP: 8 bytes of UDP, then 20 of uTP
		"meta l4proto udp @th,64,96 0x64313a6164323a696432303a",           // DHT right after the UDP header
		"tcp doff 8 @th,256,88 0x474554202f736372617065",
	} {
		if !strings.Contains(th, want) {
			t.Errorf("no %q in\n%s", want, th)
		}
	}
	if strings.Contains(th, "@ih") {
		t.Errorf("@ih on a kernel without it:\n%s", th)
	}
	fw := proto.Firewall{Enabled: true, Sets: []proto.FirewallSet{{Name: "torrent", Action: "drop", Dir: "both", AnyAddr: true, Match: "bittorrent"}}}
	s, err := nftScript(fw, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UF_NFT_SCRIPT_TH") != "" {
		os.WriteFile(os.Getenv("UF_NFT_SCRIPT_TH"), []byte(s), 0o644)
	}
}

func TestFirewallReadiness(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		n      *fakeNft
		refuse bool
		want   string
	}{
		{&fakeNft{}, false, FwReady},
		{&fakeNft{noInner: true}, false, FwReadyTH},
		{&fakeNft{noNft: true}, false, FwNoNft},
		{&fakeNft{noPerm: true}, false, FwNoPerm},
		{&fakeNft{}, true, FwRefused},
	} {
		f, _ := newFW(c.n, nil)
		f.refuse = c.refuse
		if got := f.readiness(ctx); got != c.want {
			t.Errorf("%s: %q, want %q", c.want, got, c.want)
		}
		if c.n.table {
			t.Errorf("readiness changed the rules: %v", c.n.calls)
		}
		for _, call := range c.n.calls {
			if call == "-f -" {
				t.Errorf("readiness applied something: %v", c.n.calls)
			}
		}
	}
	// A kernel without @ih gets transport-header signatures, and the table goes in.
	n := &fakeNft{noInner: true}
	f, sent := newFW(n, nil)
	f.apply(ctx, proto.Firewall{Version: "v1", Enabled: true, ConfirmSeconds: 1,
		Sets: []proto.FirewallSet{{Name: "torrent", Action: "drop", Dir: "out", AnyAddr: true, Match: "bittorrent"}}})
	if last := (*sent)[len(*sent)-1]; !last.Applied || !n.table || strings.Contains(n.last, "@ih") || !strings.Contains(n.last, "tcp doff 8 @th") {
		t.Fatalf("not applied with @th: %+v\n%s", last, n.last)
	}
}
