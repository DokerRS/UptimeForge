package hub

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/agent"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// nftLog records what an agent asked nft to do.
type nftLog struct {
	mu      sync.Mutex
	scripts []string
	table   bool
}

func (n *nftLog) run(_ context.Context, script string, args ...string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	cmd := strings.Join(args, " ")
	switch {
	case cmd == "-f -":
		n.scripts = append(n.scripts, script)
		n.table = strings.Contains(script, "table inet uptimeforge_fw {")
	case strings.HasPrefix(cmd, "-j list counters"):
		return `{"nftables":[{"counter":{"name":"c_abuse_drop","table":"uptimeforge_fw","packets":7,"bytes":420}}]}`, nil
	}
	return "", nil
}

func (n *nftLog) last() (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.scripts) == 0 {
		return "", n.table
	}
	return n.scripts[len(n.scripts)-1], n.table
}

func fwCfg(t *testing.T, fw *ProbeFirewall) *Config {
	return &Config{
		DataDir: t.TempDir(),
		Probes: []ProbeConfig{
			{ID: "node", Token: "token-node-0123456789", Firewall: fw},
			{ID: "vol", Token: "token-vol-00123456789", Role: RoleChecker},
		},
		Checks: []CheckConfig{{Spec: checks.Spec{ID: "c", Type: "tcp", TCP: &checks.TCPParams{Address: "127.0.0.1:9"}}}},
	}
}

// A server opted in gets the categories it takes, applies them in its own
// table, and its report (counters) reaches the snapshot; turning it off
// removes the table. A checker never gets a firewall.
func TestFirewallReachesAgent(t *testing.T) {
	h, err := New(fwCfg(t, &ProbeFirewall{Enabled: true, Categories: []string{"abuse"}}), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var problems []string
	h.OnFirewallProblem(func(id, _ string, st proto.FirewallStatus) {
		mu.Lock()
		problems = append(problems, id+":"+st.Error+st.Reverted)
		mu.Unlock()
	})
	h.SetFirewallPolicy(&FirewallPolicy{LogOnlyPorts: []int{443}, Allow: []string{"198.51.100.1"}, ConfirmSeconds: 5, Sets: []proto.FirewallSet{
		{Name: "abuse", Action: "drop", V4: []string{"203.0.113.0/24"}},
		{Name: "gov", Action: "log", V4: []string{"192.0.2.0/24"}},
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()
	node, vol := &nftLog{}, &nftLog{}
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: "token-node-0123456789", MetricsInterval: -1, Nft: node.run}, quietLog()).Run(ctx)
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: "token-vol-00123456789", MetricsInterval: -1, Nft: vol.run}, quietLog()).Run(ctx)

	if !eventually(10*time.Second, func() bool {
		f := probeStatus(h, "node").Firewall
		return f != nil && f.Status != nil && f.Status.Applied
	}) {
		t.Fatalf("the firewall was not applied: %+v", probeStatus(h, "node").Firewall)
	}
	script, _ := node.last()
	if !strings.Contains(script, "203.0.113.0/24") || strings.Contains(script, "192.0.2.0/24") || !strings.Contains(script, "198.51.100.1/32") || !strings.Contains(script, "127.0.0.1/32") {
		t.Fatalf("wrong sets (want abuse only, the global allow and the hub's address):\n%s", script)
	}
	st := probeStatus(h, "node").Firewall.Status
	if len(st.Counters) != 1 || st.Counters[0].Packets != 7 {
		t.Fatalf("counters lost: %+v", st)
	}
	if !eventually(2*time.Second, func() bool { return probeStatus(h, "vol").Online }) {
		t.Fatal("checker never connected")
	}
	if s, _ := vol.last(); s != "" || probeStatus(h, "vol").Firewall != nil {
		t.Fatal("a checker got a firewall")
	}

	// A new list reaches the agent as a new version.
	h.SetFirewallPolicy(&FirewallPolicy{ConfirmSeconds: 5, Sets: []proto.FirewallSet{{Name: "abuse", Action: "drop", V4: []string{"203.0.114.0/24"}}}})
	if !eventually(10*time.Second, func() bool { s, _ := node.last(); return strings.Contains(s, "203.0.114.0/24") }) {
		t.Fatal("the new list did not reach the agent")
	}
	// Off: the table goes.
	if err := h.Apply(fwCfg(t, &ProbeFirewall{Enabled: false})); err != nil {
		t.Fatal(err)
	}
	if !eventually(10*time.Second, func() bool { _, on := node.last(); return !on }) {
		t.Fatal("the table stayed after the firewall was turned off")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(problems) != 0 {
		t.Fatalf("problems reported: %v", problems)
	}
}

func TestFirewallConfigValidation(t *testing.T) {
	for _, c := range []struct {
		p    ProbeConfig
		want string
	}{
		{ProbeConfig{ID: "a", Via: "socks5://127.0.0.1:9", Firewall: &ProbeFirewall{Enabled: true}}, "only for our servers"},
		{ProbeConfig{ID: "a", Token: "token-a-0123456789xx", Role: RoleChecker, Firewall: &ProbeFirewall{Enabled: true}}, "only for our servers"},
		{ProbeConfig{ID: "a", Token: "token-a-0123456789xx", Firewall: &ProbeFirewall{Allow: []string{"nope"}}}, "no address"},
		{ProbeConfig{ID: "a", Token: "token-a-0123456789xx", Firewall: &ProbeFirewall{LogOnlyPorts: &[]int{70000}}}, "log-only port"},
	} {
		cfg := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{c.p}}
		if err := cfg.normalize(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.p.Firewall, err, c.want)
		}
	}
}

// An agent too old for the firewall is never sent one (it would drop it
// silently) and shows as such.
func TestFirewallOldAgent(t *testing.T) {
	h, err := New(fwCfg(t, &ProbeFirewall{Enabled: true}), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.SetFirewallPolicy(&FirewallPolicy{Sets: []proto.FirewallSet{{Name: "abuse", Action: "drop", V4: []string{"203.0.113.0/24"}}}})
	ac := &agentConn{out: make(chan []byte, 8)}
	h.mu.Lock()
	p := h.probes["node"]
	p.conn, p.online, p.hello = ac, true, proto.Hello{}
	h.pushFirewall(p)
	h.mu.Unlock()
	if len(ac.out) != 0 || p.fwSent != "" {
		t.Fatal("an old agent was sent the firewall")
	}
	if f := probeStatus(h, "node").Firewall; f == nil || !f.Unsupported {
		t.Fatalf("not shown as unsupported: %+v", f)
	}
	h.mu.Lock()
	p.hello.Caps = []string{proto.CapFirewall}
	h.pushFirewall(p)
	h.mu.Unlock()
	if len(ac.out) != 1 || p.fwSent == "" {
		t.Fatal("a new agent was not sent the firewall")
	}
}

// A revert or failure is told once, not on every minute's report.
func TestFirewallProblemToldOnce(t *testing.T) {
	h, err := New(fwCfg(t, &ProbeFirewall{Enabled: true}), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	h.OnFirewallProblem(func(id, name string, st proto.FirewallStatus) { got = append(got, st.Reverted+st.Error) })
	rev := proto.FirewallStatus{Version: "v1", Reverted: "the hub was not reachable after applying: timeout"}
	h.firewallStatus("node", rev)
	h.firewallStatus("node", rev)
	h.firewallStatus("node", proto.FirewallStatus{Version: "v1", Applied: true})
	h.firewallStatus("node", proto.FirewallStatus{Version: "v2", Applied: true, Error: "nft: syntax error"})
	h.firewallStatus("node", proto.FirewallStatus{Version: "v2", Applied: true, Error: "nft: syntax error"})
	if len(got) != 2 || !strings.Contains(got[0], "timeout") || !strings.Contains(got[1], "syntax") {
		t.Fatalf("told %v", got)
	}
}

// A server's agent says before any firewall is turned on whether it could
// keep one; a checker's machine is not ours and shows nothing.
func TestFirewallReadyShown(t *testing.T) {
	h, err := New(fwCfg(t, nil), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()
	node, vol := &nftLog{}, &nftLog{}
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: "token-node-0123456789", MetricsInterval: -1, Nft: node.run}, quietLog()).Run(ctx)
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: "token-vol-00123456789", MetricsInterval: -1, Nft: vol.run}, quietLog()).Run(ctx)
	if !eventually(10*time.Second, func() bool { return probeStatus(h, "node").Online && probeStatus(h, "vol").Online }) {
		t.Fatal("agents never connected")
	}
	f := probeStatus(h, "node").Firewall
	if f == nil || f.Ready != "ok" || f.Enabled {
		t.Fatalf("readiness not shown: %+v", f)
	}
	if s, _ := node.last(); s != "" {
		t.Fatalf("readiness applied rules:\n%s", s)
	}
	if probeStatus(h, "vol").Firewall != nil {
		t.Fatal("a checker shows a firewall state")
	}
}
