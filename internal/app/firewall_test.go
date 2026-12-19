package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/fw"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// A list is fetched, cleaned of reserved and own addresses, put in force;
// one that jumps by more than ±50% is held until forced; hand-typed
// prefixes count at once; a server opts in and out.
func TestFirewallLists(t *testing.T) {
	var n atomic.Int64
	n.Store(100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "# test list\n10.0.0.0/8\n192.168.0.0/16")
		for i := range n.Load() {
			fmt.Fprintf(w, "45.%d.%d.0/24\n", i/250, i%250)
		}
	}))
	defer srv.Close()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	defer a.Store.Close()
	ctx := context.Background()
	a.fw.fetch = &fw.Fetcher{Client: srv.Client()}

	set, err := a.FirewallSettings(ctx)
	if err != nil || len(set.Categories) != len(fw.Defaults()) {
		t.Fatalf("defaults: %+v %v", set, err)
	}
	set.Categories = []fw.Category{
		{ID: "abuse", Name: "Abuse", Enabled: true, Action: "drop", URLs: []string{srv.URL}},
		{ID: "custom", Name: "Custom", Enabled: true, Action: "log", CIDRs: []string{"198.51.100.0/24", "10.1.0.0/16"}},
		{ID: "smtp", Name: "SMTP", Enabled: true, Action: "drop", Dir: "out", Ports: []int{25}},
		{ID: "bt", Name: "BT", Enabled: true, Action: "drop", Dir: "out", Match: "bittorrent"},
	}
	set.Allow = []string{"45.0.1.0/24"}
	if err := a.SetFirewallSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	// Hand-typed prefixes are in force before any fetch, reserved ones never.
	pol := a.Hub.FirewallPolicy()
	if pol == nil || len(pol.Sets) != 4 || fmt.Sprint(pol.Sets[1].V4) != "[198.51.100.0/24]" || pol.Sets[1].Action != "log" {
		t.Fatalf("policy before fetch: %+v", pol)
	}
	// Direction, ports and signatures reach the servers; a category with no
	// address source matches every address, one with a list never does.
	if s := pol.Sets[2]; s.Dir != "out" || fmt.Sprint(s.Ports) != "[25]" || !s.AnyAddr {
		t.Fatalf("smtp set: %+v", s)
	}
	if s := pol.Sets[3]; s.Match != "bittorrent" || !s.AnyAddr || pol.Sets[0].AnyAddr || pol.Sets[1].AnyAddr {
		t.Fatalf("sets: %+v", pol.Sets)
	}
	if pol.LogOnlyPorts[0] != 443 || pol.ConfirmSeconds != 60 {
		t.Fatalf("defaults not applied: %+v", pol)
	}

	ups, err := a.UpdateFirewall(ctx, nil, true, false)
	if err != nil || len(ups) != 4 || !ups[0].Taken || ups[0].Count != 99 { // 100 minus the allowed 45.0.1.0/24
		t.Fatalf("first update: %+v %v", ups, err)
	}
	l, _ := a.firewallList(ctx, "abuse")
	if l.Dropped.Reserved != 2 || l.Dropped.Allowed != 1 || len(l.Prefixes) != 99 {
		t.Fatalf("cleaning: %+v", l.Dropped)
	}
	if v4 := a.Hub.FirewallPolicy().Sets[0].V4; len(v4) != 99 || strings.Contains(fmt.Sprint(v4), "10.0.0.0/8") {
		t.Fatalf("policy: %d entries", len(v4))
	}

	// Not due: nothing fetched.
	if ups, _ := a.UpdateFirewall(ctx, nil, false, false); len(ups) != 0 {
		t.Fatalf("fetched before due: %+v", ups)
	}
	// The list triples: held, the old one stays.
	n.Store(300)
	ups, _ = a.UpdateFirewall(ctx, []string{"abuse"}, true, false)
	if ups[0].Taken || !strings.Contains(ups[0].Error, "not taken") {
		t.Fatalf("a tripled list was taken: %+v", ups)
	}
	if l, _ := a.firewallList(ctx, "abuse"); len(l.Prefixes) != 99 || l.Error == "" {
		t.Fatalf("old list lost: %d %q", len(l.Prefixes), l.Error)
	}
	ups, _ = a.UpdateFirewall(ctx, []string{"abuse"}, true, true)
	if !ups[0].Taken || ups[0].Count != 299 {
		t.Fatalf("force: %+v", ups)
	}
	// A list that fails keeps the one in force.
	srv.Close()
	ups, _ = a.UpdateFirewall(ctx, []string{"abuse"}, true, false)
	if ups[0].Taken || ups[0].Error == "" {
		t.Fatalf("a failed fetch was taken: %+v", ups)
	}
	if v := a.Hub.FirewallPolicy().Sets[0].V4; len(v) != 299 {
		t.Fatalf("policy after a failed fetch: %d", len(v))
	}

	// Servers opt in; a proxy probe cannot.
	if _, err := a.SaveProbe(ctx, hub.ProbeConfig{ID: "node", Name: "Node"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SaveProbe(ctx, hub.ProbeConfig{ID: "px", Name: "Px", Via: "socks5://127.0.0.1:9"}, true); err != nil {
		t.Fatal(err)
	}
	if err := a.SetServersFirewall(ctx, []string{"px"}, true, nil); err == nil {
		t.Fatal("a proxy probe got the firewall")
	}
	if err := a.SetServersFirewall(ctx, []string{"node"}, true, []string{"abuse"}); err != nil {
		t.Fatal(err)
	}
	v, err := a.Firewall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Servers) != 1 || v.Servers[0].Config == nil || !v.Servers[0].Config.Enabled || v.Servers[0].Config.Categories[0] != "abuse" {
		t.Fatalf("servers: %+v", v.Servers)
	}
	if lv := v.Lists["abuse"]; lv.V4 != 299 || lv.Error == "" {
		t.Fatalf("list view: %+v", lv)
	}
	if err := a.SetServersFirewall(ctx, []string{"node"}, false, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range a.Probes() {
		if p.ID == "node" && (p.Firewall == nil || p.Firewall.Enabled || p.Firewall.Categories[0] != "abuse") {
			t.Fatalf("turning off lost the server's choice: %+v", p.Firewall)
		}
	}

	// Settings are validated.
	bad := set
	bad.Categories = append(bad.Categories, fw.Category{ID: "abuse", Action: "drop"})
	if err := a.SetFirewallSettings(ctx, bad); err == nil {
		t.Fatal("a duplicate category was taken")
	}
}
