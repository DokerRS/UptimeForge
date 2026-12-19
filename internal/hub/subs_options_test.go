package hub

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

func subEntry(cfg, tag string, member int, proto, ep string) xray.Entry {
	name := cfg
	if member > 0 || tag != "" {
		name = cfg + " · " + tag
	}
	return xray.Entry{Name: name, Config: cfg, Tag: tag, Member: member, Protocol: proto, Endpoint: ep,
		Outbound: map[string]any{"protocol": proto, "ep": ep}}
}

func subParent(o checks.SubscriptionOptions) CheckConfig {
	return CheckConfig{Group: "VPN", Name: "Canary", Spec: checks.Spec{ID: "sub", Type: "xray",
		Xray: &checks.XrayParams{Subscription: "https://panel/sub/x", SubscriptionOptions: o}}}
}

var optEntries = []xray.Entry{
	subEntry("🇩🇪 Германия", "", 0, "vless", "de.example:443"),
	subEntry("⚠️ Обновите Happ", "", 0, "vless", "127.0.0.1:443"),
	subEntry("⚡ Авто", "p-1", 0, "vless", "nl.example:443"),
	subEntry("⚡ Авто", "p-2", 1, "trojan", "fi.example:8443"),
	subEntry("🇳🇱 Нидерланды HY2", "", 0, "hysteria", "nl.example:443"),
}

func planSkips(rows []SubPlanRow) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		out[r.Endpoint+"|"+r.Protocol] = r.Skip
	}
	return out
}

// Notice lines (hosts that point at 127.0.0.1) are skipped by default: a
// check on them would only ever fail. keep_stubs brings them back.
func TestSubscriptionSkipsStubs(t *testing.T) {
	h, _ := testHub(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	got := planSkips(h.planSubscription(subParent(checks.SubscriptionOptions{}), optEntries))
	if got["127.0.0.1:443|vless"] != "stub" || got["de.example:443|vless"] != "" {
		t.Fatalf("skips %v", got)
	}
	if n := len(h.expand(subParent(checks.SubscriptionOptions{}), optEntries)); n != 4 {
		t.Fatalf("expanded %d, want 4", n)
	}
	got = planSkips(h.planSubscription(subParent(checks.SubscriptionOptions{KeepStubs: true}), optEntries))
	if got["127.0.0.1:443|vless"] != "" {
		t.Fatalf("keep_stubs still skips: %v", got)
	}
}

// Every rule says why a config is left out, so the preview can show it.
func TestSubscriptionSelectionRules(t *testing.T) {
	h, _ := testHub(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	parent := subParent(checks.SubscriptionOptions{Exclude: "HY2", Protocols: []string{"VLESS", "trojan"}, Balancers: "first"})
	parent.Xray.Filter = "Германия|Авто|Нидерланды"
	got := planSkips(h.planSubscription(parent, optEntries))
	want := map[string]string{
		"de.example:443|vless":    "",
		"127.0.0.1:443|vless":     "filter",
		"nl.example:443|vless":    "",
		"fi.example:8443|trojan":  "balancer",
		"nl.example:443|hysteria": "exclude",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: skip %q, want %q", k, got[k], v)
		}
	}
	parent = subParent(checks.SubscriptionOptions{Protocols: []string{"trojan"}})
	if got := planSkips(h.planSubscription(parent, optEntries)); got["de.example:443|vless"] != "protocol" || got["fi.example:8443|trojan"] != "" {
		t.Fatalf("protocols: %v", got)
	}
	parent = subParent(checks.SubscriptionOptions{MaxConfigs: 2})
	kept := 0
	for _, r := range h.planSubscription(parent, optEntries) {
		if r.Skip == "" {
			kept++
		} else if r.Skip != "stub" && r.Skip != "limit" {
			t.Fatalf("unexpected skip %q", r.Skip)
		}
	}
	if kept != 2 {
		t.Fatalf("max_configs 2 kept %d", kept)
	}
}

// Group and name follow the settings; the id stays the endpoint's, so
// renaming never loses a config's history.
func TestSubscriptionGroupAndNames(t *testing.T) {
	h, _ := testHub(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	byEP := func(o checks.SubscriptionOptions) map[string]CheckConfig {
		out := map[string]CheckConfig{}
		for _, c := range h.expand(subParent(o), optEntries) {
			out[c.target] = c
		}
		return out
	}
	def := byEP(checks.SubscriptionOptions{})
	de := def["VLESS · de.example:443"]
	if de.Group != "VPN" || de.Name != "🇩🇪 Германия" || de.ID != "sub/de-example-443" {
		t.Fatalf("default: %q %q %q", de.Group, de.Name, de.ID)
	}
	cases := []struct {
		o          checks.SubscriptionOptions
		ep         string
		group, nam string
	}{
		{checks.SubscriptionOptions{GroupBy: "config"}, "TROJAN · fi.example:8443", "⚡ Авто", "⚡ Авто · p-2"},
		{checks.SubscriptionOptions{GroupBy: "country"}, "VLESS · de.example:443", "🇩🇪", "🇩🇪 Германия"},
		{checks.SubscriptionOptions{GroupBy: "country"}, "TROJAN · fi.example:8443", "VPN", "⚡ Авто · p-2"},
		{checks.SubscriptionOptions{GroupBy: "protocol"}, "TROJAN · fi.example:8443", "TROJAN", "⚡ Авто · p-2"},
		{checks.SubscriptionOptions{GroupBy: "host"}, "TROJAN · fi.example:8443", "fi.example", "⚡ Авто · p-2"},
		{checks.SubscriptionOptions{NameTemplate: "{country} {protocol} {host}:{port} #{n} [{config}/{tag}]"}, "TROJAN · fi.example:8443", "VPN", "TROJAN fi.example:8443 #3 [⚡ Авто/p-2]"},
		{checks.SubscriptionOptions{NameTemplate: "{country} {endpoint}"}, "VLESS · de.example:443", "VPN", "🇩🇪 de.example:443"},
	}
	for _, tc := range cases {
		c, ok := byEP(tc.o)[tc.ep]
		if !ok {
			t.Fatalf("%+v: no %s", tc.o, tc.ep)
		}
		if c.Group != tc.group || c.Name != tc.nam {
			t.Errorf("%+v: group %q name %q, want %q %q", tc.o, c.Group, c.Name, tc.group, tc.nam)
		}
		if c.ID != def[tc.ep].ID {
			t.Errorf("%+v: id %q changed from %q", tc.o, c.ID, def[tc.ep].ID)
		}
	}
}

// The per-config specs agents run carry no subscription settings: headers
// and the device id stay on the hub.
func TestSubscriptionOptionsStayOnHub(t *testing.T) {
	h, _ := testHub(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	o := checks.SubscriptionOptions{HWID: "dev", Headers: map[string]string{"Authorization": "x"}, GroupBy: "config"}
	for _, c := range h.expand(subParent(o), optEntries) {
		if c.Xray.HWID != "" || c.Xray.Headers != nil || c.Xray.GroupBy != "" || c.Xray.Subscription != "" || c.Xray.UserAgent != "" {
			t.Fatalf("%s carries subscription settings: %+v", c.ID, c.Xray)
		}
	}
}

func TestSubscriptionOptionsValidation(t *testing.T) {
	bad := map[string]checks.SubscriptionOptions{
		"exclude":    {Exclude: "("},
		"balancers":  {Balancers: "some"},
		"group_by":   {GroupBy: "city"},
		"max_config": {MaxConfigs: -1},
		"header":     {Headers: map[string]string{"Bad Name": "x"}},
		"header_val": {Headers: map[string]string{"X-A": "a\r\nb"}},
		"hwid":       {HWID: "a\nb"},
	}
	for name, o := range bad {
		c := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}},
			Checks: []CheckConfig{subParent(o)}}
		if err := c.normalize(); err == nil {
			t.Errorf("%s: accepted %+v", name, o)
		}
	}
	good := checks.SubscriptionOptions{Exclude: "x", Balancers: "first", GroupBy: "country", MaxConfigs: 5,
		Headers: map[string]string{"X-Device-OS": "iOS", "x-device-model": ""}, Protocols: []string{"VLESS"}}
	c := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, Checks: []CheckConfig{subParent(good)}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if p := c.Checks[0].Xray.Protocols; len(p) != 1 || p[0] != "vless" {
		t.Fatalf("protocols not normalized: %v", p)
	}
}

// The watcher fetches with the check's user agent, device id and headers.
func TestSubscriptionFetchUsesOptions(t *testing.T) {
	var mu sync.Mutex
	var seen http.Header
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		io.WriteString(w, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@ok.example.com:443?type=tcp#ok\n")
	}))
	defer sub.Close()
	parent := subParent(checks.SubscriptionOptions{HWID: "dev-1", Headers: map[string]string{"X-Device-OS": "iOS"}})
	parent.Xray.Subscription, parent.Xray.UserAgent = sub.URL, "Happ/6.6.0/ios/2612071357505"
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}, Probes: []ProbeConfig{{ID: "hub", Local: true}}, Checks: []CheckConfig{parent}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if !eventually(20*time.Second, func() bool { return len(h.Snapshot().Checks) > 0 }) {
		t.Fatal("the subscription was never expanded")
	}
	mu.Lock()
	defer mu.Unlock()
	if seen.Get("User-Agent") != "Happ/6.6.0/ios/2612071357505" || seen.Get("x-hwid") != "dev-1" || seen.Get("x-device-os") != "iOS" {
		t.Fatalf("request headers %v", seen)
	}
}

var _ = strings.Contains
