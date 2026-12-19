package hub

import (
	"context"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/model"
)

func mobileCfg(t *testing.T, m *MobileConfig) *Config {
	t.Helper()
	return &Config{
		DataDir: t.TempDir(),
		Probes: []ProbeConfig{
			{ID: "ru-a", Token: "token-ru-a-0123456789", Probing: true, Labels: map[string]string{"country": "ru"}},
			{ID: "ru-b", Token: "token-ru-b-0123456789", Probing: true, Labels: map[string]string{"country": "ru"}},
			{ID: "mts", Via: "socks5://127.0.0.1:9", Labels: map[string]string{"country": "ru"}, Mobile: m},
		},
		Checks: []CheckConfig{
			{Spec: checks.Spec{ID: "node", Type: "tcp", TCP: &checks.TCPParams{Address: "node.example:443"}}, Retries: 1},
			{Spec: checks.Spec{ID: "vless", Type: "xray", Interval: checks.Duration(30 * time.Second), Xray: &checks.XrayParams{Link: "vless://00000000-0000-0000-0000-000000000000@node.example:443?security=tls&sni=node.example#n"}}},
			{Spec: checks.Spec{ID: "page", Type: "real-browser", Params: map[string]string{"url": "https://example.com/"}}},
		},
	}
}

func runMobileHub(t *testing.T, m *MobileConfig) (*Hub, *recorder) {
	t.Helper()
	h, err := New(mobileCfg(t, m), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.Run(ctx)
	if !eventually(5*time.Second, func() bool { return len(h.MobileProbes()) == 1 }) {
		t.Fatal("the mobile probe never started")
	}
	return h, rec
}

func probeStatus(h *Hub, id string) ProbeStatus {
	for _, p := range h.Snapshot().Probes {
		if p.ID == id {
			return p
		}
	}
	return ProbeStatus{}
}

// A light mobile probe skips page loads and speed downloads, and none of
// its checks runs more often than min_interval.
func TestMobileProbeIsLight(t *testing.T) {
	h, _ := runMobileHub(t, &MobileConfig{MinInterval: checks.Duration(5 * time.Minute)})
	h.mu.Lock()
	a := h.assignmentFor(h.probes["mts"])
	other := h.assignmentFor(h.probes["ru-a"])
	h.mu.Unlock()
	got := map[string]checks.Spec{}
	for _, s := range a.Checks {
		got[s.ID] = s
	}
	if _, ok := got["page"]; ok {
		t.Fatal("a light mobile probe got a real-browser check")
	}
	if x := got["vless"].Xray; x == nil || x.HeavyEvery != -1 {
		t.Fatalf("xray downloads not turned off: %+v", x)
	}
	if got["node"].Interval.D() != 5*time.Minute || got["vless"].Interval.D() != 5*time.Minute {
		t.Fatalf("min_interval not applied: %v %v", got["node"].Interval, got["vless"].Interval)
	}
	for _, s := range other.Checks {
		if s.ID == "vless" && s.Xray.HeavyEvery == -1 {
			t.Fatal("light mode leaked to an agent")
		}
	}
	// light: false runs everything.
	off := false
	cfg := mobileCfg(t, &MobileConfig{Light: &off})
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	a = h.assignmentFor(h.probes["mts"])
	h.mu.Unlock()
	n := 0
	for _, s := range a.Checks {
		if s.ID == "page" || s.ID == "vless" && s.Xray.HeavyEvery == 0 {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("light off still holds checks back: %+v", a.Checks)
	}
}

// The exit's operator labels the probe, survives a config apply, and a
// rotation to a new address counts as a change.
func TestMobileExitLabelsProbe(t *testing.T) {
	h, rec := runMobileHub(t, &MobileConfig{})
	now := time.Now()
	h.SetExit("mts", ExitView{IP: "10.1.0.1", ASN: "as8359", Operator: "mts", At: now})
	if p := probeStatus(h, "mts"); p.Labels["operator"] != "mts" || p.Exit == nil || p.Exit.IP != "10.1.0.1" {
		t.Fatalf("not labelled by the exit: %+v %+v", p.Labels, p.Exit)
	}
	if err := h.Apply(mobileCfg(t, &MobileConfig{})); err != nil {
		t.Fatal(err)
	}
	if p := probeStatus(h, "mts"); p.Labels["operator"] != "mts" {
		t.Fatalf("operator label lost on apply: %+v", p.Labels)
	}
	h.SetExit("mts", ExitView{IP: "10.1.0.2", ASN: "as8359", Operator: "mts", At: now.Add(time.Minute)})
	h.SetExit("mts", ExitView{Error: "timeout", At: now.Add(2 * time.Minute)})
	e := probeStatus(h, "mts").Exit
	if e.IP != "10.1.0.2" || e.Changes != 1 || !e.Since.Equal(now.Add(time.Minute)) || e.Error != "timeout" {
		t.Fatalf("rotation or failed lookup recorded wrong: %+v", e)
	}
	// No operator was bought: nothing is wrong whatever the exit.
	h.SetExit("mts", ExitView{IP: "10.2.0.1", Operator: "beeline", At: now.Add(3 * time.Minute)})
	if rec.find(model.EventOpen, "exit:mts") != nil {
		t.Fatal("an exit mismatch without an expected operator")
	}
}

// An exit on another operator than bought is reported; under strict the
// probe's failures stop counting until it is back, so no false alert.
func TestMobileExitMismatchStrict(t *testing.T) {
	h, rec := runMobileHub(t, &MobileConfig{Operator: "mts", Strict: true})
	h.SetExit("mts", ExitView{IP: "10.2.0.1", Operator: "beeline"})
	ev := rec.find(model.EventOpen, "exit:mts")
	if ev == nil || ev.Incident.Kind != model.KindExitMismatch {
		t.Fatal("no wrong-operator incident")
	}
	if p := probeStatus(h, "mts"); !p.WrongExit || !p.Exit.Mismatch {
		t.Fatalf("not marked: %+v", p)
	}
	// The node fails only through the wrong exit (the agents count as
	// connected).
	h.mu.Lock()
	h.probes["ru-a"].online, h.probes["ru-b"].online = true, true
	h.netWatch = false // the hub's own line is not the question here
	h.mu.Unlock()
	h.Ingest("mts", []checks.Result{res("node", false)})
	h.Ingest("ru-a", []checks.Result{res("node", true)})
	h.Ingest("ru-b", []checks.Result{res("node", true)})
	h.mu.Lock()
	kind := h.checks["node"].kind
	h.mu.Unlock()
	if kind != model.KindOK {
		t.Fatalf("a wrong exit's failure counted: %s", kind)
	}
	// Back on MTS: the incident resolves and its failures count again.
	h.SetExit("mts", ExitView{IP: "10.1.0.9", Operator: "mts"})
	if rec.find(model.EventResolve, "exit:mts") == nil {
		t.Fatal("the wrong-operator incident did not resolve")
	}
	h.Ingest("mts", []checks.Result{res("node", false)})
	h.mu.Lock()
	kind = h.checks["node"].kind
	h.mu.Unlock()
	if kind != model.KindPartial {
		t.Fatalf("the probe's failure no longer counts: %s", kind)
	}
}

// Dropping the bought operator from the config closes an open mismatch.
func TestMobileMismatchClosedByConfig(t *testing.T) {
	h, rec := runMobileHub(t, &MobileConfig{Operator: "mts"})
	h.SetExit("mts", ExitView{IP: "10.2.0.1", Operator: "beeline"})
	if rec.find(model.EventOpen, "exit:mts") == nil {
		t.Fatal("no wrong-operator incident")
	}
	if p := probeStatus(h, "mts"); p.WrongExit {
		t.Fatal("not strict, yet out of verdicts")
	}
	if err := h.Apply(mobileCfg(t, &MobileConfig{})); err != nil {
		t.Fatal(err)
	}
	if rec.find(model.EventResolve, "exit:mts") == nil {
		t.Fatal("the mismatch stayed open with no operator to miss")
	}
}

func TestMobileConfigValidation(t *testing.T) {
	for _, c := range []struct {
		p    ProbeConfig
		want string
	}{
		{ProbeConfig{ID: "a", Token: "token-a-0123456789xx", Mobile: &MobileConfig{}}, "only for proxy probes"},
		{ProbeConfig{ID: "a", Via: "socks5://127.0.0.1:9", Mobile: &MobileConfig{Operator: "vodafone"}}, "unknown"},
		{ProbeConfig{ID: "a", Via: "socks5://127.0.0.1:9", Mobile: &MobileConfig{Every: checks.Duration(time.Second)}}, "1m..24h"},
		{ProbeConfig{ID: "a", Via: "socks5://127.0.0.1:9", Mobile: &MobileConfig{Strict: true}}, "needs an operator"},
	} {
		cfg := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{c.p}}
		err := cfg.normalize()
		if err == nil || !containsStr(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.p.Mobile, err, c.want)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
