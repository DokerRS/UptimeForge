package app

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// banFake answers reach checks per probe from a script: each probe pops its
// next answer, the last one repeats.
type banFake struct {
	mu    sync.Mutex
	plan  map[string][]string // probe -> states: open, blackhole, dpi, freeze, refused
	calls int
	sent  []notify.BanNotice
	specs map[string]checks.Spec // probe -> the last spec it ran
}

func (f *banFake) set(probe string, states ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plan[probe] = states
}

func (f *banFake) run(_ context.Context, spec checks.Spec, probes []string) []hub.RunOutcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.specs == nil {
		f.specs = map[string]checks.Spec{}
	}
	for _, p := range probes {
		f.specs[p] = spec
	}
	var out []hub.RunOutcome
	for _, p := range probes {
		st := f.plan[p]
		s := "open"
		if len(st) > 0 {
			s = st[0]
			if len(st) > 1 {
				f.plan[p] = st[1:]
			}
		}
		r := &checks.Result{Status: checks.Down, Info: map[string]string{}}
		switch s {
		case "open":
			r.Status = checks.Up
		case "blackhole":
			r.Reason, r.Info["stage"] = "timeout", "connect"
		case "refused":
			r.Reason, r.Info["stage"] = "refused", "connect"
		case "dpi":
			r.Reason, r.Info["stage"] = "stalled", "handshake"
		case "freeze":
			r.Reason, r.Info["stage"], r.Bytes = "stalled", "data", 16384
		}
		out = append(out, hub.RunOutcome{Probe: p, Name: p, Result: r})
	}
	return out
}

func banApp(t *testing.T) (*App, *banFake) {
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	f := &banFake{plan: map[string][]string{}}
	a.bans.run = f.run
	a.bans.sleep = func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil }
	a.bans.notify = func(_ context.Context, n notify.BanNotice) error {
		f.mu.Lock()
		f.sent = append(f.sent, n)
		f.mu.Unlock()
		return nil
	}
	return a, f
}

func addBan(t *testing.T, a *App, tpl bans.Target, line string) bans.Target {
	t.Helper()
	got, err := a.AddBans(context.Background(), tpl, []string{line})
	if err != nil || len(got) != 1 {
		t.Fatalf("add %s: %v %v", line, got, err)
	}
	return got[0]
}

func banStatus(t *testing.T, a *App, id int64) string {
	t.Helper()
	sts, err := a.Store.BanStatuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return sts[id].Verdict
}

// A banned address that opens up for one operator is reported as soon as a
// second run agrees, with the operator named; the first verdict is silent.
func TestBanUnbanReported(t *testing.T) {
	a, f := banApp(t)
	ctx := context.Background()
	tg := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"mts", "beeline"}, Control: []string{"de"}}, "203.0.113.7:22")
	f.set("mts", "blackhole")
	f.set("beeline", "dpi")
	a.runBan(ctx, BanSettings{}, tg)
	if v := banStatus(t, a, tg.ID); v != bans.VerdictBanned {
		t.Fatalf("first run: %s", v)
	}
	if len(f.sent) != 0 {
		t.Fatalf("the first verdict was reported: %+v", f.sent)
	}
	f.set("mts", "open")
	a.runBan(ctx, BanSettings{}, tg)
	if v := banStatus(t, a, tg.ID); v != bans.VerdictPartial {
		t.Fatalf("after unban at mts: %s", v)
	}
	if len(f.sent) != 1 || f.sent[0].From != bans.VerdictBanned || f.sent[0].To != bans.VerdictPartial ||
		len(f.sent[0].Changes) != 1 || f.sent[0].Changes[0].Point != "mts" {
		t.Fatalf("sent %+v", f.sent)
	}
	evs, res, err := a.BanHistory(ctx, tg.ID, 1)
	if err != nil || len(evs) != 1 || len(res) != 6 {
		t.Fatalf("history: %d events, %d answers, %v", len(evs), len(res), err)
	}
}

// One run that disagrees with the next is a flap: the verdict stays, nothing
// is sent.
func TestBanFlapNotConfirmed(t *testing.T) {
	a, f := banApp(t)
	ctx := context.Background()
	tg := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"mts"}, Attempts: 1}, "203.0.113.8")
	f.set("mts", "blackhole")
	a.runBan(ctx, BanSettings{}, tg)
	f.set("mts", "open", "blackhole")
	a.runBan(ctx, BanSettings{}, tg)
	if v := banStatus(t, a, tg.ID); v != bans.VerdictBanned || len(f.sent) != 0 {
		t.Fatalf("flap moved the verdict: %s, sent %+v", v, f.sent)
	}
	off := false
	f.set("mts", "open", "blackhole")
	a.runBan(ctx, BanSettings{Confirm: &off}, tg)
	if v := banStatus(t, a, tg.ID); v != bans.VerdictOpen || len(f.sent) != 1 {
		t.Fatalf("confirm off: %s, sent %d", v, len(f.sent))
	}
}

// A point fails only when every attempt fails: one lost SYN is no ban.
func TestBanAttempts(t *testing.T) {
	a, f := banApp(t)
	tg := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"mts"}, Attempts: 3}, "203.0.113.9")
	f.set("mts", "blackhole", "blackhole", "open")
	pts := a.measure(context.Background(), BanSettings{}, tg)
	if len(pts) != 1 || pts[0].State != bans.Open || pts[0].Attempt != 3 || f.calls != 3 {
		t.Fatalf("points %+v after %d calls", pts, f.calls)
	}
}

// Control points failing too is the server down, not a ban; with notify
// "unban" a ban is not reported.
func TestBanControlAndNotifyMode(t *testing.T) {
	a, f := banApp(t)
	ctx := context.Background()
	tg := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"mts"}, Control: []string{"de"}, Attempts: 1, Notify: bans.NotifyUnban}, "203.0.113.10:443")
	a.runBan(ctx, BanSettings{}, tg)
	f.set("mts", "freeze")
	f.set("de", "freeze")
	a.runBan(ctx, BanSettings{}, tg)
	if v := banStatus(t, a, tg.ID); v != bans.VerdictDown {
		t.Fatalf("both fail: %s", v)
	}
	if len(f.sent) != 0 {
		t.Fatalf("notify=unban sent a failure: %+v", f.sent)
	}
	f.set("de", "open")
	f.set("mts", "open")
	a.runBan(ctx, BanSettings{}, tg)
	if len(f.sent) != 1 || f.sent[0].To != bans.VerdictOpen {
		t.Fatalf("recovery: %+v", f.sent)
	}
}

// Only the hub measures, no point abroad confirms: an address the hub cannot
// reach is banned, not down, also when the hub is listed as control too (it
// cannot confirm its own result).
func TestBanHubOnly(t *testing.T) {
	a, f := banApp(t)
	ctx := context.Background()
	alone := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"hub"}, Attempts: 1}, "203.0.113.20:54777")
	both := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"hub"}, Control: []string{"hub"}, Attempts: 1}, "203.0.113.21:54777")
	f.set("hub", "blackhole")
	for _, tg := range []bans.Target{alone, both} {
		a.runBan(ctx, BanSettings{}, tg)
		a.runBan(ctx, BanSettings{}, tg) // a changed verdict needs a second run
		if v := banStatus(t, a, tg.ID); v != bans.VerdictBanned {
			t.Errorf("%s: %s, want banned", tg.Key(), v)
		}
	}
	sts, _ := a.Store.BanStatuses(ctx)
	if p := sts[both.ID].Points; len(p) != 1 || p[0].Control {
		t.Fatalf("the hub in both lists must measure: %+v", p)
	}
}

// Light control points run their own check, not the measured one: a ping, or
// a TCP connect to another port where an RST means the host is alive. The
// measuring points keep the full check.
func TestBanLightControl(t *testing.T) {
	a, f := banApp(t)
	ctx := context.Background()
	tcp := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"hub"}, Control: []string{"de"}, ControlMode: bans.ControlTCP, ControlPort: 443, Attempts: 1}, "203.0.113.30:54777")
	f.set("hub", "blackhole")
	f.set("de", "refused")
	a.runBan(ctx, BanSettings{}, tcp)
	a.runBan(ctx, BanSettings{}, tcp)
	if v := banStatus(t, a, tcp.ID); v != bans.VerdictBanned {
		t.Fatalf("hub blackholed, de got an RST on 443: %s, want banned", v)
	}
	if s := f.specs["de"]; s.Params["mode"] != checks.ReachConnect || s.Params["port"] != "443" {
		t.Fatalf("control spec %+v", s)
	}
	if s := f.specs["hub"]; s.Params["mode"] != checks.ReachSSH || s.Params["port"] != "54777" {
		t.Fatalf("measure spec %+v", s)
	}

	ping := addBan(t, a, bans.Target{Enabled: true, Probes: []string{"hub"}, Control: []string{"fi"}, ControlMode: bans.ControlPing, Attempts: 1}, "203.0.113.31:54777")
	f.set("fi", "blackhole")
	a.runBan(ctx, BanSettings{}, ping)
	a.runBan(ctx, BanSettings{}, ping)
	if v := banStatus(t, a, ping.ID); v != bans.VerdictDown {
		t.Fatalf("no ping answer abroad either: %s, want down", v)
	}
	if s := f.specs["fi"]; s.Type != "ping" || s.Params["host"] != "203.0.113.31" {
		t.Fatalf("ping spec %+v", s)
	}
}

func TestAddBansExpandsAndDedupes(t *testing.T) {
	a, _ := banApp(t)
	ctx := context.Background()
	got, err := a.AddBans(ctx, bans.Target{Mode: "ssh", Enabled: true}, []string{"198.51.100.0/30", "198.51.100.1", "# note", "198.51.100.1:2222"})
	if err != nil || len(got) != 5 {
		t.Fatalf("added %d: %v", len(got), err)
	}
	again, err := a.AddBans(ctx, bans.Target{Mode: "ssh", Enabled: true}, []string{"198.51.100.2"})
	if err != nil || len(again) != 0 {
		t.Fatalf("duplicate added: %v %v", again, err)
	}
	if _, err := a.AddBans(ctx, bans.Target{}, []string{"10.0.0.0/8"}); err == nil {
		t.Fatal("a /8 accepted")
	}
	if err := a.DeleteBans(ctx, []int64{got[0].ID}); err != nil {
		t.Fatal(err)
	}
	v, err := a.Bans(ctx)
	if err != nil || len(v.Targets) != 4 || v.Targets[0].Verdict != bans.VerdictUnknown {
		t.Fatalf("view %+v %v", v.Targets, err)
	}
}

func TestBanSettingsValidation(t *testing.T) {
	a, _ := banApp(t)
	ctx := context.Background()
	for _, s := range []BanSettings{{Concurrency: 99}, {Digest: "9am"}, {ConfirmAfter: "2d"}, {KeepDays: -1}} {
		if err := a.SetBanSettings(ctx, s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	if err := a.SetBanSettings(ctx, BanSettings{Concurrency: 8, Digest: "09:00", Probes: []string{"mts"}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := a.BanSettings(ctx); s.Concurrency != 8 || s.Digest != "09:00" {
		t.Fatalf("settings %+v", s)
	}
}
