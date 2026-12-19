package bans

import (
	"strings"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

func res(status checks.Status, reason, stage string) *checks.Result {
	r := &checks.Result{Status: status, Reason: reason, Info: map[string]string{}}
	if stage != "" {
		r.Info["stage"] = stage
	}
	return r
}

func TestClassify(t *testing.T) {
	cases := []struct {
		r      *checks.Result
		runErr string
		want   string
	}{
		{res(checks.Up, "", ""), "", Open},
		{res(checks.Down, "timeout", "connect"), "", Blackhole},
		{res(checks.Down, "refused", "connect"), "", Refused},
		{res(checks.Down, "stalled", "handshake"), "", DPI},
		{res(checks.Down, "reset", "handshake"), "", DPI},
		{res(checks.Down, "stalled", "data"), "", Freeze},
		{res(checks.Down, "host_key", "auth"), "", Failed},
		{res(checks.Down, "dns", "connect"), "", Failed},
		{&checks.Result{Status: checks.Down, Reason: "config", Error: "unknown check type reach"}, "", Unsupported},
		{nil, "probe offline", Unknown},
	}
	for _, c := range cases {
		if got, _ := Classify(c.r, c.runErr); got != c.want {
			t.Errorf("%+v: %s, want %s", c.r, got, c.want)
		}
	}
}

func pts(states ...string) []Point {
	var out []Point
	for i, s := range states {
		ctl := strings.HasPrefix(s, "c:")
		out = append(out, Point{Probe: string(rune('a' + i)), State: strings.TrimPrefix(s, "c:"), Control: ctl})
	}
	return out
}

// A ban is told from a dead server by the control points: if they fail too,
// it is the server.
func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		pts  []Point
		want string
	}{
		{pts(Open, Open), VerdictOpen},
		{pts(Blackhole, DPI), VerdictBanned},
		{pts(Blackhole, Open), VerdictPartial},
		{pts(Blackhole, "c:"+Open), VerdictBanned},
		{pts(Blackhole, "c:"+Blackhole), VerdictDown},
		{pts(Open, "c:"+Freeze), VerdictDown},
		{pts(Refused, Refused), VerdictDown},
		{pts(Unknown, Unsupported), VerdictUnknown},
		{pts(Freeze, Unknown), VerdictBanned},
		{pts("c:" + Open), VerdictOpen},
		{pts(Blackhole, "c:"+Refused), VerdictBanned}, // an RST abroad: the host is alive
		{pts(Refused, "c:"+Refused), VerdictDown},     // the service is off, everywhere
		{pts(Blackhole), VerdictBanned},               // no control at all: a ban
	} {
		if got := Verdict(c.pts); got != c.want {
			t.Errorf("%v: %s, want %s", c.pts, got, c.want)
		}
	}
}

func TestControlSpec(t *testing.T) {
	tg := Target{ID: 7, Address: "203.0.113.5", Port: 54777, Mode: "ssh", Enabled: true}
	if err := tg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if s := tg.ControlSpec(); s.Type != "reach" || s.Params["mode"] != "ssh" || s.ID == tg.Spec().ID {
		t.Fatalf("same: %+v", s)
	}
	tg.ControlMode = ControlTCP
	if s := tg.ControlSpec(); s.Params["mode"] != "connect" || s.Params["port"] != "54777" {
		t.Fatalf("tcp, default port: %+v", s)
	}
	tg.ControlPort = 443
	if s := tg.ControlSpec(); s.Params["port"] != "443" {
		t.Fatalf("tcp 443: %+v", s)
	}
	tg.ControlMode = ControlPing
	if s := tg.ControlSpec(); s.Type != "ping" || s.Params["host"] != "203.0.113.5" || s.Params["port"] != "" {
		t.Fatalf("ping: %+v", s)
	}
	for _, bad := range []Target{{Address: "a.b", ControlMode: "icmp"}, {Address: "a.b", ControlPort: 70000}} {
		if bad.Normalize() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestChangesAndCarry(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	prev := []Point{{Probe: "mts", State: Blackhole, Since: t0}, {Probe: "mf", State: Open, Since: t0}, {Probe: "off", State: Unknown}}
	cur := []Point{{Probe: "mts", State: Open, At: t0.Add(time.Hour)}, {Probe: "mf", State: Open, At: t0.Add(time.Hour)}, {Probe: "off", State: Open, At: t0.Add(time.Hour)}}
	ch := Changes(prev, cur)
	if len(ch) != 1 || ch[0].Probe != "mts" || ch[0].To != Open {
		t.Fatalf("changes %+v", ch)
	}
	Carry(prev, cur)
	if !cur[0].Since.Equal(t0.Add(time.Hour)) || !cur[1].Since.Equal(t0) {
		t.Fatalf("since %v %v", cur[0].Since, cur[1].Since)
	}
	// DPI → freeze is still failing: no change.
	if ch := Changes([]Point{{Probe: "x", State: DPI}}, []Point{{Probe: "x", State: Freeze}}); len(ch) != 0 {
		t.Fatalf("failing→failing: %+v", ch)
	}
}

func TestShouldNotify(t *testing.T) {
	if !ShouldNotify(NotifyUnban, VerdictBanned, VerdictOpen) || ShouldNotify(NotifyUnban, VerdictOpen, VerdictBanned) {
		t.Fatal("unban mode")
	}
	if !ShouldNotify(NotifyUnban, VerdictBanned, VerdictPartial) {
		t.Fatal("banned→partial is an unban for some operators")
	}
	if ShouldNotify(NotifyBan, VerdictBanned, VerdictOpen) || !ShouldNotify(NotifyBan, VerdictOpen, VerdictBanned) {
		t.Fatal("ban mode")
	}
	if ShouldNotify(NotifyBoth, VerdictUnknown, VerdictBanned) || ShouldNotify(NotifyNone, VerdictOpen, VerdictBanned) {
		t.Fatal("first verdict or none")
	}
}

func TestNormalize(t *testing.T) {
	tg := Target{Address: " 1.2.3.4:443 ", Mode: "tls"}
	if err := tg.Normalize(); err != nil || tg.Address != "1.2.3.4" || tg.Port != 443 || tg.Attempts != 2 || tg.Notify != NotifyBoth {
		t.Fatalf("%+v %v", tg, err)
	}
	tg = Target{Address: "[2a01::1]:22"}
	if err := tg.Normalize(); err != nil || tg.Address != "2a01::1" || tg.Port != 22 || tg.Mode != checks.ReachSSH {
		t.Fatalf("v6: %+v %v", tg, err)
	}
	for _, bad := range []Target{{Address: ""}, {Address: "a b"}, {Address: "x", Mode: "ping"}, {Address: "x", Every: "10s"}, {Address: "x", At: "25:00"}, {Address: "x", Notify: "x"}, {Address: "x", Attempts: 11}, {Address: "x:99999"}} {
		if err := bad.Normalize(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestNext(t *testing.T) {
	loc := time.FixedZone("MSK", 3*3600)
	last := time.Date(2026, 12, 19, 10, 0, 0, 0, loc)
	if n := (Target{At: "04:00"}).Next(last, loc); !n.Equal(time.Date(2026, 12, 20, 4, 0, 0, 0, loc)) {
		t.Fatalf("at: %v", n)
	}
	if n := (Target{At: "23:30"}).Next(last, loc); !n.Equal(time.Date(2026, 12, 19, 23, 30, 0, 0, loc)) {
		t.Fatalf("at later today: %v", n)
	}
	if n := (Target{Every: "6h"}).Next(last, loc); !n.Equal(last.Add(6 * time.Hour)) {
		t.Fatalf("every: %v", n)
	}
	if n := (Target{}).Next(last, loc); !n.Equal(last.Add(24 * time.Hour)) {
		t.Fatalf("default: %v", n)
	}
	if !(Target{}).Next(time.Time{}, loc).IsZero() {
		t.Fatal("never ran: due now")
	}
}

func TestExpand(t *testing.T) {
	if got, _ := Expand("194.76.114.0/30 # ee"); len(got) != 4 || got[0] != "194.76.114.0" || got[3] != "194.76.114.3" {
		t.Fatalf("cidr: %v", got)
	}
	if got, _ := Expand("de.example:22"); len(got) != 1 {
		t.Fatalf("host: %v", got)
	}
	if _, err := Expand("10.0.0.0/16"); err == nil {
		t.Fatal("a /16 at once")
	}
	if got, _ := Expand("  # comment"); got != nil {
		t.Fatalf("comment: %v", got)
	}
}

func TestSpec(t *testing.T) {
	tg := Target{ID: 7, Address: "1.2.3.4", Port: 443, Mode: "tls", SNI: "a.example", MinBytes: 65536, Timeout: "30s"}
	s := tg.Spec()
	if s.Type != "reach" || s.Params["sni"] != "a.example" || s.Params["min_bytes"] != "65536" || s.Timeout.D() != 30*time.Second {
		t.Fatalf("%+v", s)
	}
	s.ID = "x"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}
