package trials

import (
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

const gb = int64(1) << 30

var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func trialUser(id int64, created time.Time) User {
	return User{ID: id, Status: "ACTIVE", DeviceLimit: 2, TrafficBytes: 30 * gb, CreatedAt: created, ExpireAt: created.Add(7 * 24 * time.Hour)}
}

func paidUser(id int64) User {
	return User{ID: id, Status: "ACTIVE", DeviceLimit: 5, TrafficBytes: 0, CreatedAt: t0.Add(-90 * 24 * time.Hour), ExpireAt: t0.Add(30 * 24 * time.Hour)}
}

func dev(h string, user int64, at time.Time) Device {
	return Device{HWID: h, UserID: user, CreatedAt: at}
}

func rule() Rule { return (*Rule)(nil).Effective() }

func never(int64, string) bool { return false }

func TestRuleDefaultsAndValidate(t *testing.T) {
	r := (*Rule)(nil).Effective()
	if r.Mode != ModeNotify || len(r.Profiles) != 1 || r.Profiles[0] != (Profile{Devices: 2, TrafficGB: 30, Days: 7}) {
		t.Fatalf("defaults: %+v", r)
	}
	if r.Tolerance.D() != 24*time.Hour || r.Recent.D() != 24*time.Hour || r.Interval.D() != 5*time.Minute || r.IgnoreOver != 0 {
		t.Fatalf("defaults: %+v", r)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Rule){
		"mode":         func(r *Rule) { r.Mode = "ban" },
		"no profile":   func(r *Rule) { r.Profiles = []Profile{} },
		"devices 0":    func(r *Rule) { r.Profiles = []Profile{{0, 30, 7}} },
		"devices 101":  func(r *Rule) { r.Profiles = []Profile{{101, 30, 7}} },
		"traffic -1":   func(r *Rule) { r.Profiles = []Profile{{2, -1, 7}} },
		"days 0":       func(r *Rule) { r.Profiles = []Profile{{2, 30, 0}} },
		"days 366":     func(r *Rule) { r.Profiles = []Profile{{2, 30, 366}} },
		"tolerance 4d": func(r *Rule) { r.Tolerance = checks.Duration(4 * 24 * time.Hour) },
		"tolerance <0": func(r *Rule) { r.Tolerance = checks.Duration(-time.Hour) },
		"recent 30m":   func(r *Rule) { r.Recent = checks.Duration(30 * time.Minute) },
		"recent 15d":   func(r *Rule) { r.Recent = checks.Duration(15 * 24 * time.Hour) },
		"ignore 1":     func(r *Rule) { r.IgnoreOver = 1 },
		"ignore -1":    func(r *Rule) { r.IgnoreOver = -1 },
		"interval 1m":  func(r *Rule) { r.Interval = checks.Duration(time.Minute) },
		"interval 2h":  func(r *Rule) { r.Interval = checks.Duration(2 * time.Hour) },
	}
	for name, mut := range bad {
		x := (*Rule)(nil).Effective()
		mut(&x)
		if err := x.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for _, mode := range []string{ModeOff, ModeDisable} {
		x := (*Rule)(nil).Effective()
		x.Mode = mode
		if err := x.Validate(); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
	x := (*Rule)(nil).Effective()
	x.Interval = checks.Duration(time.Minute)
	if err := x.Validate(); err == nil || err.Error() != "remnawave.trials.interval must be between 2m and 1h" {
		t.Errorf("message: %v", err)
	}
	// An explicit rule keeps its own values.
	y := (&Rule{Profiles: []Profile{{1, 0, 3}}, IgnoreOver: 3}).Effective()
	if len(y.Profiles) != 1 || y.Profiles[0].Days != 3 || y.IgnoreOver != 3 {
		t.Fatalf("%+v", y)
	}
}

func TestProfileMatch(t *testing.T) {
	r := rule()
	u := trialUser(1, t0)
	if !r.IsTrial(u) {
		t.Fatal("2/30GB/7d must match")
	}
	u.ExpireAt = t0.Add(7*24*time.Hour + 20*time.Hour)
	if !r.IsTrial(u) {
		t.Fatal("7d20h is inside the tolerance")
	}
	u.ExpireAt = t0.Add(9 * 24 * time.Hour)
	if r.IsTrial(u) {
		t.Fatal("9d must not match")
	}
	u = trialUser(1, t0)
	u.DeviceLimit = 3
	if r.IsTrial(u) {
		t.Fatal("3 devices must not match")
	}
	u = trialUser(1, t0)
	u.TrafficBytes = 0
	if r.IsTrial(u) {
		t.Fatal("unlimited must not match a 30 GB profile")
	}
	r.Profiles = []Profile{{Devices: 2, TrafficGB: 0, Days: 7}}
	if !r.IsTrial(u) {
		t.Fatal("traffic_gb 0 matches bytes 0")
	}
	u.TrafficBytes = 30 * gb
	if r.IsTrial(u) {
		t.Fatal("traffic_gb 0 must not match 30 GB")
	}
}

func TestRepeatTrialIsFound(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-2*time.Hour))}
	devices := []Device{dev("H", 1, now.Add(-48*time.Hour)), dev("H", 2, now.Add(-time.Hour)), dev("X", 2, now.Add(-time.Hour))}
	got := Find(rule(), devices, users, Allow{}, now, never)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	c := got[0]
	if c.Trial.ID != 2 || c.Previous.ID != 1 || c.Others != 0 || c.Hash != HashHWID("H") || c.Device.HWID != "H" {
		t.Fatalf("%+v", c)
	}
	if len(c.Hash) != 64 {
		t.Fatal(c.Hash)
	}
}

func TestHashHWID(t *testing.T) {
	// sha256("abc")
	if got := HashHWID("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(got)
	}
}

func TestEarlierAccountIsNotTheAbuser(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-3*time.Hour))}
	devices := []Device{dev("H", 2, now.Add(-2*time.Hour)), dev("H", 1, now.Add(-time.Hour))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	// a tie is not older either
	devices = []Device{dev("H", 2, now.Add(-time.Hour)), dev("H", 1, now.Add(-time.Hour))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestRecentWindowSkipsHistory(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-40*time.Hour))}
	devices := []Device{dev("H", 1, now.Add(-100*time.Hour)), dev("H", 2, now.Add(-30*time.Hour))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestAllowAndIgnoreOver(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-2*time.Hour)), 3: paidUser(3), 4: paidUser(4)}
	devices := []Device{
		dev("H", 1, now.Add(-72*time.Hour)), dev("H", 3, now.Add(-60*time.Hour)), dev("H", 4, now.Add(-50*time.Hour)),
		dev("H", 2, now.Add(-time.Hour)),
	}
	if got := Find(rule(), devices, users, Allow{Users: []int64{2}}, now, never); len(got) != 0 {
		t.Fatalf("allowed trial: %+v", got)
	}
	u := users[1]
	u.Tag = "staff"
	users[1] = u
	if got := Find(rule(), devices, users, Allow{Tags: []string{"staff"}}, now, never); len(got) != 0 {
		t.Fatalf("allowed previous tag: %+v", got)
	}
	users[1] = paidUser(1)
	r := rule()
	r.IgnoreOver = 3
	if got := Find(r, devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("ignore_over 3 on 4 accounts: %+v", got)
	}
	r.IgnoreOver = 4
	if got := Find(r, devices, users, Allow{}, now, never); len(got) != 1 {
		t.Fatalf("ignore_over 4 on 4 accounts: %+v", got)
	}
	got := Find(rule(), devices, users, Allow{}, now, never)
	if len(got) != 1 || got[0].Others != 2 || got[0].Previous.ID != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestDoneCasesAreSkipped(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-2*time.Hour))}
	devices := []Device{dev("H", 1, now.Add(-48*time.Hour)), dev("H", 2, now.Add(-time.Hour))}
	done := func(u int64, h string) bool { return u == 2 && h == HashHWID("H") }
	if got := Find(rule(), devices, users, Allow{}, now, done); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestNonTrialIsNeverACase(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: paidUser(2)}
	devices := []Device{dev("H", 1, now.Add(-48*time.Hour)), dev("H", 2, now.Add(-time.Hour))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestCasesAreSortedByDevice(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-5*time.Hour)), 3: trialUser(3, now.Add(-5*time.Hour))}
	devices := []Device{
		dev("H", 1, now.Add(-72*time.Hour)),
		dev("H", 3, now.Add(-time.Hour)), dev("H", 2, now.Add(-2*time.Hour)),
	}
	got := Find(rule(), devices, users, Allow{}, now, never)
	if len(got) != 2 || got[0].Trial.ID != 2 || got[1].Trial.ID != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestSpares(t *testing.T) {
	off := false
	cases := map[string]struct {
		mut  func(*Rule, *Case)
		want bool
	}{
		"active paid":    {func(*Rule, *Case) {}, true},
		"expired paid":   {func(_ *Rule, c *Case) { c.Previous.Status = "EXPIRED" }, false},
		"disabled paid":  {func(_ *Rule, c *Case) { c.Previous.Status = "DISABLED" }, false},
		"active trial":   {func(_ *Rule, c *Case) { c.Previous = trialUser(5, t0.Add(-48*time.Hour)) }, false},
		"spare_paid off": {func(r *Rule, _ *Case) { r.SparePaid = &off }, false},
	}
	for name, tc := range cases {
		r := rule()
		c := Case{Trial: trialUser(2, t0.Add(-2*time.Hour)), Previous: paidUser(1)}
		tc.mut(&r, &c)
		// Find tells whether anyone pays on the device; Spares reads that.
		users := map[int64]User{c.Previous.ID: c.Previous, 2: c.Trial}
		devices := []Device{dev("H", c.Previous.ID, t0.Add(-48*time.Hour)), dev("H", 2, t0.Add(-time.Hour))}
		found := Find(r, devices, users, Allow{}, t0, never)
		if len(found) != 1 {
			t.Fatalf("%s: %+v", name, found)
		}
		if got := r.Spares(found[0]); got != tc.want {
			t.Errorf("%s: Spares = %v, want %v", name, got, tc.want)
		}
	}
	if r := rule(); r.SparePaid != nil {
		t.Errorf("Effective must leave SparePaid nil: %v", *r.SparePaid)
	}
}

// A paying customer is on the device now, though the earliest account was an
// expired trial: T1 (trial, expired) → P (paid, active) → T2.
func TestPaidOnDeviceSparesThoughPreviousIsATrial(t *testing.T) {
	now := t0
	t1 := trialUser(1, now.Add(-30*24*time.Hour))
	t1.Status = "EXPIRED"
	users := map[int64]User{1: t1, 2: paidUser(2), 3: trialUser(3, now.Add(-2*time.Hour))}
	devices := []Device{dev("H", 1, now.Add(-30*24*time.Hour)), dev("H", 2, now.Add(-20*24*time.Hour)), dev("H", 3, now.Add(-time.Hour))}
	got := Find(rule(), devices, users, Allow{}, now, never)
	if len(got) != 1 || got[0].Trial.ID != 3 || got[0].Previous.ID != 1 || !got[0].PaidOnDevice {
		t.Fatalf("%+v", got)
	}
	if r := rule(); !r.Spares(got[0]) {
		t.Fatal("a paying account on the device must spare the trial")
	}
	off := false
	if r := rule(); func() bool { r.SparePaid = &off; return r.Spares(got[0]) }() {
		t.Fatal("spare_paid off must not spare")
	}
	// The paying account came after the trial: still on the device, still spares.
	devices = []Device{dev("H", 1, now.Add(-30*24*time.Hour)), dev("H", 3, now.Add(-time.Hour)), dev("H", 2, now.Add(-30*time.Minute))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 1 || !got[0].PaidOnDevice {
		t.Fatalf("%+v", got)
	}
	// Every other account is expired or trial-shaped: nobody pays, no spare.
	p := paidUser(2)
	p.Status = "EXPIRED"
	users[2] = p
	users[4] = trialUser(4, now.Add(-10*24*time.Hour)) // an active trial on the device too
	devices = append(devices, dev("H", 4, now.Add(-10*24*time.Hour)))
	got = Find(rule(), devices, users, Allow{}, now, never)
	if len(got) != 1 || got[0].PaidOnDevice || rule().Spares(got[0]) {
		t.Fatalf("%+v", got)
	}
	// An unknown account (not in the users list) never counts as paying.
	delete(users, 4)
	users[2] = paidUser(2)
	devices = []Device{dev("H", 1, now.Add(-30*24*time.Hour)), dev("H", 3, now.Add(-time.Hour)), dev("H", 99, now.Add(-30*time.Minute))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 1 || got[0].PaidOnDevice {
		t.Fatalf("%+v", got)
	}
}

// A device without an HWID is no device: two accounts with an empty HWID are
// not one phone.
func TestEmptyHWIDIsSkipped(t *testing.T) {
	now := t0
	users := map[int64]User{1: paidUser(1), 2: trialUser(2, now.Add(-2*time.Hour))}
	devices := []Device{dev("", 1, now.Add(-48*time.Hour)), dev("", 2, now.Add(-time.Hour))}
	if got := Find(rule(), devices, users, Allow{}, now, never); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}
