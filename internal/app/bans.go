package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/store"
)

// BanSettings are the TSPU tab's own settings (the "bans" setting).
type BanSettings struct {
	// Paused stops every scheduled run; Run now still works.
	Paused bool `json:"paused,omitempty"`
	// Concurrency is how many addresses run at once (default 4).
	Concurrency int `json:"concurrency,omitempty"`
	// KeepDays is how long answers and changes are kept (default 90).
	KeepDays int `json:"keep_days,omitempty"`
	// Probes and Control are used by targets that set none of their own.
	Probes  []string `json:"probes,omitempty"`
	Control []string `json:"control,omitempty"`
	// Confirm re-runs an address whose verdict changed after ConfirmAfter
	// (default 2m) and reports the change only if the re-run agrees.
	Confirm      *bool  `json:"confirm,omitempty"`
	ConfirmAfter string `json:"confirm_after,omitempty"`
	// Digest ("HH:MM", hub time) sends a daily summary of every address.
	Digest string `json:"digest,omitempty"`
}

func (s BanSettings) concurrency() int {
	if s.Concurrency <= 0 {
		return 4
	}
	return min(s.Concurrency, 32)
}

func (s BanSettings) keep() time.Duration {
	if s.KeepDays <= 0 {
		return 90 * 24 * time.Hour
	}
	return time.Duration(s.KeepDays) * 24 * time.Hour
}

func (s BanSettings) confirm() (bool, time.Duration) {
	on := s.Confirm == nil || *s.Confirm
	d, err := time.ParseDuration(s.ConfirmAfter)
	if err != nil || d <= 0 {
		d = 2 * time.Minute
	}
	return on, d
}

func (s *BanSettings) validate() error {
	if s.Concurrency < 0 || s.Concurrency > 32 {
		return errors.New("concurrency must be 0…32")
	}
	if s.KeepDays < 0 || s.KeepDays > 3650 {
		return errors.New("keep_days must be 0…3650")
	}
	if s.ConfirmAfter != "" {
		if d, err := time.ParseDuration(s.ConfirmAfter); err != nil || d < 0 || d > time.Hour {
			return errors.New("confirm_after must be a duration up to 1h")
		}
	}
	if s.Digest != "" {
		if _, err := time.Parse("15:04", s.Digest); err != nil {
			return errors.New("digest must be HH:MM")
		}
	}
	return nil
}

const banSettingsKey = "bans"

// banRun is the scheduler's state: which targets are running now.
type banRun struct {
	mu      sync.Mutex
	running map[int64]bool
	digest  time.Time // the last digest sent
	// run replaces Hub.RunOnce in tests; notify the Telegram notifier.
	run    func(context.Context, checks.Spec, []string) []hub.RunOutcome
	notify func(context.Context, notify.BanNotice) error
	sleep  func(context.Context, time.Duration) bool
}

func (a *App) BanSettings(ctx context.Context) (BanSettings, error) {
	var s BanSettings
	_, err := a.Store.GetSetting(ctx, banSettingsKey, &s)
	return s, err
}

func (a *App) SetBanSettings(ctx context.Context, s BanSettings) error {
	if err := s.validate(); err != nil {
		return err
	}
	return a.Store.PutSetting(ctx, banSettingsKey, s)
}

func (a *App) loc() *time.Location {
	if l, err := time.LoadLocation(a.Hub.Config().Timezone); err == nil {
		return l
	}
	return time.UTC
}

// pollBans runs due addresses every 20 s, trims old data hourly and sends
// the daily digest.
func (a *App) pollBans(ctx context.Context) {
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	var trimmed time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		set, err := a.BanSettings(ctx)
		if err != nil {
			a.Log.Warn("bans: read settings", "err", err)
			continue
		}
		now := time.Now()
		if now.Sub(trimmed) > time.Hour {
			trimmed = now
			if err := a.Store.TrimBans(ctx, now.Add(-set.keep())); err != nil {
				a.Log.Warn("bans: trim", "err", err)
			}
		}
		a.banDigest(ctx, set, now)
		if !set.Paused {
			a.runDueBans(ctx, set, now)
		}
	}
}

// runDueBans starts every enabled, due target that is not running already,
// at most Concurrency at once.
func (a *App) runDueBans(ctx context.Context, set BanSettings, now time.Time) {
	targets, err := a.Store.BanTargets(ctx)
	if err != nil {
		a.Log.Warn("bans: read targets", "err", err)
		return
	}
	sts, err := a.Store.BanStatuses(ctx)
	if err != nil {
		a.Log.Warn("bans: read status", "err", err)
		return
	}
	loc := a.loc()
	r := &a.bans
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running == nil {
		r.running = map[int64]bool{}
	}
	for _, t := range targets {
		if !t.Enabled || r.running[t.ID] || len(r.running) >= set.concurrency() {
			continue
		}
		if next := t.Next(sts[t.ID].LastRun, loc); !next.IsZero() && next.After(now) {
			continue
		}
		r.running[t.ID] = true
		go func(t bans.Target) {
			defer func() {
				r.mu.Lock()
				delete(r.running, t.ID)
				r.mu.Unlock()
			}()
			a.runBan(ctx, set, t)
		}(t)
	}
}

// RunBansNow runs the given targets (all when ids is empty) at once, in the
// background, skipping those already running.
func (a *App) RunBansNow(ids []int64) (int, error) {
	ctx := a.ctx
	if ctx == nil {
		return 0, errors.New("the hub is not running")
	}
	set, err := a.BanSettings(ctx)
	if err != nil {
		return 0, err
	}
	targets, err := a.Store.BanTargets(ctx)
	if err != nil {
		return 0, err
	}
	r := &a.bans
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running == nil {
		r.running = map[int64]bool{}
	}
	sem := make(chan struct{}, set.concurrency())
	n := 0
	for _, t := range targets {
		if (len(ids) > 0 && !slices.Contains(ids, t.ID)) || r.running[t.ID] {
			continue
		}
		r.running[t.ID] = true
		n++
		go func(t bans.Target) {
			sem <- struct{}{}
			defer func() {
				<-sem
				r.mu.Lock()
				delete(r.running, t.ID)
				r.mu.Unlock()
			}()
			a.runBan(ctx, set, t)
		}(t)
	}
	return n, nil
}

// probeNames maps probe ids to names, and lists every probe for targets
// that pick none.
func (a *App) probeNames() (map[string]string, []string) {
	names := map[string]string{}
	var all []string
	for _, p := range a.Hub.Snapshot().Probes {
		names[p.ID] = p.Name
		all = append(all, p.ID)
	}
	return names, all
}

// measure runs one target from its points: up to Attempts tries per point,
// a point that got through once is open.
func (a *App) measure(ctx context.Context, set BanSettings, t bans.Target) []bans.Point {
	names, all := a.probeNames()
	measure, control := t.Probes, t.Control
	if len(measure) == 0 {
		measure = set.Probes
	}
	if len(control) == 0 && len(t.Probes) == 0 {
		control = set.Control
	}
	if len(measure) == 0 {
		measure = all
	}
	// A point in both lists measures: it cannot confirm its own result.
	isControl := map[string]bool{}
	var ids []string
	for _, id := range control {
		if !slices.Contains(measure, id) && !isControl[id] {
			isControl[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range measure {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	run := a.bans.run
	if run == nil {
		run = a.Hub.RunOnce
	}
	sleep := a.bans.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	spec, cspec := t.Spec(), t.ControlSpec()
	got := map[string]bans.Point{}
	pending := ids
	for attempt := 1; attempt <= t.Attempts && len(pending) > 0; attempt++ {
		if attempt > 1 && !sleep(ctx, t.GapD()) {
			break
		}
		var next, ms, cs []string
		for _, id := range pending {
			if isControl[id] {
				cs = append(cs, id)
			} else {
				ms = append(ms, id)
			}
		}
		var outs []hub.RunOutcome
		if len(ms) > 0 {
			outs = append(outs, run(ctx, spec, ms)...)
		}
		if len(cs) > 0 {
			outs = append(outs, run(ctx, cspec, cs)...)
		}
		for _, o := range outs {
			state, stage := bans.Classify(o.Result, o.Error)
			// A control point that cannot ping at all (behind a proxy, no
			// ICMP) knows nothing: it is no vote for a dead server.
			if isControl[o.Probe] && o.Result != nil && o.Result.Reason == "unavailable" {
				state = bans.Unknown
			}
			p := bans.Point{Probe: o.Probe, Name: names[o.Probe], Control: isControl[o.Probe], State: state, Stage: stage, At: time.Now().UTC(), Attempt: attempt}
			if p.Name == "" {
				p.Name = o.Name
			}
			if r := o.Result; r != nil {
				p.Reason, p.Error, p.MS, p.Bytes = r.Reason, r.Error, r.LatencyMS, r.Bytes
				p.Info = pointInfo(r)
				if r.Status == checks.Up {
					p.Error = ""
				}
			} else {
				p.Error = o.Error
			}
			got[o.Probe] = p
			if state != bans.Open && state != bans.Unsupported && state != bans.Unknown {
				next = append(next, o.Probe)
			}
		}
		pending = next
	}
	out := make([]bans.Point, 0, len(ids))
	for _, id := range ids {
		p, ok := got[id]
		if !ok {
			p = bans.Point{Probe: id, Name: names[id], Control: isControl[id], State: bans.Unknown, At: time.Now().UTC(), Error: "no such probe"}
		}
		out = append(out, p)
	}
	return out
}

func pointInfo(r *checks.Result) string {
	var parts []string
	for _, k := range []string{"banner", "status", "host_key"} {
		if v := r.Info[k]; v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " · ")
}

// runBan measures a target, confirms a changed verdict with a second run,
// stores the run and reports the change.
func (a *App) runBan(ctx context.Context, set BanSettings, t bans.Target) {
	sts, err := a.Store.BanStatuses(ctx)
	if err != nil {
		a.Log.Warn("bans: read status", "target", t.Key(), "err", err)
		return
	}
	prev, had := sts[t.ID]
	points := a.measure(ctx, set, t)
	verdict := bans.Verdict(points)
	from := bans.VerdictUnknown
	if had {
		from = prev.Verdict
	}
	if on, after := set.confirm(); on && had && verdict != from && verdict != bans.VerdictUnknown && from != bans.VerdictUnknown {
		sleep := a.bans.sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if !sleep(ctx, after) {
			return
		}
		again := a.measure(ctx, set, t)
		if v := bans.Verdict(again); v != verdict {
			// The two runs disagree: a flap, not a change. The latest answers
			// are kept, the verdict is not moved.
			a.Log.Info("bans: change not confirmed", "target", t.Key(), "first", verdict, "second", v)
			points, verdict = again, from
		} else {
			points = again
		}
	}
	bans.Carry(prev.Points, points)
	now := time.Now().UTC()
	st := store.BanStatus{Verdict: verdict, Since: now, LastRun: now, Points: points}
	if had && prev.Verdict == verdict {
		st.Since = prev.Since
	}
	var ev *store.BanEvent
	changes := bans.Changes(prev.Points, points)
	if had && (verdict != prev.Verdict || len(changes) > 0) && verdict != bans.VerdictUnknown {
		ev = &store.BanEvent{TargetID: t.ID, At: now, From: prev.Verdict, To: verdict, Changes: changes}
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := a.Store.SaveBanRun(sctx, t.ID, st, ev); err != nil {
		a.Log.Warn("bans: store the run", "target", t.Key(), "err", err)
		return
	}
	if ev == nil {
		return
	}
	notifyIt := bans.ShouldNotify(t.Notify, ev.From, ev.To)
	// Same verdict, but an operator moved (partial stays partial): worth a
	// line when the mode cares about that direction.
	if !notifyIt && ev.From == ev.To && t.Notify != bans.NotifyNone {
		for _, c := range changes {
			opened := c.To == bans.Open
			if t.Notify == bans.NotifyBoth || (t.Notify == bans.NotifyUnban && opened) || (t.Notify == bans.NotifyBan && !opened) {
				notifyIt = true
			}
		}
	}
	if notifyIt {
		a.sendBan(ctx, notify.BanNotice{Kind: "change", Target: banTargetNotice(t), From: ev.From, To: ev.To, Changes: banChanges(changes), Points: banPoints(points), At: now})
	}
}

func banTargetNotice(t bans.Target) notify.BanTarget {
	return notify.BanTarget{Key: t.Key(), Label: t.Label, Mode: t.Mode}
}

func banChanges(cs []bans.Change) []notify.BanChange {
	out := make([]notify.BanChange, len(cs))
	for i, c := range cs {
		out[i] = notify.BanChange{Point: c.Name, From: c.From, To: c.To}
		if out[i].Point == "" {
			out[i].Point = c.Probe
		}
	}
	return out
}

func banPoints(ps []bans.Point) []notify.BanPoint {
	out := make([]notify.BanPoint, 0, len(ps))
	for _, p := range ps {
		n := p.Name
		if n == "" {
			n = p.Probe
		}
		out = append(out, notify.BanPoint{Name: n, State: p.State, Control: p.Control, Bytes: p.Bytes})
	}
	return out
}

func (a *App) sendBan(ctx context.Context, n notify.BanNotice) {
	send := a.bans.notify
	if send == nil {
		a.mu.Lock()
		tg := a.tg
		a.mu.Unlock()
		if tg == nil {
			return
		}
		send = tg.NotifyBan
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := send(sctx, n); err != nil {
		a.Log.Warn("bans: send", "err", err)
	}
}

// banDigest sends the daily summary once a day at Digest.
func (a *App) banDigest(ctx context.Context, set BanSettings, now time.Time) {
	if set.Digest == "" {
		return
	}
	loc := a.loc()
	hm, _ := time.Parse("15:04", set.Digest)
	l := now.In(loc)
	due := time.Date(l.Year(), l.Month(), l.Day(), hm.Hour(), hm.Minute(), 0, 0, loc)
	r := &a.bans
	r.mu.Lock()
	if now.Before(due) || !r.digest.Before(due) || now.Sub(due) > 10*time.Minute {
		r.mu.Unlock()
		return
	}
	r.digest = now
	r.mu.Unlock()
	view, err := a.Bans(ctx)
	if err != nil || len(view.Targets) == 0 {
		return
	}
	n := notify.BanNotice{Kind: "digest", At: now.UTC()}
	for _, t := range view.Targets {
		n.Digest = append(n.Digest, notify.BanDigestRow{Target: banTargetNotice(t.Target), Verdict: t.Verdict, Since: t.Since, Points: banPoints(t.Points)})
	}
	a.sendBan(ctx, n)
}

// BanRow is one address on the TSPU tab.
type BanRow struct {
	bans.Target
	Verdict string       `json:"verdict"`
	Since   time.Time    `json:"since,omitzero"`
	LastRun time.Time    `json:"last_run,omitzero"`
	Next    time.Time    `json:"next,omitzero"`
	Running bool         `json:"running,omitempty"`
	Points  []bans.Point `json:"points"`
}

// BansView is the TSPU tab.
type BansView struct {
	Settings BanSettings `json:"settings"`
	Targets  []BanRow    `json:"targets"`
}

func (a *App) Bans(ctx context.Context) (BansView, error) {
	set, err := a.BanSettings(ctx)
	if err != nil {
		return BansView{}, err
	}
	targets, err := a.Store.BanTargets(ctx)
	if err != nil {
		return BansView{}, err
	}
	sts, err := a.Store.BanStatuses(ctx)
	if err != nil {
		return BansView{}, err
	}
	a.bans.mu.Lock()
	running := map[int64]bool{}
	for id := range a.bans.running {
		running[id] = true
	}
	a.bans.mu.Unlock()
	loc := a.loc()
	v := BansView{Settings: set, Targets: make([]BanRow, 0, len(targets))}
	for _, t := range targets {
		st := sts[t.ID]
		row := BanRow{Target: t, Verdict: bans.VerdictUnknown, Running: running[t.ID], Points: []bans.Point{}}
		if st.Verdict != "" {
			row.Verdict, row.Since, row.LastRun, row.Points = st.Verdict, st.Since, st.LastRun, st.Points
		}
		if t.Enabled && !set.Paused {
			row.Next = t.Next(st.LastRun, loc)
		}
		v.Targets = append(v.Targets, row)
	}
	return v, nil
}

// AddBans adds targets from a template and a list of address lines (IP,
// host, host:port, a CIDR up to /24). Addresses already watched with the
// same port and mode are skipped.
func (a *App) AddBans(ctx context.Context, tpl bans.Target, lines []string) ([]bans.Target, error) {
	existing, err := a.Store.BanTargets(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range existing {
		seen[t.Key()+"/"+t.Mode] = true
	}
	var out []bans.Target
	for _, line := range lines {
		addrs, err := bans.Expand(line)
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			t := tpl
			t.ID, t.Address = 0, addr
			if err := t.Normalize(); err != nil {
				return nil, err
			}
			if seen[t.Key()+"/"+t.Mode] {
				continue
			}
			seen[t.Key()+"/"+t.Mode] = true
			out = append(out, t)
		}
	}
	if len(out) > 1024 {
		return nil, fmt.Errorf("%d addresses at once: at most 1024", len(out))
	}
	if len(out) == 0 {
		return []bans.Target{}, nil
	}
	return a.Store.AddBanTargets(ctx, out)
}

func (a *App) UpdateBan(ctx context.Context, t bans.Target) error {
	if err := t.Normalize(); err != nil {
		return err
	}
	return a.Store.UpdateBanTarget(ctx, t)
}

func (a *App) DeleteBans(ctx context.Context, ids []int64) error {
	return a.Store.DeleteBanTargets(ctx, ids)
}

func (a *App) BanHistory(ctx context.Context, id int64, days int) ([]store.BanEvent, []store.BanResult, error) {
	if days <= 0 {
		days = 30
	}
	return a.Store.BanHistory(ctx, id, time.Now().Add(-time.Duration(days)*24*time.Hour), 5000)
}
