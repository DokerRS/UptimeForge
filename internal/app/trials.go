package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
	"github.com/wh3r3ar3you/uptimeforge/internal/store"
	"github.com/wh3r3ar3you/uptimeforge/internal/trials"
)

const (
	trialsFirst     = 30 * time.Second
	trialsCasesKeep = 30 * 24 * time.Hour
	trialsCasesMax  = 500
)

// trialsRun is the repeat-trial watch: the cases already acted on and how the
// last round went.
type trialsRun struct {
	mu     sync.Mutex
	keys   map[string]bool // "<trial>/<hwid hash>" of every stored case
	loaded bool
	last   time.Time
	err    string
	// notify sends a card (the Telegram notifier; tests replace it).
	notify func(context.Context, notify.TrialNotice) error
}

func trialKey(user int64, hash string) string { return fmt.Sprint(user, "/", hash) }

// pollTrials runs a round 30 s after start, then every remnawave.trials.interval
// (read again each time: a settings change applies from the next round).
func (a *App) pollTrials(ctx context.Context) {
	wait := trialsFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		a.trialsRound(ctx, time.Now().UTC())
		wait = (*trials.Rule)(nil).Effective().Interval.D()
		if cfg := a.Hub.Config(); cfg.Remnawave != nil {
			wait = cfg.Remnawave.Trials.Effective().Interval.D()
		}
	}
}

// trialsRound reads the panel's users and devices once and acts on every new
// case. A failing read acts on nothing: a partial list would miss the earlier
// account and call a returning client new, or the other way round.
func (a *App) trialsRound(ctx context.Context, at time.Time) {
	cfg := a.Hub.Config()
	if cfg.Remnawave == nil {
		return
	}
	rule := cfg.Remnawave.Trials.Effective()
	if rule.Mode == trials.ModeOff {
		return
	}
	r := &a.trials
	fail := func(err error) {
		a.Log.Warn("trials: read the panel", "err", err)
		r.mu.Lock()
		r.last, r.err = at, err.Error()
		r.mu.Unlock()
	}
	if err := a.trialsLoad(ctx); err != nil {
		fail(fmt.Errorf("load the stored cases: %w", err))
		return
	}
	c, _ := a.abuseClient()
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	list, err := c.AbuseUsers(rctx)
	var devs []trials.Device
	if err == nil {
		var hw []remnawave.HWIDDevice
		hw, err = c.HWIDDevices(rctx)
		for _, d := range hw {
			devs = append(devs, trials.Device{HWID: d.HWID, UserID: d.UserID, Platform: d.Platform, OSVersion: d.OSVersion, Model: d.Model, CreatedAt: d.CreatedAt})
		}
	}
	fallback := 0
	if err == nil {
		for _, u := range list {
			if u.DeviceLimit == nil {
				fallback, err = c.FallbackDeviceLimit(rctx)
				break
			}
		}
	}
	cancel()
	if err != nil {
		fail(err)
		return
	}
	users := make(map[int64]trials.User, len(list))
	for _, u := range list {
		limit := fallback
		if u.DeviceLimit != nil {
			limit = *u.DeviceLimit
		}
		users[u.ID] = trials.User{ID: u.ID, Username: u.Username, TelegramID: u.TelegramID, Status: u.Status, Tag: u.Tag,
			DeviceLimit: limit, TrafficBytes: u.TrafficBytes, CreatedAt: u.CreatedAt, ExpireAt: u.ExpireAt}
	}
	ab := cfg.Remnawave.Abuse.Effective()
	allow := trials.Allow{Users: ab.AllowUsers, Tags: ab.AllowTags}
	r.mu.Lock()
	keys := r.keys
	cases := trials.Find(rule, devs, users, allow, at, func(user int64, hash string) bool { return keys[trialKey(user, hash)] })
	r.mu.Unlock()

	var errs []error
	for _, k := range cases {
		if err := a.trialAct(ctx, at, rule, k); err != nil {
			errs = append(errs, err)
		}
	}
	r.mu.Lock()
	r.last, r.err = at, ""
	if err := errors.Join(errs...); err != nil {
		r.err = err.Error()
	}
	r.mu.Unlock()
}

// trialsLoad reads the stored cases once; until it succeeds nothing is acted on.
func (a *App) trialsLoad(ctx context.Context) error {
	r := &a.trials
	r.mu.Lock()
	loaded := r.loaded
	r.mu.Unlock()
	if loaded {
		return nil
	}
	keys, err := a.Store.TrialCaseKeys(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if !r.loaded {
		r.keys, r.loaded = keys, true
	}
	r.mu.Unlock()
	return nil
}

// trialAct stores a case and acts on it once: in disable mode it disables the
// trial and then closes its connections (a refused disable closes nothing);
// the previous account is never touched. A trial whose earlier
// account is active and paid is spared (action "spared"). Then the card goes out. The error
// returned is the store's: the case is not acted on.
func (a *App) trialAct(ctx context.Context, at time.Time, rule trials.Rule, k trials.Case) error {
	disable := rule.Mode == trials.ModeDisable && k.Trial.Status != "DISABLED"
	action := "notify"
	if disable && rule.Spares(k) {
		disable, action = false, "spared" // reported, never disabled
	} else if disable {
		action = "" // until the panel answers
	}
	tc := store.TrialCase{At: at, Trial: k.Trial.ID, Previous: k.Previous.ID, Hash: k.Hash, Others: k.Others,
		Platform: k.Device.Platform, Model: k.Device.Model, OS: k.Device.OSVersion, DeviceAt: k.Device.CreatedAt,
		Action: action, TrialName: k.Trial.Username, PreviousName: k.Previous.Username}
	added, err := a.Store.AddTrialCase(ctx, tc)
	if err != nil {
		a.Log.Warn("trials: store a case", "user", k.Trial.ID, "err", err)
		return fmt.Errorf("store a case: %w", err)
	}
	r := &a.trials
	r.mu.Lock()
	r.keys[trialKey(k.Trial.ID, k.Hash)] = true
	r.mu.Unlock()
	if !added {
		return nil // stored before: acted on already
	}
	// From here on the case is stored as acted on: a shutdown must not cut
	// the disable, its record or the card short, or the case would stay
	// half-done forever. Each step has its own timeout instead.
	ctx = context.WithoutCancel(ctx)

	n := notify.TrialNotice{Action: action,
		Trial: notify.TrialUser{ID: k.Trial.ID, Username: k.Trial.Username, TelegramID: k.Trial.TelegramID, Status: k.Trial.Status, CreatedAt: k.Trial.CreatedAt},
		Previous: notify.TrialUser{ID: k.Previous.ID, Username: k.Previous.Username, TelegramID: k.Previous.TelegramID, Status: k.Previous.Status,
			Paid: !rule.IsTrial(k.Previous), CreatedAt: k.Previous.CreatedAt},
		Others: k.Others, Platform: k.Device.Platform, Model: k.Device.Model, OS: k.Device.OSVersion, AddedAt: k.Device.CreatedAt}
	if disable {
		c, _ := a.abuseClient()
		actx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := c.DisableUser(actx, k.Trial.ID); err != nil {
			n.Action, n.Error = "disable_failed", err.Error()
		} else {
			n.Action, n.Trial.Status = "disable", "DISABLED"
			if derr := c.DropUserConnections(actx, []int64{k.Trial.ID}); derr != nil {
				a.Log.Warn("trials: close the connections of a disabled trial", "user", k.Trial.ID, "err", derr)
				n.Error = derr.Error()
			}
		}
		cancel()
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := a.Store.SetTrialAction(sctx, k.Trial.ID, k.Hash, n.Action, n.Error); err != nil {
			a.Log.Warn("trials: store the action", "user", k.Trial.ID, "err", err)
		}
		cancel()
	}
	send := a.trials.notify
	if send == nil {
		a.mu.Lock()
		tg := a.tg
		a.mu.Unlock()
		if tg == nil {
			return nil
		}
		send = tg.NotifyTrial
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := send(sctx, n); err != nil {
		a.Log.Warn("trials: send a card", "user", k.Trial.ID, "err", err)
	}
	return nil
}

// TrialsView is the Trials tab: how the last round went and the cases of the
// last 30 days, newest first.
type TrialsView struct {
	Mode  string            `json:"mode"`
	At    time.Time         `json:"at,omitzero"`
	Error string            `json:"error,omitempty"`
	Cases []store.TrialCase `json:"cases"`
}

func (a *App) TrialCases(ctx context.Context) TrialsView {
	v := TrialsView{Mode: trials.ModeOff, Cases: []store.TrialCase{}}
	if cfg := a.Hub.Config(); cfg.Remnawave != nil {
		v.Mode = cfg.Remnawave.Trials.Effective().Mode
	}
	r := &a.trials
	r.mu.Lock()
	v.At, v.Error = r.last, r.err
	r.mu.Unlock()
	cases, err := a.Store.TrialCases(ctx, time.Now().Add(-trialsCasesKeep), trialsCasesMax)
	if err != nil {
		if v.Error == "" {
			v.Error = "read the stored cases: " + err.Error()
		}
		return v
	}
	if cases != nil {
		v.Cases = cases
	}
	return v
}
