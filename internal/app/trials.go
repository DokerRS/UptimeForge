package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	// The client comes from the same snapshot as the rule, and the actions
	// below use it too: Remnawave removed or moved mid-round must neither
	// crash the hub nor send the disable to another panel.
	c, ok := panelClient(cfg)
	if !ok {
		return
	}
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
	// The trials disabled in this round: a trial with two devices the earlier
	// account had is two cases, and the second must not disable it again.
	disabled := map[int64]bool{}
	for _, k := range cases {
		if disabled[k.Trial.ID] {
			k.Trial.Status = "DISABLED"
		}
		ok, err := a.trialAct(ctx, at, c, rule, k)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			disabled[k.Trial.ID] = true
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

// trialAct stores a case and acts on it once through the round's client c: in
// disable mode it disables the trial and then closes its connections (a
// refused disable closes nothing); the previous account is never touched. A
// trial on a device where another account is active and paid is spared
// (action "spared"); one the panel has disabled already is not disabled again
// (action "already_disabled"). Then the card goes out. disabled tells the
// panel took the disable; the error returned is the store's: the case is not
// acted on.
func (a *App) trialAct(ctx context.Context, at time.Time, c *remnawave.Client, rule trials.Rule, k trials.Case) (disabled bool, _ error) {
	disable := rule.Mode == trials.ModeDisable
	action := "notify"
	switch {
	case disable && k.Trial.Status == "DISABLED":
		disable, action = false, "already_disabled"
	case disable && rule.Spares(k):
		disable, action = false, "spared" // reported, never disabled
	case disable:
		action = "" // until the panel answers
	}
	tc := store.TrialCase{At: at, Trial: k.Trial.ID, Previous: k.Previous.ID, Hash: k.Hash, Others: k.Others,
		Platform: k.Device.Platform, Model: k.Device.Model, OS: k.Device.OSVersion, DeviceAt: k.Device.CreatedAt,
		Action: action, TrialName: k.Trial.Username, PreviousName: k.Previous.Username}
	added, err := a.Store.AddTrialCase(ctx, tc)
	if err != nil {
		a.Log.Warn("trials: store a case", "user", k.Trial.ID, "err", err)
		return false, fmt.Errorf("store a case: %w", err)
	}
	r := &a.trials
	r.mu.Lock()
	r.keys[trialKey(k.Trial.ID, k.Hash)] = true
	r.mu.Unlock()
	if !added {
		return false, nil // stored before: acted on already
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
		actx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := c.DisableUser(actx, k.Trial.ID); err != nil {
			n.Action, n.Error = "disable_failed", err.Error()
		} else {
			n.Action, n.Trial.Status, disabled = "disable", "DISABLED", true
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
			return disabled, nil
		}
		send = tg.NotifyTrial
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := send(sctx, n); err != nil {
		a.Log.Warn("trials: send a card", "user", k.Trial.ID, "err", err)
	}
	return disabled, nil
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

// TrialDevice is one account on a device, for the admin who follows a case.
// The raw HWID and the address are read live from the panel and never stored
// or logged.
type TrialDevice struct {
	User      int64     `json:"user"`
	Username  string    `json:"username"`
	Status    string    `json:"status"`
	HWID      string    `json:"hwid"`
	Platform  string    `json:"platform,omitempty"`
	OS        string    `json:"os,omitempty"`
	Model     string    `json:"model,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	IP        string    `json:"ip,omitempty"`
	Created   time.Time `json:"created"`
}

// TrialHWIDView is every account that has the device with this hash.
type TrialHWIDView struct {
	Hash    string        `json:"hash"`
	Devices []TrialDevice `json:"devices"`
}

var errNoRemnawave = errors.New("Remnawave is not configured")

// TrialHWID reads the panel and lists every account on the device whose HWID
// hashes to hash, oldest record first.
func (a *App) TrialHWID(ctx context.Context, hash string) (TrialHWIDView, error) {
	v := TrialHWIDView{Hash: hash, Devices: []TrialDevice{}}
	c, ok := a.abuseClient()
	if !ok {
		return v, invalid(errNoRemnawave)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	hw, err := c.HWIDDevices(ctx)
	if err != nil {
		return v, err
	}
	var found []remnawave.HWIDDevice
	for _, d := range hw {
		if trials.HashHWID(d.HWID) == hash {
			found = append(found, d)
		}
	}
	if len(found) == 0 {
		return v, nil
	}
	list, err := c.AbuseUsers(ctx)
	if err != nil {
		return v, err
	}
	byID := make(map[int64]remnawave.UserBrief, len(list))
	for _, u := range list {
		byID[u.ID] = u
	}
	slices.SortStableFunc(found, func(x, y remnawave.HWIDDevice) int { return x.CreatedAt.Compare(y.CreatedAt) })
	for _, d := range found {
		u := byID[d.UserID]
		v.Devices = append(v.Devices, TrialDevice{User: d.UserID, Username: u.Username, Status: u.Status, HWID: d.HWID, Platform: d.Platform,
			OS: d.OSVersion, Model: d.Model, UserAgent: d.UserAgent, IP: d.RequestIP, Created: d.CreatedAt})
	}
	return v, nil
}

// TrialDisable disables an account by hand and closes its connections, as the
// watch does. It is no case action: the stored cases are not touched.
func (a *App) TrialDisable(ctx context.Context, id int64) error {
	c, ok := a.abuseClient()
	if !ok {
		return invalid(errNoRemnawave)
	}
	if err := c.DisableUser(ctx, id); err != nil {
		return err
	}
	return c.DropUserConnections(ctx, []int64{id})
}

// TrialEnable enables an account by hand.
func (a *App) TrialEnable(ctx context.Context, id int64) error {
	c, ok := a.abuseClient()
	if !ok {
		return invalid(errNoRemnawave)
	}
	return c.EnableUser(ctx, id)
}

// TrialProfileCount is how many panel accounts look like one profile.
type TrialProfileCount struct {
	Profile trials.Profile `json:"profile"`
	Users   int            `json:"users"`
}

// TrialProfilesPreview counts the panel's accounts per profile with the
// current rule's tolerance, so the admin sees what a profile would match
// before saving it.
func (a *App) TrialProfilesPreview(ctx context.Context) ([]TrialProfileCount, error) {
	cfg := a.Hub.Config()
	c, ok := panelClient(cfg) // the rule and the client of one snapshot
	if !ok {
		return nil, invalid(errNoRemnawave)
	}
	rule := cfg.Remnawave.Trials.Effective()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	list, err := c.AbuseUsers(ctx)
	if err != nil {
		return nil, err
	}
	fallback := 0
	for _, u := range list {
		if u.DeviceLimit == nil {
			if fallback, err = c.FallbackDeviceLimit(ctx); err != nil {
				return nil, err
			}
			break
		}
	}
	out := make([]TrialProfileCount, len(rule.Profiles))
	for i, p := range rule.Profiles {
		out[i].Profile = p
		one := trials.Rule{Profiles: []trials.Profile{p}, Tolerance: rule.Tolerance}
		for _, u := range list {
			limit := fallback
			if u.DeviceLimit != nil {
				limit = *u.DeviceLimit
			}
			if one.IsTrial(trials.User{DeviceLimit: limit, TrafficBytes: u.TrafficBytes, CreatedAt: u.CreatedAt, ExpireAt: u.ExpireAt}) {
				out[i].Users++
			}
		}
	}
	return out, nil
}
