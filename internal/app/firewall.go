package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/fw"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

const (
	fwSettingsKey = "firewall"
	fwListPrefix  = "firewall_list:"
	// fwMaxEntries caps one category: an nft set this large still loads in
	// well under a second, a bigger one is a list gone wrong.
	fwMaxEntries = 300_000
)

// FirewallSettings is the central firewall: its categories and how lists
// are kept.
type FirewallSettings struct {
	Paused     bool          `json:"paused,omitempty"`
	Categories []fw.Category `json:"categories"`
	// Every is how often lists are fetched again (default 24h, 1h..7d).
	Every checks.Duration `json:"every,omitempty"`
	// MaxChange refuses a new list that differs from the one in force by
	// more than this share (default 0.5 = ±50%); "update now" with force
	// takes it anyway.
	MaxChange float64 `json:"max_change,omitempty"`
	// Allow: addresses no category may cover, on every server.
	Allow []string `json:"allow,omitempty"`
	// LogOnlyPorts: hits on these ports are only counted (default [443]).
	LogOnlyPorts *[]int `json:"log_only_ports,omitempty"`
	// ConfirmSeconds: an agent that cannot reach the hub this long after a
	// change removes its table (default 60, 15..600).
	ConfirmSeconds int `json:"confirm_seconds,omitempty"`
}

func (s *FirewallSettings) every() time.Duration {
	if s.Every.D() <= 0 {
		return 24 * time.Hour
	}
	return s.Every.D()
}

func (s *FirewallSettings) maxChange() float64 {
	if s.MaxChange <= 0 {
		return 0.5
	}
	return s.MaxChange
}

func (s *FirewallSettings) logOnly() []int {
	if s.LogOnlyPorts == nil {
		return []int{443}
	}
	return *s.LogOnlyPorts
}

func (s *FirewallSettings) confirm() int {
	if s.ConfirmSeconds <= 0 {
		return 60
	}
	return s.ConfirmSeconds
}

func (s *FirewallSettings) validate() error {
	seen := map[string]bool{}
	for i := range s.Categories {
		c := &s.Categories[i]
		if err := c.Validate(); err != nil {
			return err
		}
		if seen[c.ID] {
			return fmt.Errorf("category %s twice", c.ID)
		}
		seen[c.ID] = true
	}
	switch {
	case len(s.Categories) > 32:
		return errors.New("at most 32 categories")
	case s.Every.D() != 0 && (s.Every.D() < time.Hour || s.Every.D() > 7*24*time.Hour):
		return errors.New("every must be 1h..7d")
	case s.MaxChange < 0 || s.MaxChange > 10:
		return errors.New("max_change must be 0..10")
	case s.ConfirmSeconds != 0 && (s.ConfirmSeconds < 15 || s.ConfirmSeconds > 600):
		return errors.New("confirm_seconds must be 15..600")
	}
	for _, a := range s.Allow {
		if _, err := fw.ParsePrefix(a); err != nil {
			return fmt.Errorf("allow %q is no address", a)
		}
	}
	if s.LogOnlyPorts != nil {
		for _, p := range *s.LogOnlyPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("log-only port %d", p)
			}
		}
	}
	return nil
}

// FirewallList is one category's list in force and how its last update went.
type FirewallList struct {
	Prefixes []string          `json:"prefixes"`
	Updated  time.Time         `json:"updated,omitzero"` // when Prefixes were taken
	Tried    time.Time         `json:"tried,omitzero"`   // the last update, taken or not
	Sources  []fw.SourceResult `json:"sources,omitempty"`
	Dropped  fw.Dropped        `json:"dropped"`
	Error    string            `json:"error,omitempty"` // the last update was not taken: why
}

// fwRun is the firewall's background state.
type fwRun struct {
	mu      sync.Mutex
	running bool
	fetch   *fw.Fetcher // replaced by tests
}

func (a *App) FirewallSettings(ctx context.Context) (FirewallSettings, error) {
	var s FirewallSettings
	found, err := a.Store.GetSetting(ctx, fwSettingsKey, &s)
	if err != nil {
		return s, err
	}
	if !found || s.Categories == nil {
		s.Categories = fw.Defaults()
	}
	return s, nil
}

// SetFirewallSettings saves the settings and puts what changed in force.
func (a *App) SetFirewallSettings(ctx context.Context, s FirewallSettings) error {
	if s.Categories == nil {
		s.Categories = []fw.Category{}
	}
	if err := s.validate(); err != nil {
		return invalid(err)
	}
	if err := a.Store.PutSetting(ctx, fwSettingsKey, s); err != nil {
		return err
	}
	return a.compileFirewall(ctx)
}

func (a *App) firewallList(ctx context.Context, id string) (FirewallList, error) {
	var l FirewallList
	_, err := a.Store.GetSetting(ctx, fwListPrefix+id, &l)
	return l, err
}

// pollFirewall puts the lists in force at start, then fetches due ones and
// recompiles (servers come and go: what is ours changes) every 5 minutes.
func (a *App) pollFirewall(ctx context.Context) {
	if err := a.compileFirewall(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("firewall", "err", err)
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := a.UpdateFirewall(ctx, nil, false, false); err != nil && ctx.Err() == nil {
			a.Log.Error("firewall update", "err", err)
		}
	}
}

// FirewallUpdate is how one category's update went.
type FirewallUpdate struct {
	Category string `json:"category"`
	Taken    bool   `json:"taken"`
	Count    int    `json:"count"`
	Error    string `json:"error,omitempty"`
}

// UpdateFirewall fetches the enabled categories in ids (nil: every enabled
// one) that are due, or all of them with now. force takes a list the
// ±max_change check would refuse.
func (a *App) UpdateFirewall(ctx context.Context, ids []string, now, force bool) ([]FirewallUpdate, error) {
	a.fw.mu.Lock()
	if a.fw.running {
		a.fw.mu.Unlock()
		return nil, invalid(errors.New("an update is already running"))
	}
	a.fw.running = true
	a.fw.mu.Unlock()
	defer func() { a.fw.mu.Lock(); a.fw.running = false; a.fw.mu.Unlock() }()

	set, err := a.FirewallSettings(ctx)
	if err != nil {
		return nil, err
	}
	var out []FirewallUpdate
	if !set.Paused || now {
		for _, c := range set.Categories {
			if !c.Enabled && !now || ids != nil && !slices.Contains(ids, c.ID) {
				continue
			}
			l, err := a.firewallList(ctx, c.ID)
			if err != nil {
				return out, err
			}
			if !now && !l.Tried.IsZero() && time.Since(l.Tried) < set.every() {
				continue
			}
			u := a.updateCategory(ctx, c, &l, set, force)
			if err := a.Store.PutSetting(ctx, fwListPrefix+c.ID, l); err != nil {
				return out, err
			}
			out = append(out, u)
			if u.Error != "" {
				a.sendFirewallNotice(ctx, "list", c.Name, u.Error)
			}
		}
	}
	return out, a.compileFirewall(ctx)
}

// updateCategory fetches c into l, or leaves l's prefixes and says why not.
func (a *App) updateCategory(ctx context.Context, c fw.Category, l *FirewallList, set FirewallSettings, force bool) FirewallUpdate {
	u := FirewallUpdate{Category: c.ID}
	l.Tried = time.Now()
	f := a.fw.fetch
	if f == nil {
		f = &fw.Fetcher{}
	}
	fctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	raw, res, err := f.Fetch(fctx, c)
	l.Sources = res
	if err != nil {
		l.Error, u.Error = err.Error(), err.Error()
		return u
	}
	clean, dropped := fw.Clean(raw, a.ownAddrs(), allowPrefixes(set.Allow))
	clean = fw.Merge(clean)
	switch {
	case len(clean) > fwMaxEntries:
		err = fmt.Errorf("%d entries, more than %d", len(clean), fwMaxEntries)
	case !force:
		err = fw.Change(len(l.Prefixes), len(clean), set.maxChange())
	}
	if err != nil {
		l.Error, u.Error = "not taken: "+err.Error(), "not taken: "+err.Error()
		return u
	}
	l.Prefixes = make([]string, len(clean))
	for i, p := range clean {
		l.Prefixes[i] = p.String()
	}
	for _, r := range res {
		dropped.Excepted += r.Dropped
	}
	l.Updated, l.Dropped, l.Error = l.Tried, dropped, ""
	u.Taken, u.Count = true, len(clean)
	return u
}

// ownAddrs are the addresses no list may cover: every server and probe
// the hub knows, the panel's nodes, the hub's public address.
func (a *App) ownAddrs() []netip.Addr {
	out := a.Hub.OwnAddrs()
	for _, n := range a.NodeRefs() {
		for _, s := range append(slices.Clone(n.IPs), n.Address) {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip.Unmap())
			}
		}
	}
	if u, err := url.Parse(a.Hub.Config().PublicURL); err == nil {
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

func allowPrefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if p, err := fw.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// compileFirewall builds the policy servers get from the lists in force,
// cleaned again (a server added since the update is ours now too).
func (a *App) compileFirewall(ctx context.Context) error {
	set, err := a.FirewallSettings(ctx)
	if err != nil {
		return err
	}
	if set.Paused {
		a.Hub.SetFirewallPolicy(nil)
		return nil
	}
	pol := &hub.FirewallPolicy{LogOnlyPorts: set.logOnly(), Allow: set.Allow, ConfirmSeconds: set.confirm()}
	own, allow := a.ownAddrs(), allowPrefixes(set.Allow)
	for _, c := range set.Categories {
		if !c.Enabled {
			continue
		}
		l, err := a.firewallList(ctx, c.ID)
		if err != nil {
			return err
		}
		var ps []netip.Prefix
		for _, s := range l.Prefixes {
			if p, err := fw.ParsePrefix(s); err == nil {
				ps = append(ps, p)
			}
		}
		// Hand-typed prefixes take effect at once, without a fetch.
		for _, s := range c.CIDRs {
			if p, err := fw.ParsePrefix(s); err == nil {
				ps = append(ps, p)
			}
		}
		ps, _ = fw.Clean(ps, own, allow)
		v4, v6 := fw.Split(fw.Merge(ps))
		pol.Sets = append(pol.Sets, proto.FirewallSet{Name: c.ID, Action: c.Action, AllPorts: c.AllPorts, V4: v4, V6: v6,
			Dir: c.Dir, Ports: c.Ports, Match: c.Match, AnyAddr: c.AnyAddr()})
	}
	a.Hub.SetFirewallPolicy(pol)
	return nil
}

// FirewallView is the Firewall page.
type FirewallView struct {
	Settings   FirewallSettings     `json:"settings"`
	Lists      map[string]ListView  `json:"lists"`
	Servers    []FirewallServerView `json:"servers"`
	OwnCount   int                  `json:"own_count"` // addresses protected from every list
	Defaults   []fw.Category        `json:"defaults"`
	LogOnlyDef []int                `json:"log_only_default"`
}

// ListView is a list without its prefixes.
type ListView struct {
	V4      int               `json:"v4"`
	V6      int               `json:"v6"`
	Updated time.Time         `json:"updated,omitzero"`
	Tried   time.Time         `json:"tried,omitzero"`
	Next    time.Time         `json:"next,omitzero"`
	Sources []fw.SourceResult `json:"sources,omitempty"`
	Dropped fw.Dropped        `json:"dropped"`
	Error   string            `json:"error,omitempty"`
}

// FirewallServerView is one server agent's part.
type FirewallServerView struct {
	ID      string             `json:"id"`
	Name    string             `json:"name"`
	Region  string             `json:"region,omitempty"`
	Online  bool               `json:"online"`
	Managed bool               `json:"managed,omitempty"`
	Config  *hub.ProbeFirewall `json:"config,omitempty"`
	State   *hub.FirewallView  `json:"state,omitempty"`
}

func (a *App) Firewall(ctx context.Context) (FirewallView, error) {
	set, err := a.FirewallSettings(ctx)
	if err != nil {
		return FirewallView{}, err
	}
	v := FirewallView{Settings: set, Lists: map[string]ListView{}, Defaults: fw.Defaults(), LogOnlyDef: []int{443}}
	for _, c := range set.Categories {
		l, err := a.firewallList(ctx, c.ID)
		if err != nil {
			return v, err
		}
		lv := ListView{Updated: l.Updated, Tried: l.Tried, Sources: l.Sources, Dropped: l.Dropped, Error: l.Error}
		// What is in force: the list plus the hand-typed prefixes, merged.
		var ps []netip.Prefix
		for _, x := range append(slices.Clone(l.Prefixes), c.CIDRs...) {
			if p, err := fw.ParsePrefix(x); err == nil {
				ps = append(ps, p)
			}
		}
		for _, p := range fw.Merge(ps) {
			if p.Addr().Is4() {
				lv.V4++
			} else {
				lv.V6++
			}
		}
		if c.Enabled && !set.Paused {
			lv.Next = l.Tried.Add(set.every())
			if l.Tried.IsZero() {
				lv.Next = time.Now()
			}
		}
		v.Lists[c.ID] = lv
	}
	snap := a.Hub.Snapshot()
	byID := map[string]hub.ProbeStatus{}
	for _, p := range snap.Probes {
		byID[p.ID] = p
	}
	for _, p := range a.Probes() {
		if p.Virtual() || p.Checker() {
			continue
		}
		st := byID[p.ID]
		v.Servers = append(v.Servers, FirewallServerView{ID: p.ID, Name: p.Name, Region: st.Region, Online: st.Online, Managed: p.Managed, Config: p.Firewall, State: st.Firewall})
	}
	sort.Slice(v.Servers, func(i, j int) bool { return v.Servers[i].Name < v.Servers[j].Name })
	v.OwnCount = len(a.ownAddrs())
	return v, nil
}

// FirewallPrefixes is a category's list in force, for download.
func (a *App) FirewallPrefixes(ctx context.Context, id string) ([]string, error) {
	l, err := a.firewallList(ctx, id)
	return l.Prefixes, err
}

// SetServersFirewall turns the firewall on or off on servers, keeping
// each one's other firewall settings; categories (non-nil) replaces the
// ones they take.
func (a *App) SetServersFirewall(ctx context.Context, ids []string, enabled bool, categories []string) error {
	if len(ids) == 0 || len(ids) > 1000 {
		return invalid(errors.New("pick 1..1000 servers"))
	}
	items := map[string]ProbeItem{}
	for _, p := range a.Probes() {
		items[p.ID] = p
	}
	for _, id := range ids {
		p, ok := items[id]
		if !ok {
			return fmt.Errorf("%w: server %s", ErrNotFound, id)
		}
		if p.Managed {
			return fmt.Errorf("%w: %s", ErrManaged, id)
		}
		if p.Virtual() || p.Checker() {
			return invalid(fmt.Errorf("%s: the firewall is only for our servers' agents", id))
		}
	}
	for _, id := range ids {
		var cfg hub.ProbeConfig
		if err := a.Store.GetObject(ctx, kindProbe, id, &cfg); err != nil {
			return err
		}
		f := hub.ProbeFirewall{}
		if cfg.Firewall != nil {
			f = *cfg.Firewall
		}
		f.Enabled = enabled
		if categories != nil {
			f.Categories = categories
		}
		cfg.Firewall = &f
		if _, err := a.SaveProbe(ctx, cfg, false); err != nil {
			return err
		}
	}
	return nil
}

// sendFirewallNotice sends a firewall notice to Telegram, if configured.
func (a *App) sendFirewallNotice(ctx context.Context, kind, name, detail string) {
	a.mu.Lock()
	tg := a.tg
	a.mu.Unlock()
	if tg == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := tg.NotifyFirewall(sctx, notify.FirewallNotice{Kind: kind, Name: name, Detail: detail, At: time.Now()}); err != nil {
		a.Log.Warn("firewall: send", "err", err)
	}
}

// firewallProblem tells Telegram of a server whose firewall failed to
// apply or removed itself.
func (a *App) firewallProblem(id, name string, st proto.FirewallStatus) {
	ctx := a.ctx
	if ctx == nil {
		return
	}
	if st.Reverted != "" {
		a.sendFirewallNotice(ctx, "reverted", name, st.Reverted)
	} else {
		a.sendFirewallNotice(ctx, "error", name, st.Error)
	}
}
