package hub

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/model"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

type subWatch struct {
	key    string
	cancel context.CancelFunc
}

// syncSubscriptions (re)starts a watcher per subscription check whose
// settings changed and stops watchers of removed ones. Callers hold h.mu.
func (h *Hub) syncSubscriptions() {
	if h.ctx == nil {
		return
	}
	want := map[string]bool{}
	for _, c := range h.cfg.Checks {
		if c.Xray == nil || c.Xray.Subscription == "" || c.Paused {
			continue
		}
		want[c.ID] = true
		b, _ := json.Marshal(c)
		key := string(b)
		if w := h.subWatch[c.ID]; w != nil {
			if w.key == key {
				continue
			}
			w.cancel()
		}
		ctx, cancel := context.WithCancel(h.ctx)
		h.subWatch[c.ID] = &subWatch{key: key, cancel: cancel}
		go h.watchSubscription(ctx, c)
	}
	for id, w := range h.subWatch {
		if !want[id] {
			w.cancel()
			delete(h.subWatch, id)
			delete(h.subs, id)
		}
	}
}

func (h *Hub) watchSubscription(ctx context.Context, parent CheckConfig) {
	refresh := parent.Refresh.D()
	if refresh <= 0 {
		refresh = 10 * time.Minute
	}
	failures := 0
	for {
		failures = h.refreshSubscription(ctx, parent, failures)
		// A failed fetch is retried soon (5s, 10s, 20s…): a panel restart must
		// not leave the configs unmonitored for a whole refresh period.
		wait := refresh
		if failures > 0 {
			wait = min(refresh, 5*time.Second<<min(failures-1, 10))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// refreshSubscription fetches the subscription once and returns the updated
// count of consecutive failures. Until the first successful fetch the last
// good copy from disk is monitored, so a restart during a panel outage still
// checks every config.
func (h *Hub) refreshSubscription(ctx context.Context, parent CheckConfig, failures int) (n int) {
	defer func() {
		if r := recover(); r != nil {
			h.log.Error("subscription refresh crashed", "check", parent.ID, "panic", r)
			n = failures + 1
		}
	}()
	fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	entries, err := xray.FetchSubscriptionWith(fctx, h.httpc, parent.Xray.Subscription, fetchOptions(parent.Xray))
	cancel()
	if ctx.Err() != nil {
		return failures
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil {
		return failures
	}
	cache := h.subCachePath(parent.ID)
	name := parent.Name
	if name == "" {
		name = parent.ID
	}
	now := time.Now()
	m := meta{name: name, typ: "subscription", target: redactURL(parent.Xray.Subscription), severity: "warning"}
	if err != nil {
		failures++
		h.log.Warn("subscription fetch failed", "check", parent.ID, "attempt", failures, "err", err)
		if _, ok := h.subs[parent.ID]; !ok {
			if cached := loadSubCache(cache, parent.Xray.Subscription); len(cached) > 0 {
				h.subs[parent.ID] = h.expand(parent, cached)
				h.rebuild()
				h.log.Info("subscription restored from cache", "check", parent.ID, "configs", len(h.subs[parent.ID]))
			}
		}
		// One failed fetch is a blip; two in a row is worth a message.
		if failures >= 2 {
			h.transition("sub:"+parent.ID, model.KindDown, "",
				[]model.ProbeLine{{Probe: "hub", Name: "hub", Reason: "subscription", Error: err.Error()}}, m, now)
		}
		return failures
	}
	h.subs[parent.ID] = h.expand(parent, entries)
	h.transition("sub:"+parent.ID, model.KindOK, "", nil, m, now)
	h.rebuild()
	h.log.Info("subscription refreshed", "check", parent.ID, "configs", len(h.subs[parent.ID]))
	if err := saveSubCache(cache, parent.Xray.Subscription, entries); err != nil {
		h.log.Warn("subscription cache not saved", "check", parent.ID, "err", err)
	}
	return 0
}

type subCache struct {
	URL     string       `json:"url"`
	Entries []xray.Entry `json:"entries"`
}

func (h *Hub) subCachePath(id string) string {
	if h.cfg.DataDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(h.cfg.DataDir, "subscriptions", hex.EncodeToString(sum[:8])+".json")
}

func loadSubCache(path, url string) []xray.Entry {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c subCache
	if json.Unmarshal(b, &c) != nil || c.URL != url {
		return nil
	}
	return c.Entries
}

func saveSubCache(path, url string, entries []xray.Entry) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(subCache{URL: url, Entries: entries})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// fetchOptions shapes the subscription request from the check's settings.
func fetchOptions(x *checks.XrayParams) xray.FetchOptions {
	return xray.FetchOptions{UserAgent: x.UserAgent, HWID: x.HWID, Headers: x.Headers}
}

// SubPlanRow is one config of a subscription and what becomes of it: a
// check (Skip empty) or left out, and why: filter, exclude, protocol, stub,
// balancer, limit.
type SubPlanRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group,omitempty"`
	Config   string `json:"config,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Protocol string `json:"protocol"`
	Endpoint string `json:"endpoint"`
	Skip     string `json:"skip,omitempty"`

	entry xray.Entry
}

// planSubscription decides, for every entry, whether it becomes a check and
// under which id, name and group. IDs derive from the endpoint so they
// survive reordering and renaming in the panel, and renaming by the name
// template: configs sharing an endpoint (one CDN front, many SNIs) each get
// a suffix from their whole outbound, so none of them depends on the order
// either; exact duplicates are numbered. IDs are unique.
func (h *Hub) planSubscription(parent CheckConfig, entries []xray.Entry) []SubPlanRow {
	x := parent.Xray
	group := parent.Group
	if group == "" {
		group = parent.Name
	}
	var filter, exclude *regexp.Regexp
	if x.Filter != "" {
		filter = regexp.MustCompile(x.Filter) // validated in normalize
	}
	if x.Exclude != "" {
		exclude = regexp.MustCompile(x.Exclude)
	}
	rows := make([]SubPlanRow, len(entries))
	shared := map[string]int{}
	kept := 0
	for i, e := range entries {
		proto := e.Protocol
		if proto == "" {
			proto, _ = e.Outbound["protocol"].(string)
			proto = strings.ToLower(proto)
		}
		r := SubPlanRow{Name: e.Name, Config: cmp.Or(e.Config, e.Name), Tag: e.Tag, Protocol: proto, Endpoint: e.Endpoint, entry: e}
		switch {
		case filter != nil && !filter.MatchString(e.Name):
			r.Skip = "filter"
		case exclude != nil && exclude.MatchString(e.Name):
			r.Skip = "exclude"
		case len(x.Protocols) > 0 && !slices.ContainsFunc(x.Protocols, func(p string) bool { return strings.EqualFold(p, proto) }):
			r.Skip = "protocol"
		case !x.KeepStubs && xray.StubEndpoint(e.Endpoint):
			r.Skip = "stub"
		case x.Balancers == "first" && e.Member > 0:
			r.Skip = "balancer"
		case x.MaxConfigs > 0 && kept >= x.MaxConfigs:
			r.Skip = "limit"
		default:
			kept++
			shared[slug(e.Endpoint)]++
		}
		rows[i] = r
	}
	seen := map[string]bool{}
	n := 0
	for i := range rows {
		r := &rows[i]
		if r.Skip != "" {
			continue
		}
		n++
		e := r.entry
		id := parent.ID + "/" + slug(e.Endpoint)
		if shared[slug(e.Endpoint)] > 1 {
			b, _ := json.Marshal(e.Outbound) // map keys are sorted: stable
			sum := sha256.Sum256(b)
			id += "-" + hex.EncodeToString(sum[:3])
		}
		for k, base := 2, id; seen[id]; k++ {
			id = fmt.Sprintf("%s-%d", base, k)
		}
		seen[id] = true
		r.ID = id
		r.Name = subName(x.NameTemplate, e, r.Config, r.Protocol, n)
		r.Group = subGroup(x.GroupBy, e, r.Config, r.Protocol, group)
	}
	return rows
}

// expand turns subscription entries into one check per kept config.
func (h *Hub) expand(parent CheckConfig, entries []xray.Entry) []CheckConfig {
	var out []CheckConfig
	for _, r := range h.planSubscription(parent, entries) {
		if r.Skip != "" {
			continue
		}
		c := parent
		x := *parent.Xray
		x.Subscription, x.UserAgent, x.Filter, x.Link, x.Outbound = "", "", "", "", r.entry.Outbound
		x.SubscriptionOptions = checks.SubscriptionOptions{}
		c.Xray = &x
		c.ID, c.Name, c.Group, c.parent = r.ID, r.Name, r.Group, parent.ID
		c = h.cfg.withDefaults(c)
		c.target = strings.ToUpper(r.Protocol) + " · " + r.Endpoint
		out = append(out, c)
	}
	return out
}

// countryFlag finds the first flag emoji (a pair of regional indicators).
func countryFlag(s string) string {
	rs := []rune(s)
	for i := 0; i+1 < len(rs); i++ {
		if isRegional(rs[i]) && isRegional(rs[i+1]) {
			return string(rs[i : i+2])
		}
	}
	return ""
}

func isRegional(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

func splitEndpoint(ep string) (host, port string) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return ep, ""
	}
	return host, port
}

var spaces = regexp.MustCompile(`\s{2,}`)

// subName fills the name template; an empty template keeps the config's name.
func subName(tpl string, e xray.Entry, config, proto string, n int) string {
	if tpl == "" {
		return e.Name
	}
	host, port := splitEndpoint(e.Endpoint)
	out := strings.NewReplacer(
		"{name}", e.Name, "{config}", config, "{tag}", e.Tag, "{protocol}", strings.ToUpper(proto),
		"{host}", host, "{port}", port, "{endpoint}", e.Endpoint,
		"{country}", countryFlag(cmp.Or(e.Name, config)), "{n}", fmt.Sprint(n),
	).Replace(tpl)
	out = strings.TrimSpace(spaces.ReplaceAllString(out, " "))
	return cmp.Or(out, e.Name)
}

// subGroup picks the group a config shows under.
func subGroup(by string, e xray.Entry, config, proto, fallback string) string {
	var g string
	switch by {
	case "config":
		g = config
	case "country":
		g = countryFlag(cmp.Or(e.Name, config))
	case "protocol":
		g = strings.ToUpper(proto)
	case "host":
		g, _ = splitEndpoint(e.Endpoint)
	}
	return cmp.Or(g, fallback)
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func redactURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return u[:i+3] + rest[:j] + "/…"
		}
	}
	return u
}

// PreviewSubscription fetches a subscription the way its check would and
// tells what becomes of every config, without saving or monitoring anything.
func (h *Hub) PreviewSubscription(ctx context.Context, parent CheckConfig) ([]SubPlanRow, error) {
	if parent.Xray == nil || strings.TrimSpace(parent.Xray.Subscription) == "" {
		return nil, fmt.Errorf("subscription URL is empty")
	}
	x := *parent.Xray
	x.Subscription = strings.TrimSpace(x.Subscription)
	if err := normalizeSubscription(&x); err != nil {
		return nil, err
	}
	parent.Xray = &x
	if parent.ID == "" {
		parent.ID = "sub"
	}
	fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	entries, err := xray.FetchSubscriptionWith(fctx, h.httpc, x.Subscription, fetchOptions(&x))
	if err != nil {
		return nil, err
	}
	return h.planSubscription(parent, entries), nil
}
