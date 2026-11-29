package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/statusrelay"
)

// The status relay pusher: every status_relay.interval the hub builds each
// published page's public JSON (with the builder its own public route
// uses) and PUTs it to the relay when it changed since the last accepted
// push, or when that push is older than relayHeartbeat, so the relay never
// calls a quiet page stale. A page removed on the hub, or dropped from
// status_relay.pages, is DELETEd from the relay. Nothing is remembered of
// bodies across a restart: the first round pushes every page.
//
// A page's push is retried at the next round whatever went wrong; the log
// gets one line per change of a page's state, never the body or the secret.

const (
	relayFirst     = 30 * time.Second // the first round after start: let checks report first
	relayHeartbeat = 2 * time.Minute
	relayTimeout   = 10 * time.Second
	relayConflicts = 3   // 409s in a row before they are worth a warning
	relayErrLen    = 200 // longest error text kept from the relay
	relayKnownKey  = "status_relay_pushed"
)

// StatusBuilder builds the public JSON of a status page exactly as the
// hub's /api/public/status/{slug} answers it; an error wrapping ErrNotFound
// means there is no such page.
type StatusBuilder func(ctx context.Context, slug string) (map[string]any, error)

// Status relay page states.
const (
	RelayOK        = "ok"
	RelayRetry     = "retry"     // 409, not newer than the relay's last push: pushed again next round
	RelayTransient = "transient" // no answer, 408, 429, 5xx: tried again next round
	RelayError     = "error"     // 401, 403, 413, 507, a 429 for bad signatures...: the admin has to fix something
)

// StatusRelayState is what the settings card shows. It never holds the
// secret.
type StatusRelayState struct {
	Configured bool              `json:"configured"`
	URL        string            `json:"url,omitempty"`
	Pages      []string          `json:"pages"` // as configured; empty: every page
	Interval   checks.Duration   `json:"interval,omitempty"`
	LastRound  *time.Time        `json:"last_round,omitempty"`
	Error      string            `json:"error,omitempty"`      // a round that pushed nothing
	ErrorCode  string            `json:"error_code,omitempty"` // the same as a RelayErr* code, for the UI's words
	Results    []StatusRelayPage `json:"results"`
}

// Why a round pushed nothing: StatusRelayState.ErrorCode.
const (
	RelayErrKnownUnreadable = "known_unreadable"
	RelayErrNoBuilder       = "no_builder"
	RelayErrPagesUnreadable = "pages_unreadable"
)

// relayRoundErrors words the codes for the log and the API.
var relayRoundErrors = map[string]string{
	RelayErrKnownUnreadable: "the list of pages pushed before could not be read",
	RelayErrNoBuilder:       "the hub has no status page builder",
	RelayErrPagesUnreadable: "the status pages could not be read",
}

// relayLimitedError is a page's error when the relay answers 429 with
// statusrelay.FailedPushesText: it stopped taking pushes from the hub after
// too many with a bad signature, which no retry fixes.
const relayLimitedError = "the relay refuses pushes after repeated signature failures: check the secret"

// StatusRelayPage is how the pushes of one page went.
type StatusRelayPage struct {
	Slug       string     `json:"slug"`
	State      string     `json:"state,omitempty"`    // ok, retry, transient, error; "" before the first try
	Removing   bool       `json:"removing,omitempty"` // removed on the hub: DELETE until the relay takes it
	LastOK     *time.Time `json:"last_ok,omitempty"`
	LastTry    *time.Time `json:"last_try,omitempty"`
	LastStatus int        `json:"last_status,omitempty"` // HTTP status of the last answer; 0: none
	LastError  string     `json:"last_error,omitempty"`
}

// relayRun is the pusher's state. round serialises rounds (the loop and
// the test button), so the per-slug times only grow; mu guards the fields
// against readers of the state.
type relayRun struct {
	round sync.Mutex

	mu     sync.Mutex
	build  StatusBuilder
	client *http.Client
	now    func() time.Time // tests
	first  time.Duration    // tests; 0 = relayFirst
	wake   chan struct{}    // a settings change: run a round now (made by New)

	url       string // the relay the state is about; "" = not loaded
	pages     map[string]*relayPage
	secs      map[string]int64 // the last X-UF-Time signed per slug
	known     map[string]bool  // slugs the relay may hold (a PUT went out)
	lastRound time.Time
	err       string // a RelayErr* code; "" = none
	errLogged string

	// The stored set as last read or saved (only under round): known is
	// saved whenever it differs, so a failed save is made good later.
	saved      []string
	savedValid bool // false: what is stored is not known to match anything
	// putKnown saves the set (tests make it fail); nil = the store.
	putKnown func(ctx context.Context, k relayKnown) error
}

type relayPage struct {
	hash      [sha256.Size]byte // of the last body the relay took ("updated" left out)
	okAt      time.Time
	tryAt     time.Time
	status    int
	errText   string
	state     string
	removing  bool
	conflicts int    // 409s in a row
	logged    string // the state last logged
}

// relayKnown is the stored set of pushed slugs, so a page deleted while the
// hub was down still leaves the relay.
type relayKnown struct {
	URL   string   `json:"url"`
	Slugs []string `json:"slugs"`
}

// SetStatusBuilder gives the pusher the public page builder (the API
// server registers its own). Without one the pusher pushes nothing and
// says so in its state.
func (a *App) SetStatusBuilder(f StatusBuilder) {
	a.relay.mu.Lock()
	a.relay.build = f
	a.relay.mu.Unlock()
}

func (r *relayRun) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// pollStatusRelay runs a round relayFirst after start, then every
// status_relay.interval (read again each time), and at once when the
// section is saved (wakeStatusRelay).
func (a *App) pollStatusRelay(ctx context.Context) {
	a.relay.mu.Lock()
	wait := a.relay.first
	a.relay.mu.Unlock()
	if wait <= 0 {
		wait = relayFirst
	}
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-a.relay.wake:
			t.Stop()
		}
		a.relayRound(ctx, false)
		wait = hub.StatusRelayDefaultInterval
		if sr := a.Hub.Config().StatusRelay; sr != nil && sr.Interval > 0 {
			wait = sr.Interval.D()
		}
	}
}

// TestStatusRelay pushes every page now, changed or not, and says how it
// went.
func (a *App) TestStatusRelay(ctx context.Context) (StatusRelayState, error) {
	if a.Hub.Config().StatusRelay == nil {
		return StatusRelayState{}, invalid(errors.New("status_relay is not configured"))
	}
	a.relayRound(ctx, true)
	return a.StatusRelayState(), nil
}

// StatusRelayState is the pusher's state for the settings card.
func (a *App) StatusRelayState() StatusRelayState {
	cfg := a.Hub.Config().StatusRelay
	out := StatusRelayState{Pages: []string{}, Results: []StatusRelayPage{}}
	if cfg == nil {
		return out
	}
	out.Configured, out.URL, out.Interval = true, cfg.URL, cfg.Interval
	out.Pages = append(out.Pages, cfg.Pages...)
	r := &a.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.url != cfg.URL && r.url != "" { // the state is of the relay before: no round since the change
		return out
	}
	if !r.lastRound.IsZero() {
		t := r.lastRound
		out.LastRound = &t
	}
	out.Error, out.ErrorCode = relayRoundErrors[r.err], r.err
	for slug, p := range r.pages {
		res := StatusRelayPage{Slug: slug, State: p.state, Removing: p.removing, LastStatus: p.status, LastError: p.errText}
		if !p.okAt.IsZero() {
			t := p.okAt
			res.LastOK = &t
		}
		if !p.tryAt.IsZero() {
			t := p.tryAt
			res.LastTry = &t
		}
		out.Results = append(out.Results, res)
	}
	slices.SortFunc(out.Results, func(x, y StatusRelayPage) int { return strings.Compare(x.Slug, y.Slug) })
	return out
}

// relayRound pushes what changed (every page with force) and deletes what
// the hub no longer publishes.
func (a *App) relayRound(ctx context.Context, force bool) {
	r := &a.relay
	r.round.Lock()
	defer r.round.Unlock()
	cfg := a.Hub.Config().StatusRelay
	if cfg == nil {
		r.mu.Lock()
		r.url, r.pages, r.known, r.err, r.errLogged = "", nil, nil, "", ""
		r.mu.Unlock()
		r.saved, r.savedValid = nil, false
		return
	}
	now := r.clock()
	r.mu.Lock()
	build := r.build
	if r.client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = relayTimeout
		r.client = &http.Client{Timeout: relayTimeout, Transport: tr,
			// A redirect would resend the push elsewhere: the answer is
			// the relay's, and a wrong one.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if r.secs == nil {
		r.secs = map[string]int64{}
	}
	reload := r.url != cfg.URL
	r.mu.Unlock()

	if reload {
		// Until the stored set is read, nothing goes out: a push would add
		// to a set that the next save would then write over the stored one.
		r.mu.Lock()
		r.url, r.pages, r.known, r.lastRound = "", map[string]*relayPage{}, nil, now
		r.mu.Unlock()
		var k relayKnown
		found, err := a.Store.GetSetting(ctx, relayKnownKey, &k)
		if err != nil {
			a.Log.Debug("status relay: reading the pushed pages failed", "err", err)
			a.relayRoundError(RelayErrKnownUnreadable)
			return
		}
		known := map[string]bool{}
		if found && k.URL == cfg.URL {
			for _, s := range k.Slugs {
				known[s] = true
			}
		}
		r.mu.Lock()
		r.url, r.known, r.err, r.errLogged = cfg.URL, known, "", ""
		r.mu.Unlock()
		// A set of another relay is stored over at the first save; none
		// stored is the empty set.
		r.saved, r.savedValid = a.relayKnownList(), !found || k.URL == cfg.URL
	}
	r.mu.Lock()
	r.lastRound = now
	r.mu.Unlock()

	if build == nil {
		a.relayRoundError(RelayErrNoBuilder)
		return
	}
	objs, err := a.Store.Objects(ctx, kindStatus)
	if err != nil {
		a.Log.Debug("status relay: listing status pages failed", "err", err)
		a.relayRoundError(RelayErrPagesUnreadable)
		return
	}
	a.relayRoundError("")
	var want []string
	for _, o := range objs {
		if len(cfg.Pages) == 0 || slices.Contains(cfg.Pages, o.ID) {
			want = append(want, o.ID)
		}
	}

	knownBefore := a.relayKnownList()
	// A round cut short by the context is saved by the next one: saved is
	// what the store holds, whatever happened in between.
	for _, slug := range want {
		if ctx.Err() != nil {
			return
		}
		a.relayPush(ctx, cfg, slug, now, force, build)
	}
	for _, slug := range knownBefore {
		if ctx.Err() != nil {
			break
		}
		if !slices.Contains(want, slug) {
			a.relayDelete(ctx, cfg, slug)
		}
	}
	r.mu.Lock()
	for slug, p := range r.pages { // pages that left before they ever reached the relay
		if !p.removing && !slices.Contains(want, slug) {
			delete(r.pages, slug)
		}
	}
	r.mu.Unlock()
	if after := a.relayKnownList(); !r.savedValid || !slices.Equal(after, r.saved) {
		put := r.putKnown
		if put == nil {
			put = func(ctx context.Context, k relayKnown) error { return a.Store.PutSetting(ctx, relayKnownKey, k) }
		}
		if err := put(ctx, relayKnown{URL: cfg.URL, Slugs: after}); err != nil {
			// The store's errors name neither the relay nor the secret.
			a.Log.Warn("status relay: saving the pushed pages failed, trying again next round", "err", err)
		} else {
			r.saved, r.savedValid = after, true
		}
	}
}

// relayRoundError records (and logs once) why a round pushed nothing, a
// RelayErr* code; "" clears it.
func (a *App) relayRoundError(code string) {
	r := &a.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = code
	if code != "" && r.errLogged != code {
		a.Log.Warn("status relay: nothing pushed", "reason", relayRoundErrors[code])
	}
	r.errLogged = code
}

func (a *App) relayKnownList() []string {
	r := &a.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.known))
	for s := range r.known {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// relayPage is the state of slug, made on first use. Callers hold r.mu.
func (r *relayRun) page(slug string) *relayPage {
	p := r.pages[slug]
	if p == nil {
		p = &relayPage{}
		r.pages[slug] = p
	}
	return p
}

// relayPush builds slug and PUTs it when it changed, when the heartbeat is
// due, or with force.
func (a *App) relayPush(ctx context.Context, cfg *hub.StatusRelay, slug string, now time.Time, force bool, build StatusBuilder) {
	r := &a.relay
	body, err := build(ctx, slug)
	if errors.Is(err, ErrNotFound) {
		return // deleted since the listing: the next round deletes it from the relay
	}
	var raw []byte
	var sum [sha256.Size]byte
	if err == nil {
		raw, err = json.Marshal(body)
	}
	if err == nil {
		sum, err = bodyHash(body)
	}
	if err != nil {
		r.mu.Lock()
		p := r.page(slug)
		p.removing = false
		a.relayOutcome(p, slug, http.MethodPut, relayBuildFailed, "the page could not be built", now)
		r.mu.Unlock()
		a.Log.Debug("status relay: building a page failed", "slug", slug, "err", err)
		return
	}
	r.mu.Lock()
	p := r.page(slug)
	p.removing = false
	// The heartbeat goes a round early rather than late: the next round
	// comes an interval (and the pushes) later, and okAt is when the
	// relay answered, after this round began.
	due := force || p.okAt.IsZero() || p.hash != sum || now.Sub(p.okAt)+cfg.Interval.D() > relayHeartbeat
	if due && len(raw) > statusrelay.MaxBody {
		a.relayOutcome(p, slug, http.MethodPut, relayRefused, "the page is over 1 MiB, the relay would refuse it", now)
		due = false
	}
	if due {
		r.known[slug] = true
	}
	r.mu.Unlock()
	if !due {
		return
	}
	status, msg := a.relaySend(ctx, cfg, http.MethodPut, slug, raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	if status == http.StatusNoContent {
		p.hash = sum
	}
	a.relayOutcome(p, slug, http.MethodPut, status, msg, r.clock())
}

// relayDelete removes slug from the relay; it is forgotten once the relay
// took the DELETE, and tried again next round otherwise.
func (a *App) relayDelete(ctx context.Context, cfg *hub.StatusRelay, slug string) {
	r := &a.relay
	status, msg := a.relaySend(ctx, cfg, http.MethodDelete, slug, nil)
	r.mu.Lock()
	defer r.mu.Unlock()
	if status == http.StatusNoContent {
		delete(r.known, slug)
		delete(r.pages, slug)
		a.Log.Info("status relay: page removed from the relay", "slug", slug)
		return
	}
	p := r.page(slug)
	p.removing = true
	a.relayOutcome(p, slug, http.MethodDelete, status, msg, r.clock())
}

// relaySend signs and sends one push. The status is the relay's answer, 0
// when there was none; msg says what went wrong, without URLs.
func (a *App) relaySend(ctx context.Context, cfg *hub.StatusRelay, method, slug string, body []byte) (int, string) {
	r := &a.relay
	r.mu.Lock()
	sec := r.clock().Unix()
	if last := r.secs[slug]; sec <= last {
		sec = last + 1 // never two pushes of a slug signed in one second
	}
	r.secs[slug] = sec
	client := r.client
	r.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, method, cfg.URL+"/api/relay/status/"+slug, bytes.NewReader(body))
	if err != nil {
		return 0, "the relay URL is not usable"
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-UF-Time", strconv.FormatInt(sec, 10))
	req.Header.Set("X-UF-Signature", statusrelay.Sign([]byte(cfg.Secret), time.Unix(sec, 0), method, slug, body))
	resp, err := client.Do(req)
	if err != nil {
		return 0, relayNetError(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusNoContent {
		return http.StatusNoContent, ""
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Not what a relay answers: the URL points at something else.
		return resp.StatusCode, "the URL does not answer like a status relay"
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, "the relay answered with a redirect: check the URL"
	}
	var e struct {
		Error string `json:"error"`
	}
	msg := http.StatusText(resp.StatusCode)
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		msg = cleanText(e.Error)
	}
	if resp.StatusCode == http.StatusTooManyRequests && strings.Contains(e.Error, statusrelay.FailedPushesText) {
		msg = relayLimitedError
	}
	if msg == "" {
		msg = "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	return resp.StatusCode, msg
}

// Pseudo statuses of pushes that never went out.
const (
	relayRefused     = -1 // the relay would refuse the page (too big)
	relayBuildFailed = -2 // the page could not be built (the database, say)
)

// relayClass sorts an answer: 0 is no answer. msg is relaySend's.
func relayClass(status int, msg string) string {
	switch {
	case status == http.StatusTooManyRequests && msg == relayLimitedError:
		return RelayError // a wrong secret: retrying only keeps the relay refusing
	case status == relayBuildFailed:
		return RelayTransient
	case status == http.StatusNoContent:
		return RelayOK
	case status == http.StatusConflict:
		return RelayRetry
	case status == 0, status == http.StatusRequestTimeout, status == http.StatusTooManyRequests,
		status >= 500 && status != http.StatusInsufficientStorage:
		return RelayTransient
	}
	return RelayError
}

// relayOutcome records how a push went and logs a change of state once: a
// failure as a warning (409 only once it repeated relayConflicts times), a
// recovery as info. Callers hold r.mu.
func (a *App) relayOutcome(p *relayPage, slug, method string, status int, msg string, at time.Time) {
	state := relayClass(status, msg)
	p.tryAt, p.state, p.errText = at, state, msg
	p.status = max(status, 0)
	if state == RelayRetry {
		p.conflicts++
	} else {
		p.conflicts = 0
	}
	if state == RelayOK {
		p.okAt, p.errText = at, ""
		if p.logged != "" && p.logged != RelayOK {
			a.Log.Info("status relay: pushes work again", "slug", slug)
		}
		p.logged = RelayOK
		return
	}
	if state == RelayRetry && p.conflicts < relayConflicts {
		return
	}
	key := state
	if state == RelayError {
		key += "/" + strconv.Itoa(status) + "/" + msg
	}
	if p.logged == key {
		return
	}
	p.logged = key
	args := []any{"slug", slug, "method", method, "state", state, "err", msg}
	if status > 0 {
		args = append(args, "status", status)
	}
	a.Log.Warn("status relay: push failed", args...)
}

// bodyHash is the SHA-256 of the compact body without "updated": that is
// the build time, new on every build, and would make every round a change.
func bodyHash(body map[string]any) ([sha256.Size]byte, error) {
	m := make(map[string]any, len(body))
	for k, v := range body {
		if k != "updated" {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// relayNetError words a failed request without its URL.
func relayNetError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "the relay did not answer in " + relayTimeout.String()
		}
		err = ue.Err
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	return cleanText(err.Error())
}

// cleanText keeps printable text of s, at most relayErrLen bytes.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > relayErrLen {
		i := relayErrLen
		for i > 0 && !utf8.RuneStart(s[i]) {
			i--
		}
		s = s[:i] + "…"
	}
	return strings.TrimSpace(s)
}

// wakeStatusRelay runs the pusher's next round now: a saved URL, page list
// or interval applies at once.
func (a *App) wakeStatusRelay() {
	select {
	case a.relay.wake <- struct{}{}:
	default: // a wake is pending already
	}
}
