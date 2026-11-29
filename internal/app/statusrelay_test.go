package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/statusrelay"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

const (
	relaySecret = "relay-secret-0123456789abcdef-0123456789"
	bodyMarker  = "body-marker-7f3a" // in every built page: must never reach a log
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// relayReq is one push the relay got, and its answer.
type relayReq struct {
	method, slug string
	sec          int64
	code         int
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) {
	w.code = c
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// relayEnv is a hub app and a real relay (statusrelay.New) on one fake clock.
type relayEnv struct {
	t     *testing.T
	a     *App
	ctx   context.Context
	clk   *fakeClock
	srv   *httptest.Server
	logs  *syncBuf
	dbURL string

	mu    sync.Mutex
	tick  time.Duration // the clock moves this much per push (the network)
	reqs  []relayReq
	pages map[string]string // slug -> title the builder answers
}

func newRelayEnv(t *testing.T, relaySecretOnRelay string) *relayEnv {
	t.Helper()
	e := &relayEnv{t: t, ctx: context.Background(), clk: &fakeClock{t: time.Unix(1_800_000_000, 0)}, logs: &syncBuf{},
		dbURL: pgtest.URL(t), pages: map[string]string{}, tick: time.Second}
	rl, err := statusrelay.New(statusrelay.Config{Secret: []byte(relaySecretOnRelay), Logger: slog.New(slog.NewTextHandler(e.logs, nil))}, e.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	h := rl.Handler(nil)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/relay/") {
			e.mu.Lock()
			tick := e.tick
			e.mu.Unlock()
			e.clk.add(tick)
		}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		h.ServeHTTP(sw, r)
		if slug, ok := strings.CutPrefix(r.URL.Path, "/api/relay/status/"); ok {
			sec, _ := strconv.ParseInt(r.Header.Get("X-UF-Time"), 10, 64)
			e.mu.Lock()
			e.reqs = append(e.reqs, relayReq{r.Method, slug, sec, sw.code})
			e.mu.Unlock()
		}
	}))
	t.Cleanup(e.srv.Close)
	e.a = e.start()
	e.configure(&hub.StatusRelay{URL: e.srv.URL, Secret: relaySecret})
	return e
}

// start makes a hub app on the env's database: a second call is the hub
// after a restart.
func (e *relayEnv) start() *App {
	a, err := New(Options{DatabaseURL: e.dbURL, DataDir: e.t.TempDir()}, slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { a.Store.Close() })
	a.relay.now = e.clk.now
	a.SetStatusBuilder(e.build)
	return a
}

func (e *relayEnv) configure(sr *hub.StatusRelay) {
	e.t.Helper()
	cfg := e.a.Settings().Config
	cfg.StatusRelay = sr
	if err := e.a.SaveSettings(e.ctx, cfg); err != nil {
		e.t.Fatal(err)
	}
}

// build is the test's page builder: what the API's would answer, with a
// build time that changes on every call.
func (e *relayEnv) build(_ context.Context, slug string) (map[string]any, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	title, ok := e.pages[slug]
	if !ok {
		return nil, fmt.Errorf("status page %q: %w", slug, ErrNotFound)
	}
	return map[string]any{"title": title, "description": bodyMarker, "status": "operational", "groups": []any{}, "updated": e.clk.now()}, nil
}

func (e *relayEnv) addPage(slug, title string) {
	e.t.Helper()
	if err := e.a.Store.PutObject(e.ctx, kindStatus, slug, map[string]string{"slug": slug, "title": title}); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.pages[slug] = title
	e.mu.Unlock()
}

func (e *relayEnv) removePage(slug string) {
	e.t.Helper()
	if err := e.a.Store.DeleteObject(e.ctx, kindStatus, slug); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	delete(e.pages, slug)
	e.mu.Unlock()
}

// round runs one pusher round on a, the clock d later.
func (e *relayEnv) round(a *App, d time.Duration, force bool) []relayReq {
	e.mu.Lock()
	n := len(e.reqs)
	e.mu.Unlock()
	e.clk.add(d)
	a.relayRound(e.ctx, force)
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]relayReq(nil), e.reqs[n:]...)
}

// relayed is the relay's public answer for slug: status and title.
func (e *relayEnv) relayed(slug string) (int, map[string]any) {
	e.t.Helper()
	resp, err := http.Get(e.srv.URL + "/api/public/status/" + slug)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func summary(rs []relayReq) string {
	var out []string
	for _, r := range rs {
		out = append(out, fmt.Sprintf("%s %s %d", r.method, r.slug, r.code))
	}
	return strings.Join(out, ", ")
}

// noLeaks checks that the secret and the body never reached the log, the
// state or the settings.
func (e *relayEnv) noLeaks(a *App) {
	e.t.Helper()
	st, _ := json.Marshal(a.StatusRelayState())
	set, _ := json.Marshal(a.Settings())
	for what, s := range map[string]string{"log": e.logs.String(), "state": string(st), "settings": string(set)} {
		if strings.Contains(s, relaySecret[:20]) {
			e.t.Errorf("the secret reached the %s", what)
		}
	}
	if strings.Contains(e.logs.String(), bodyMarker) {
		e.t.Error("a pushed body reached the log")
	}
}

// Changed pages are pushed, unchanged ones are not (the build time aside),
// and every page at least every 2 minutes so the relay keeps it fresh.
func TestStatusRelayPushesChangesAndHeartbeat(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	e.addPage("vpn", "VPN")
	if got := summary(e.round(e.a, 0, false)); got != "PUT main 204, PUT vpn 204" {
		t.Fatalf("first round: %s", got)
	}
	if code, m := e.relayed("main"); code != 200 || m["title"] != "Main" {
		t.Fatalf("relay: %d %v", code, m)
	}
	if got := e.round(e.a, 30*time.Second, false); len(got) != 0 {
		t.Fatalf("nothing changed but the build time, yet: %s", summary(got))
	}
	e.mu.Lock()
	e.pages["main"] = "Main 2"
	e.mu.Unlock()
	if got := summary(e.round(e.a, 30*time.Second, false)); got != "PUT main 204" {
		t.Fatalf("after a change: %s", got)
	}
	if _, m := e.relayed("main"); m["title"] != "Main 2" {
		t.Fatalf("relay after the change: %v", m)
	}
	// vpn was last pushed 2 min ago, main 1 min ago.
	if got := summary(e.round(e.a, time.Minute, false)); got != "PUT vpn 204" {
		t.Fatalf("heartbeat: %s", got)
	}
	if got := summary(e.round(e.a, time.Minute, false)); got != "PUT main 204" {
		t.Fatalf("heartbeat of main: %s", got)
	}
	st := e.a.StatusRelayState()
	if !st.Configured || st.URL != e.srv.URL || st.Interval.D() != 30*time.Second || len(st.Results) != 2 {
		t.Fatalf("state: %+v", st)
	}
	for _, p := range st.Results {
		if p.State != RelayOK || p.LastStatus != 204 || p.LastOK == nil || p.LastError != "" {
			t.Fatalf("page state: %+v", p)
		}
	}
	e.noLeaks(e.a)
}

// A restarted hub knows nothing of what it pushed: its first round pushes
// every page, from the loop App.Run starts, though no page changed.
func TestStatusRelayHubPushesAllAfterStart(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	e.addPage("vpn", "VPN")
	if got := summary(e.round(e.a, 0, false)); got != "PUT main 204, PUT vpn 204" {
		t.Fatalf("first round: %s", got)
	}
	if got := e.round(e.a, 30*time.Second, false); len(got) != 0 {
		t.Fatalf("second round: %s", summary(got))
	}
	e.clk.add(5 * time.Second)
	e.mu.Lock()
	n := len(e.reqs)
	e.mu.Unlock()
	b := e.start() // the hub after a restart
	b.relay.first = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.pollStatusRelay(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	var got string
	if !eventually(10*time.Second, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		got = summary(e.reqs[n:])
		return got == "PUT main 204, PUT vpn 204"
	}) {
		t.Fatalf("after the restart: %q", got)
	}
}

// A page removed on the hub, or dropped from status_relay.pages, is
// deleted from the relay once; the set of pushed pages survives a restart,
// so a page removed while the hub was down leaves the relay too.
func TestStatusRelayDeletesRemovedPages(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	e.addPage("vpn", "VPN")
	e.addPage("extra", "Extra")
	e.round(e.a, 0, false)
	e.removePage("extra")
	if got := summary(e.round(e.a, 10*time.Second, false)); got != "DELETE extra 204" {
		t.Fatalf("after removing a page: %s", got)
	}
	if code, _ := e.relayed("extra"); code != 404 {
		t.Fatalf("the relay still serves a removed page: %d", code)
	}
	if got := e.round(e.a, 10*time.Second, false); len(got) != 0 {
		t.Fatalf("the DELETE must go once: %s", summary(got))
	}
	// Dropped from the list of pages to publish (saved from the form,
	// secret masked, same URL: the saved one is kept).
	e.configure(&hub.StatusRelay{URL: e.srv.URL, Secret: e.a.Settings().Config.StatusRelay.Secret, Pages: []string{"main"}})
	if got := e.a.Hub.Config().StatusRelay.Secret; got != relaySecret {
		t.Fatal("a masked secret saved back must keep the saved one")
	}
	if got := summary(e.round(e.a, 10*time.Second, false)); got != "DELETE vpn 204" {
		t.Fatalf("after dropping a page from the list: %s", got)
	}
	if code, _ := e.relayed("vpn"); code != 404 {
		t.Fatalf("the relay still serves a dropped page: %d", code)
	}
	if code, _ := e.relayed("main"); code != 200 {
		t.Fatalf("main: %d", code)
	}
	// Removed while the hub is down.
	e.removePage("main")
	e.clk.add(5 * time.Second)
	b := e.start()
	if got := summary(e.round(b, 30*time.Second, false)); got != "DELETE main 204" {
		t.Fatalf("after a restart: %s", got)
	}
	if code, _ := e.relayed("main"); code != 404 {
		t.Fatalf("the relay still serves a page removed while the hub was down: %d", code)
	}
	if st := b.StatusRelayState(); len(st.Results) != 0 {
		t.Fatalf("a deleted page is forgotten: %+v", st.Results)
	}
	e.noLeaks(b)
}

// The relay refuses a push of a slug not later than the last one: the hub
// never signs two of a slug in one second, even when pushed in a burst.
func TestStatusRelayTimeStrictlyIncreases(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.mu.Lock()
	e.tick = 0
	e.mu.Unlock()
	e.addPage("main", "Main")
	var all []relayReq
	for range 3 {
		all = append(all, e.round(e.a, 0, true)...) // the clock stands still
	}
	e.removePage("main")
	all = append(all, e.round(e.a, 0, false)...)
	if got := summary(all); got != "PUT main 204, PUT main 204, PUT main 204, DELETE main 204" {
		t.Fatalf("pushes: %s", got)
	}
	for i := 1; i < len(all); i++ {
		if all[i].sec <= all[i-1].sec {
			t.Fatalf("X-UF-Time did not grow: %d then %d", all[i-1].sec, all[i].sec)
		}
	}
	if all[0].sec != e.clk.now().Unix() {
		t.Fatalf("the first push is signed with the time: %d, now %d", all[0].sec, e.clk.now().Unix())
	}
}

// A relay with another secret answers 401: the card shows it, the hub keeps
// trying every round, and the log has one line for it, not one per round.
// When the secret is fixed the pushes go through and the log says so once.
func TestStatusRelayPushErrorReportedOnce(t *testing.T) {
	e := newRelayEnv(t, "another-secret-0123456789abcdef-0123456789")
	e.addPage("main", "Main")
	var tries int
	for range 5 {
		for _, r := range e.round(e.a, 30*time.Second, false) {
			if r.method == http.MethodPut && r.code == 401 {
				tries++
			}
		}
	}
	if tries != 5 {
		t.Fatalf("the hub must keep trying at the interval: %d tries in 5 rounds", tries)
	}
	if n := strings.Count(e.logs.String(), "status relay: push failed"); n != 1 {
		t.Fatalf("%d warnings for one failure:\n%s", n, e.logs.String())
	}
	st := e.a.StatusRelayState()
	if len(st.Results) != 1 || st.Results[0].State != RelayError || st.Results[0].LastStatus != 401 ||
		st.Results[0].LastError != "bad signature" || st.Results[0].LastOK != nil {
		t.Fatalf("state: %+v", st.Results)
	}
	e.noLeaks(e.a)

	e.configure(&hub.StatusRelay{URL: e.srv.URL, Secret: "another-secret-0123456789abcdef-0123456789"})
	if got := summary(e.round(e.a, 30*time.Second, false)); got != "PUT main 204" {
		t.Fatalf("with the right secret: %s", got)
	}
	if n := strings.Count(e.logs.String(), "status relay: pushes work again"); n != 1 {
		t.Fatalf("recovery logged %d times", n)
	}
	if st := e.a.StatusRelayState(); st.Results[0].State != RelayOK || st.Results[0].LastError != "" {
		t.Fatalf("state after the fix: %+v", st.Results)
	}
	if strings.Contains(e.logs.String(), "another-secret-01234") {
		t.Fatal("the secret reached the log")
	}
}

// 409 is retried next round and only warned of once it repeats; no answer,
// 429 and 503 are retried with one warning per change; a redirect or 507
// need the admin. No error text carries the URL.
func TestStatusRelayAnswers(t *testing.T) {
	logs := &syncBuf{}
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	defer a.Store.Close()
	a.Log = slog.New(slog.NewTextHandler(logs, nil))
	var mu sync.Mutex
	answer, hits := 409, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		code := answer
		hits++
		mu.Unlock()
		switch code {
		case 0: // the connection drops
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		case 302:
			http.Redirect(w, r, "https://elsewhere.example/", code)
		default:
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": "refused\x00 by test"})
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	cfg := a.Settings().Config
	cfg.StatusRelay = &hub.StatusRelay{URL: srv.URL, Secret: relaySecret}
	if err := a.SaveSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	a.Store.PutObject(ctx, kindStatus, "main", map[string]string{"slug": "main"})
	a.SetStatusBuilder(func(context.Context, string) (map[string]any, error) {
		return map[string]any{"title": "x", "updated": time.Now()}, nil
	})
	warns := func() int { return strings.Count(logs.String(), "status relay: push failed") }
	page := func() StatusRelayPage {
		st := a.StatusRelayState()
		if len(st.Results) != 1 {
			t.Fatalf("results: %+v", st.Results)
		}
		return st.Results[0]
	}
	set := func(code int) {
		mu.Lock()
		answer = code
		mu.Unlock()
	}
	round := func() { a.relayRound(ctx, false) }

	round()
	round()
	if warns() != 0 || page().State != RelayRetry || page().LastStatus != 409 {
		t.Fatalf("two 409s: %d warnings, %+v", warns(), page())
	}
	round()
	round()
	round()
	if warns() != 1 {
		t.Fatalf("409 five times: %d warnings, want 1", warns())
	}
	for i, code := range []int{503, 429, 0} {
		set(code)
		round()
		round()
		if p := page(); p.State != RelayTransient || p.LastStatus != code {
			t.Fatalf("%d: %+v", code, p)
		}
		if i == 0 && warns() != 2 {
			t.Fatalf("503 twice: %d warnings, want one more", warns())
		}
	}
	if warns() != 2 {
		t.Fatalf("transient answers of all kinds are one state: %d warnings", warns())
	}
	if p := page(); p.LastError == "" || strings.Contains(p.LastError, srv.URL) || strings.Contains(p.LastError, "/api/relay") {
		t.Fatalf("a dropped connection: %q", p.LastError)
	}
	set(503)
	round()
	if p := page(); p.LastError != "refused by test" {
		t.Fatalf("the relay's error, cleaned: %q", p.LastError)
	}
	for _, code := range []int{507, 302, 200} {
		set(code)
		round()
		if p := page(); p.State != RelayError || p.LastStatus != code || strings.Contains(p.LastError, "elsewhere") {
			t.Fatalf("%d: %+v", code, p)
		}
	}
	if warns() != 5 {
		t.Fatalf("three errors, three warnings: %d", warns())
	}
	set(204)
	round()
	if p := page(); p.State != RelayOK || p.LastOK == nil {
		t.Fatalf("204: %+v", p)
	}
	mu.Lock()
	h := hits
	mu.Unlock()
	if h < 5+6+1+3+1 { // a dropped reused connection may be retried by the transport
		t.Fatalf("every round tries again: %d requests", h)
	}
	if strings.Contains(logs.String(), relaySecret[:20]) {
		t.Fatal("the secret reached the log")
	}
}

// Without a builder, or with a page over the relay's limit, nothing goes
// out and the card says why.
func TestStatusRelayNothingToSend(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	e.a.SetStatusBuilder(nil)
	e.round(e.a, 0, false)
	e.round(e.a, 30*time.Second, false)
	if st := e.a.StatusRelayState(); !strings.Contains(st.Error, "builder") || st.ErrorCode != RelayErrNoBuilder {
		t.Fatalf("state: %+v", st)
	}
	if n := strings.Count(e.logs.String(), "status relay: nothing pushed"); n != 1 {
		t.Fatalf("%d warnings", n)
	}
	// A build that fails (the database, say) is retried: not the admin's to fix.
	e.a.SetStatusBuilder(func(context.Context, string) (map[string]any, error) { return nil, errors.New("db down") })
	e.round(e.a, 30*time.Second, false)
	if st := e.a.StatusRelayState(); len(st.Results) != 1 || st.Results[0].State != RelayTransient || st.Results[0].LastError == "" {
		t.Fatalf("a failed build: %+v", st.Results)
	}
	e.a.SetStatusBuilder(func(context.Context, string) (map[string]any, error) {
		return map[string]any{"title": strings.Repeat("x", statusrelay.MaxBody)}, nil
	})
	if got := e.round(e.a, 30*time.Second, false); len(got) != 0 {
		t.Fatalf("a page over 1 MiB was sent: %s", summary(got))
	}
	if st := e.a.StatusRelayState(); st.Error != "" || st.ErrorCode != "" || len(st.Results) != 1 || st.Results[0].State != RelayError ||
		!strings.Contains(st.Results[0].LastError, "1 MiB") {
		t.Fatalf("state: %+v", st)
	}
}

// The secret is masked in the settings like every other; a masked one is
// kept only while the URL stays, and a config file pins the section.
func TestStatusRelaySecretMasked(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	st := e.a.Settings()
	if st.Config.StatusRelay == nil || st.Config.StatusRelay.Secret != masked || st.Config.StatusRelay.URL != e.srv.URL {
		t.Fatalf("settings: %+v", st.Config.StatusRelay)
	}
	cfg := st.Config
	cfg.StatusRelay = &hub.StatusRelay{URL: "https://evil.example.com", Secret: masked}
	err := e.a.SaveSettings(e.ctx, cfg)
	if err == nil || !isValidation(err) || strings.Contains(err.Error(), relaySecret[:20]) {
		t.Fatalf("a masked secret with a new URL: %v", err)
	}
	if got := e.a.Hub.Config().StatusRelay; got.URL != e.srv.URL || got.Secret != relaySecret {
		t.Fatalf("running config changed: %s", got.URL)
	}
	cfg.StatusRelay = &hub.StatusRelay{URL: e.srv.URL, Secret: "short"}
	if err := e.a.SaveSettings(e.ctx, cfg); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("a short secret: %v", err)
	}
}

// A config file pins the section: the UI cannot change it, and saving the
// settings writes none of it (masked) to the database.
func TestStatusRelayPinnedByConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	os.WriteFile(path, []byte("status_relay: {url: \"https://status.example.com\", secret: \""+relaySecret+"\"}\n"), 0o600)
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: dir, ConfigPath: path})
	defer a.Store.Close()
	s := a.Settings()
	if !s.Managed[SectionStatusRelay] || s.Config.StatusRelay == nil || s.Config.StatusRelay.Secret != masked {
		t.Fatalf("pinned: %v %+v", s.Managed, s.Config.StatusRelay)
	}
	s.Config.StatusRelay = &hub.StatusRelay{URL: "https://other.example.com", Secret: masked}
	if err := a.SaveSettings(context.Background(), s.Config); err != nil {
		t.Fatal(err)
	}
	var stored hub.Config
	a.Store.GetSetting(context.Background(), "settings", &stored)
	if stored.StatusRelay != nil {
		t.Fatalf("a pinned section was written to the database: %+v", stored.StatusRelay)
	}
	if got := a.Hub.Config().StatusRelay; got == nil || got.Secret != relaySecret || got.URL != "https://status.example.com" {
		t.Fatal("the file's section is lost")
	}
}

// A quiet page is pushed again before the relay calls it stale (3 min by
// default), at any allowed interval, though every push takes time and the
// next round starts an interval after the last one ended.
func TestStatusRelayHeartbeatKeepsPagesFresh(t *testing.T) {
	for _, iv := range []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 90 * time.Second, 2 * time.Minute} {
		t.Run(iv.String(), func(t *testing.T) {
			e := newRelayEnv(t, relaySecret)
			e.configure(&hub.StatusRelay{URL: e.srv.URL, Secret: relaySecret, Interval: checks.Duration(iv)})
			for _, s := range []string{"a", "b", "c"} {
				e.addPage(s, s)
			}
			e.round(e.a, 0, false)
			for i := 0; i < int(15*time.Minute/iv); i++ {
				e.clk.add(iv) // the moment just before the next round
				for _, s := range []string{"a", "b", "c"} {
					if code, m := e.relayed(s); code != 200 || m["relay"].(map[string]any)["stale"] != false {
						t.Fatalf("round %d: page %s is stale on the relay: %v", i, s, m["relay"])
					}
				}
				e.round(e.a, 0, false)
			}
		})
	}
}

// Saving the relay settings wakes the loop: a new URL, list or interval
// applies at once, not after the old interval.
func TestStatusRelayConfigChangeWakesLoop(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	e.a.relay.first = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.a.pollStatusRelay(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(100 * time.Millisecond) // the loop waits for its first round
	e.configure(&hub.StatusRelay{URL: e.srv.URL, Secret: relaySecret, Pages: []string{"main"}, Interval: checks.Duration(2 * time.Minute)})
	var got string
	if !eventually(10*time.Second, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		got = summary(e.reqs)
		return got == "PUT main 204"
	}) {
		t.Fatalf("after a settings change: %q", got)
	}
}

// When the stored set of pushed pages cannot be read, nothing is pushed or
// deleted and the set is not overwritten; the next round reads it again.
func TestStatusRelayKnownReadFailure(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	if err := e.a.Store.PutSetting(e.ctx, relayKnownKey, "not a set"); err != nil {
		t.Fatal(err)
	}
	if got := e.round(e.a, 0, false); len(got) != 0 {
		t.Fatalf("pushed with an unreadable set: %s", summary(got))
	}
	if st := e.a.StatusRelayState(); st.Error == "" || st.ErrorCode != RelayErrKnownUnreadable || st.LastRound == nil {
		t.Fatalf("state: %+v", st)
	}
	var s string
	if _, err := e.a.Store.GetSetting(e.ctx, relayKnownKey, &s); err != nil || s != "not a set" {
		t.Fatalf("the stored set was overwritten: %q %v", s, err)
	}
	if err := e.a.Store.PutSetting(e.ctx, relayKnownKey, relayKnown{URL: e.srv.URL, Slugs: []string{"gone", "main"}}); err != nil {
		t.Fatal(err)
	}
	if got := summary(e.round(e.a, 30*time.Second, false)); got != "PUT main 204, DELETE gone 204" {
		t.Fatalf("once readable: %s", got)
	}
	if st := e.a.StatusRelayState(); st.Error != "" || st.ErrorCode != "" {
		t.Fatalf("state: %+v", st)
	}
	var k relayKnown
	e.a.Store.GetSetting(e.ctx, relayKnownKey, &k)
	if strings.Join(k.Slugs, ",") != "main" {
		t.Fatalf("stored set: %+v", k)
	}
}

// A relay that refuses pushes after repeated signature failures answers 429
// "too many failed pushes": that is a wrong secret, the admin's to fix, not
// a busy relay. A plain 429 stays transient (TestStatusRelayAnswers).
func TestStatusRelayFailureLimitIsAnError(t *testing.T) {
	e := newRelayEnv(t, "another-secret-0123456789abcdef-0123456789")
	e.addPage("main", "Main")
	var got []relayReq
	for i := 0; i < 12; i++ {
		got = append(got, e.round(e.a, 0, false)...)
	}
	if len(got) != 12 || got[0].code != http.StatusUnauthorized || got[11].code != http.StatusTooManyRequests {
		t.Fatalf("pushes: %s", summary(got))
	}
	st := e.a.StatusRelayState()
	if len(st.Results) != 1 {
		t.Fatalf("results: %+v", st.Results)
	}
	p := st.Results[0]
	if p.State != RelayError || p.LastStatus != http.StatusTooManyRequests || !strings.Contains(p.LastError, "check the secret") {
		t.Fatalf("limited by the relay: %+v", p)
	}
	e.noLeaks(e.a)
}

// When the pushed set cannot be saved, it is saved on a later round even
// if nothing changes in between; a failure is a warning without the URL.
func TestStatusRelayKnownSaveRetried(t *testing.T) {
	e := newRelayEnv(t, relaySecret)
	e.addPage("main", "Main")
	saves := 0
	e.a.relay.putKnown = func(context.Context, relayKnown) error {
		saves++
		return errors.New("the database is down")
	}
	if got := summary(e.round(e.a, 0, false)); got != "PUT main 204" {
		t.Fatalf("first round: %s", got)
	}
	var k relayKnown
	if found, err := e.a.Store.GetSetting(e.ctx, relayKnownKey, &k); err != nil || found || saves != 1 {
		t.Fatalf("a failed save: found %v, %v, %d tries", found, err, saves)
	}
	var warned bool
	for _, line := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(line, "saving the pushed pages failed") {
			warned = strings.Contains(line, "level=WARN")
			if strings.Contains(line, e.srv.URL) {
				t.Fatalf("the URL reached the log: %s", line)
			}
		}
	}
	if !warned {
		t.Fatalf("no warning:\n%s", e.logs.String())
	}
	e.a.relay.putKnown = func(ctx context.Context, k relayKnown) error {
		saves++
		return e.a.Store.PutSetting(ctx, relayKnownKey, k)
	}
	// Nothing to push this round, but the set still differs from the saved one.
	if got := e.round(e.a, 30*time.Second, false); len(got) != 0 {
		t.Fatalf("second round pushed: %s", summary(got))
	}
	if found, err := e.a.Store.GetSetting(e.ctx, relayKnownKey, &k); err != nil || !found || k.URL != e.srv.URL || strings.Join(k.Slugs, ",") != "main" {
		t.Fatalf("stored set after the retry: %+v %v %v", k, found, err)
	}
	// Once saved, an unchanged set is not written again.
	e.round(e.a, 30*time.Second, false)
	if saves != 2 {
		t.Fatalf("%d saves, want 2", saves)
	}
	e.noLeaks(e.a)
}
