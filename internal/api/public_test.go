package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// testAdminToken is the UF_ADMIN_TOKEN of hubs started by startPublicHub.
const testAdminToken = "admin-token-0123456789abcdef0123456789"

// fakeNames is what the public API's resolver answers in tests.
var fakeNames = map[string][]netip.Addr{
	"public.example": {netip.MustParseAddr("93.184.215.14")},
	"inside.example": {netip.MustParseAddr("10.1.2.3")},
	"mixed.example":  {netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("127.0.0.1")},
	// The API is told localhost is public; the system resolver of whoever
	// dials it says loopback: a DNS rebinding answer.
	"localhost": {netip.MustParseAddr("93.184.215.15")},
	// The hub's public URL, a point's own address, the operator's panel.
	"hub.example":   {netip.MustParseAddr("93.184.215.20")},
	"point.example": {netip.MustParseAddr("95.24.1.2")},
	"panel.example": {netip.MustParseAddr("185.71.64.9")},
}

func fakeResolve(_ context.Context, host string) ([]netip.Addr, error) {
	if a, ok := fakeNames[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// startPublicHub is startHub with an admin token and the fake resolver.
func startPublicHub(t *testing.T, adminToken string) (*app.App, *httptest.Server) {
	t.Helper()
	return startPublicHubConfig(t, adminToken, "")
}

// startPublicHubConfig is startPublicHub with this config.yaml (none when
// empty).
func startPublicHubConfig(t *testing.T, adminToken, config string) (*app.App, *httptest.Server) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opt := app.Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir(), AdminToken: adminToken}
	if config != "" {
		opt.ConfigPath = filepath.Join(opt.DataDir, "config.yaml")
		if err := os.WriteFile(opt.ConfigPath, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, err := app.New(opt, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	a.Hub.SetLookup(fakeResolve) // the hub resolves its public URL itself
	s := New(a, Options{SetupToken: testSetupToken})
	s.resolve = fakeResolve
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() { srv.Close(); cancel(); <-done })
	return a, srv
}

func apiToken(t *testing.T, a *app.App, tok app.APIToken) string {
	t.Helper()
	if tok.Name == "" {
		tok.Name = "test"
	}
	raw, _, err := a.CreateAPIToken(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fakeChecker is an agent that answers run requests with reply; a nil
// answer is never sent.
type fakeChecker struct {
	runs  atomic.Int32
	reply atomic.Pointer[func(proto.Run) *checks.Result]
}

func (f *fakeChecker) set(reply func(proto.Run) *checks.Result) { f.reply.Store(&reply) }

// addChecker creates a probe and, when reply is not nil, connects an agent
// for it (one that enforces public runs) and waits until it is online.
func addChecker(t *testing.T, a *app.App, base string, p hub.ProbeConfig, reply func(proto.Run) *checks.Result) *fakeChecker {
	t.Helper()
	return addCheckerCaps(t, a, base, p, reply, []string{proto.CapPublicDial})
}

// addCheckerCaps is addChecker for an agent with these caps in its hello.
func addCheckerCaps(t *testing.T, a *app.App, base string, p hub.ProbeConfig, reply func(proto.Run) *checks.Result, caps []string) *fakeChecker {
	t.Helper()
	return addCheckerHello(t, a, base, p, reply, proto.Hello{Proto: proto.Version, Version: "test", Caps: caps})
}

// addCheckerHello is addChecker for an agent that says hello.
func addCheckerHello(t *testing.T, a *app.App, base string, p hub.ProbeConfig, reply func(proto.Run) *checks.Result, hello proto.Hello) *fakeChecker {
	t.Helper()
	token, err := a.SaveProbe(context.Background(), p, true)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeChecker{}
	if reply == nil {
		return f
	}
	f.set(reply)
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(base, "http")+"/api/agent/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); conn.CloseNow() })
	msg, _ := proto.Encode(proto.TypeHello, hello)
	if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var env proto.Envelope
			var run proto.Run
			if json.Unmarshal(msg, &env) != nil || env.Type != proto.TypeRun || json.Unmarshal(env.Data, &run) != nil {
				continue
			}
			f.runs.Add(1)
			go func() {
				res := (*f.reply.Load())(run)
				if res == nil {
					return
				}
				res.CheckID = run.Spec.ID
				out, _ := proto.Encode(proto.TypeRunResult, proto.RunResult{ID: run.ID, Result: *res})
				_ = conn.Write(ctx, websocket.MessageText, out)
			}()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !probeOnline(a, p.ID) {
		if time.Now().After(deadline) {
			t.Fatalf("checker %s never came online", p.ID)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return f
}

func answer(status checks.Status, reason, errText string, ms float64) func(proto.Run) *checks.Result {
	return func(proto.Run) *checks.Result {
		return &checks.Result{Status: status, Reason: reason, Error: errText, LatencyMS: ms, At: time.Now()}
	}
}

// pubReq sends a public API request with the given Authorization header.
func pubReq(t *testing.T, ctx context.Context, base, auth, method, path string, body any) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func pubJSON(t *testing.T, base, tok, method, path string, body any, out any) (int, string) {
	t.Helper()
	resp := pubReq(t, context.Background(), base, "Bearer "+tok, method, path, body)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %s", method, path, raw)
		}
	}
	return resp.StatusCode, string(raw)
}

type pubLocation struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Country string `json:"country"`
	Secrets bool   `json:"secrets"`
	Online  bool   `json:"online"`
}

func pubLocations(t *testing.T, base, tok string) ([]pubLocation, string) {
	t.Helper()
	var out struct {
		Locations []pubLocation `json:"locations"`
	}
	code, raw := pubJSON(t, base, tok, "GET", "/api/v1/public/locations", nil, &out)
	if code != 200 {
		t.Fatalf("locations: %d %s", code, raw)
	}
	return out.Locations, raw
}

// readLines reads an NDJSON answer to its end.
func readLines(t *testing.T, r io.Reader) []map[string]json.RawMessage {
	t.Helper()
	var lines []map[string]json.RawMessage
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		lines = append(lines, m)
	}
	return lines
}

// pubWorld is a hub with every kind of probe the public API must tell apart.
type pubWorld struct {
	a                      *app.App
	srv                    *httptest.Server
	trusted, plain, server *fakeChecker
}

func newPubWorld(t *testing.T) *pubWorld {
	a, srv := startPublicHub(t, testAdminToken)
	w := &pubWorld{a: a, srv: srv}
	w.trusted = addChecker(t, a, srv.URL, hub.ProbeConfig{ID: "chk-vasya", Name: "Vasya Home", Role: hub.RoleChecker, Trusted: true,
		Labels: map[string]string{"country": "ru", "isp": "rostelecom"}}, answer(checks.Up, "", "", 12.4))
	w.plain = addChecker(t, a, srv.URL, hub.ProbeConfig{ID: "chk-petya", Name: "Petya Flat", Role: hub.RoleChecker,
		Labels: map[string]string{"country": "ru", "isp": "mts"}},
		answer(checks.Down, "refused", "read tcp 95.24.1.2:51234->1.2.3.4:443: connection refused", 3))
	addChecker(t, a, srv.URL, hub.ProbeConfig{ID: "chk-anna", Name: "Anna Dacha", Role: hub.RoleChecker,
		Labels: map[string]string{"country": "kz"}}, nil)
	w.server = addChecker(t, a, srv.URL, hub.ProbeConfig{ID: "srv-main", Name: "Main Server", Labels: map[string]string{"country": "de"}},
		answer(checks.Up, "", "", 1))
	return w
}

// idsByCountryISP finds the location ids of the world's checkers.
func (w *pubWorld) ids(t *testing.T) (trusted, plain, offline, hubID string) {
	t.Helper()
	tok := apiToken(t, w.a, app.APIToken{Points: "checkers+hub"})
	locs, _ := pubLocations(t, w.srv.URL, tok)
	for _, l := range locs {
		switch {
		case l.Kind == "hub":
			hubID = l.ID
		case !l.Online:
			offline = l.ID
		case l.Secrets:
			trusted = l.ID
		default:
			plain = l.ID
		}
	}
	if trusted == "" || plain == "" || offline == "" || hubID == "" {
		t.Fatalf("locations %+v", locs)
	}
	return
}

var probeSecrets = []string{"chk-", "srv-main", "Vasya", "Petya", "Anna", "Main Server", `"probe"`, `"name"`}

func noProbeNames(t *testing.T, what, body string) {
	t.Helper()
	for _, s := range probeSecrets {
		if strings.Contains(body, s) {
			t.Fatalf("%s gives away %q: %s", what, s, body)
		}
	}
}

// The public routes want an API token and nothing else: no session cookie,
// no UF_ADMIN_TOKEN, no made-up uf_ token.
func TestPublicNeedsAPIToken(t *testing.T) {
	a, srv := startPublicHub(t, testAdminToken)
	admin := newClient(t, srv.URL)
	setupAdmin(admin)
	tok := apiToken(t, a, app.APIToken{})

	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/public/locations", nil},
		{"POST", "/api/v1/public/detect", map[string]string{"target": "1.2.3.4:443"}},
		{"POST", "/api/v1/public/checks", map[string]any{"target": "1.2.3.4:443", "locations": "all"}},
	}
	for _, rt := range routes {
		for name, auth := range map[string]string{
			"none":         "",
			"admin token":  "Bearer " + testAdminToken,
			"unknown":      "Bearer uf_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"not bearer":   "Basic " + tok,
			"empty bearer": "Bearer ",
		} {
			resp := pubReq(t, context.Background(), srv.URL, auth, rt.method, rt.path, rt.body)
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Errorf("%s %s with %s: %d, want 401", rt.method, rt.path, name, resp.StatusCode)
			}
		}
		// The admin's session cookie does not open it either.
		var rd io.Reader
		if rt.body != nil {
			b, _ := json.Marshal(rt.body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(rt.method, srv.URL+rt.path, rd)
		req.Header.Set("Origin", srv.URL)
		resp, err := admin.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("%s %s with a session: %d, want 401", rt.method, rt.path, resp.StatusCode)
		}
	}
	if code, raw := pubJSON(t, srv.URL, tok, "GET", "/api/v1/public/locations", nil, nil); code != 200 {
		t.Fatalf("locations with the API token: %d %s", code, raw)
	}
}

// An API token opens the public routes only: anywhere else it is a wrong
// bearer token, even on a hub whose admin token looks like one.
func TestAPITokenOpensOnlyPublic(t *testing.T) {
	a, srv := startPublicHub(t, testAdminToken)
	tok := apiToken(t, a, app.APIToken{Points: "checkers+hub"})
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/v1/checks"}, {"POST", "/api/v1/checks"}, {"POST", "/api/v1/tools/run"},
		{"GET", "/api/v1/settings"}, {"GET", "/api/v1/probes"}, {"GET", "/api/v1/meta"},
	} {
		resp := pubReq(t, context.Background(), srv.URL, "Bearer "+tok, rt.method, rt.path, map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("%s %s with an API token: %d, want 401", rt.method, rt.path, resp.StatusCode)
		}
	}
	var state map[string]any
	resp := pubReq(t, context.Background(), srv.URL, "Bearer "+tok, "GET", "/api/v1/auth/state", nil)
	json.NewDecoder(resp.Body).Decode(&state)
	resp.Body.Close()
	if state["user"] != nil {
		t.Fatalf("auth state signs an API token in: %v", state)
	}

	// An admin token in the API token's shape is still never the admin.
	if err := CheckAdminToken("uf_" + strings.Repeat("x", 40)); err == nil {
		t.Fatal("an admin token starting with uf_ is accepted at startup")
	}
	odd := "uf_" + strings.Repeat("y", 40)
	_, srv2 := startPublicHub(t, odd)
	resp = pubReq(t, context.Background(), srv2.URL, "Bearer "+odd, "GET", "/api/v1/checks", nil)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("a uf_ bearer opened an admin route: %d", resp.StatusCode)
	}
}

// Locations lists checkers (and the hub when the token allows), never our
// servers, and nothing that names a probe.
func TestPublicLocations(t *testing.T) {
	w := newPubWorld(t)
	locs, raw := pubLocations(t, w.srv.URL, apiToken(t, w.a, app.APIToken{}))
	noProbeNames(t, "locations", raw)
	if strings.Contains(raw, `"de"`) {
		t.Fatalf("the server is listed: %s", raw)
	}
	type row struct {
		kind            string
		secrets, online bool
	}
	var got []row
	for _, l := range locs {
		if !strings.HasPrefix(l.ID, "p_") || len(l.ID) != 18 {
			t.Fatalf("location id %q", l.ID)
		}
		got = append(got, row{l.Kind, l.Secrets, l.Online})
	}
	slices.SortFunc(got, func(a, b row) int {
		return strings.Compare(strconv.FormatBool(a.secrets)+strconv.FormatBool(a.online), strconv.FormatBool(b.secrets)+strconv.FormatBool(b.online))
	})
	want := []row{{"checker", false, false}, {"checker", false, true}, {"checker", true, true}}
	if !slices.Equal(got, want) {
		t.Fatalf("checkers token:\n got %+v\nwant %+v", got, want)
	}

	locs, raw = pubLocations(t, w.srv.URL, apiToken(t, w.a, app.APIToken{Points: "checkers+hub"}))
	noProbeNames(t, "locations", raw)
	hubs := 0
	for _, l := range locs {
		if l.Kind == "hub" {
			hubs++
			if !l.Secrets {
				t.Fatalf("the hub does not take secrets: %+v", l)
			}
		}
	}
	if len(locs) != 4 || hubs != 1 {
		t.Fatalf("checkers+hub token: %+v", locs)
	}
}

// Detect says what a target is, shows it without its secrets and names the
// points that can run it.
func TestPublicDetect(t *testing.T) {
	w := newPubWorld(t)
	trusted, plain, _, _ := w.ids(t)
	tok := apiToken(t, w.a, app.APIToken{})
	type detected struct {
		Type      string   `json:"type"`
		Display   string   `json:"display"`
		Secret    bool     `json:"secret"`
		Locations []string `json:"locations"`
	}

	const uuid = "11111111-2222-3333-4444-555555555555"
	link := "vless://" + uuid + "@1.2.3.4:443?security=reality&pbk=Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eHF1dXg&sid=ab12&sni=example.com&fp=chrome#My%20node"
	var d detected
	code, raw := pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": link}, &d)
	if code != 200 {
		t.Fatalf("detect: %d %s", code, raw)
	}
	if d.Type != "xray" || d.Display != "VLESS · 1.2.3.4:443" || !d.Secret || !slices.Equal(d.Locations, []string{trusted}) {
		t.Fatalf("detect vless: %+v, want trusted %s only", d, trusted)
	}
	for _, s := range []string{uuid, "Zm9vYmFy", "ab12", "My node", "My%20node"} {
		if strings.Contains(raw, s) {
			t.Fatalf("detect gives away %q: %s", s, raw)
		}
	}

	d = detected{}
	code, raw = pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": "1.2.3.4:443"}, &d)
	slices.Sort(d.Locations)
	both := []string{trusted, plain}
	slices.Sort(both)
	if code != 200 || d.Type != "tcp" || d.Display != "1.2.3.4:443" || d.Secret || !slices.Equal(d.Locations, both) {
		t.Fatalf("detect tcp: %d %+v (%s)", code, d, raw)
	}

	// A bare host is a ping, tls:// a handshake; neither carries secrets.
	for target, want := range map[string][2]string{
		"1.2.3.4":              {"ping", "1.2.3.4"},
		"example.com":          {"ping", "example.com"},
		"tls://example.com":    {"tls", "example.com:443"},
		"tls://[2a00::1]:8443": {"tls", "[2a00::1]:8443"},
	} {
		d = detected{}
		code, raw = pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": target}, &d)
		if code != 200 || d.Type != want[0] || d.Display != want[1] || d.Secret || len(d.Locations) == 0 {
			t.Fatalf("detect %s: %d %+v (%s)", target, code, d, raw)
		}
	}

	d = detected{}
	code, raw = pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": "https://user:hunter2pass@public.example/status"}, &d)
	if code != 200 || d.Type != "http" || d.Display != "https://public.example/status" || !d.Secret || strings.Contains(raw, "hunter2") {
		t.Fatalf("detect http with a login: %d %+v (%s)", code, d, raw)
	}

	d = detected{}
	code, raw = pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": "tg://proxy?server=1.2.3.4&port=443&secret=ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d"}, &d)
	if code != 200 || d.Type != "mtproto" || d.Display != "MTProxy · 1.2.3.4:443" || !d.Secret || strings.Contains(raw, "0123456789abcdef") {
		t.Fatalf("detect mtproto: %d %+v (%s)", code, d, raw)
	}

	bad := "vless://" + uuid + "@1.2.3.4:notaport"
	code, raw = pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/detect", map[string]string{"target": bad}, nil)
	if code != 400 || strings.Contains(raw, uuid) || strings.Contains(raw, "notaport") {
		t.Fatalf("detect of a broken link: %d %s", code, raw)
	}
	noProbeNames(t, "detect", raw)
}

// A run streams NDJSON: the header, one line per point as it answers, done.
func TestPublicChecksStreams(t *testing.T) {
	w := newPubWorld(t)
	trusted, plain, offline, hubID := w.ids(t)
	tok := apiToken(t, w.a, app.APIToken{})

	resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks",
		map[string]any{"target": "public.example:443", "locations": "all"})
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("run: %d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
	raw, _ := io.ReadAll(resp.Body)
	noProbeNames(t, "run", string(raw))
	if strings.Contains(string(raw), "95.24.1.2") {
		t.Fatalf("a checker's own address reached the client: %s", raw)
	}
	lines := readLines(t, bytes.NewReader(raw))
	if len(lines) != 4 {
		t.Fatalf("%d lines, want header, 2 points and done: %s", len(lines), raw)
	}
	var head struct {
		Check     struct{ Type, Display string } `json:"check"`
		Locations []string                       `json:"locations"`
	}
	hb, _ := json.Marshal(lines[0])
	if err := json.Unmarshal(hb, &head); err != nil || head.Check.Type != "tcp" || head.Check.Display != "public.example:443" {
		t.Fatalf("header %s", hb)
	}
	slices.Sort(head.Locations)
	both := []string{trusted, plain}
	slices.Sort(both)
	if !slices.Equal(head.Locations, both) {
		t.Fatalf("all = the online points the token sees: %v, want %v", head.Locations, both)
	}
	type line struct {
		Location string   `json:"location"`
		Status   string   `json:"status"`
		MS       *float64 `json:"ms"`
		Reason   string   `json:"reason"`
		Detail   string   `json:"detail"`
	}
	got := map[string]line{}
	for _, m := range lines[1:3] {
		b, _ := json.Marshal(m)
		var l line
		json.Unmarshal(b, &l)
		got[l.Location] = l
	}
	if l := got[trusted]; l.Status != "up" || l.MS == nil || *l.MS != 12 || l.Reason != "" {
		t.Fatalf("trusted point: %+v", l)
	}
	if l := got[plain]; l.Status != "down" || l.Reason != "refused" || !strings.Contains(l.Detail, "connection refused") {
		t.Fatalf("plain point: %+v", l)
	}
	if string(lines[3]["done"]) != "true" {
		t.Fatalf("last line %s", lines[3])
	}

	// A list is deduplicated; an offline point answers at once.
	resp = pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks",
		map[string]any{"target": "1.2.3.4:443", "locations": []string{offline, trusted, offline}})
	lines = readLines(t, resp.Body)
	resp.Body.Close()
	if len(lines) != 4 {
		t.Fatalf("listed run: %d lines %v", len(lines), lines)
	}
	var off line
	for _, m := range lines[1:3] {
		b, _ := json.Marshal(m)
		var l line
		json.Unmarshal(b, &l)
		if l.Location == offline {
			off = l
		}
	}
	if off.Status != "down" || off.Reason != "offline" {
		t.Fatalf("offline point: %+v", off)
	}

	// Points the token does not see, or that do not exist, are refused by id.
	for _, ids := range [][]string{{hubID}, {"p_AAAAAAAAAAAAAAAA"}, {}} {
		code, raw := pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": "1.2.3.4:443", "locations": ids}, nil)
		if code != 400 || (len(ids) > 0 && !strings.Contains(raw, ids[0])) {
			t.Fatalf("locations %v: %d %s", ids, code, raw)
		}
	}
	if n := w.server.runs.Load(); n != 0 {
		t.Fatalf("our server ran %d public checks", n)
	}
}

// A target that leads anywhere but the public internet is refused before
// anything runs, and the refusal does not repeat it.
func TestPrivateTargetRefused(t *testing.T) {
	w := newPubWorld(t)
	tok := apiToken(t, w.a, app.APIToken{})
	for _, target := range []string{
		"10.0.0.1:443", "127.0.0.1:80", "[::1]:22", "169.254.169.254:80", "100.64.1.1:22", "0.0.0.0:80",
		"inside.example:443", "mixed.example:443", "nowhere.example:443",
		"http://192.168.1.1/admin", "https://inside.example/x",
		"vless://11111111-2222-3333-4444-555555555555@192.168.1.1:443?security=none",
		"tg://proxy?server=10.0.0.5&port=443&secret=ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d",
		// Public, but Hysteria: xray-core shares its QUIC clients across runs.
		"hy2://hysecret0123@1.2.3.4:443?sni=x#h",
	} {
		code, raw := pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": target, "locations": "all"}, nil)
		if code != 400 {
			t.Errorf("%s: %d %s, want 400", target, code, raw)
			continue
		}
		for _, s := range []string{target, "11111111-2222", "0123456789abcdef", "inside.example", "192.168.1.1", "10.0.0.5", "hysecret0123"} {
			if strings.Contains(target, s) && strings.Contains(raw, s) {
				t.Errorf("%s: the refusal repeats %q: %s", target, s, raw)
			}
		}
	}
	if n := w.trusted.runs.Load() + w.plain.runs.Load(); n != 0 {
		t.Fatalf("%d refused checks reached a checker", n)
	}
}

// A token without secrets runs no check that carries one; a secret check
// is not sent to a point nobody vouched for.
func TestSecretsOffRefusesLinks(t *testing.T) {
	w := newPubWorld(t)
	trusted, plain, _, _ := w.ids(t)
	const uuid = "11111111-2222-3333-4444-555555555555"
	link := "vless://" + uuid + "@1.2.3.4:443?security=none"

	noSecrets := apiToken(t, w.a, app.APIToken{NoSecrets: true})
	for _, locs := range []any{"all", []string{trusted}} {
		code, raw := pubJSON(t, w.srv.URL, noSecrets, "POST", "/api/v1/public/checks", map[string]any{"target": link, "locations": locs}, nil)
		if code != 400 || strings.Contains(raw, uuid) {
			t.Fatalf("secret check on a token without secrets (%v): %d %s", locs, code, raw)
		}
	}
	// The same token runs a plain check.
	resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+noSecrets, "POST", "/api/v1/public/checks", map[string]any{"target": "1.2.3.4:443", "locations": "all"})
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("plain check on a token without secrets: %d", resp.StatusCode)
	}

	tok := apiToken(t, w.a, app.APIToken{})
	code, raw := pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": link, "locations": []string{trusted, plain}}, nil)
	if code != 400 || !strings.Contains(raw, plain) || strings.Contains(raw, uuid) {
		t.Fatalf("secret check on an untrusted point: %d %s", code, raw)
	}
	// "all" means the trusted ones.
	resp = pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", map[string]any{"target": link, "locations": "all"})
	lines := readLines(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(lines) != 3 || !strings.Contains(string(lines[1]["location"]), trusted) {
		t.Fatalf("secret check on all: %d %v", resp.StatusCode, lines)
	}
	if w.plain.runs.Load() != 1 { // the plain check above only
		t.Fatalf("the untrusted checker got %d runs", w.plain.runs.Load())
	}
}

// Past concurrent or per_hour a run is refused with 429 and Retry-After.
func TestLimits429(t *testing.T) {
	w := newPubWorld(t)
	trusted, _, _, _ := w.ids(t)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	w.trusted.set(func(proto.Run) *checks.Result {
		<-release
		return &checks.Result{Status: checks.Up, LatencyMS: 5, At: time.Now()}
	})
	body := map[string]any{"target": "1.2.3.4:443", "locations": []string{trusted}}

	one := apiToken(t, w.a, app.APIToken{Concurrent: 1, PerHour: 100})
	first := pubReq(t, context.Background(), w.srv.URL, "Bearer "+one, "POST", "/api/v1/public/checks", body)
	defer first.Body.Close()
	if first.StatusCode != 200 {
		t.Fatalf("first run: %d", first.StatusCode)
	}
	br := bufio.NewReader(first.Body)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	second := pubReq(t, context.Background(), w.srv.URL, "Bearer "+one, "POST", "/api/v1/public/checks", body)
	second.Body.Close()
	ra, _ := strconv.Atoi(second.Header.Get("Retry-After"))
	if second.StatusCode != 429 || ra < 1 || ra > 5 {
		t.Fatalf("second parallel run: %d, Retry-After %q", second.StatusCode, second.Header.Get("Retry-After"))
	}
	free()
	io.Copy(io.Discard, br)

	hourly := apiToken(t, w.a, app.APIToken{Concurrent: 3, PerHour: 2})
	for i := range 3 {
		resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+hourly, "POST", "/api/v1/public/checks", body)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if i < 2 && resp.StatusCode != 200 {
			t.Fatalf("run %d: %d", i+1, resp.StatusCode)
		}
		if i == 2 {
			ra, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			if resp.StatusCode != 429 || ra < 3500 || ra > 3600 {
				t.Fatalf("third run in the hour: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
			}
		}
	}
	// Another token has its own limits.
	resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+one, "POST", "/api/v1/public/checks", body)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("the first token after its run ended: %d", resp.StatusCode)
	}
}

// A client that goes away mid-run gives its slot back.
func TestDisconnectFreesSlot(t *testing.T) {
	w := newPubWorld(t)
	trusted, _, _, _ := w.ids(t)
	w.trusted.set(func(proto.Run) *checks.Result { return nil }) // never answers
	tok := apiToken(t, w.a, app.APIToken{Concurrent: 1})
	body := map[string]any{"target": "1.2.3.4:443", "locations": []string{trusted}}

	ctx, cancel := context.WithCancel(context.Background())
	resp := pubReq(t, ctx, w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", body)
	if resp.StatusCode != 200 {
		t.Fatalf("first run: %d", resp.StatusCode)
	}
	if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	cancel()
	resp.Body.Close()

	w.trusted.set(answer(checks.Up, "", "", 7))
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", body)
		lines := readLines(t, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			if len(lines) != 3 || string(lines[2]["done"]) != "true" {
				t.Fatalf("run after the disconnect: %v", lines)
			}
			return
		}
		if resp.StatusCode != 429 || time.Now().After(deadline) {
			t.Fatalf("run after the disconnect: %d", resp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The refusals of a target do not tell a name that does not resolve from
// one that resolves inside: the API is no DNS oracle for what a checker or
// the hub can see.
func TestPublicRefusalsLookAlike(t *testing.T) {
	w := newPubWorld(t)
	tok := apiToken(t, w.a, app.APIToken{})
	var first string
	for _, target := range []string{"inside.example:443", "nowhere.example:443", "mixed.example:443", "10.0.0.1:443"} {
		code, raw := pubJSON(t, w.srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": target, "locations": "all"}, nil)
		if code != 400 {
			t.Fatalf("%s: %d %s", target, code, raw)
		}
		if first == "" {
			first = raw
		} else if raw != first {
			t.Fatalf("%s is refused as %s, another as %s", target, raw, first)
		}
	}
}

// A checker whose agent does not confine public runs is unavailable for
// them and is never sent one.
func TestPublicOldAgentUnavailable(t *testing.T) {
	a, srv := startPublicHub(t, testAdminToken)
	old := addCheckerCaps(t, a, srv.URL, hub.ProbeConfig{ID: "chk-old", Name: "Old Agent", Role: hub.RoleChecker, Trusted: true,
		Labels: map[string]string{"country": "ru"}}, answer(checks.Up, "", "", 5), nil)
	tok := apiToken(t, a, app.APIToken{})
	resp := pubReq(t, context.Background(), srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks",
		map[string]any{"target": "1.2.3.4:443", "locations": "all"})
	lines := readLines(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(lines) != 3 || string(lines[1]["reason"]) != `"unavailable"` {
		t.Fatalf("old agent: %d %v", resp.StatusCode, lines)
	}
	if n := old.runs.Load(); n != 0 {
		t.Fatalf("the old agent got %d public runs", n)
	}
}

// A name the API saw public but the hub resolves to loopback when it
// dials (DNS rebinding) is refused on the hub's own point, at dial time.
func TestPublicRebindingRefusedOnHub(t *testing.T) {
	w := newPubWorld(t)
	_, _, _, hubID := w.ids(t)
	ln, hits := publicCountingListener(t)
	_, port, _ := strings.Cut(ln, ":")
	tok := apiToken(t, w.a, app.APIToken{Points: "checkers+hub"})
	resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks",
		map[string]any{"target": "localhost:" + port, "locations": []string{hubID}})
	lines := readLines(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(lines) != 3 || string(lines[1]["reason"]) != `"refused"` {
		t.Fatalf("rebinding run: %d %v", resp.StatusCode, lines)
	}
	time.Sleep(200 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the hub connected %d times to loopback", n)
	}
}

func publicCountingListener(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	hits := new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().String(), hits
}

// A reason goes through the same scrubbing as the detail: a checker's
// words never carry the check's secrets out.
func TestPublicLineScrubsReason(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	spec := checks.Spec{Type: "xray", Xray: &checks.XrayParams{Link: "vless://" + uuid + "@1.2.3.4:443?security=none#x"}}
	l := publicLineOf("p_x", hub.RunOutcome{Result: &checks.Result{Status: checks.Down, Reason: uuid, Error: "bad " + uuid}}, &spec)
	if strings.Contains(l.Reason, uuid) || strings.Contains(l.Detail, uuid) {
		t.Fatalf("line %+v", l)
	}
	l = publicLineOf("p_x", hub.RunOutcome{Result: &checks.Result{Status: checks.Down, Reason: "read tcp 95.24.1.2:5123->1.2.3.4:443"}}, &spec)
	if strings.Contains(l.Reason, "95.24.1.2") {
		t.Fatalf("line %+v", l)
	}
}

// A target on a chosen point's own address (where the hub sees it, what its
// services answered), on the hub's own (its public URL) or in the operator's
// deny list is refused like a private one, before anything runs. Each point
// is sent the deny list and its own addresses, never another point's.
func TestPublicTargetOnOwnAddressRefused(t *testing.T) {
	a, srv := startPublicHubConfig(t, testAdminToken,
		"public_url: https://hub.example\npublic_api:\n  deny: [\"185.71.64.0/22\"]\n")
	var vasyaDeny, petyaDeny atomic.Pointer[[]string]
	addCheckerHello(t, a, srv.URL, hub.ProbeConfig{ID: "chk-vasya", Name: "Vasya Home", Role: hub.RoleChecker, Trusted: true,
		Labels: map[string]string{"country": "ru"}}, func(r proto.Run) *checks.Result {
		vasyaDeny.Store(&r.Deny)
		return &checks.Result{Status: checks.Up, LatencyMS: 3, At: time.Now()}
	}, proto.Hello{Proto: proto.Version, Version: "test", Caps: []string{proto.CapPublicDial}, PublicIP: "95.24.1.2",
		PublicIPs: []proto.PublicIP{{IP: "176.59.1.1", Group: proto.PublicIPLocal}, {IP: "95.24.1.2", Group: proto.PublicIPGlobal}}})
	addChecker(t, a, srv.URL, hub.ProbeConfig{ID: "chk-petya", Name: "Petya Flat", Role: hub.RoleChecker,
		Labels: map[string]string{"country": "ru"}}, func(r proto.Run) *checks.Result {
		petyaDeny.Store(&r.Deny)
		return &checks.Result{Status: checks.Up, LatencyMS: 3, At: time.Now()}
	})
	tok := apiToken(t, a, app.APIToken{})
	for _, target := range []string{
		"95.24.1.2:22", "http://point.example/", "176.59.1.1:80", // the point's own
		"185.71.64.9:443", "https://panel.example/", // the deny list
		"93.184.215.20:22", "hub.example:443", // the hub's public URL
	} {
		code, raw := pubJSON(t, srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": target, "locations": "all"}, nil)
		if code != 400 || !strings.Contains(raw, errPublicAddr.Error()) {
			t.Errorf("%s: %d %s, want the address refusal", target, code, raw)
		}
	}
	if vasyaDeny.Load() != nil || petyaDeny.Load() != nil {
		t.Fatal("a refused target reached a checker")
	}
	resp := pubReq(t, context.Background(), srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", map[string]any{"target": "1.2.3.4:443", "locations": "all"})
	lines := readLines(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(lines) != 4 {
		t.Fatalf("a public target: %d %v", resp.StatusCode, lines)
	}
	v, p := vasyaDeny.Load(), petyaDeny.Load()
	if v == nil || p == nil {
		t.Fatal("the checkers were not asked")
	}
	for _, want := range []string{"185.71.64.0/22", "95.24.1.2/32", "176.59.1.1/32"} {
		if !slices.Contains(*v, want) {
			t.Errorf("vasya was sent deny %v, missing %s", *v, want)
		}
	}
	if slices.Contains(*p, "185.71.64.0/22") || slices.Contains(*p, "95.24.1.2/32") || slices.Contains(*p, "176.59.1.1/32") {
		t.Errorf("petya (untrusted) was sent deny %v: never the deny list, never vasya's addresses", *p)
	}
	for name, d := range map[string][]string{"vasya": *v, "petya": *p} {
		if !slices.Contains(d, "93.184.215.20/32") {
			t.Errorf("%s was sent deny %v, missing the hub's public URL address", name, d)
		}
	}
}

// What an untrusted checker reports as its address holds only its own runs
// (it refuses them at dial time): it does not make a run to that address
// fail for the other points. What the hub sees a point connect from, and
// what a trusted one reports, is refused for every run.
func TestPublicUntrustedReportBlocksNothing(t *testing.T) {
	a, srv := startPublicHub(t, testAdminToken)
	vasya := addCheckerHello(t, a, srv.URL, hub.ProbeConfig{ID: "chk-vasya", Name: "Vasya Home", Role: hub.RoleChecker, Trusted: true,
		Labels: map[string]string{"country": "ru"}}, func(r proto.Run) *checks.Result {
		return &checks.Result{Status: checks.Up, LatencyMS: 3, At: time.Now()}
	}, proto.Hello{Proto: proto.Version, Version: "test", Caps: []string{proto.CapPublicDial}, PublicIP: "95.24.1.2"})
	addCheckerHello(t, a, srv.URL, hub.ProbeConfig{ID: "chk-petya", Name: "Petya Flat", Role: hub.RoleChecker,
		Labels: map[string]string{"country": "ru"}}, func(r proto.Run) *checks.Result {
		return &checks.Result{Status: checks.Down, Reason: "refused", At: time.Now()}
	}, proto.Hello{Proto: proto.Version, Version: "test", Caps: []string{proto.CapPublicDial}, PublicIP: "8.8.8.8",
		PublicIPs: []proto.PublicIP{{IP: "8.8.4.4", Group: proto.PublicIPGlobal}}})
	tok := apiToken(t, a, app.APIToken{})
	for _, target := range []string{"8.8.8.8:53", "8.8.4.4:53"} {
		resp := pubReq(t, context.Background(), srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", map[string]any{"target": target, "locations": "all"})
		lines := readLines(t, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || len(lines) != 4 {
			t.Fatalf("%s: %d %v, want a run on both points", target, resp.StatusCode, lines)
		}
	}
	if vasya.runs.Load() == 0 {
		t.Fatal("the trusted point was not asked")
	}
	code, raw := pubJSON(t, srv.URL, tok, "POST", "/api/v1/public/checks", map[string]any{"target": "95.24.1.2:22", "locations": "all"}, nil)
	if code != 400 || !strings.Contains(raw, errPublicAddr.Error()) {
		t.Fatalf("the trusted point's address: %d %s", code, raw)
	}
}

// A point takes two public runs at once: a third is answered busy without
// reaching it, so the owner's own runs keep the rest of its slots.
func TestPublicPointBusy(t *testing.T) {
	w := newPubWorld(t)
	trusted, _, _, _ := w.ids(t)
	w.trusted.set(func(proto.Run) *checks.Result { return nil }) // never answers
	tok := apiToken(t, w.a, app.APIToken{Concurrent: 5})
	body := map[string]any{"target": "1.2.3.4:443", "locations": []string{trusted}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range hub.DefaultPublicPointRuns {
		resp := pubReq(t, ctx, w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", body)
		defer resp.Body.Close()
		if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || resp.StatusCode != 200 {
			t.Fatalf("run within the cap: %d %v", resp.StatusCode, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for w.trusted.runs.Load() < hub.DefaultPublicPointRuns && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks", body)
	lines := readLines(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(lines) != 3 || string(lines[1]["reason"]) != `"busy"` {
		t.Fatalf("a run past the point's cap: %d %v", resp.StatusCode, lines)
	}
	if n := w.trusted.runs.Load(); n != hub.DefaultPublicPointRuns {
		t.Fatalf("the point got %d public runs, want %d", n, hub.DefaultPublicPointRuns)
	}
}

// stalledWriter is a client that stopped reading: a write blocks until the
// write deadline (or 3 s without one) and fails.
type stalledWriter struct {
	mu       sync.Mutex
	deadline time.Time
	header   http.Header
}

func (s *stalledWriter) Header() http.Header {
	if s.header == nil {
		s.header = http.Header{}
	}
	return s.header
}
func (s *stalledWriter) WriteHeader(int) {}
func (s *stalledWriter) Write([]byte) (int, error) {
	s.mu.Lock()
	d := s.deadline
	s.mu.Unlock()
	if d.IsZero() {
		d = time.Now().Add(3 * time.Second)
	}
	time.Sleep(time.Until(d))
	return 0, os.ErrDeadlineExceeded
}
func (s *stalledWriter) Flush() {}
func (s *stalledWriter) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}

// A client that stops reading does not hold its run (and the token's slot)
// forever: each line has publicLineTimeout to go out, then the run ends. No
// deadline is left on the connection after a line.
func TestPublicStreamDropsStalledClient(t *testing.T) {
	old := publicLineTimeout
	publicLineTimeout = 100 * time.Millisecond
	defer func() { publicLineTimeout = old }()
	w := &stalledWriter{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	st := newLineStream(ctx, stop, w)
	start := time.Now()
	st.send(map[string]bool{"done": true})
	if ctx.Err() == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("a stalled client: run cancelled %v after %v", ctx.Err() != nil, time.Since(start))
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.deadline.IsZero() {
		t.Fatal("a write deadline was left on the connection")
	}
}

// The checker's resolver is where it sits: "lookup x on 192.168.1.1:53"
// loses the "on …" part, and the resolver is not named elsewhere either.
func TestPublicDetailDropsResolver(t *testing.T) {
	spec := checks.Spec{Type: "http", HTTP: &checks.HTTPParams{URL: "https://example.com/"}}
	for in, want := range map[string]string{
		"dial tcp: lookup example.com on 192.168.1.1:53: no such host":                              "dial tcp: lookup example.com: no such host",
		"dial tcp: lookup example.com on [fe80::1%eth0]:53: server misbehaving":                     "dial tcp: lookup example.com: server misbehaving",
		"lookup example.com on 127.0.0.53:53: read udp 127.0.0.1:41234->127.0.0.53:53: i/o timeout": "lookup example.com: read udp resolver: i/o timeout",
	} {
		if got := publicDetail(in, &spec); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
}

// Made-up API tokens count per address: past the limit the public routes
// answer 429 for a while, and the admin's bearer token is not held to it.
func TestJunkAPITokensThrottled(t *testing.T) {
	a, srv := startPublicHub(t, testAdminToken)
	real := apiToken(t, a, app.APIToken{})
	var last *http.Response
	for i := range 11 {
		last = pubReq(t, context.Background(), srv.URL, fmt.Sprintf("Bearer uf_junk%040d", i), "GET", "/api/v1/public/locations", nil)
		last.Body.Close()
		if i < 10 && last.StatusCode != 401 {
			t.Fatalf("junk token %d: %d", i, last.StatusCode)
		}
	}
	if last.StatusCode != 429 || last.Header.Get("Retry-After") == "" {
		t.Fatalf("junk tokens past the limit: %d, Retry-After %q", last.StatusCode, last.Header.Get("Retry-After"))
	}
	resp := pubReq(t, context.Background(), srv.URL, "Bearer "+real, "GET", "/api/v1/public/locations", nil)
	resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("a real token from the throttled address: %d, want 429", resp.StatusCode)
	}
	resp = pubReq(t, context.Background(), srv.URL, "Bearer "+testAdminToken, "GET", "/api/v1/checks", nil)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("the admin token after a junk API token flood: %d", resp.StatusCode)
	}
}

// An API-token-shaped bearer on an admin route is refused without counting
// against the address: a misconfigured bot must not lock the admin out.
func TestAPITokenOnAdminRouteDoesNotThrottle(t *testing.T) {
	_, srv := startPublicHub(t, testAdminToken)
	for i := range 15 {
		resp := pubReq(t, context.Background(), srv.URL, fmt.Sprintf("Bearer uf_bot%040d", i), "GET", "/api/v1/checks", nil)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("uf_ bearer %d on an admin route: %d, want 401", i, resp.StatusCode)
		}
	}
	resp := pubReq(t, context.Background(), srv.URL, "Bearer "+testAdminToken, "GET", "/api/v1/checks", nil)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("the admin token after uf_ bearers: %d", resp.StatusCode)
	}
}

// A handshake that fails is tried again, up to three times in all: a cut on
// one try is not the verdict. An answer that came up is not repeated, and a
// port check is tried once.
func TestPublicHandshakeRetried(t *testing.T) {
	w := newPubWorld(t)
	trusted, plain, _, _ := w.ids(t)
	tok := apiToken(t, w.a, app.APIToken{})
	var tries atomic.Int32
	w.plain.set(func(proto.Run) *checks.Result {
		if tries.Add(1) < 3 {
			return &checks.Result{Status: checks.Down, Reason: "timeout", Error: "i/o timeout", At: time.Now()}
		}
		return &checks.Result{Status: checks.Up, LatencyMS: 40, At: time.Now()}
	})
	run := func(target string) map[string]string {
		t.Helper()
		resp := pubReq(t, context.Background(), w.srv.URL, "Bearer "+tok, "POST", "/api/v1/public/checks",
			map[string]any{"target": target, "locations": "all"})
		defer resp.Body.Close()
		lines := readLines(t, resp.Body)
		if len(lines) != 4 || string(lines[3]["done"]) != "true" {
			t.Fatalf("%s: lines %v", target, lines)
		}
		got := map[string]string{}
		for _, m := range lines[1:3] {
			var loc, st string
			json.Unmarshal(m["location"], &loc)
			json.Unmarshal(m["status"], &st)
			got[loc] = st
		}
		return got
	}

	got := run("tls://public.example")
	if got[plain] != "up" || got[trusted] != "up" {
		t.Fatalf("third try came up: %v", got)
	}
	if n, m := w.plain.runs.Load(), w.trusted.runs.Load(); n != 3 || m != 1 {
		t.Fatalf("runs: failing point %d (want 3), up point %d (want 1)", n, m)
	}

	w.plain.runs.Store(0)
	w.plain.set(answer(checks.Down, "tls", "remote error: tls: handshake failure", 0))
	if got := run("tls://public.example"); got[plain] != "down" {
		t.Fatalf("down on every try: %v", got)
	}
	if n := w.plain.runs.Load(); n != 3 {
		t.Fatalf("failing point ran %d times, want 3", n)
	}

	w.plain.runs.Store(0)
	if got := run("public.example:443"); got[plain] != "down" {
		t.Fatalf("port: %v", got)
	}
	if n := w.plain.runs.Load(); n != 1 {
		t.Fatalf("a port check ran %d times, want 1", n)
	}
}
