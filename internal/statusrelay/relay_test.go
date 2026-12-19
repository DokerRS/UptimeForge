package statusrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef-test")

// fakeClock is a clock the tests move by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0).UTC()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	clock *fakeClock
	relay *Relay
	h     http.Handler
	logs  *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	e := &env{t: t, clock: newClock(), logs: &syncBuffer{}}
	if cfg.Secret == nil {
		cfg.Secret = testSecret
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	r, err := New(cfg, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	e.relay = r
	e.h = r.Handler(nil)
	return e
}

// push sends a signed request; tweak may change it after signing.
func (e *env) push(method, slug string, body []byte, at time.Time, tweak func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, "/api/relay/status/"+slug, bytes.NewReader(body))
	req.Header.Set("X-UF-Time", strconv.FormatInt(at.Unix(), 10))
	req.Header.Set("X-UF-Signature", Sign(testSecret, at, method, slug, body))
	if tweak != nil {
		tweak(req)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	return w
}

func (e *env) get(path string) *httptest.ResponseRecorder {
	e.t.Helper()
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func (e *env) page(slug string) map[string]any {
	e.t.Helper()
	w := e.get("/api/public/status/" + slug)
	if w.Code != http.StatusOK {
		e.t.Fatalf("GET %s: %d %s", slug, w.Code, w.Body.String())
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

const pageBody = `{"title":"Shadowq","kind":"groups","overall":"operational","groups":[{"name":"VPN","items":[{"name":"PL","status":"operational","uptime":99.95}]}]}`

func TestSignMatchesCanonicalForm(t *testing.T) {
	at := time.Unix(1_800_000_123, 0)
	body := []byte(`{"a":1}`)
	mac := hmac.New(sha256.New, testSecret)
	mac.Write([]byte("1800000123\nPUT\nmain\n{\"a\":1}"))
	if got, want := Sign(testSecret, at, "PUT", "main", body), hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("Sign = %s, want %s", got, want)
	}
}

func TestSignatureOK(t *testing.T) {
	e := newEnv(t, Config{})
	if w := e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil); w.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	m := e.page("main")
	if m["title"] != "Shadowq" {
		t.Fatalf("page = %v", m)
	}
}

func TestSignatureWrong(t *testing.T) {
	now := newClock().Now()
	cases := map[string]func(*http.Request){
		"wrong secret": func(r *http.Request) {
			r.Header.Set("X-UF-Signature", Sign([]byte("another-secret-another-secret-0000"), now, "PUT", "main", []byte(pageBody)))
		},
		"not hex":      func(r *http.Request) { r.Header.Set("X-UF-Signature", "zz") },
		"empty":        func(r *http.Request) { r.Header.Set("X-UF-Signature", "") },
		"no signature": func(r *http.Request) { r.Header.Del("X-UF-Signature") },
		"no time":      func(r *http.Request) { r.Header.Del("X-UF-Time") },
		"time not int": func(r *http.Request) { r.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10)+".0") },
		"time changed": func(r *http.Request) { r.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix()+1, 10)) },
		"body changed": func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(pageBody, "operational", "outage", 1)))
		},
		"short sig": func(r *http.Request) { r.Header.Set("X-UF-Signature", r.Header.Get("X-UF-Signature")[:62]) },
	}
	for name, tweak := range cases {
		e := newEnv(t, Config{})
		if w := e.push(http.MethodPut, "main", []byte(pageBody), now, tweak); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, w.Code)
		}
		if w := e.get("/api/public/status/main"); w.Code != http.StatusNotFound {
			t.Errorf("%s: page stored after a refused push", name)
		}
	}
}

func TestSignatureUpperHexAccepted(t *testing.T) {
	e := newEnv(t, Config{})
	upper := func(r *http.Request) { r.Header.Set("X-UF-Signature", strings.ToUpper(r.Header.Get("X-UF-Signature"))) }
	if w := e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), upper); w.Code != http.StatusNoContent {
		t.Fatalf("upper-case hex: %d", w.Code)
	}
}

func TestSignatureOldAndFuture(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	for _, d := range []time.Duration{-301 * time.Second, 301 * time.Second, -time.Hour, 24 * time.Hour} {
		if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(d), nil); w.Code != http.StatusUnauthorized {
			t.Errorf("time %v: %d, want 401", d, w.Code)
		}
	}
	for _, d := range []time.Duration{-300 * time.Second, 300 * time.Second} {
		if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(d), nil); w.Code != http.StatusNoContent {
			t.Errorf("time %v: %d, want 204", d, w.Code)
		}
	}
}

func TestSignatureBindsMethodAndSlug(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	body := []byte(pageBody)
	if w := e.push(http.MethodPut, "main", body, now, nil); w.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d", w.Code)
	}
	putSig := Sign(testSecret, now, http.MethodPut, "main", body)

	// The PUT signature replayed as DELETE (same body bytes) is refused.
	req := httptest.NewRequest(http.MethodDelete, "/api/relay/status/main", bytes.NewReader(body))
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", putSig)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("PUT signature as DELETE: %d, want 401", w.Code)
	}
	e.page("main") // still there

	// The same signature on another slug is refused.
	req = httptest.NewRequest(http.MethodPut, "/api/relay/status/other", bytes.NewReader(body))
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", putSig)
	w = httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("signature for main on other: %d, want 401", w.Code)
	}
	if w := e.get("/api/public/status/other"); w.Code != http.StatusNotFound {
		t.Fatalf("other stored: %d", w.Code)
	}

	// The canonical form is unambiguous only because no field before the
	// body can hold "\n": the time is digits, the method is fixed and the
	// slug rule has no "\n". A slug with one is refused before the MAC.
	slug := "a%0Ab"
	if w := e.push(http.MethodPut, slug, []byte(`{}`), now, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("slug with a newline: %d, want 400", w.Code)
	}
}

func TestBodySizeLimit(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	mk := func(n int) []byte {
		// {"x":"aaa…"} of exactly n bytes
		pad := n - len(`{"x":""}`)
		return []byte(`{"x":"` + strings.Repeat("a", pad) + `"}`)
	}
	if w := e.push(http.MethodPut, "big", mk(1<<20), now, nil); w.Code != http.StatusNoContent {
		t.Fatalf("1 MiB: %d", w.Code)
	}
	if w := e.push(http.MethodPut, "big", mk(1<<20+1), now, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("1 MiB + 1: %d, want 413", w.Code)
	}
	// Without Content-Length (chunked) the limit still holds.
	if w := e.push(http.MethodPut, "big2", mk(1<<20+1), now, func(r *http.Request) { r.ContentLength = -1 }); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked 1 MiB + 1: %d, want 413", w.Code)
	}
}

func TestSlugRule(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	for _, s := range []string{"a", "0", "main", "a-b-c", "x" + strings.Repeat("y", 62)} {
		if w := e.push(http.MethodPut, s, []byte(`{}`), now, nil); w.Code != http.StatusNoContent {
			t.Errorf("slug %q: %d, want 204", s, w.Code)
		}
	}
	for _, s := range []string{"A", "-a", "a_b", "a.b", "x" + strings.Repeat("y", 63), "%C3%A9"} {
		if w := e.push(http.MethodPut, s, []byte(`{}`), now, nil); w.Code != http.StatusBadRequest {
			t.Errorf("slug %q: %d, want 400", s, w.Code)
		}
		if w := e.get("/api/public/status/" + s); w.Code != http.StatusNotFound {
			t.Errorf("GET slug %q: %d, want 404", s, w.Code)
		}
	}
}

func TestBodyMustBeJSONObject(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	for _, b := range []string{"", "null", "[]", "1", `"x"`, "{", `{"a":1} {}`, `{"a":1}x`} {
		if w := e.push(http.MethodPut, "main", []byte(b), now, nil); w.Code != http.StatusBadRequest {
			t.Errorf("body %q: %d, want 400", b, w.Code)
		}
	}
	if w := e.get("/api/public/status/main"); w.Code != http.StatusNotFound {
		t.Fatalf("stored: %d", w.Code)
	}
}

func TestFailureLimitPerIP(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.RemoteAddr = ip + ":40000" }
	}
	bad := func(ip string) func(*http.Request) {
		return func(r *http.Request) { from(ip)(r); r.Header.Set("X-UF-Signature", strings.Repeat("0", 64)) }
	}
	for i := 0; i < 10; i++ {
		if w := e.push(http.MethodPut, "main", []byte(pageBody), now, bad("198.51.100.7")); w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, w.Code)
		}
	}
	// The 11th failure from the IP is refused with 429 and not logged.
	logged := strings.Count(e.logs.String(), "push refused")
	e.clock.Add(2 * time.Second) // past the log bucket, still inside the window
	w := e.push(http.MethodPut, "main", []byte(pageBody), now, bad("198.51.100.7"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after 10 failures: %d, want 429", w.Code)
	}
	// The hub tells this answer from a plain 429 by its text: it means a
	// wrong secret, not a busy relay.
	var refusal struct{ Error string }
	if json.Unmarshal(w.Body.Bytes(), &refusal); refusal.Error != FailedPushesText {
		t.Fatalf("limited answer = %q, want %q", w.Body.String(), FailedPushesText)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	if n := strings.Count(e.logs.String(), "push refused"); n != logged {
		t.Fatalf("a limited IP is still logged: %d -> %d lines", logged, n)
	}
	// A valid push from the limited IP (the hub behind the same proxy as
	// the attacker) still goes through.
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now, from("198.51.100.7")); w.Code != http.StatusNoContent {
		t.Fatalf("valid push from a limited IP: %d, want 204", w.Code)
	}
	// Another IP is not affected.
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now, bad("198.51.100.8")); w.Code != http.StatusUnauthorized {
		t.Fatalf("other IP: %d", w.Code)
	}
	// Reads are not limited.
	e.page("main")
	// A minute later the IP's failures count from zero.
	e.clock.Add(61 * time.Second)
	if w := e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), bad("198.51.100.7")); w.Code != http.StatusUnauthorized {
		t.Fatalf("a minute later: %d, want 401", w.Code)
	}
}

func TestFailureLimitClientIP(t *testing.T) {
	fail := func(e *env, remote, xff string) int {
		return e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), func(r *http.Request) {
			r.RemoteAddr = remote
			if xff != "" {
				r.Header.Set("X-Forwarded-For", xff)
			}
			r.Header.Set("X-UF-Signature", "00")
		}).Code
	}
	// Without TrustProxy, X-Forwarded-For is ignored: rotating it does not help.
	e := newEnv(t, Config{})
	for i := 0; i < 10; i++ {
		fail(e, "10.0.0.1:1", "203.0.113."+strconv.Itoa(i))
	}
	if c := fail(e, "10.0.0.1:1", "203.0.113.200"); c != http.StatusTooManyRequests {
		t.Fatalf("XFF untrusted: %d, want 429", c)
	}
	// With TrustProxy the last hop counts (the proxy appends the real peer).
	e = newEnv(t, Config{TrustProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	for i := 0; i < 10; i++ {
		fail(e, "10.0.0.1:1", "1.1.1.1, 203.0.113.9")
	}
	if c := fail(e, "10.0.0.1:1", "203.0.113.9"); c != http.StatusTooManyRequests {
		t.Fatalf("same last hop: %d, want 429", c)
	}
	if c := fail(e, "10.0.0.1:1", "203.0.113.9, 203.0.113.10"); c != http.StatusUnauthorized {
		t.Fatalf("another last hop: %d, want 401", c)
	}
}

func TestGetAddsRelayBlockAndStale(t *testing.T) {
	e := newEnv(t, Config{})
	pushed := e.clock.Now()
	if w := e.push(http.MethodPut, "main", []byte(pageBody), pushed, nil); w.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d", w.Code)
	}
	w := e.get("/api/public/status/main")
	if cc := w.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	json.Unmarshal([]byte(pageBody), &want)
	relay, _ := got["relay"].(map[string]any)
	delete(got, "relay")
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	if !bytes.Equal(gj, wj) {
		t.Fatalf("body changed:\n got %s\nwant %s", gj, wj)
	}
	if relay["received"] != pushed.UTC().Format(time.RFC3339) || relay["stale"] != false {
		t.Fatalf("relay = %v", relay)
	}

	e.clock.Add(3 * time.Minute)
	if r := e.page("main")["relay"].(map[string]any); r["stale"] != false {
		t.Fatalf("stale at exactly 3m: %v", r)
	}
	e.clock.Add(time.Second)
	if r := e.page("main")["relay"].(map[string]any); r["stale"] != true || r["received"] != pushed.UTC().Format(time.RFC3339) {
		t.Fatalf("after 3m1s: %v", r)
	}
	// A heartbeat makes it fresh again.
	e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil)
	if r := e.page("main")["relay"].(map[string]any); r["stale"] != false {
		t.Fatalf("after heartbeat: %v", r)
	}

	if w := e.get("/api/public/status/nope"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", w.Code)
	}
}

func TestStaleConfigurable(t *testing.T) {
	e := newEnv(t, Config{Stale: 10 * time.Second})
	e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil)
	e.clock.Add(11 * time.Second)
	if r := e.page("main")["relay"].(map[string]any); r["stale"] != true {
		t.Fatalf("relay = %v", r)
	}
}

func TestPushedRelayKeyIsReplaced(t *testing.T) {
	e := newEnv(t, Config{})
	e.push(http.MethodPut, "main", []byte(`{"title":"x","relay":{"stale":false,"received":"2000-01-01T00:00:00Z","x":1}}`), e.clock.Now(), nil)
	e.clock.Add(time.Hour)
	r := e.page("main")["relay"].(map[string]any)
	if r["stale"] != true || r["x"] != nil {
		t.Fatalf("relay = %v", r)
	}
}

func TestDelete(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	e.push(http.MethodPut, "main", []byte(pageBody), now, nil)
	e.push(http.MethodPut, "other", []byte(pageBody), now, nil)
	if w := e.push(http.MethodDelete, "main", nil, now.Add(time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", w.Code)
	}
	if w := e.get("/api/public/status/main"); w.Code != http.StatusNotFound {
		t.Fatalf("after DELETE: %d", w.Code)
	}
	e.page("other")
	// Deleting an unknown page is not an error (the hub retries removals).
	if w := e.push(http.MethodDelete, "main", nil, now.Add(2*time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE again: %d", w.Code)
	}
	// An unsigned DELETE is refused.
	w := e.push(http.MethodDelete, "other", nil, now.Add(time.Second), func(r *http.Request) { r.Header.Del("X-UF-Signature") })
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned DELETE: %d", w.Code)
	}
	e.page("other")
	// Other methods on the push route are not allowed.
	req := httptest.NewRequest(http.MethodPost, "/api/relay/status/other", strings.NewReader(pageBody))
	w = httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
		t.Fatalf("POST: %d", w.Code)
	}
	e.page("other")
}

func TestRestartKeepsPages(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	pushed := e.clock.Now()
	e.push(http.MethodPut, "main", []byte(pageBody), pushed, nil)
	e.push(http.MethodPut, "gone", []byte(pageBody), pushed, nil)
	e.push(http.MethodDelete, "gone", nil, pushed.Add(time.Second), nil)
	if err := e.relay.Close(); err != nil {
		t.Fatal(err)
	}

	// A new relay on the same file, 10 s later: the page is there and still
	// fresh, since staleness is judged by when it was received, not by
	// whether this process saw the push.
	clock := &fakeClock{t: pushed.Add(10 * time.Second)}
	r2, err := New(Config{Secret: testSecret, DataFile: file}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	e2 := &env{t: t, clock: clock, relay: r2, h: r2.Handler(nil)}
	m := e2.page("main")
	if m["title"] != "Shadowq" {
		t.Fatalf("page after restart = %v", m)
	}
	r := m["relay"].(map[string]any)
	if r["stale"] != false || r["received"] != pushed.UTC().Format(time.RFC3339) {
		t.Fatalf("relay after restart = %v", r)
	}
	if w := e2.get("/api/public/status/gone"); w.Code != http.StatusNotFound {
		t.Fatalf("deleted page came back: %d", w.Code)
	}
	if w := e2.push(http.MethodPut, "main", []byte(pageBody), clock.Now(), nil); w.Code != http.StatusNoContent {
		t.Fatalf("PUT after restart: %d", w.Code)
	}
	if r := e2.page("main")["relay"].(map[string]any); r["stale"] != false {
		t.Fatalf("after a fresh push = %v", r)
	}
}

// A page received longer than Stale before a restart is stale after it.
func TestRestartOldPageIsStale(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	pushed := e.clock.Now()
	e.push(http.MethodPut, "main", []byte(pageBody), pushed, nil)
	if err := e.relay.Close(); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[time.Duration]bool{DefaultStale: false, DefaultStale + time.Second: true} {
		clock := &fakeClock{t: pushed.Add(d)}
		r2, err := New(Config{Secret: testSecret, DataFile: file}, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		e2 := &env{t: t, clock: clock, relay: r2, h: r2.Handler(nil)}
		if r := e2.page("main")["relay"].(map[string]any); r["stale"] != want {
			t.Errorf("restart %s after the push: relay = %v, want stale %v", d, r, want)
		}
		r2.Close()
	}
}

func TestPersistDebouncedWithoutClose(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	for i := 0; i < 20; i++ {
		e.clock.Add(time.Second)
		e.push(http.MethodPut, "main", []byte(`{"n":`+strconv.Itoa(i)+`}`), e.clock.Now(), nil)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		b, err := os.ReadFile(file)
		if err == nil && bytes.Contains(b, []byte(`"n":19`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("data file not written: %v %s", err, b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := e.relay.writes(); n > 3 {
		t.Fatalf("%d writes for a burst of 20 pushes", n)
	}
	// No temp files are left next to the data file.
	ents, _ := os.ReadDir(filepath.Dir(file))
	if len(ents) != 1 {
		t.Fatalf("files in the data dir: %v", ents)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	clock := newClock().Now
	bad := []Config{
		{Secret: []byte("short")},
		{Secret: testSecret, Default: "Bad Slug"},
		{Secret: testSecret, Stale: -time.Second},
	}
	for i, c := range bad {
		if _, err := New(c, clock); err == nil {
			t.Errorf("config %d accepted", i)
		}
	}
	corrupt := filepath.Join(t.TempDir(), "relay.json")
	os.WriteFile(corrupt, []byte("{not json"), 0o600)
	if _, err := New(Config{Secret: testSecret, DataFile: corrupt}, clock); err == nil {
		t.Error("corrupt data file accepted")
	}
	// A missing data file is a fresh start.
	r, err := New(Config{Secret: testSecret, DataFile: filepath.Join(t.TempDir(), "none.json")}, clock)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	// The error never carries the secret.
	_, err = New(Config{Secret: []byte("short-secret-value")}, clock)
	if err == nil || strings.Contains(err.Error(), "short-secret-value") {
		t.Fatalf("error = %v", err)
	}
}

func TestUIRoutes(t *testing.T) {
	ui := fstest.MapFS{
		"index.html":         {Data: []byte("<html>index</html>")},
		"favicon.svg":        {Data: []byte("<svg/>")},
		"assets/a.js":        {Data: []byte("console.log(1)")},
		"fonts/x.woff2":      {Data: []byte("font")},
		"assets/sub/b.css":   {Data: []byte("b{}")},
		"nested/index.html":  {Data: []byte("nested")},
		"assets/index.html":  {Data: []byte("assets-index")},
		"assets/emptydir/.k": {Data: []byte("")},
		".env":               {Data: []byte("SECRET=1")},
		"assets/.hidden.js":  {Data: []byte("hidden")},
		".well-known/x":      {Data: []byte("x")},
	}
	r, err := New(Config{Secret: testSecret, Default: "main"}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h := r.Handler(ui)
	do := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	for _, p := range []string{"/status/x", "/status/main", "/status/vpn-2"} {
		w := do(http.MethodGet, p)
		if w.Code != http.StatusOK || w.Body.String() != "<html>index</html>" {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s: Content-Type %q", p, ct)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("%s: Cache-Control %q", p, cc)
		}
	}
	for p, body := range map[string]string{"/assets/a.js": "console.log(1)", "/favicon.svg": "<svg/>", "/fonts/x.woff2": "font", "/assets/sub/b.css": "b{}"} {
		w := do(http.MethodGet, p)
		if w.Code != http.StatusOK || w.Body.String() != body {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
	if cc := do(http.MethodGet, "/assets/a.js").Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("asset Cache-Control %q", cc)
	}
	if w := do(http.MethodHead, "/status/x"); w.Code != http.StatusOK {
		t.Errorf("HEAD /status/x: %d", w.Code)
	}
	for _, p := range []string{"/admin", "/checks", "/settings/status-pages", "/index.html", "/nested/index.html", "/assets/index.html",
		"/assets/missing.js", "/assets", "/assets/", "/assets/emptydir", "/status", "/status/", "/api/v1/auth/me", "/missing.svg",
		"/.env", "/assets/.hidden.js", "/.well-known/x", "/assets/emptydir/.k",
		// Only a single-segment slug gets the SPA: anything else is not a page.
		"/status/x/y", "/status/main/", "/status/Main", "/status/-x", "/status/.env", "/status/" + strings.Repeat("a", 64)} {
		if w := do(http.MethodGet, p); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", p, w.Code)
		}
	}
	w := do(http.MethodGet, "/")
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/status/main" {
		t.Errorf("/: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(http.MethodPost, "/status/x"); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
		t.Errorf("POST /status/x: %d", w.Code)
	}
	if w := do(http.MethodGet, "/healthz"); w.Code != http.StatusOK {
		t.Errorf("/healthz: %d", w.Code)
	}

	// No default: / is 404. No UI: /status/x is 404 but the API still works.
	r2, _ := New(Config{Secret: testSecret}, newClock().Now)
	defer r2.Close()
	h2 := r2.Handler(ui)
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("/ without default: %d", w.Code)
	}
	h3 := r2.Handler(nil)
	w = httptest.NewRecorder()
	h3.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status/x", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("/status/x without UI: %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, Config{})
	for _, p := range []string{"/status/x", "/api/public/status/x", "/nope"} {
		w := e.get(p)
		h := w.Header()
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") ||
			!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			h.Get("Cross-Origin-Resource-Policy") != "same-origin" || !strings.Contains(h.Get("Permissions-Policy"), "camera=()") {
			t.Errorf("%s: headers %v", p, h)
		}
	}
}

func TestNoBodyOrSecretInLogs(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	marker := "BODY-MARKER-7f3a"
	body := []byte(`{"title":"` + marker + `"}`)
	sig := Sign(testSecret, now, http.MethodPut, "main", body)
	e.push(http.MethodPut, "main", body, now, nil)                                                            // ok
	e.push(http.MethodPut, "main", body, now, func(r *http.Request) { r.Header.Set("X-UF-Signature", "00") }) // bad sig
	e.push(http.MethodPut, "main", body, now.Add(time.Hour), nil)                                             // old
	e.push(http.MethodPut, "main", []byte(`["`+marker+`"]`), now, nil)                                        // not object
	e.push(http.MethodPut, "Bad", body, now, nil)                                                             // bad slug
	e.push(http.MethodPut, "big", []byte(`{"x":"`+marker+strings.Repeat("a", 1<<20)+`"}`), now, nil)          // too big
	for i := 0; i < 12; i++ {                                                                                 // limited
		e.push(http.MethodPut, "main", body, now, func(r *http.Request) { r.Header.Set("X-UF-Signature", sig[:10]) })
	}
	e.get("/api/public/status/main")
	logs := e.logs.String()
	if logs == "" {
		t.Fatal("nothing logged: the test would not see a leak")
	}
	for _, s := range []string{marker, string(testSecret), sig} {
		if strings.Contains(logs, s) {
			t.Fatalf("logs contain %q:\n%s", s, logs)
		}
	}
}

func TestConcurrentPushAndGet(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	var wg sync.WaitGroup
	var seq atomic.Int64
	start := e.clock.Now()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				slug := "p" + strconv.Itoa(i%3)
				// Some of these lose the race to a later time: 409, fine.
				at := start.Add(time.Duration(seq.Add(1)) * time.Second)
				// One client each: from one address only perIPInFlight pushes
				// are let in at once, and a page could get nothing but 429s.
				ip := func(r *http.Request) { r.RemoteAddr = "192.0.2." + strconv.Itoa(10+i) + ":1234" }
				e.push(http.MethodPut, slug, []byte(`{"j":`+strconv.Itoa(j)+`}`), at, ip)
				e.get("/api/public/status/" + slug)
			}
		}(i)
	}
	wg.Wait()
	if err := e.relay.Close(); err != nil {
		t.Fatal(err)
	}
	var f struct {
		Pages map[string]json.RawMessage `json:"pages"`
	}
	b, _ := os.ReadFile(file)
	if err := json.Unmarshal(b, &f); err != nil || len(f.Pages) != 3 {
		t.Fatalf("data file: %v %s", err, b)
	}
}

func TestConcurrentBodyReadsBounded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wait    time.Duration
		freeOne bool
		want    int
	}{
		{"every slot stays busy", 100 * time.Millisecond, false, http.StatusServiceUnavailable},
		{"a slot frees during the wait", 3 * time.Second, true, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			e.relay.slotWait = tc.wait
			now := e.clock.Now()
			var wg sync.WaitGroup
			var writers []*io.PipeWriter
			for i := 0; i < maxReads; i++ {
				pr, pw := io.Pipe()
				writers = append(writers, pw)
				req := httptest.NewRequest(http.MethodPut, "/api/relay/status/main", pr)
				req.RemoteAddr = "203.0.113." + strconv.Itoa(i+1) + ":1"
				req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
				req.Header.Set("X-UF-Signature", strings.Repeat("0", 64))
				wg.Add(1)
				go func() {
					defer wg.Done()
					e.h.ServeHTTP(httptest.NewRecorder(), req)
				}()
			}
			waitFor(t, func() bool { return len(e.relay.reads) == maxReads })
			if tc.freeOne {
				go func() {
					time.Sleep(200 * time.Millisecond)
					writers[0].CloseWithError(io.ErrUnexpectedEOF)
				}()
			}
			start := time.Now()
			w := e.push(http.MethodPut, "main", []byte(pageBody), now, nil)
			if w.Code != tc.want {
				t.Fatalf("push with every reader busy: %d, want %d", w.Code, tc.want)
			}
			if tc.want == http.StatusServiceUnavailable && time.Since(start) < tc.wait {
				t.Fatalf("503 after %v, before the %v wait", time.Since(start), tc.wait)
			}
			for _, pw := range writers {
				pw.CloseWithError(io.ErrUnexpectedEOF)
			}
			wg.Wait()
			if len(e.relay.reads) != 0 || e.relay.inFlight() != 0 {
				t.Fatalf("slots left taken: %d global, %d per IP", len(e.relay.reads), e.relay.inFlight())
			}
			if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(time.Second), nil); w.Code != http.StatusNoContent {
				t.Fatalf("push after the readers left: %d", w.Code)
			}
		})
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// slowPush opens a push over a real connection that sends its headers and
// a bit of the body, then stalls.
func slowPush(t *testing.T, addr, xff string, at time.Time) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "PUT /api/relay/status/main HTTP/1.1\r\nHost: relay\r\nX-Forwarded-For: %s\r\nX-UF-Time: %d\r\nX-UF-Signature: %s\r\nContent-Length: 1000\r\n\r\n{\"a\":",
		xff, at.Unix(), strings.Repeat("0", 64))
	return c
}

// answer is the status code the relay sent on c, or 0 when none came
// within d.
func answer(c net.Conn, d time.Duration) int {
	c.SetReadDeadline(time.Now().Add(d))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return 0
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

func TestSlowSendersCannotBlockTheHub(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true})
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close) // after the connections' cleanups
	addr := srv.Listener.Addr().String()
	now := e.clock.Now()

	var conns []net.Conn
	for i := 0; i < maxReads; i++ {
		conns = append(conns, slowPush(t, addr, "203.0.113.5", now))
	}
	// At most perIPInFlight of them hold a slot; the rest get 429 at once.
	var limited int
	for _, c := range conns {
		if answer(c, 500*time.Millisecond) == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != maxReads-perIPInFlight {
		t.Fatalf("%d of %d slow pushes from one IP refused, want %d", limited, maxReads, maxReads-perIPInFlight)
	}
	if n := e.relay.inFlight(); n != perIPInFlight {
		t.Fatalf("%d pushes in flight, want %d", n, perIPInFlight)
	}

	// The hub, from another IP, gets through right away.
	body := []byte(pageBody)
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/relay/status/main", bytes.NewReader(body))
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", Sign(testSecret, now, http.MethodPut, "main", body))
	client := &http.Client{Timeout: 2 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("the hub's push: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || time.Since(start) > 2*time.Second {
		t.Fatalf("the hub's push: %d after %v", resp.StatusCode, time.Since(start))
	}
}

func TestSlowBodyTimesOutAndCounts(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true})
	e.relay.readTimeout = 300 * time.Millisecond
	e.relay.limitedReadTimeout = 100 * time.Millisecond
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close) // after the connections' cleanups
	addr := srv.Listener.Addr().String()
	now := e.clock.Now()

	c := slowPush(t, addr, "203.0.113.9", now)
	if code := answer(c, 3*time.Second); code != http.StatusRequestTimeout {
		t.Fatalf("slow body: %d, want 408", code)
	}
	if n := e.relay.lim.count("203.0.113.9", now); n != 1 {
		t.Fatalf("failures after a timeout: %d, want 1", n)
	}
	waitFor(t, func() bool { return e.relay.inFlight() == 0 })

	// Over the failure limit: one push in flight, on the tighter deadline.
	e = newEnv(t, Config{TrustProxy: true})
	e.relay.readTimeout = 10 * time.Second
	e.relay.limitedReadTimeout = 100 * time.Millisecond
	for i := 0; i < failLimit; i++ {
		e.relay.lim.record("203.0.113.9", now)
	}
	srv2 := httptest.NewServer(e.h)
	t.Cleanup(srv2.Close)
	addr = srv2.Listener.Addr().String()
	first := slowPush(t, addr, "203.0.113.9", now)
	waitFor(t, func() bool { return e.relay.inFlight() == 1 })
	second := slowPush(t, addr, "203.0.113.9", now)
	if code := answer(second, time.Second); code != http.StatusTooManyRequests {
		t.Fatalf("second push of a limited IP: %d, want 429", code)
	}
	start := time.Now()
	if code := answer(first, 3*time.Second); code != http.StatusTooManyRequests || time.Since(start) > 2*time.Second {
		t.Fatalf("slow push of a limited IP: %d after %v, want 429 on the short deadline", code, time.Since(start))
	}
}

func TestPerIPInFlightCap(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	var wg sync.WaitGroup
	var writers []*io.PipeWriter
	for i := 0; i < perIPInFlight; i++ {
		pr, pw := io.Pipe()
		writers = append(writers, pw)
		req := httptest.NewRequest(http.MethodPut, "/api/relay/status/main", pr)
		req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("X-UF-Signature", strings.Repeat("0", 64))
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.h.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	waitFor(t, func() bool { return e.relay.inFlight() == perIPInFlight })
	// Even a valid push from the same IP waits its turn: 429, not counted.
	w := e.push(http.MethodPut, "main", []byte(pageBody), now, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("third push from one IP: %d, want 429 with Retry-After", w.Code)
	}
	if strings.Contains(w.Body.String(), FailedPushesText) {
		t.Fatalf("a busy client is told it failed: %s", w.Body.String())
	}
	if n := e.relay.lim.count("192.0.2.1", now); n != 0 {
		t.Fatalf("the in-flight refusal counted as %d failures", n)
	}
	for _, pw := range writers {
		pw.CloseWithError(io.ErrUnexpectedEOF)
	}
	wg.Wait()
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now, nil); w.Code != http.StatusNoContent {
		t.Fatalf("after the others: %d", w.Code)
	}
}

func TestSlotsReleasedOnPanic(t *testing.T) {
	e := newEnv(t, Config{})
	e.relay.testHook = func() { panic("boom") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the hook did not run")
			}
		}()
		e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil)
	}()
	if len(e.relay.reads) != 0 || e.relay.inFlight() != 0 {
		t.Fatalf("slots left taken: %d global, %d per IP", len(e.relay.reads), e.relay.inFlight())
	}
	e.relay.testHook = nil
	if w := e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil); w.Code != http.StatusNoContent {
		t.Fatalf("after the panic: %d", w.Code)
	}
}

func TestLimiterCapAndOverflow(t *testing.T) {
	l := newLimiter()
	now := newClock().Now()
	for i := 0; i < maxFailIPs; i++ {
		l.record("ip"+strconv.Itoa(i), now)
	}
	// New IPs past the cap share one bucket.
	for i := 0; i < failLimit; i++ {
		l.record("new"+strconv.Itoa(i), now)
	}
	if _, limited := l.limited("another-new-ip", now); !limited {
		t.Fatal("the overflow bucket is not limited after 10 failures")
	}
	if _, limited := l.limited("ip1", now); limited {
		t.Fatal("a known IP with one failure is limited")
	}
	if n := l.size(); n > maxFailIPs+1 {
		t.Fatalf("%d entries, cap %d", n, maxFailIPs)
	}
	// After the window the old entries go at the next new IP.
	later := now.Add(failWindow + time.Second)
	l.record("fresh", later)
	if n := l.size(); n > 2 {
		t.Fatalf("%d entries after the window", n)
	}
	if _, limited := l.limited("another-new-ip", later); limited {
		t.Fatal("still limited after the window")
	}
}

func TestMaxPages(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	for i := 0; i < MaxPages; i++ {
		if w := e.push(http.MethodPut, "p"+strconv.Itoa(i), []byte(`{}`), now, nil); w.Code != http.StatusNoContent {
			t.Fatalf("page %d: %d", i, w.Code)
		}
	}
	if w := e.push(http.MethodPut, "one-too-many", []byte(`{}`), now, nil); w.Code != http.StatusInsufficientStorage {
		t.Fatalf("page %d: %d, want 507", MaxPages+1, w.Code)
	}
	if w := e.push(http.MethodPut, "p0", []byte(`{"a":1}`), now.Add(time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("overwrite when full: %d", w.Code)
	}
	e.push(http.MethodDelete, "p1", nil, now.Add(time.Second), nil)
	if w := e.push(http.MethodPut, "one-too-many", []byte(`{}`), now.Add(time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("new page after a delete: %d", w.Code)
	}
}

func TestReplayGuard(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	t0 := e.clock.Now()
	if w := e.push(http.MethodPut, "main", []byte(`{"v":1}`), t0, nil); w.Code != http.StatusNoContent {
		t.Fatalf("first: %d", w.Code)
	}
	if w := e.push(http.MethodPut, "main", []byte(`{"v":2}`), t0.Add(2*time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("second: %d", w.Code)
	}
	// The first push replayed (older) and the second replayed (equal) are
	// refused; so is an older DELETE. None of it counts against the IP.
	for i := 0; i < 12; i++ {
		if w := e.push(http.MethodPut, "main", []byte(`{"v":1}`), t0, nil); w.Code != http.StatusConflict {
			t.Fatalf("older replay %d: %d, want 409", i, w.Code)
		}
	}
	if w := e.push(http.MethodPut, "main", []byte(`{"v":2}`), t0.Add(2*time.Second), nil); w.Code != http.StatusConflict {
		t.Fatalf("equal replay: %d, want 409", w.Code)
	}
	if w := e.push(http.MethodDelete, "main", nil, t0.Add(time.Second), nil); w.Code != http.StatusConflict {
		t.Fatalf("older DELETE: %d, want 409", w.Code)
	}
	if e.page("main")["v"] != float64(2) {
		t.Fatal("a replay changed the page")
	}
	if w := e.push(http.MethodPut, "main", []byte(`{"v":3}`), t0.Add(3*time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("newer push: %d", w.Code)
	}
	// PUT replays after a DELETE do not bring the page back.
	if w := e.push(http.MethodDelete, "main", nil, t0.Add(4*time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", w.Code)
	}
	for _, d := range []time.Duration{3 * time.Second, 4 * time.Second} {
		if w := e.push(http.MethodPut, "main", []byte(`{"v":3}`), t0.Add(d), nil); w.Code != http.StatusConflict {
			t.Fatalf("PUT replay at +%v after DELETE: %d, want 409", d, w.Code)
		}
	}
	if w := e.get("/api/public/status/main"); w.Code != http.StatusNotFound {
		t.Fatalf("page came back: %d", w.Code)
	}

	// The guard survives a restart: pages and tombstones.
	e.push(http.MethodPut, "kept", []byte(`{"v":1}`), t0.Add(5*time.Second), nil)
	if err := e.relay.Close(); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: t0.Add(10 * time.Second)}
	r2, err := New(Config{Secret: testSecret, DataFile: file}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	e2 := &env{t: t, clock: clock, relay: r2, h: r2.Handler(nil)}
	if w := e2.push(http.MethodPut, "kept", []byte(`{"v":0}`), t0.Add(5*time.Second), nil); w.Code != http.StatusConflict {
		t.Fatalf("replay after restart: %d, want 409", w.Code)
	}
	if w := e2.push(http.MethodPut, "main", []byte(`{"v":3}`), t0.Add(4*time.Second), nil); w.Code != http.StatusConflict {
		t.Fatalf("PUT replay after DELETE and restart: %d, want 409", w.Code)
	}
	if w := e2.push(http.MethodPut, "main", []byte(`{"v":4}`), t0.Add(6*time.Second), nil); w.Code != http.StatusNoContent {
		t.Fatalf("newer PUT after DELETE: %d", w.Code)
	}
}

func TestTombstonesExpireAndAreCapped(t *testing.T) {
	e := newEnv(t, Config{})
	t0 := e.clock.Now()
	e.push(http.MethodDelete, "old", nil, t0, nil)
	e.clock.Add(MaxSkew + 6*time.Second)
	now := e.clock.Now()
	for i := 0; i < maxTombstones+50; i++ {
		e.push(http.MethodDelete, "d"+strconv.Itoa(i), nil, now, nil)
	}
	e.relay.mu.Lock()
	n := len(e.relay.tombs)
	_, old := e.relay.tombs["old"]
	e.relay.mu.Unlock()
	if n > maxTombstones || old {
		t.Fatalf("%d tombstones (cap %d), expired one kept: %v", n, maxTombstones, old)
	}
}

func TestRenderedPageCached(t *testing.T) {
	e := newEnv(t, Config{})
	e.push(http.MethodPut, "main", []byte(`{"v":1}`), e.clock.Now(), nil)
	a, b := e.get("/api/public/status/main").Body.String(), e.get("/api/public/status/main").Body.String()
	if a != b || e.relay.renders.Load() != 1 {
		t.Fatalf("renders = %d", e.relay.renders.Load())
	}
	e.clock.Add(time.Second)
	e.push(http.MethodPut, "main", []byte(`{"v":2}`), e.clock.Now(), nil)
	if e.page("main")["v"] != float64(2) || e.relay.renders.Load() != 2 {
		t.Fatalf("after a push: renders = %d", e.relay.renders.Load())
	}
	e.clock.Add(DefaultStale + time.Second)
	if e.page("main")["relay"].(map[string]any)["stale"] != true {
		t.Fatal("cached fresh answer served when stale")
	}
	e.page("main")
	if n := e.relay.renders.Load(); n != 3 {
		t.Fatalf("renders = %d, want 3", n)
	}
}

func TestNewNeedsWritableDataDir(t *testing.T) {
	file := filepath.Join(t.TempDir(), "missing-dir", "relay.json")
	if _, err := New(Config{Secret: testSecret, DataFile: file}, newClock().Now); err == nil {
		t.Fatal("a data file in a missing directory accepted")
	}
}

func TestRefusalLogsRateLimited(t *testing.T) {
	e := newEnv(t, Config{})
	now := e.clock.Now()
	for i := 0; i < 20; i++ {
		ip := "198.51.100." + strconv.Itoa(i)
		e.push(http.MethodPut, "main", []byte(pageBody), now, func(r *http.Request) {
			r.RemoteAddr = ip + ":1"
			r.Header.Set("X-UF-Signature", "00")
		})
	}
	if n := strings.Count(e.logs.String(), "push refused"); n != 1 {
		t.Fatalf("%d refusal lines in one second, want 1", n)
	}
	e.clock.Add(time.Second)
	e.push(http.MethodPut, "main", []byte(pageBody), now, func(r *http.Request) { r.Header.Set("X-UF-Signature", "00") })
	logs := e.logs.String()
	if n := strings.Count(logs, "push refused"); n != 2 || !strings.Contains(logs, "suppressed=19") {
		t.Fatalf("%d lines, logs:\n%s", n, logs)
	}
}

func TestShortenKeepsRunes(t *testing.T) {
	s := shorten(strings.Repeat("é", 40))
	if !utf8.ValidString(s) {
		t.Fatalf("shorten cut a rune: %q", s)
	}
	if shorten("main") != "main" {
		t.Fatal("short slug changed")
	}
}

func TestUnknownAPIIsJSON404(t *testing.T) {
	r, _ := New(Config{Secret: testSecret}, newClock().Now)
	defer r.Close()
	h := r.Handler(fstest.MapFS{"index.html": {Data: []byte("x")}})
	for _, p := range []string{"/api/v1/auth/me", "/api/v1/status-pages", "/api/other"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		var m map[string]string
		if w.Code != http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") ||
			json.Unmarshal(w.Body.Bytes(), &m) != nil || m["error"] == "" {
			t.Errorf("%s: %d %q %q", p, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
}

func TestBrokenBodyCountsAsFailure(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true})
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	now := e.clock.Now()
	const ip = "203.0.113.20"
	for i := 0; i < failLimit; i++ {
		c := slowPush(t, addr, ip, now)
		waitFor(t, func() bool { return e.relay.inFlight() == 1 })
		c.(*net.TCPConn).CloseWrite() // the body ends early
		if code := answer(c, 3*time.Second); code != http.StatusBadRequest {
			t.Fatalf("broken body %d: %d, want 400", i, code)
		}
		if n := e.relay.lim.count(ip, now); n != i+1 {
			t.Fatalf("failures after %d broken bodies: %d", i+1, n)
		}
		waitFor(t, func() bool { return e.relay.inFlight() == 0 })
	}
	c := slowPush(t, addr, ip, now)
	waitFor(t, func() bool { return e.relay.inFlight() == 1 })
	c.(*net.TCPConn).CloseWrite()
	if code := answer(c, 3*time.Second); code != http.StatusTooManyRequests {
		t.Fatalf("broken body past the limit: %d, want 429", code)
	}
}

func TestLimitedClientHasOneSlot(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true})
	e.relay.limitedReadTimeout = 3 * time.Second
	now := e.clock.Now()
	for i := 0; i < failLimit; i++ {
		e.relay.lim.record("203.0.113.30", now)
	}
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	slowPush(t, addr, "203.0.113.30", now)
	waitFor(t, func() bool { return e.relay.inFlight() == 1 })
	second := slowPush(t, addr, "203.0.113.30", now)
	start := time.Now()
	if code := answer(second, time.Second); code != http.StatusTooManyRequests || time.Since(start) > time.Second {
		t.Fatalf("second push of a limited client: %d after %v, want 429 at once", code, time.Since(start))
	}
}

func TestPushFromAllowlist(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::1/128")}
	e := newEnv(t, Config{PushFrom: allow})
	now := e.clock.Now()

	// Outside: 403 at once, the body (which would block) is never read,
	// and nothing is counted or held.
	pr, pw := io.Pipe()
	defer pw.Close()
	req := httptest.NewRequest(http.MethodPut, "/api/relay/status/main", pr)
	req.RemoteAddr = "203.0.113.1:1"
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", strings.Repeat("0", 64))
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, req)
		done <- w.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusForbidden {
			t.Fatalf("outside push: %d, want 403", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("outside push read the body")
	}
	if n := e.relay.lim.count("203.0.113.1", now); n != 0 || e.relay.inFlight() != 0 {
		t.Fatalf("outside push counted %d, %d in flight", n, e.relay.inFlight())
	}
	// Even a valid signature from outside is refused.
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now, func(r *http.Request) { r.RemoteAddr = "203.0.113.1:1" }); w.Code != http.StatusForbidden {
		t.Fatalf("signed outside push: %d, want 403", w.Code)
	}
	// Inside, v4 and v6: the normal path.
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now, func(r *http.Request) { r.RemoteAddr = "198.51.100.7:1" }); w.Code != http.StatusNoContent {
		t.Fatalf("inside push: %d", w.Code)
	}
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(time.Second), func(r *http.Request) { r.RemoteAddr = "[2001:db8::1]:1" }); w.Code != http.StatusNoContent {
		t.Fatalf("inside v6 push: %d", w.Code)
	}
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(2*time.Second), func(r *http.Request) { r.RemoteAddr = "[2001:db8::2]:1" }); w.Code != http.StatusForbidden {
		t.Fatalf("v6 neighbour push: %d, want 403", w.Code)
	}
	if w := e.push(http.MethodPut, "main", []byte(pageBody), now.Add(2*time.Second), func(r *http.Request) { r.Header.Set("X-UF-Signature", "00"); r.RemoteAddr = "198.51.100.7:1" }); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad inside push: %d, want 401", w.Code)
	}
	// Reads are not restricted.
	e.page("main")
}

func TestSlowOutsidersCannotTouchAnInsidePush(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true, PushFrom: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}})
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	now := e.clock.Now()
	var conns []net.Conn
	for i := 0; i < 2*maxReads; i++ {
		conns = append(conns, slowPush(t, addr, "203.0.113."+strconv.Itoa(i+1), now))
	}
	for i, c := range conns {
		if code := answer(c, time.Second); code != http.StatusForbidden {
			t.Fatalf("outsider %d: %d, want 403", i, code)
		}
	}
	if n := e.relay.inFlight(); n != 0 || len(e.relay.reads) != 0 {
		t.Fatalf("outsiders hold %d per-client and %d global slots", n, len(e.relay.reads))
	}
	body := []byte(pageBody)
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/relay/status/main", bytes.NewReader(body))
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", Sign(testSecret, now, http.MethodPut, "main", body))
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("inside push: %d", resp.StatusCode)
	}
}

func TestSlotWaitEndsWithTheRequest(t *testing.T) {
	e := newEnv(t, Config{})
	e.relay.slotWait = 10 * time.Second
	for i := 0; i < maxReads; i++ {
		e.relay.reads <- struct{}{} // every slot taken
	}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPut, "/api/relay/status/main", strings.NewReader(pageBody)).WithContext(ctx)
	now := e.clock.Now()
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", Sign(testSecret, now, http.MethodPut, "main", []byte(pageBody)))
	done := make(chan struct{})
	go func() {
		e.h.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	waitFor(t, func() bool { return e.relay.inFlight() == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the push kept waiting for a slot after the client left")
	}
	if n := e.relay.inFlight(); n != 0 {
		t.Fatalf("%d per-client slots left taken", n)
	}
	for i := 0; i < maxReads; i++ {
		<-e.relay.reads
	}
}

func TestNewRejectsBadPushFrom(t *testing.T) {
	if _, err := New(Config{Secret: testSecret, PushFrom: []netip.Prefix{{}}}, newClock().Now); err == nil {
		t.Fatal("an invalid prefix accepted")
	}
}

func TestFailedSaveIsRetried(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newEnv(t, Config{DataFile: file})
	var calls atomic.Int64
	e.relay.writeFile = func(name string, b []byte) error {
		if calls.Add(1) <= 2 {
			return errors.New("the disk is busy")
		}
		return writeAtomic(name, b)
	}
	e.push(http.MethodPut, "main", []byte(pageBody), e.clock.Now(), nil)
	// No further change: the relay tries again on its own. The file is
	// written before the recovery is logged, so wait for both.
	waitFor(t, func() bool {
		b, err := os.ReadFile(file)
		return err == nil && bytes.Contains(b, []byte("Shadowq")) && strings.Contains(e.logs.String(), "pages saved again")
	})
	if n := strings.Count(e.logs.String(), "cannot save the pages"); n != 1 {
		t.Fatalf("%d save errors logged for one failing spell, want 1", n)
	}
}

func TestPushFromMappedPrefixIsNormalised(t *testing.T) {
	e := newEnv(t, Config{PushFrom: []netip.Prefix{netip.MustParsePrefix("::ffff:198.51.100.0/120")}})
	if got := e.relay.cfg.PushFrom; len(got) != 1 || got[0] != netip.MustParsePrefix("198.51.100.0/24") {
		t.Fatalf("PushFrom = %v, want [198.51.100.0/24]", got)
	}
	now := e.clock.Now()
	for i, tc := range []struct {
		remote string
		want   int
	}{
		{"[::ffff:198.51.100.7]:1", http.StatusNoContent},
		{"198.51.100.8:1", http.StatusNoContent},
		{"[::ffff:203.0.113.1]:1", http.StatusForbidden},
		{"203.0.113.1:1", http.StatusForbidden},
	} {
		at := now.Add(time.Duration(i) * time.Second)
		if w := e.push(http.MethodPut, "main", []byte(pageBody), at, func(r *http.Request) { r.RemoteAddr = tc.remote }); w.Code != tc.want {
			t.Errorf("push from %s: %d, want %d", tc.remote, w.Code, tc.want)
		}
	}
}

func TestTrustedProxiesNormalised(t *testing.T) {
	e := newEnv(t, Config{TrustProxy: true, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}})
	if got := e.relay.cfg.TrustedProxies; len(got) != 1 || got[0] != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("TrustedProxies = %v, want [10.0.0.0/8]", got)
	}
}

// X-Forwarded-For names the client only when the peer is a trusted proxy:
// a client reaching the relay directly cannot pick its own address.
func TestForwardedForOnlyFromTrustedProxies(t *testing.T) {
	hub := []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}
	push := func(e *env, at time.Time, remote, xff string) int {
		return e.push(http.MethodPut, "main", []byte(pageBody), at, func(r *http.Request) {
			r.RemoteAddr = remote
			if xff != "" {
				r.Header.Set("X-Forwarded-For", xff)
			}
		}).Code
	}

	// Default trusted proxies: loopback only.
	e := newEnv(t, Config{TrustProxy: true, PushFrom: hub})
	now := e.clock.Now()
	for i, tc := range []struct {
		remote, xff string
		want        int
	}{
		{"127.0.0.1:1", "198.51.100.1", http.StatusNoContent},              // through the local proxy
		{"[::1]:1", "198.51.100.1", http.StatusNoContent},                  // the same over v6
		{"127.0.0.1:1", "198.51.100.1, 127.0.0.2", http.StatusNoContent},   // past a second local proxy
		{"127.0.0.1:1", "203.0.113.5", http.StatusForbidden},               // an outsider through the proxy
		{"127.0.0.1:1", "198.51.100.1, 203.0.113.5", http.StatusForbidden}, // a spoofed left hop does not count
		{"203.0.113.5:1", "198.51.100.1", http.StatusForbidden},            // direct, spoofing the hub
		{"198.51.100.1:1", "203.0.113.5", http.StatusNoContent},            // the hub direct, XFF ignored
		{"10.0.0.1:1", "198.51.100.1", http.StatusForbidden},               // a private peer is not trusted by default
	} {
		if got := push(e, now.Add(time.Duration(i)*time.Second), tc.remote, tc.xff); got != tc.want {
			t.Errorf("default: from %s with XFF %q: %d, want %d", tc.remote, tc.xff, got, tc.want)
		}
	}

	// An explicit list replaces the default.
	e = newEnv(t, Config{TrustProxy: true, PushFrom: hub, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	now = e.clock.Now()
	if got := push(e, now, "10.1.2.3:1", "198.51.100.1"); got != http.StatusNoContent {
		t.Errorf("through a listed proxy: %d, want 204", got)
	}
	if got := push(e, now.Add(time.Second), "127.0.0.1:1", "198.51.100.1"); got != http.StatusForbidden {
		t.Errorf("through loopback, not listed: %d, want 403", got)
	}

	// The failure limit is keyed by the same client address: a direct
	// client rotating X-Forwarded-For stays one client.
	e = newEnv(t, Config{TrustProxy: true})
	now = e.clock.Now()
	for i := 0; i < failLimit; i++ {
		e.push(http.MethodPut, "main", []byte(pageBody), now, func(r *http.Request) {
			r.RemoteAddr = "203.0.113.9:1"
			r.Header.Set("X-Forwarded-For", "192.0.2."+strconv.Itoa(i))
			r.Header.Set("X-UF-Signature", "00")
		})
	}
	if n := e.relay.lim.count("203.0.113.9", now); n != failLimit {
		t.Fatalf("failures of the direct client: %d, want %d", n, failLimit)
	}
}

func TestNewRejectsBadTrustedProxies(t *testing.T) {
	if _, err := New(Config{Secret: testSecret, TrustProxy: true, TrustedProxies: []netip.Prefix{{}}}, newClock().Now); err == nil {
		t.Fatal("an invalid trusted proxy accepted")
	}
	if _, err := New(Config{Secret: testSecret, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, newClock().Now); err == nil {
		t.Fatal("trusted proxies without TrustProxy accepted")
	}
}
