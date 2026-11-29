package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// End-to-end tests of the dialogue: a fake Bot API and a fake hub record
// every call, and a fake clock drives the throttled edits, the auto-deletes
// and the expiry, so nothing here waits on real time except for the bot's own
// goroutines to get somewhere.

const (
	botChat   int64 = -1003820944879
	botThread       = 8611
	botSelfID int64 = 7000001
	botName         = "uf_check_bot" // testBot without "@"
)

var (
	botAlice = User{ID: 4242, Username: "alice"}
	botBob   = User{ID: 5151, Username: "bob"}
	botOwner = User{ID: 1001, Username: "owner"} // an admin
	botStart = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
)

func botLoc(id, kind, cc, asn, isp string, online bool) Location {
	return Location{ID: id, Kind: kind, Country: cc, ASN: asn, ISP: isp, Secrets: true, Online: online}
}

func botLocs() []Location {
	return []Location{
		botLoc("p_rt", "checker", "ru", "as12389", "rostelecom", true),
		botLoc("p_sev", "checker", "ru", "as35000", "severen-telecom", true),
		botLoc("p_mts", "checker", "ru", "as8359", "mts", true),
		botLoc("p_de", "checker", "de", "as24940", "hetzner-online", false),
		botLoc("p_hub", "hub", "de", "as24940", "hetzner-online", true),
	}
}

// botEligible: the points detect says can run a check with secrets (p_sev
// cannot). Of them the picker offers the online ones: МТС, Ростелеком, hub.
var botEligible = []string{"p_rt", "p_mts", "p_de", "p_hub"}

const botPickerKB = "🇷🇺 Россия · МТС=p:pk1:t:0\n" +
	"🇷🇺 Россия · Ростелеком=p:pk1:t:1\n" +
	"🏠 Хаб=p:pk1:t:2\n" +
	"☑️ Все=p:pk1:all | ▶️ Выберите точки=p:pk1:go\n" +
	"✖️ Отмена=p:pk1:x"

const botResultKB = "🔁 Ещё раз=p:pk1:again | 📍 Другие точки=p:pk1:more"

// ---- fake clock ----

type botClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []botTimer

	// sleepers: goroutines in Sleep; parked hears each new one.
	sleepers atomic.Int32
	parked   chan struct{}
}

// Sleep is a ctx-aware wait on the fake clock (the Bot API client's flood
// gate and 429 retry).
func (c *botClock) Sleep(ctx context.Context, d time.Duration) error {
	c.sleepers.Add(1)
	defer c.sleepers.Add(-1)
	woke := make(chan struct{})
	c.AfterFunc(d, func() { close(woke) })
	select {
	case c.parked <- struct{}{}:
	default:
	}
	select {
	case <-woke:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type botTimer struct {
	at time.Time
	f  func()
}

func (c *botClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *botClock) AfterFunc(d time.Duration, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timers = append(c.timers, botTimer{c.now.Add(d), f})
}

// Advance moves the clock and runs the timers that are due, in order, each
// to its end before the next, unless it starts a Sleep: then Advance goes on
// and returns, as the sleeper waits for a later Advance (a timer that edits a
// card may wait out a 429 in the client).
func (c *botClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []botTimer
	keep := c.timers[:0]
	for _, tm := range c.timers {
		if tm.at.After(c.now) {
			keep = append(keep, tm)
		} else {
			due = append(due, tm)
		}
	}
	c.timers = keep
	c.mu.Unlock()
	sort.SliceStable(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, tm := range due {
		select { // a sleeper parked before this timer is not its
		case <-c.parked:
		default:
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			tm.f()
		}()
		select {
		case <-done:
		case <-c.parked:
		}
	}
}

// ---- fake Bot API ----

type botCall struct {
	Method string
	Body   map[string]any
	At     time.Time // fake time of the call
	ID     int       // message id given to a sent card
}

type botTG struct {
	t   *testing.T
	srv *httptest.Server
	clk *botClock

	mu     sync.Mutex
	calls  []botCall
	nextID int
	// fail, when set, may answer a call instead of the default success.
	fail func(method string, body map[string]any) (int, string)
	// hold, when set, is called before a call is handled (a slow Telegram).
	hold func(method string)
	// members answers getChatMember about people (not the bot itself) by
	// user id: a status, "restricted+member" for restricted with
	// is_member, or "error" for a 500. Unknown ids are "left".
	members map[int64]string
}

func newBotTG(t *testing.T, clk *botClock) *botTG {
	f := &botTG{t: t, clk: clk, nextID: 500}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *botTG) handle(w http.ResponseWriter, r *http.Request) {
	method, ok := strings.CutPrefix(r.URL.Path, "/bot"+testBotToken+"/")
	if !ok {
		f.t.Errorf("unexpected Bot API path %s", r.URL.Path)
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		f.t.Errorf("%s: body is not a JSON object: %v", method, err)
	}
	f.mu.Lock()
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		hold(method)
	}
	f.mu.Lock()
	c := botCall{Method: method, Body: body, At: f.clk.Now()}
	status, answer := 0, ""
	if f.fail != nil {
		status, answer = f.fail(method, body)
	}
	if user := botInt(body["user_id"]); answer == "" && method == "getChatMember" && user != botSelfID && f.members != nil {
		st, member := f.members[user], false
		switch st {
		case "":
			st = "left"
		case "restricted+member":
			st, member = "restricted", true
		}
		if st == "error" {
			status, answer = tgFail(500, "Internal Server Error")
		} else {
			b, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{
				"status": st, "is_member": member, "user": map[string]any{"id": user}}})
			status, answer = 200, string(b)
		}
	}
	if answer == "" {
		status = http.StatusOK
		switch method {
		case "sendRichMessage", "sendMessage":
			f.nextID++
			c.ID = f.nextID
			answer = fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, c.ID)
		default:
			answer = `{"ok":true,"result":true}`
		}
	}
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, answer)
}

func (f *botTG) setFail(fn func(method string, body map[string]any) (int, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fn
}

func (f *botTG) all() []botCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// lastCard is the id of the last card sent to chat: not simply the last
// call, which a run going on in another chat may have made since.
func (f *botTG) lastCard(t *testing.T, chat int64) int {
	t.Helper()
	calls := f.all()
	for i := len(calls) - 1; i >= 0; i-- {
		c := calls[i]
		if strings.HasPrefix(c.Method, "send") && botInt(c.Body["chat_id"]) == chat {
			return c.ID
		}
	}
	t.Fatalf("no card sent to chat %d", chat)
	return 0
}

// since is the calls made after the first n.
func (f *botTG) since(n int) []botCall { return f.all()[n:] }

func (f *botTG) count() int { return len(f.all()) }

// ---- fake hub ----

type botReq struct {
	Path string
	Body map[string]any
}

type botHub struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	reqs      []botReq
	detect    func(target string) (int, string)
	locations func() (int, string)
	checks    func(w http.ResponseWriter, r *http.Request, ids []string)
	// byTarget, when set, answers /checks instead of checks (host runs send
	// several targets).
	byTarget func(w http.ResponseWriter, r *http.Request, target string, ids []string)
}

func newBotHub(t *testing.T) *botHub {
	h := &botHub{t: t}
	h.detect = func(string) (int, string) {
		return 200, botDetectJSON("xray", "vless://…@194.26.229.27:443", true, botEligible)
	}
	h.locations = func() (int, string) {
		b, _ := json.Marshal(map[string]any{"locations": botLocs()})
		return 200, string(b)
	}
	h.checks = func(w http.ResponseWriter, _ *http.Request, ids []string) {
		lines := []string{botHeader(ids)}
		for i := len(ids) - 1; i >= 0; i-- { // answers come in any order
			lines = append(lines, botUp(ids[i], 100+i))
		}
		botWrite(w, append(lines, botDone)...)
	}
	h.srv = httptest.NewServer(http.HandlerFunc(h.handle))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *botHub) handle(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
		h.t.Errorf("hub: Authorization = %q", got)
	}
	var body map[string]any
	if r.Method == http.MethodPost {
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			h.t.Errorf("hub: body is not JSON: %v", err)
		}
	}
	h.mu.Lock()
	h.reqs = append(h.reqs, botReq{Path: r.Method + " " + r.URL.Path, Body: body})
	detect, locations, checks, byTarget := h.detect, h.locations, h.checks, h.byTarget
	h.mu.Unlock()

	var status int
	var answer string
	switch r.URL.Path {
	case "/api/v1/public/detect":
		target, _ := body["target"].(string)
		status, answer = detect(target)
	case "/api/v1/public/locations":
		status, answer = locations()
	case "/api/v1/public/checks":
		var ids []string
		if l, ok := body["locations"].([]any); ok {
			for _, v := range l {
				s, _ := v.(string)
				ids = append(ids, s)
			}
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		if byTarget != nil {
			target, _ := body["target"].(string)
			byTarget(w, r, target, ids)
			return
		}
		checks(w, r, ids)
		return
	default:
		h.t.Errorf("hub: unexpected %s %s", r.Method, r.URL.Path)
		status, answer = 404, `{"error":"not found"}`
	}
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "7")
	}
	w.WriteHeader(status)
	io.WriteString(w, answer)
}

func (h *botHub) set(fn func(h *botHub)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(h)
}

func (h *botHub) all() []botReq {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.reqs)
}

func (h *botHub) paths() []string {
	var out []string
	for _, r := range h.all() {
		out = append(out, r.Path)
	}
	return out
}

func botDetectJSON(typ, display string, secret bool, ids []string) string {
	b, _ := json.Marshal(map[string]any{"type": typ, "display": display, "secret": secret, "locations": ids})
	return string(b)
}

func botHeader(ids []string) string {
	b, _ := json.Marshal(map[string]any{"check": map[string]string{"type": "xray", "display": "vless://…"}, "locations": ids})
	return string(b)
}

func botUp(id string, ms int) string {
	return fmt.Sprintf(`{"location":%q,"status":"up","ms":%d,"reason":""}`, id, ms)
}

const botDone = `{"done":true}`

func botWrite(w http.ResponseWriter, lines ...string) {
	for _, l := range lines {
		io.WriteString(w, l+"\n")
	}
	w.(http.Flusher).Flush()
}

func botFail(status int, msg string) (int, string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return status, string(b)
}

// ---- harness ----

type botLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *botLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *botLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type botH struct {
	t    *testing.T
	ctx  context.Context
	clk  *botClock
	tg   *botTG
	hub  *botHub
	b    *Bot
	logs *botLogs

	upd, msg, cb int
}

func newBotH(t *testing.T) *botH {
	t.Helper()
	clk := &botClock{now: botStart, parked: make(chan struct{}, 1)}
	h := &botH{t: t, ctx: context.Background(), clk: clk, tg: newBotTG(t, clk), hub: newBotHub(t), logs: &botLogs{}, msg: 10}
	cfg := Config{Chat: botChat, Thread: botThread, Admins: map[int64]bool{botOwner.ID: true}, Username: botName, BotID: botSelfID}
	api := &API{URL: h.hub.srv.URL, Token: testToken, HTTP: h.hub.srv.Client()}
	tg := &TG{Token: testBotToken, Base: h.tg.srv.URL, HTTP: h.tg.srv.Client()}
	// The client's waits (flood gate, 429 retry) run on the fake clock too.
	tg.Now, tg.Sleep = clk.Now, clk.Sleep
	h.b = New(cfg, api, tg, clk.Now)
	h.b.after = clk.AfterFunc
	h.b.onPanic = func(where string, r any) { t.Errorf("unexpected panic in %s: %v", where, r) }
	var ids atomic.Int64
	h.b.newID = func() string { return "pk" + strconv.Itoa(int(ids.Add(1))) }
	var refs atomic.Int64
	h.b.newRef = func() string { return fmt.Sprintf("Rf%06d", refs.Add(1)) }
	h.b.log = slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(h.drain)
	return h
}

// drain lets the runs still going finish and fails the test if one hangs.
func (h *botH) drain() {
	done := make(chan struct{})
	go func() { h.b.Wait(); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-done:
			return
		case <-deadline:
			h.t.Error("a run is still going after the test")
			return
		case <-time.After(5 * time.Millisecond):
			h.clk.Advance(time.Second)
		}
	}
}

// handle hands the bot one update and waits for the work it started (not
// for runs: settle does that). The clock stands still: edits that show up
// here at once really go out at once.
func (h *botH) handle(u Update) {
	h.t.Helper()
	h.handleAsync(u)
	h.waitFor("the bot's handlers", func() bool { return h.b.tasks.Load() == 0 })
}

// handleAsync is Handle as the poll loop calls it, without waiting.
func (h *botH) handleAsync(u Update) {
	h.upd++
	u.ID = 900 + h.upd
	h.b.Handle(h.ctx, u)
}

// botMentionRe finds @handles the way Telegram makes mention entities: not
// inside a word, so the "@" of user@host in a key is not one.
var botMentionRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.:/\-])(@[A-Za-z][A-Za-z0-9_]{3,31})`)

func botMentions(text string) []Entity {
	var out []Entity
	for _, m := range botMentionRe.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, Entity{Type: "mention", Offset: u16len(text[:m[2]]), Length: u16len(text[m[2]:m[3]])})
	}
	return out
}

func (h *botH) topicMsg(from User, text string, reply *Message) *Message {
	h.msg++
	return &Message{ID: h.msg, Thread: botThread, Chat: Chat{ID: botChat}, From: &from, Text: text,
		Entities: botMentions(text), ReplyTo: reply}
}

// say posts a message in the topic; "@handles" in the text become mentions.
func (h *botH) say(from User, text string, reply *Message) *Message {
	m := h.topicMsg(from, text, reply)
	h.handle(Update{Message: m})
	return m
}

func (h *botH) press(from User, card int, data string) {
	h.cb++
	h.handle(Update{Callback: &Callback{ID: "cb" + strconv.Itoa(h.cb), Data: data, From: from,
		Message: &Message{ID: card, Thread: botThread, Chat: Chat{ID: botChat}}}})
}

// settle waits until no run is going and no edit is waiting, moving the
// clock only when that sends a waiting edit without skipping a state: the
// final card of a run (the stream is over) or an edit outside a run.
func (h *botH) settle() {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		running, pending, ready := botBusy(h.b)
		if !running && !pending && h.b.tasks.Load() == 0 {
			return
		}
		// A call waiting out a 429 needs the clock to move, and skips no state;
		// so does a host run waiting out the hub's Retry-After.
		if ready || h.clk.sleepers.Load() > 0 || h.b.retrying.Load() > 0 {
			h.clk.Advance(time.Second)
		}
		time.Sleep(time.Millisecond)
	}
	h.t.Fatal("the bot did not settle")
}

func botBusy(b *Bot) (running, pending, ready bool) {
	type st struct {
		ed  *editor
		run bool
	}
	var ss []st
	b.mu.Lock()
	for _, s := range b.sessions {
		ss = append(ss, st{s.ed, s.phase == phaseRunning})
	}
	b.mu.Unlock()
	for _, s := range ss {
		s.ed.mu.Lock()
		next := s.ed.next
		s.ed.mu.Unlock()
		running = running || s.run
		if next != nil {
			pending = true
			// During a run only the final card has buttons.
			ready = ready || !s.run || next.kb != nil
		}
	}
	return running, pending, ready
}

// pending is the rich card waiting to be sent on a picker's message.
func (h *botH) pending(id string) string {
	h.b.mu.Lock()
	s := h.b.sessions[id]
	h.b.mu.Unlock()
	if s == nil {
		return ""
	}
	s.ed.mu.Lock()
	defer s.ed.mu.Unlock()
	if s.ed.next == nil {
		return ""
	}
	return s.ed.next.card.Rich
}

// waitFor polls cond (the bot's goroutines run on real time).
func (h *botH) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// pickerFor mentions the bot with text and returns the picker card's id.
func (h *botH) pickerFor(from User, text string) int {
	h.t.Helper()
	n := h.tg.count()
	h.say(from, text, nil)
	for _, c := range h.tg.since(n) {
		if c.Method == "sendRichMessage" && strings.Contains(botHTML(c), pickerTitle) {
			return c.ID
		}
	}
	h.t.Fatalf("no picker was sent; calls %v", botMethods(h.tg.since(n)))
	return 0
}

// ---- assertions ----

func botMethods(cs []botCall) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Method)
	}
	return out
}

func botWant(t *testing.T, cs []botCall, methods ...string) {
	t.Helper()
	if got := botMethods(cs); !slices.Equal(got, methods) {
		t.Fatalf("Bot API calls\n got: %v\nwant: %v", got, methods)
	}
}

func botHTML(c botCall) string {
	rm, _ := c.Body["rich_message"].(map[string]any)
	s, _ := rm["html"].(string)
	return s
}

// botKB is a keyboard as "text=data | text=data" rows; "<none>" without one.
func botKB(c botCall) string {
	rm, ok := c.Body["reply_markup"].(map[string]any)
	if !ok {
		return "<none>"
	}
	rows, _ := rm["inline_keyboard"].([]any)
	var lines []string
	for _, r := range rows {
		var bs []string
		for _, b := range r.([]any) {
			m := b.(map[string]any)
			bs = append(bs, fmt.Sprint(m["text"])+"="+fmt.Sprint(m["callback_data"]))
		}
		lines = append(lines, strings.Join(bs, " | "))
	}
	return strings.Join(lines, "\n")
}

func botInt(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

// botReplyTo is the message a sent card replies to, 0 for none.
func botReplyTo(c botCall) int {
	rp, _ := c.Body["reply_parameters"].(map[string]any)
	return int(botInt(rp["message_id"]))
}

func botToast(c botCall) string {
	s, _ := c.Body["text"].(string)
	return s
}

func botWantToast(t *testing.T, cs []botCall, toast string) {
	t.Helper()
	botWant(t, cs, "answerCallbackQuery")
	if got := botToast(cs[0]); got != toast {
		t.Errorf("toast = %q, want %q", got, toast)
	}
}

func botWantEdit(t *testing.T, c botCall, card int, kb string, contains ...string) {
	t.Helper()
	if c.Method != "editMessageText" {
		t.Fatalf("call is %s, want editMessageText", c.Method)
	}
	if botInt(c.Body["chat_id"]) != botChat || int(botInt(c.Body["message_id"])) != card {
		t.Errorf("edit of %v/%v, want %d/%d", c.Body["chat_id"], c.Body["message_id"], botChat, card)
	}
	if got := botKB(c); got != kb {
		t.Errorf("keyboard\n got: %s\nwant: %s", got, kb)
	}
	html := botHTML(c)
	for _, s := range contains {
		if !strings.Contains(html, s) {
			t.Errorf("card does not contain %q:\n%s", s, html)
		}
	}
}

func botWantSent(t *testing.T, c botCall, replyTo int, contains ...string) {
	t.Helper()
	if c.Method != "sendRichMessage" {
		t.Fatalf("call is %s, want sendRichMessage", c.Method)
	}
	if botInt(c.Body["chat_id"]) != botChat || botInt(c.Body["message_thread_id"]) != botThread {
		t.Errorf("sent to %v/%v, want %d/%d", c.Body["chat_id"], c.Body["message_thread_id"], botChat, botThread)
	}
	if got := botReplyTo(c); got != replyTo {
		t.Errorf("replies to %d, want %d", got, replyTo)
	}
	html := botHTML(c)
	for _, s := range contains {
		if !strings.Contains(html, s) {
			t.Errorf("card does not contain %q:\n%s", s, html)
		}
	}
}

func botWantChecks(t *testing.T, r botReq, target string, ids ...string) {
	t.Helper()
	if r.Path != "POST /api/v1/public/checks" {
		t.Fatalf("hub request %s, want POST /checks", r.Path)
	}
	if got := r.Body["target"]; got != target {
		t.Errorf("checks target = %v, want %s", got, target)
	}
	var got []string
	l, _ := r.Body["locations"].([]any)
	for _, v := range l {
		got = append(got, fmt.Sprint(v))
	}
	if !slices.Equal(got, ids) {
		t.Errorf("checks locations = %v (raw %v), want exactly %v", got, r.Body["locations"], ids)
	}
	if len(r.Body) != 2 {
		t.Errorf("checks body has extra fields: %v", r.Body)
	}
}

// ---- the main flow ----

func TestCheckFlow(t *testing.T) {
	h := newBotH(t)
	m := h.say(botAlice, testBot+" проверь пожалуйста\n"+vlessR+"#🇩🇪%20Германия", nil)

	if got, want := h.hub.paths(), []string{"POST /api/v1/public/detect", "GET /api/v1/public/locations"}; !slices.Equal(got, want) {
		t.Fatalf("hub calls %v, want %v", got, want)
	}
	if got := h.hub.all()[0].Body; len(got) != 1 || got["target"] != vlessR {
		t.Errorf("detect body = %v, want the key without its remark", got)
	}

	calls := h.tg.all()
	// The key is gone before the picker shows up.
	botWant(t, calls, "deleteMessage", "sendRichMessage")
	if botInt(calls[0].Body["chat_id"]) != botChat || int(botInt(calls[0].Body["message_id"])) != m.ID {
		t.Errorf("deleted %v, want the message with the key %d", calls[0].Body, m.ID)
	}
	// No reply to a deleted message.
	botWantSent(t, calls[1], 0, "<h3>🔎 Проверка доступности</h3>", "VLESS · Reality · TCP",
		"<code>194.26.229.27:443</code>", "@alice", pickerDeleted)
	if html := botHTML(calls[1]); strings.Contains(html, uuidR) {
		t.Errorf("the picker shows the key's uuid:\n%s", html)
	}
	if got := botKB(calls[1]); got != botPickerKB {
		t.Errorf("picker keyboard (only online points detect allows)\n got: %s\nwant: %s", got, botPickerKB)
	}
	card := calls[1].ID

	steps := []struct {
		data, toast, kb string
	}{
		{"p:pk1:t:1", "", "🇷🇺 Россия · МТС=p:pk1:t:0\n✅ 🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n" +
			"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x"},
		{"p:pk1:all", "", "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n✅ 🇷🇺 Россия · Ростелеком=p:pk1:t:1\n✅ 🏠 Хаб=p:pk1:t:2\n" +
			"☑️ Все=p:pk1:all | ▶️ Проверить · 3=p:pk1:go\n✖️ Отмена=p:pk1:x"},
		{"p:pk1:all", "", botPickerKB}, // all picked: "Все" clears
		{"p:pk1:go", toastPickFirst, ""},
		{"p:pk1:n", "", ""}, // the heading does nothing
		{"p:pk1:t:0", "", "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n" +
			"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x"},
		{"p:pk1:t:2", "", "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n✅ 🏠 Хаб=p:pk1:t:2\n" +
			"☑️ Все=p:pk1:all | ▶️ Проверить · 2=p:pk1:go\n✖️ Отмена=p:pk1:x"},
	}
	for _, s := range steps {
		n := h.tg.count()
		h.press(botAlice, card, s.data)
		got := h.tg.since(n)
		if s.kb == "" {
			botWantToast(t, got, s.toast)
			continue
		}
		botWant(t, got, "answerCallbackQuery", "editMessageText")
		if botToast(got[0]) != "" {
			t.Errorf("%s: toast %q, want none", s.data, botToast(got[0]))
		}
		botWantEdit(t, got[1], card, s.kb, pickerTitle)
	}

	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()

	reqs := h.hub.all()
	if len(reqs) != 3 {
		t.Fatalf("hub calls %v, want one /checks after the picker", h.hub.paths())
	}
	botWantChecks(t, reqs[2], vlessR, "p_mts", "p_hub")

	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	botWantEdit(t, got[1], card, "", "<h3>⏳ Проверяю с 2 точек…</h3>", "<td>⏳</td>")
	botWantEdit(t, got[2], card, botResultKB, "<h3>✅ Доступно со всех 2 точек</h3>", "✅ 100 мс", "✅ 101 мс",
		"VLESS · Reality · TCP", "194.26.229.27:443", "29.11 12:0")
	if html := botHTML(got[2]); strings.Contains(html, "Ростелеком") {
		t.Errorf("the result shows a point that was not picked:\n%s", html)
	}
}

// runToEnd makes a picker, picks the points by index and runs the check.
func (h *botH) runToEnd(from User, picks ...int) int {
	h.t.Helper()
	card := h.pickerFor(from, testBot+" "+vlessR)
	for _, i := range picks {
		h.press(from, card, "p:pk1:t:"+strconv.Itoa(i))
	}
	h.press(from, card, "p:pk1:go")
	h.settle()
	return card
}

func TestAgainReruns(t *testing.T) {
	h := newBotH(t)
	card := h.runToEnd(botAlice, 1, 2)

	n := h.tg.count()
	h.press(botBob, card, "p:pk1:again")
	botWantToast(t, h.tg.since(n), toastNotYours)

	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()

	var checks []botReq
	for _, r := range h.hub.all() {
		if strings.HasSuffix(r.Path, "/checks") {
			checks = append(checks, r)
		}
	}
	if len(checks) != 2 {
		t.Fatalf("hub calls %v, want two /checks", h.hub.paths())
	}
	botWantChecks(t, checks[1], vlessR, "p_rt", "p_hub")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	botWantEdit(t, got[1], card, "", "⏳ Проверяю с 2 точек…")
	botWantEdit(t, got[2], card, botResultKB, "✅ Доступно со всех 2 точек")
}

func TestMoreReopensPicker(t *testing.T) {
	h := newBotH(t)
	card := h.runToEnd(botAlice, 0, 2)

	// Since the run, Ростелеком went offline and Северен-Телеком may run it.
	h.hub.set(func(h *botHub) {
		h.locations = func() (int, string) {
			locs := botLocs()
			locs[0].Online = false
			b, _ := json.Marshal(map[string]any{"locations": locs})
			return 200, string(b)
		}
	})
	n, hubN := h.tg.count(), len(h.hub.all())
	h.press(botAlice, card, "p:pk1:more")
	if got := h.hub.paths()[hubN:]; !slices.Equal(got, []string{"GET /api/v1/public/locations"}) {
		t.Errorf("hub calls on «Другие точки» %v, want a fresh /locations", got)
	}
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText")
	// The picks are kept; the offline point is gone.
	botWantEdit(t, got[1], card, "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n✅ 🏠 Хаб=p:pk1:t:1\n"+
		"☑️ Все=p:pk1:all | ▶️ Проверить · 2=p:pk1:go\n✖️ Отмена=p:pk1:x", pickerTitle)

	// It is a picker again: toggles and a new run work.
	h.press(botAlice, card, "p:pk1:t:1")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	reqs := h.hub.all()
	botWantChecks(t, reqs[len(reqs)-1], vlessR, "p_mts")
}

func TestCancelDeletesPicker(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:x")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "deleteMessage")
	if int(botInt(got[1].Body["message_id"])) != card {
		t.Errorf("deleted %v, want the picker %d", got[1].Body["message_id"], card)
	}
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	botWantToast(t, h.tg.since(n), toastStale)
}

// ---- who and where ----

func TestIgnoresOtherChatsAndTopics(t *testing.T) {
	h := newBotH(t)
	text := testBot + " " + vlessR
	msgs := map[string]*Message{}
	add := func(name string, edit func(m *Message)) {
		m := h.topicMsg(botAlice, text, nil)
		edit(m)
		msgs[name] = m
	}
	add("other chat", func(m *Message) { m.Chat.ID = -100777 })
	add("other topic", func(m *Message) { m.Thread = 1 })
	add("general topic", func(m *Message) { m.Thread = 0 })
	add("someone else's private chat", func(m *Message) { m.Chat.ID = botBob.ID; m.Thread = 0 })
	add("a group that is not the bot's, id like a user's", func(m *Message) {
		m.Chat = Chat{ID: botAlice.ID, Type: "group"}
		m.Thread = 0
	})
	add("from a bot", func(m *Message) { m.From = &User{ID: 99, Username: "other_bot", IsBot: true} })
	add("no sender", func(m *Message) { m.From = nil })
	add("another bot mentioned", func(m *Message) {
		m.Text = "@other_check_bot " + vlessR
		m.Entities = botMentions(m.Text)
	})
	add("no mention", func(m *Message) { m.Text = "вот ключ " + vlessR; m.Entities = nil })
	add("bot name without an entity", func(m *Message) { m.Entities = nil })
	add("reply to the bot's card without a target", func(m *Message) {
		m.Text = "спасибо!"
		m.Entities = nil
		m.ReplyTo = &Message{ID: 501, Chat: m.Chat, Thread: botThread, From: &User{ID: botSelfID, Username: botName, IsBot: true}}
	})
	add("reply to another bot's message", func(m *Message) {
		m.Text = "вот " + vlessR
		m.Entities = nil
		m.ReplyTo = &Message{ID: 502, Chat: m.Chat, Thread: botThread, From: &User{ID: 99, Username: "other_bot", IsBot: true}}
	})
	for name, m := range msgs {
		h.handle(Update{Message: m})
		if n := h.tg.count(); n != 0 {
			t.Fatalf("%s: the bot made %d Bot API calls", name, n)
		}
	}
	if got := h.hub.all(); len(got) != 0 {
		t.Fatalf("the hub was called: %v", h.hub.paths())
	}

	// A press on a real picker, but from another chat or topic.
	card := h.pickerFor(botAlice, text)
	n := h.tg.count()
	for _, where := range []Message{{ID: card, Chat: Chat{ID: -100777}, Thread: botThread}, {ID: card, Chat: Chat{ID: botChat}, Thread: 1}} {
		h.handle(Update{Callback: &Callback{ID: "cbx", Data: "p:pk1:t:0", From: botAlice, Message: &where}})
	}
	h.handle(Update{Callback: &Callback{ID: "cby", Data: "p:pk1:t:0", From: botAlice}}) // no message
	// An inaccessible message (older than 48 h): chat and id, no topic.
	h.handle(Update{Callback: &Callback{ID: "cbz", Data: "p:pk1:go", From: botAlice, Message: &Message{ID: card, Chat: Chat{ID: botChat}}}})
	// Each looks like one of the bot's buttons: answered, so no spinner
	// stays, and nothing else is done.
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "answerCallbackQuery", "answerCallbackQuery", "answerCallbackQuery")
	for _, c := range got {
		if botToast(c) != toastStale {
			t.Errorf("toast %q, want %q", botToast(c), toastStale)
		}
	}
	if h.b.sessions["pk1"].p.count() != 0 {
		t.Error("a press from elsewhere toggled a point")
	}
	// Data that is not the bot's, from elsewhere: ignored.
	n = h.tg.count()
	h.handle(Update{Callback: &Callback{ID: "cbw", Data: "vote:1", From: botAlice, Message: &Message{ID: card, Chat: Chat{ID: -100777}}}})
	if got := h.tg.since(n); len(got) != 0 {
		t.Fatalf("a foreign press made calls %v", botMethods(got))
	}
}

func TestMentionForms(t *testing.T) {
	h := newBotH(t)
	// Upper case, and a text_mention of the bot's id.
	h.pickerFor(botAlice, "@UF_Check_Bot "+vlessR)
	m := h.topicMsg(botAlice, "бот "+vlessR, nil)
	m.Entities = []Entity{{Type: "text_mention", Offset: 0, Length: 3, User: &User{ID: botSelfID}}}
	n := h.tg.count()
	h.handle(Update{Message: m})
	botWant(t, h.tg.since(n), "deleteMessage", "sendRichMessage")

	// A caption with the mention (a screenshot with the key under it).
	cap := h.topicMsg(botBob, "", nil)
	cap.Caption = testBot + " не работает " + vlessWS
	cap.CaptionEntities = botMentions(cap.Caption)
	n = h.tg.count()
	h.handle(Update{Message: cap})
	botWant(t, h.tg.since(n), "deleteMessage", "sendRichMessage")
}

func TestReplyWithMention(t *testing.T) {
	h := newBotH(t)
	key := h.say(botBob, "вот мой ключ, не коннектится\n"+vlessR, nil) // no mention: ignored
	if h.tg.count() != 0 || len(h.hub.all()) != 0 {
		t.Fatal("a message without a mention was handled")
	}
	ask := h.say(botAlice, testBot+" проверь", key)
	if got := h.hub.all(); len(got) != 2 || got[0].Body["target"] != vlessR {
		t.Fatalf("hub calls %v, want detect of the replied key", got)
	}
	calls := h.tg.all()
	botWant(t, calls, "deleteMessage", "sendRichMessage")
	if int(botInt(calls[0].Body["message_id"])) != key.ID {
		t.Errorf("deleted %v, want the replied message with the key %d", calls[0].Body["message_id"], key.ID)
	}
	// The picker answers the one who asked; their message is still there.
	botWantSent(t, calls[1], ask.ID, "@alice", pickerDeleted)
	card := calls[1].ID
	n := h.tg.count()
	h.press(botBob, card, "p:pk1:t:0")
	botWantToast(t, h.tg.since(n), toastNotYours)

	// A site in the replied message: no secret, nothing deleted.
	h.hub.set(func(h *botHub) {
		h.detect = func(string) (int, string) {
			return 200, botDetectJSON("http", "https://example.com/status", false, []string{"p_rt", "p_sev"})
		}
	})
	site := h.say(botBob, "у меня не открывается https://example.com/status, а у вас?", nil)
	n, hubN := h.tg.count(), len(h.hub.all())
	ask = h.say(botAlice, testBot, site)
	if got := h.hub.all()[hubN]; got.Body["target"] != "https://example.com/status" {
		t.Errorf("detect target = %v", got.Body["target"])
	}
	got := h.tg.since(n)
	botWant(t, got, "sendRichMessage")
	botWantSent(t, got[0], ask.ID, "Сайт", "@alice")
	if strings.Contains(botHTML(got[0]), pickerDeleted) {
		t.Error("the picker says a message was deleted")
	}
	if kb := botKB(got[0]); !strings.Contains(kb, "🇷🇺 Россия · Ростелеком=p:pk2:t:0\n🇷🇺 Россия · Северен-Телеком=p:pk2:t:1") {
		t.Errorf("site picker keyboard:\n%s", kb)
	}

	// The mention's own target wins over the replied one.
	hubN = len(h.hub.all())
	h.say(botAlice, testBot+" https://example.org/", site)
	if got := h.hub.all()[hubN]; got.Body["target"] != "https://example.org/" {
		t.Errorf("detect target = %v, want the mention's own", got.Body["target"])
	}
}

func TestHelpOnEmptyMention(t *testing.T) {
	h := newBotH(t)
	var want []int // what goes after a minute: each help, then the mention it answers
	for _, text := range []string{testBot, testBot + " привет, что умеешь?", "проверь " + testBot + " пожалуйста"} {
		n := h.tg.count()
		m := h.say(botAlice, text, nil)
		got := h.tg.since(n)
		botWant(t, got, "sendRichMessage")
		botWantSent(t, got[0], m.ID, "<h3>🤖 Что я умею</h3>", helpLead)
		if botKB(got[0]) != "<none>" {
			t.Errorf("help has a keyboard: %s", botKB(got[0]))
		}
		want = append(want, got[0].ID, m.ID)
	}
	// A reply to a message without anything to check.
	plain := h.say(botBob, "у меня ничего не работает", nil)
	n := h.tg.count()
	ask := h.say(botAlice, testBot, plain)
	botWant(t, h.tg.since(n), "sendRichMessage")
	want = append(want, h.tg.since(n)[0].ID, ask.ID)
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was called: %v", h.hub.paths())
	}
	// Help goes after a minute with the mention; Bob's message stays.
	n = h.tg.count()
	h.clk.Advance(errorTTL - time.Second)
	if got := h.tg.since(n); len(got) != 0 {
		t.Errorf("help was touched early: %v", botMethods(got))
	}
	h.clk.Advance(time.Second)
	if d := botDeleted(h.tg.since(n)); !slices.Equal(d, want) {
		t.Errorf("deleted %v, want %v", d, want)
	}
}

func TestOnlyAuthorPresses(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	for _, data := range []string{"p:pk1:t:0", "p:pk1:all", "p:pk1:go", "p:pk1:x", "p:pk1:n"} {
		n := h.tg.count()
		h.press(botBob, card, data)
		botWantToast(t, h.tg.since(n), toastNotYours)
	}
	// Not even an admin.
	n := h.tg.count()
	h.press(botOwner, card, "p:pk1:t:0")
	botWantToast(t, h.tg.since(n), toastNotYours)
	// The author's picker is as it was.
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:t:0")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText")
	if kb := botKB(got[1]); !strings.Contains(kb, "▶️ Проверить · 1") {
		t.Errorf("after the others' presses the picker is\n%s", kb)
	}
}

func TestUnknownPicker(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	for _, c := range []struct {
		card int
		data string
	}{
		{card, "p:Qz8xYw1v:go"}, // a picker of the process before the restart
		{card, "p:Qz8xYw1v:t:0"},
		{card, "garbage"},
		{card, "p:pk1"},
		{card, "p:pk1:t:x"},
		{card, "p:pk1:t:3"},     // one past the last point
		{card, "p:pk1:t:99"},    // no such point
		{card, "p:pk1:t:0:1"},   // malformed
		{card + 1, "p:pk1:t:0"}, // the id on another message
	} {
		n := h.tg.count()
		h.press(botAlice, c.card, c.data)
		botWantToast(t, h.tg.since(n), toastStale)
	}
}

// ---- expiry ----

func TestPickerExpires(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0") // a press keeps it alive

	// main sweeps with the time of the bot's clock.
	n := h.tg.count()
	h.clk.Advance(pickerTTL - time.Second)
	h.b.Sweep(h.clk.Now())
	if got := h.tg.since(n); len(got) != 0 {
		t.Fatalf("swept a live picker: %v", botMethods(got))
	}
	h.clk.Advance(time.Second)
	h.b.Sweep(h.clk.Now())
	got := h.tg.since(n)
	botWant(t, got, "editMessageText")
	botWantEdit(t, got[0], card, "", "<h3>⌛ Запрос истёк</h3>", "@alice")

	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:t:0")
	botWantToast(t, h.tg.since(n), toastStale)
}

// TestResultButtonsExpire: in a private chat (in the group the result is
// deleted after a minute) a result keeps its buttons for half an hour.
func TestResultButtonsExpire(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	h.dm(botAlice, vlessR)
	card := h.tg.all()[1].ID
	h.dmPress(botAlice, card, "p:pk1:t:0")
	h.dmPress(botAlice, card, "p:pk1:go")
	h.settle()
	calls := h.tg.all()
	final := calls[len(calls)-1]

	// A finished result keeps its buttons for half an hour.
	n := h.tg.count()
	h.clk.Advance(resultTTL - time.Second)
	h.b.Sweep(h.clk.Now())
	if got := h.tg.since(n); len(got) != 0 {
		t.Fatalf("swept a fresh result: %v", botMethods(got))
	}
	h.clk.Advance(time.Second)
	h.b.Sweep(h.clk.Now())
	got := h.tg.since(n)
	botWant(t, got, "editMessageText")
	botWantEdit2(t, got[0], botAlice.ID, card, "")
	if botHTML(got[0]) != botHTML(final) {
		t.Errorf("the closed result differs from the final card:\n got: %s\nwant: %s", botHTML(got[0]), botHTML(final))
	}
	n = h.tg.count()
	h.dmPress(botAlice, card, "p:pk1:again")
	botWantToast(t, h.tg.since(n), toastStale)
}

// ---- errors ----

func TestAPIDownReply(t *testing.T) {
	cases := []struct {
		name string
		hub  func(h *botHub)
		down bool // the hub server is gone
		hubN int  // calls the hub gets
	}{
		{name: "detect 503", hub: func(h *botHub) { h.detect = func(string) (int, string) { return botFail(503, "unavailable") } }, hubN: 1},
		{name: "detect 401", hub: func(h *botHub) { h.detect = func(string) (int, string) { return botFail(401, "bad token") } }, hubN: 1},
		{name: "detect 500", hub: func(h *botHub) { h.detect = func(string) (int, string) { return botFail(500, "boom") } }, hubN: 1},
		{name: "locations 503", hub: func(h *botHub) { h.locations = func() (int, string) { return botFail(503, "unavailable") } }, hubN: 2},
		{name: "connection refused", down: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			h.hub.set(func(h *botHub) {
				h.detect = func(string) (int, string) {
					return 200, botDetectJSON("http", "https://example.com/", false, botEligible)
				}
			})
			if c.hub != nil {
				h.hub.set(c.hub)
			}
			if c.down {
				h.hub.srv.Close()
			}
			// A site: nothing to delete, so the error is the only call.
			m := h.say(botAlice, testBot+" https://example.com/", nil)
			if !c.down && len(h.hub.all()) != c.hubN {
				t.Errorf("hub calls %v", h.hub.paths())
			}
			got := h.tg.all()
			botWant(t, got, "sendRichMessage")
			botWantSent(t, got[0], m.ID, "⚠️ Сервис проверок недоступен, попробуйте позже")
			if botKB(got[0]) != "<none>" {
				t.Errorf("error with a keyboard: %s", botKB(got[0]))
			}
			// Gone after 60 s, with the request it answered.
			h.clk.Advance(errorTTL - 2*time.Second)
			if n := h.tg.count(); n != 1 {
				t.Fatalf("error deleted early: %v", botMethods(h.tg.all()))
			}
			h.clk.Advance(2 * time.Second)
			del := h.tg.since(1)
			botWant(t, del, "deleteMessage", "deleteMessage")
			if d := botDeleted(del); !slices.Equal(d, []int{got[0].ID, m.ID}) {
				t.Errorf("deleted %v, want the error card %d and the request %d", d, got[0].ID, m.ID)
			}
		})
	}
}

func TestDetectErrors(t *testing.T) {
	cases := []struct {
		name   string
		detect func(string) (int, string)
		want   string
	}{
		{"not understood", func(string) (int, string) { return botFail(400, "target not understood") }, "<h3>🤔 Не понял, что проверить</h3>"},
		{"refused address", func(string) (int, string) {
			return botFail(400, "target is not a public address or could not be resolved")
		}, "🚫 Этот адрес проверить нельзя"},
		{"hysteria", func(string) (int, string) { return botFail(400, "target host could not be determined") }, "🚫 Hysteria через бота пока не проверяем"},
		{"rate limited", func(string) (int, string) {
			return botFail(429, "too many runs for this token, see Retry-After")
		}, "⏳ Слишком часто. Попробуйте через 7 с"},
		{"no eligible point", func(string) (int, string) {
			return 200, botDetectJSON("http", "https://example.com/", false, []string{"p_de"}) // offline
		}, "😴 Сейчас нет доступных точек проверки"},
		{"no point at all", func(string) (int, string) {
			return 200, botDetectJSON("http", "https://example.com/", false, nil)
		}, "😴 Сейчас нет доступных точек проверки"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			h.hub.set(func(h *botHub) { h.detect = c.detect })
			m := h.say(botAlice, testBot+" https://example.com/", nil)
			got := h.tg.all()
			botWant(t, got, "sendRichMessage")
			botWantSent(t, got[0], m.ID, c.want)
		})
	}
}

func TestHysteriaReply(t *testing.T) {
	h := newBotH(t)
	m := h.say(botAlice, testBot+" проверь хистерию\n"+hy2Link, nil)
	got := h.tg.all()
	// The link carries a password: it goes first, then the refusal (no reply
	// to a deleted message).
	botWant(t, got, "deleteMessage", "sendRichMessage")
	if int(botInt(got[0].Body["message_id"])) != m.ID {
		t.Errorf("deleted %v, want %d", got[0].Body["message_id"], m.ID)
	}
	botWantSent(t, got[1], 0, "🚫 Hysteria через бота пока не проверяем")
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked about a Hysteria link: %v", h.hub.paths())
	}

	// SOCKS through a Telegram link with a login is refused the same way.
	n := h.tg.count()
	m = h.say(botAlice, testBot+" tg://socks?server=1.2.3.4&port=1080&user=u&pass=p", nil)
	got = h.tg.since(n)
	botWant(t, got, "deleteMessage", "sendRichMessage")
	botWantSent(t, got[1], 0, "🚫 SOCKS-прокси Telegram не проверяю")
	// Without one there is nothing to hide.
	n = h.tg.count()
	m = h.say(botAlice, testBot+" t.me/socks?server=1.2.3.4&port=1080", nil)
	got = h.tg.since(n)
	botWant(t, got, "sendRichMessage")
	botWantSent(t, got[0], m.ID, "🚫 SOCKS-прокси Telegram не проверяю")
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked about a SOCKS link: %v", h.hub.paths())
	}

	// The refusals go away after a minute, and the last request with its
	// (the other two were deleted at once).
	refusals := botMethodsOf(h.tg.all(), "sendRichMessage")
	n = h.tg.count()
	h.clk.Advance(errorTTL)
	want := []int{refusals[0].ID, refusals[1].ID, refusals[2].ID, m.ID}
	if d := botDeleted(h.tg.since(n)); !slices.Equal(d, want) {
		t.Errorf("deleted %v, want %v", d, want)
	}
}

// TestCredentialsDeletedWhenDetectFails: a key or an MTProxy link always
// carries a credential, so it is deleted even when detect cannot say so.
func TestCredentialsDeletedWhenDetectFails(t *testing.T) {
	cases := []struct {
		name, text string
		status     int
		msg, want  string
		deleted    bool
	}{
		{"key, hub down", testBot + " " + vlessR, 503, "unavailable", "⚠️ Сервис проверок недоступен", true},
		{"key not understood", testBot + " " + vlessWS, 400, "target not understood", "🤔 Не понял", true},
		{"mtproxy refused", testBot + " " + tgProxy, 400, "target is not a public address or could not be resolved", "🚫 Этот адрес", true},
		{"site with a login", testBot + " https://user:Pa55@example.com/", 503, "unavailable", "⚠️ Сервис проверок недоступен", true},
		{"plain site", testBot + " https://example.com/", 503, "unavailable", "⚠️ Сервис проверок недоступен", false},
		{"host:port", testBot + " 1.2.3.4:443", 400, "target not understood", "🤔 Не понял", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			h.hub.set(func(h *botHub) { h.detect = func(string) (int, string) { return botFail(c.status, c.msg) } })
			m := h.say(botAlice, c.text, nil)
			got := h.tg.all()
			if !c.deleted {
				botWant(t, got, "sendRichMessage")
				botWantSent(t, got[0], m.ID, c.want)
				return
			}
			botWant(t, got, "deleteMessage", "sendRichMessage")
			if int(botInt(got[0].Body["message_id"])) != m.ID {
				t.Errorf("deleted %v, want %d", got[0].Body["message_id"], m.ID)
			}
			botWantSent(t, got[1], 0, c.want)
		})
	}
}

func TestRateLimitedReply(t *testing.T) {
	h := newBotH(t)
	limited := true
	h.hub.set(func(hub *botHub) {
		ok := hub.checks
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			hub.mu.Lock()
			l := limited
			hub.mu.Unlock()
			if l {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(429)
				io.WriteString(w, `{"error":"too many runs for this token, see Retry-After"}`)
				return
			}
			ok(w, r, ids)
		}
	})
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()

	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "sendRichMessage", "editMessageText")
	botWantEdit(t, got[1], card, "", "⏳ Проверяю с 1 точки…")
	// The key's message is gone: the reply answers the card.
	botWantSent(t, got[2], card, "⏳ Слишком часто. Попробуйте через 7 с")
	// The picker comes back as it was.
	botWantEdit(t, got[3], card, "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n"+
		"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x", pickerTitle)

	// The user is not stuck as "running": the next try goes.
	h.hub.set(func(*botHub) { limited = false })
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	got = h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	botWantEdit(t, got[2], card, botResultKB, "✅ Доступно с 1 точки")

	// The rate-limit reply goes away after a minute, the picker it answered
	// with it only as the finished result (the key went at once).
	reply := h.tg.since(0)
	var replyID int
	for _, c := range reply {
		if strings.Contains(botHTML(c), "Слишком часто") {
			replyID = c.ID
		}
	}
	n = h.tg.count()
	h.clk.Advance(errorTTL)
	got = h.tg.since(n)
	if d := botDeleted(got); !slices.Equal(d, []int{replyID, card}) {
		t.Errorf("deleted %v, want the reply %d, then the result %d", d, replyID, card)
	}
}

func TestDeleteRightsNoticeOnce(t *testing.T) {
	for _, desc := range []string{"Bad Request: not enough rights to delete a message", "Bad Request: not enough rights to delete messages"} {
		t.Run(desc, func(t *testing.T) {
			h := newBotH(t)
			h.tg.setFail(func(method string, _ map[string]any) (int, string) {
				if method == "deleteMessage" {
					return tgFail(400, desc)
				}
				return 0, ""
			})
			m := h.say(botAlice, testBot+" "+vlessR, nil)
			got := h.tg.all()
			botWant(t, got, "deleteMessage", "sendRichMessage", "sendRichMessage")
			botWantSent(t, got[1], m.ID, "🔐 Дайте боту право удалять сообщения")
			// The key is still there, so the picker answers it and warns it stayed.
			botWantSent(t, got[2], m.ID, pickerTitle, pickerUndeleted)
			if strings.Contains(botHTML(got[2]), pickerDeleted) {
				t.Error("the picker says the message was deleted")
			}

			n := h.tg.count()
			m = h.say(botBob, testBot+" "+vlessWS, nil)
			got = h.tg.since(n)
			botWant(t, got, "deleteMessage", "sendRichMessage")
			botWantSent(t, got[1], m.ID, pickerTitle)

			// The notice is for the admins: it stays.
			notice := h.tg.all()[1].ID
			h.clk.Advance(2 * errorTTL)
			for _, c := range h.tg.all() {
				if c.Method == "deleteMessage" && int(botInt(c.Body["message_id"])) == notice {
					t.Error("the delete-rights notice was deleted")
				}
			}
		})
	}
}

// botMember answers getChatMember for the bot itself.
func botMember(t *testing.T, body map[string]any, status string, canDelete bool) (int, string) {
	t.Helper()
	if botInt(body["chat_id"]) != botChat || botInt(body["user_id"]) != botSelfID {
		t.Errorf("getChatMember %v, want the bot in the group", body)
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{
		"status": status, "user": map[string]any{"id": botSelfID, "is_bot": true}, "can_delete_messages": canDelete}})
	return 200, string(b)
}

// TestUndeletableMessage: Telegram says "message can't be deleted" both for
// a message older than 48 hours and when the bot lost its right, so the bot
// asks for its own rights. Without the right, the admins get the notice;
// with it, the message is just too old. Either way the picker warns that
// the key stayed visible.
func TestUndeletableMessage(t *testing.T) {
	for _, c := range []struct {
		name      string
		status    string
		canDelete bool
		notice    bool
	}{
		{"old message", "administrator", true, false},
		{"rights lost", "administrator", false, true},
		{"no longer an admin", "member", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			h.tg.setFail(func(method string, body map[string]any) (int, string) {
				switch method {
				case "deleteMessage":
					return tgFail(400, "Bad Request: message can't be deleted")
				case "getChatMember":
					return botMember(t, body, c.status, c.canDelete)
				}
				return 0, ""
			})
			old := h.topicMsg(botBob, vlessR, nil)
			m := h.say(botAlice, testBot, old)
			got := h.tg.all()
			if c.notice {
				botWant(t, got, "deleteMessage", "getChatMember", "sendRichMessage", "sendRichMessage")
				botWantSent(t, got[2], old.ID, "🔐 Дайте боту право удалять сообщения")
			} else {
				botWant(t, got, "deleteMessage", "getChatMember", "sendRichMessage")
				if !strings.Contains(h.logs.String(), "outcome=not_deletable") {
					t.Errorf("no not_deletable outcome in the logs:\n%s", h.logs.String())
				}
			}
			picker := got[len(got)-1]
			botWantSent(t, picker, m.ID, pickerTitle, "<blockquote>"+pickerUndeleted+"</blockquote>")
			if strings.Contains(botHTML(picker), pickerDeleted) {
				t.Error("the picker says the message was deleted")
			}
			for _, x := range got[:len(got)-1] {
				if strings.Contains(botHTML(x), "🔐") != c.notice && x.Method == "sendRichMessage" {
					t.Errorf("rights notice shown = %v, want %v", !c.notice, c.notice)
				}
			}
		})
	}
}

// TestRightsCheckCached: the bot's rights are asked once per rightsTTL.
func TestRightsCheckCached(t *testing.T) {
	h := newBotH(t)
	h.tg.setFail(func(method string, body map[string]any) (int, string) {
		switch method {
		case "deleteMessage":
			return tgFail(400, "Bad Request: message can't be deleted")
		case "getChatMember":
			return botMember(t, body, "administrator", true)
		}
		return 0, ""
	})
	asks := func() int { return len(botMethodsOf(h.tg.all(), "getChatMember")) }
	h.say(botAlice, testBot+" "+vlessR, nil)
	h.say(botAlice, testBot+" "+vlessWS, nil)
	if asks() != 1 {
		t.Fatalf("%d rights checks, want 1", asks())
	}
	h.clk.Advance(rightsTTL)
	h.say(botAlice, testBot+" "+trojanG, nil)
	if asks() != 2 {
		t.Fatalf("%d rights checks after rightsTTL, want 2", asks())
	}
}

// TestUndeletedKeyErrorReply: when the key could not be deleted and the
// request ends in an error reply, that reply carries the warning.
func TestUndeletedKeyErrorReply(t *testing.T) {
	h := newBotH(t)
	h.tg.setFail(func(method string, body map[string]any) (int, string) {
		switch method {
		case "deleteMessage":
			return tgFail(400, "Bad Request: message can't be deleted")
		case "getChatMember":
			return botMember(t, body, "administrator", true)
		}
		return 0, ""
	})
	h.hub.set(func(h *botHub) { h.detect = func(string) (int, string) { return botFail(503, "unavailable") } })
	m := h.say(botAlice, testBot+" "+vlessR, nil)
	got := h.tg.all()
	botWant(t, got, "deleteMessage", "getChatMember", "sendRichMessage")
	botWantSent(t, got[2], m.ID, "⚠️ Сервис проверок недоступен", "<blockquote>"+pickerUndeleted+"</blockquote>", "👤 @alice")
}

// TestDeleteRightsNoticeAfterFailedSend: a notice that could not be sent
// does not count as shown.
func TestDeleteRightsNoticeAfterFailedSend(t *testing.T) {
	h := newBotH(t)
	sends := 0
	h.tg.setFail(func(method string, body map[string]any) (int, string) {
		switch method {
		case "deleteMessage":
			return tgFail(400, "Bad Request: not enough rights to delete a message")
		case "sendRichMessage":
			rm, _ := body["rich_message"].(map[string]any)
			if html, _ := rm["html"].(string); strings.Contains(html, "🔐") {
				if sends++; sends == 1 {
					return tgFail(500, "Internal Server Error")
				}
			}
		}
		return 0, ""
	})
	h.say(botAlice, testBot+" "+vlessR, nil)
	h.say(botAlice, testBot+" "+vlessWS, nil)
	h.say(botAlice, testBot+" "+trojanG, nil)
	notices := 0
	for _, c := range h.tg.all() {
		if strings.Contains(botHTML(c), "🔐") {
			notices++
		}
	}
	if notices != 2 { // the failed one, then the shown one, then no more
		t.Errorf("%d notice sends, want 2", notices)
	}
}

func TestStreamCutShort(t *testing.T) {
	h := newBotH(t)
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, _ *http.Request, ids []string) {
			botWrite(w, botHeader(ids), botUp("p_mts", 184)) // and then the hub went away
		}
	})
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:all")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	botWantEdit(t, got[2], card, botResultKB, "<h3>✅ Доступно с 1 точки · без ответа: 2</h3>", "✅ 184 мс", "⚠️ нет ответа")
	if c := strings.Count(botHTML(got[2]), "⚠️ нет ответа"); c != 2 {
		t.Errorf("%d rows without an answer, want 2", c)
	}
	// The author may run again.
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	botWant(t, h.tg.since(n), "answerCallbackQuery", "editMessageText", "editMessageText")
}

// ---- runs ----

func TestEditsThrottled(t *testing.T) {
	h := newBotH(t)
	var ids []string
	var locs []Location
	for i := range 10 {
		id := fmt.Sprintf("p_%02d", i)
		ids = append(ids, id)
		locs = append(locs, botLoc(id, "checker", "ru", fmt.Sprintf("as%d", 1000+i), fmt.Sprintf("isp-%02d", i), true))
	}
	step, stop := make(chan int), make(chan struct{})
	t.Cleanup(func() { close(stop) }) // a failed test must not leave the stream hanging
	h.hub.set(func(hub *botHub) {
		hub.detect = func(string) (int, string) { return 200, botDetectJSON("http", "https://example.com/", false, ids) }
		hub.locations = func() (int, string) {
			b, _ := json.Marshal(map[string]any{"locations": locs})
			return 200, string(b)
		}
		hub.checks = func(w http.ResponseWriter, _ *http.Request, got []string) {
			botWrite(w, botHeader(got))
			for { // the test says when the next line comes
				select {
				case i, ok := <-step:
					if !ok {
						botWrite(w, botDone)
						return
					}
					botWrite(w, botUp(got[i], 10+i))
				case <-stop:
					return
				}
			}
		}
	})
	card := h.pickerFor(botAlice, testBot+" https://example.com/")
	h.press(botAlice, card, "p:pk1:all")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")

	pending := func() string { return h.pending("pk1") }
	// Ten lines within the same second: the card waits for the second to
	// pass and then shows the newest state, not the first one.
	for i := range 5 {
		step <- i
	}
	h.waitFor("5 lines in the waiting edit", func() bool { return strings.Count(pending(), " мс") == 5 })
	if got := h.tg.since(n); len(got) != 2 {
		t.Fatalf("edits went out within the first second: %v", botMethods(got))
	}
	h.clk.Advance(time.Second)
	for i := 5; i < 10; i++ {
		step <- i
	}
	close(step)
	h.settle()

	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText", "editMessageText")
	botWantEdit(t, got[1], card, "", "⏳ Проверяю с 10 точек…")
	botWantEdit(t, got[2], card, "", "⏳ Проверяю с 10 точек…")
	if c := strings.Count(botHTML(got[2]), " мс"); c != 5 {
		t.Errorf("the second edit shows %d answers, want the newest state (5)", c)
	}
	botWantEdit(t, got[3], card, botResultKB, "✅ Доступно со всех 10 точек")
	for i := 2; i < len(got); i++ {
		if d := got[i].At.Sub(got[i-1].At); i > 1 && d < time.Second {
			t.Errorf("edit %d went out %v after the previous one", i, d)
		}
	}
}

func TestOneRunPerUser(t *testing.T) {
	h := newBotH(t)
	release := make(chan struct{})
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			botWrite(w, botHeader(ids))
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			for _, id := range ids {
				botWrite(w, botUp(id, 50))
			}
			botWrite(w, botDone)
		}
	})
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
	})
	checks := func() int {
		n := 0
		for _, p := range h.hub.paths() {
			if strings.HasSuffix(p, "/checks") {
				n++
			}
		}
		return n
	}

	first := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, first, "p:pk1:t:0")
	h.press(botAlice, first, "p:pk1:go")
	h.waitFor("the first run", func() bool { return checks() == 1 })

	second := h.pickerFor(botAlice, testBot+" "+vlessWS)
	h.press(botAlice, second, "p:pk2:t:0")
	n := h.tg.count()
	h.press(botAlice, second, "p:pk2:go")
	botWantToast(t, h.tg.since(n), toastBusy)
	if checks() != 1 {
		t.Fatal("a second run of the same user started")
	}

	// Others are not held up; the owner has no limit.
	other := h.pickerFor(botBob, testBot+" https://example.com/")
	h.press(botBob, other, "p:pk3:t:0")
	h.press(botBob, other, "p:pk3:go")
	h.waitFor("Bob's run", func() bool { return checks() == 2 })
	for i, text := range []string{testBot + " " + vlessR, testBot + " " + vlessWS} {
		card := h.pickerFor(botOwner, text)
		id := "pk" + strconv.Itoa(4+i)
		h.press(botOwner, card, "p:"+id+":t:0")
		h.press(botOwner, card, "p:"+id+":go")
	}
	h.waitFor("the owner's two runs", func() bool { return checks() == 4 })

	close(release)
	released = true
	h.settle()
	n = h.tg.count()
	h.press(botAlice, second, "p:pk2:go")
	h.settle()
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	if checks() != 5 {
		t.Errorf("%d runs, want 5", checks())
	}
}

func TestRunStopsWithContext(t *testing.T) {
	h := newBotH(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.ctx = ctx
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			botWrite(w, botHeader(ids), botUp(ids[0], 42))
			<-r.Context().Done()
		}
	})
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:all")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.waitFor("the first line", func() bool { return strings.Contains(h.pending("pk1"), "42 мс") })
	cancel()
	h.settle()
	// The card still gets its final state.
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText")
	botWantEdit(t, got[2], card, botResultKB, "✅ 42 мс", "⚠️ нет ответа")
}

// ---- logs ----

func TestNoSecretsInLogs(t *testing.T) {
	h := newBotH(t)
	// telegram.go logs through the default logger.
	old := slog.Default()
	slog.SetDefault(h.b.log)
	t.Cleanup(func() { slog.SetDefault(old) })

	card := h.runToEnd(botAlice, 0, 1)
	h.press(botBob, card, "p:pk1:again")
	h.say(botAlice, testBot+" проверь хистерию "+hy2Link, nil)
	h.say(botBob, testBot+" "+tgProxy, nil)
	// A host in a private chat: its chat id is Alice's user id.
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "left"})
	h.dm(botAlice, "203.0.113.77:8443")
	dmCard := h.tg.lastCard(t, botAlice.ID)
	h.dmPress(botAlice, dmCard, "p:pk3:t:0")
	h.dmPress(botAlice, dmCard, "p:pk3:go")
	h.settle()
	h.dm(botBob, "вопрос")
	h.tg.setFail(func(method string, _ map[string]any) (int, string) {
		switch method {
		case "deleteMessage":
			return tgFail(400, "Bad Request: not enough rights to delete a message")
		case "sendRichMessage":
			return tgFail(400, "Bad Request: can't parse rich message")
		}
		return 0, ""
	})
	h.say(botAlice, testBot+" второй "+trojanG, nil)
	h.hub.set(func(hub *botHub) {
		hub.detect = func(string) (int, string) { return botFail(400, "target not understood") }
	})
	h.say(botAlice, testBot+" "+vlessWS, nil)
	h.clk.Advance(time.Hour)
	h.b.Sweep(h.clk.Now())
	h.settle()

	logs := h.logs.String()
	if !strings.Contains(logs, "outcome=picker") || !strings.Contains(logs, "outcome=not_understood") ||
		!strings.Contains(logs, "kind=host") || !strings.Contains(logs, "outcome=not_member") {
		t.Fatalf("the logs do not say what happened:\n%s", logs)
	}
	for _, secret := range []string{
		uuidR, uuidWS, "194.26.229.27", "Zr9kQe3vW1x", "de1.shadowq.cc", hy2Pass, "91.108.4.10", mtSecret, "149.154.167.50",
		trojanPass, "pl.videofinder.link", "alice", "bob", testBotToken, testToken, "проверь", "хистерию", "второй",
		"vless", "trojan", "VLESS", "Reality", "203.0.113.77", "8443", "вопрос",
		strconv.FormatInt(botAlice.ID, 10), strconv.FormatInt(botBob.ID, 10),
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("the logs contain %q:\n%s", secret, logs)
		}
	}
}

func TestRunNotSwept(t *testing.T) {
	h := newBotH(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			botWrite(w, botHeader(ids))
			select {
			case <-release:
				botWrite(w, botUp(ids[0], 7), botDone)
			case <-r.Context().Done():
			}
		}
	})
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.waitFor("the run", func() bool { return len(h.tg.since(n)) == 2 })

	h.clk.Advance(time.Hour)
	h.b.Sweep(h.clk.Now())
	if got := h.tg.since(n); len(got) != 2 {
		t.Fatalf("a running card was swept: %v", botMethods(got))
	}
	release <- struct{}{}
	h.settle()
	// The line's edit is due at once (an hour passed), then the final one.
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "editMessageText", "editMessageText")
	botWantEdit(t, got[3], card, botResultKB, "✅ 7 мс")
}

func TestEditorNewestWins(t *testing.T) {
	h := newBotH(t)
	e := newEditor(h.b, Ref{Chat: botChat, ID: 600, Rich: true})
	// The card was just sent: throttled states wait, and only the newest
	// goes out.
	first := e.push(1, false, Card{Rich: "<p>1</p>"}, nil)
	second := e.push(2, false, Card{Rich: "<p>2</p>"}, nil)
	select {
	case <-first:
		t.Fatal("a state was sent within the first second")
	default:
	}
	h.clk.Advance(editEvery)
	for i, ch := range []<-chan struct{}{first, second} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("push %d never reported as sent", i+1)
		}
	}
	got := h.tg.all()
	botWant(t, got, "editMessageText")
	botWantEdit(t, got[0], 600, "", "<p>2</p>")

	// An urgent state goes out at once, pace or not.
	<-e.push(3, true, Card{Rich: "<p>3</p>"}, nil)
	botWant(t, h.tg.all(), "editMessageText", "editMessageText")
	// A state older than one already shown is dropped.
	<-e.push(2, true, Card{Rich: "<p>old</p>"}, nil)
	botWant(t, h.tg.all(), "editMessageText", "editMessageText")

	// A closed editor (the card was deleted) sends nothing.
	e.close()
	h.clk.Advance(editEvery)
	<-e.push(4, true, Card{Rich: "<p>4</p>"}, nil)
	if n := h.tg.count(); n != 2 {
		t.Errorf("a closed editor sent: %v", botMethods(h.tg.all()))
	}
}

// ---- fix round 1 ----

// TestHandleDoesNotBlock: a slow hub must not hold up the poll loop: a press
// on another picker is answered while detect still hangs.
func TestHandleDoesNotBlock(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)

	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	h.hub.set(func(hub *botHub) {
		hub.detect = func(string) (int, string) {
			<-release
			return 200, botDetectJSON("xray", "vless://…@de1.shadowq.cc:443", true, botEligible)
		}
	})
	returned := make(chan struct{})
	go func() {
		h.handleAsync(Update{Message: h.topicMsg(botBob, testBot+" "+vlessWS, nil)})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Handle waits for detect")
	}
	h.waitFor("detect", func() bool { return len(h.hub.all()) == 3 })

	n := h.tg.count()
	h.handleAsync(Update{Callback: &Callback{ID: "cbfast", Data: "p:pk1:t:0", From: botAlice,
		Message: &Message{ID: card, Thread: botThread, Chat: Chat{ID: botChat}}}})
	// Handle returned with the press answered; detect still hangs.
	got := h.tg.since(n)
	if len(got) == 0 || got[0].Method != "answerCallbackQuery" {
		t.Fatalf("the press was not answered at once: %v", botMethods(got))
	}
	h.waitFor("the toggle's edit", func() bool { return len(h.tg.since(n)) == 2 })
	botWantEdit(t, h.tg.since(n)[1], card, "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n"+
		"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x")
	if len(h.hub.all()) != 3 {
		t.Fatalf("hub calls %v before detect was released", h.hub.paths())
	}

	once.Do(func() { close(release) })
	h.waitFor("Bob's picker", func() bool { return h.b.tasks.Load() == 0 })
	calls := h.tg.all()
	botWantSent(t, calls[len(calls)-1], 0, pickerTitle, "@bob")

	// A slow edit does not hold up the next press either.
	editGate := make(chan struct{})
	var gateOnce sync.Once
	t.Cleanup(func() { gateOnce.Do(func() { close(editGate) }) })
	h.tg.mu.Lock()
	h.tg.hold = func(method string) {
		if method == "editMessageText" {
			<-editGate
		}
	}
	h.tg.mu.Unlock()
	n = h.tg.count()
	pressed := make(chan struct{})
	go func() {
		h.handleAsync(Update{Callback: &Callback{ID: "cbslow", Data: "p:pk1:t:1", From: botAlice,
			Message: &Message{ID: card, Thread: botThread, Chat: Chat{ID: botChat}}}})
		close(pressed)
	}()
	select {
	case <-pressed:
	case <-time.After(2 * time.Second):
		t.Fatal("Handle waits for the picker's edit")
	}
	if got := h.tg.since(n); len(got) != 1 || got[0].Method != "answerCallbackQuery" {
		t.Fatalf("calls %v, want the answer only while the edit hangs", botMethods(got))
	}
	gateOnce.Do(func() { close(editGate) })
	h.waitFor("the edit", func() bool { return h.b.tasks.Load() == 0 })
}

// TestTogglesImmediate: presses edit the picker at once, however fast they
// come; only the streaming result is paced.
func TestTogglesImmediate(t *testing.T) {
	h := newBotH(t)
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	sent := h.clk.Now()
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:t:0") // within a second of the card
	h.press(botAlice, card, "p:pk1:t:1")
	h.press(botAlice, card, "p:pk1:all")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "answerCallbackQuery", "editMessageText",
		"answerCallbackQuery", "editMessageText")
	for _, c := range got {
		if !c.At.Equal(sent) {
			t.Errorf("%s at %v, want at once (%v)", c.Method, c.At, sent)
		}
	}
	if kb := botKB(got[5]); !strings.Contains(kb, "▶️ Проверить · 3") {
		t.Errorf("last toggle shows\n%s", kb)
	}
	// «Проверить» shows the running card at once too.
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.waitFor("the running card", func() bool { return len(h.tg.since(n)) >= 2 })
	if c := h.tg.since(n)[1]; c.Method != "editMessageText" || !c.At.Equal(sent) {
		t.Errorf("running card: %s at %v", c.Method, c.At)
	}
	h.settle()
}

// TestFinalEditRetried: the final card is retried when its edit fails.
func TestFinalEditRetried(t *testing.T) {
	cases := []struct {
		name  string
		fails int // failed answers to the final edit
		fail  func() (int, string)
		edits int // final edits sent
		delay time.Duration
	}{
		{"server error", 1, func() (int, string) { return tgFail(500, "Internal Server Error") }, 2, editEvery},
		// The client retries a 429 once itself; the editor then waits retry_after.
		{"too many requests", 2, func() (int, string) {
			return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 5","parameters":{"retry_after":5}}`
		}, 3, 5 * time.Second},
		{"gives up after three", 99, func() (int, string) { return tgFail(502, "Bad Gateway") }, 3, editEvery},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			var mu sync.Mutex
			failed := 0
			h.tg.setFail(func(method string, body map[string]any) (int, string) {
				mu.Lock()
				defer mu.Unlock()
				if method == "editMessageText" && strings.Contains(fmt.Sprint(body["reply_markup"]), "p:pk1:again") && failed < c.fails {
					failed++
					return c.fail()
				}
				return 0, ""
			})
			card := h.pickerFor(botAlice, testBot+" "+vlessR)
			h.press(botAlice, card, "p:pk1:t:0")
			n := h.tg.count()
			h.press(botAlice, card, "p:pk1:go")
			h.settle()
			var finals []botCall
			for _, call := range h.tg.since(n) {
				if call.Method == "editMessageText" && botKB(call) == botResultKB {
					finals = append(finals, call)
				}
			}
			if len(finals) != c.edits {
				t.Fatalf("%d final edits, want %d", len(finals), c.edits)
			}
			last := finals[len(finals)-1]
			if gap := last.At.Sub(finals[len(finals)-2].At); gap < c.delay {
				t.Errorf("retried after %v, want ≥ %v", gap, c.delay)
			}
			// The run is over either way: «Ещё раз» works.
			n = h.tg.count()
			h.press(botAlice, card, "p:pk1:again")
			h.settle()
			if got := h.tg.since(n); len(got) < 2 || got[1].Method != "editMessageText" {
				t.Errorf("again after the retries: %v", botMethods(got))
			}
		})
	}
}

// TestPressesDuringRun: buttons pressed while a check runs (twice «Проверить»,
// old «Ещё раз» / «Другие точки» / «Отмена») do nothing but answer.
func TestPressesDuringRun(t *testing.T) {
	h := newBotH(t)
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			botWrite(w, botHeader(ids))
			select {
			case <-release:
				botWrite(w, botUp(ids[0], 9), botDone)
			case <-r.Context().Done():
			}
		}
	})
	// The owner may run many checks at once, but not one picker twice.
	card := h.pickerFor(botOwner, testBot+" "+vlessR)
	h.press(botOwner, card, "p:pk1:t:0")
	n := h.tg.count()
	h.press(botOwner, card, "p:pk1:go")
	h.waitFor("the running card", func() bool { return len(h.tg.since(n)) == 2 })
	h.waitFor("the run's /checks", func() bool { return len(h.hub.all()) == 3 })
	hubN := len(h.hub.all())
	for _, data := range []string{"p:pk1:go", "p:pk1:again", "p:pk1:more", "p:pk1:x", "p:pk1:t:1", "p:pk1:all"} {
		m := h.tg.count()
		h.press(botOwner, card, data)
		botWantToast(t, h.tg.since(m), "")
	}
	if len(h.hub.all()) != hubN {
		t.Errorf("presses during the run reached the hub: %v", h.hub.paths()[hubN:])
	}
	once.Do(func() { close(release) })
	h.settle()
	got := h.tg.all()
	botWantEdit(t, got[len(got)-1], card, botResultKB, "✅ 9 мс")
}

// TestMoreWithoutPoints: «Другие точки» when no point can run the check any
// more: a short reply, and the result stays with its buttons.
func TestMoreWithoutPoints(t *testing.T) {
	h := newBotH(t)
	card := h.runToEnd(botAlice, 0)
	h.hub.set(func(hub *botHub) {
		hub.locations = func() (int, string) {
			locs := botLocs()
			for i := range locs {
				locs[i].Online = false
			}
			b, _ := json.Marshal(map[string]any{"locations": locs})
			return 200, string(b)
		}
	})
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:more")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "sendRichMessage")
	botWantSent(t, got[1], card, "😴 Сейчас нет доступных точек проверки")
	// Still a result: «Ещё раз» runs.
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	botWant(t, h.tg.since(n), "answerCallbackQuery", "editMessageText", "editMessageText")
}

// TestPickerSendFails: the key was deleted but the picker did not go out: the
// author still hears something.
func TestPickerSendFails(t *testing.T) {
	h := newBotH(t)
	sends := 0
	h.tg.setFail(func(method string, _ map[string]any) (int, string) {
		if method == "sendRichMessage" {
			if sends++; sends == 1 {
				return tgFail(500, "Internal Server Error")
			}
		}
		return 0, ""
	})
	h.say(botAlice, testBot+" "+vlessR, nil)
	got := h.tg.all()
	botWant(t, got, "deleteMessage", "sendRichMessage", "sendRichMessage")
	botWantSent(t, got[2], 0, "⚠️ Сервис проверок недоступен")
}

// TestUnauthorizedRunLogged: a 401 on /checks is logged as an error (the
// token needs a look) and answered as the service being down.
func TestUnauthorizedRunLogged(t *testing.T) {
	h := newBotH(t)
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, _ *http.Request, _ []string) {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"unauthorized"}`)
		}
	})
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "sendRichMessage", "editMessageText")
	botWantSent(t, got[2], card, "⚠️ Сервис проверок недоступен")
	if logs := h.logs.String(); !strings.Contains(logs, "level=ERROR") {
		t.Errorf("a 401 on /checks is not logged as an error:\n%s", logs)
	}
}

// A panic in the middle of a run (here: while the first answer is drawn)
// must free the user's slot and leave the card in a final state.
func TestRunPanicFreesSlot(t *testing.T) {
	h := newBotH(t)
	var panics atomic.Int32
	h.b.onPanic = func(string, any) { panics.Add(1) }
	var boom atomic.Bool
	h.b.clock = func() time.Time {
		if boom.CompareAndSwap(true, false) {
			panic("boom")
		}
		return h.clk.Now()
	}
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, _ *http.Request, ids []string) {
			boom.Store(true)
			botWrite(w, botHeader(ids), botUp(ids[0], 50), botDone)
		}
	})
	checks := func() int {
		n := 0
		for _, p := range h.hub.paths() {
			if strings.HasSuffix(p, "/checks") {
				n++
			}
		}
		return n
	}

	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:go")
	h.waitFor("the first run", func() bool { return checks() == 1 })
	h.settle()
	h.waitFor("the panic", func() bool { return panics.Load() >= 1 })
	if panics.Load() != 1 {
		t.Fatalf("%d panics, want 1", panics.Load())
	}
	h.b.mu.Lock()
	left := len(h.b.running)
	phase := h.b.sessions["pk1"].phase
	h.b.mu.Unlock()
	if left != 0 || phase != phaseDone {
		t.Fatalf("running=%d phase=%v, want 0 and done", left, phase)
	}
	// The card ends in a final state: the last edit is the result card.
	var last botCall
	for _, c := range h.tg.all() {
		if c.Method == "editMessageText" && int(botInt(c.Body["message_id"])) == card {
			last = c
		}
	}
	if strings.Contains(botHTML(last), "Проверяю") {
		t.Errorf("card still shows a running state:\n%s", botHTML(last))
	}

	// The user can run again.
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	if toast, _ := h.tg.since(n)[0].Body["text"].(string); toast == toastBusy {
		t.Fatal("the user is still locked out")
	}
	if checks() != 2 {
		t.Errorf("%d runs, want 2", checks())
	}
}

// ---- final review ----

// TestFloodWaitHonoured: Telegram answers 429 (retry_after 2) to a running
// card's edit and to its retry while more lines arrive. Nothing goes to the
// chat before each retry_after is over; the editor holds the newest state
// itself instead of queueing it into the client's wait; the result still
// shows.
func TestFloodWaitHonoured(t *testing.T) {
	h := newBotH(t)
	step, stop := make(chan int), make(chan struct{})
	t.Cleanup(func() { close(stop) })
	h.hub.set(func(hub *botHub) {
		hub.checks = func(w http.ResponseWriter, _ *http.Request, got []string) {
			botWrite(w, botHeader(got))
			for {
				select {
				case i, ok := <-step:
					if !ok {
						botWrite(w, botDone)
						return
					}
					botWrite(w, botUp(got[i], 10+i))
				case <-stop:
					return
				}
			}
		}
	})
	var mu sync.Mutex
	var refused []time.Time
	nRefused := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(refused)
	}
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	running := 0 // edits of the running card (no buttons)
	h.tg.setFail(func(method string, body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if method == "editMessageText" && fmt.Sprint(body["reply_markup"]) == "map[inline_keyboard:[]]" {
			// The first (the answer to «Проверить») goes; the next two are refused.
			if running++; running == 2 || running == 3 {
				refused = append(refused, h.clk.Now())
				return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`
			}
		}
		return 0, ""
	})
	h.press(botAlice, card, "p:pk1:all")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")

	// The first answer is refused; the client waits 2 s to retry, and the
	// next line comes meanwhile.
	step <- 0
	h.waitFor("one line in the waiting state", func() bool { return strings.Count(h.pending("pk1"), " мс") == 1 })
	h.clk.Advance(editEvery)
	h.waitFor("the first 429 and the client's wait", func() bool { return nRefused() == 1 && h.clk.sleepers.Load() == 1 })
	step <- 1
	h.waitFor("two lines in the waiting state", func() bool { return strings.Count(h.pending("pk1"), " мс") == 2 })
	h.clk.Advance(2 * time.Second) // the retry: refused again
	h.waitFor("the second 429", func() bool { return nRefused() == 2 })
	// The editor knows the chat is on hold: the newest state waits with it,
	// not in a call stuck in the client.
	h.waitFor("the editor to hold the state", func() bool {
		h.b.mu.Lock()
		s := h.b.sessions["pk1"]
		h.b.mu.Unlock()
		s.ed.mu.Lock()
		defer s.ed.mu.Unlock()
		return !s.ed.busy || h.clk.sleepers.Load() > 0
	})
	if h.clk.sleepers.Load() > 0 {
		t.Fatal("the newest state went into the client's flood wait instead of waiting in the editor")
	}
	if got := strings.Count(h.pending("pk1"), " мс"); got != 2 {
		t.Fatalf("held state shows %d answers, want 2", got)
	}
	step <- 2
	close(step)
	h.settle()

	got := h.tg.since(n)
	var deadline time.Time
	r := 0
	for i, c := range got {
		if c.Method == "answerCallbackQuery" {
			continue // press answers are outside the gate
		}
		if c.At.Before(deadline) {
			t.Errorf("call %d (%s) at +%v, before the retry_after ended at +%v", i, c.Method, c.At.Sub(botStart), deadline.Sub(botStart))
		}
		mu.Lock()
		if r < len(refused) && c.At.Equal(refused[r]) && botKB(c) == "" {
			deadline = refused[r].Add(2 * time.Second)
			r++
		}
		mu.Unlock()
	}
	last := got[len(got)-1]
	botWantEdit(t, last, card, botResultKB, "✅ Доступно со всех 3 точек")
}

// TestCredentialsDeletedBeforeDetect: a target that carries credentials
// (keys, MTProxy links, a site with a login) is deleted before the hub hears
// of it; one only detect calls secret is deleted after detect.
func TestCredentialsDeletedBeforeDetect(t *testing.T) {
	cases := []struct {
		name, text   string
		secret       bool // what detect says
		deletedFirst bool
	}{
		{"key", testBot + " " + vlessR, true, true},
		{"mtproxy", testBot + " " + tgProxy, true, true},
		{"site with a login", testBot + " https://user:Pa55@example.com/", false, true},
		{"secret by detect only", testBot + " https://example.com/", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newBotH(t)
			var deletesAtDetect atomic.Int32
			deletesAtDetect.Store(-1)
			h.hub.set(func(hub *botHub) {
				hub.detect = func(string) (int, string) {
					deletesAtDetect.Store(int32(len(botMethodsOf(h.tg.all(), "deleteMessage"))))
					return 200, botDetectJSON("xray", "vless://…@194.26.229.27:443", c.secret, botEligible)
				}
			})
			m := h.say(botAlice, c.text, nil)
			got := h.tg.all()
			botWant(t, got, "deleteMessage", "sendRichMessage")
			if int(botInt(got[0].Body["message_id"])) != m.ID {
				t.Errorf("deleted %v, want %d", got[0].Body["message_id"], m.ID)
			}
			want := int32(0)
			if c.deletedFirst {
				want = 1
			}
			if d := deletesAtDetect.Load(); d != want {
				t.Errorf("deletes when detect ran: %d, want %d", d, want)
			}
		})
	}
}

func botMethodsOf(cs []botCall, method string) []botCall {
	var out []botCall
	for _, c := range cs {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

// TestCredentialsDeletedOnShutdown: a key that comes in while the process
// stops is still deleted; nothing else is said.
func TestCredentialsDeletedOnShutdown(t *testing.T) {
	h := newBotH(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.ctx = ctx
	m := h.say(botAlice, testBot+" "+vlessR, nil)
	got := h.tg.all()
	botWant(t, got, "deleteMessage")
	if int(botInt(got[0].Body["message_id"])) != m.ID {
		t.Errorf("deleted %v, want %d", got[0].Body["message_id"], m.ID)
	}
}

// TestRunPanicAtStart: a panic before the run's first card still frees the
// author's slot and leaves a final card.
func TestRunPanicAtStart(t *testing.T) {
	h := newBotH(t)
	var panics atomic.Int32
	h.b.onPanic = func(string, any) { panics.Add(1) }
	var armed atomic.Bool
	h.b.clock = func() time.Time {
		// The first time run itself asks the time: for its first card.
		if pc, _, _, ok := runtime.Caller(1); ok && strings.HasSuffix(runtime.FuncForPC(pc).Name(), ".(*Bot).run") && armed.CompareAndSwap(true, false) {
			panic("boom")
		}
		return h.clk.Now()
	}
	checks := func() int {
		n := 0
		for _, p := range h.hub.paths() {
			if strings.HasSuffix(p, "/checks") {
				n++
			}
		}
		return n
	}
	card := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, card, "p:pk1:t:0")
	armed.Store(true)
	h.press(botAlice, card, "p:pk1:go")
	h.waitFor("the panic", func() bool { return panics.Load() >= 1 })
	h.settle()
	h.b.mu.Lock()
	left := len(h.b.running)
	phase := h.b.sessions["pk1"].phase
	h.b.mu.Unlock()
	if left != 0 || phase != phaseDone {
		t.Fatalf("running=%d phase=%v, want 0 and done", left, phase)
	}
	if checks() != 0 {
		t.Fatalf("%d checks, want none before the panic", checks())
	}
	var last botCall
	for _, c := range h.tg.all() {
		if c.Method == "editMessageText" && int(botInt(c.Body["message_id"])) == card {
			last = c
		}
	}
	if botKB(last) != botResultKB {
		t.Errorf("the card's last edit is not a final result:\n%s", botHTML(last))
	}
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	if botToast(h.tg.since(n)[0]) == toastBusy {
		t.Fatal("the user is still locked out")
	}
	if checks() != 1 {
		t.Errorf("%d checks after «Ещё раз», want 1", checks())
	}
}

// TestErrorRepliesNameTheAuthor: the author's message may be gone (a key is
// deleted), so a short error reply says whom it answers: @username, or the
// first name without one.
func TestErrorRepliesNameTheAuthor(t *testing.T) {
	carol := User{ID: 6161, FirstName: "Карина"}
	for _, c := range []struct {
		from User
		want string
	}{{botAlice, "@alice"}, {carol, "Карина"}} {
		h := newBotH(t)
		h.hub.set(func(h *botHub) { h.detect = func(string) (int, string) { return botFail(503, "unavailable") } })
		h.say(c.from, testBot+" "+vlessR, nil)
		got := h.tg.all()
		botWant(t, got, "deleteMessage", "sendRichMessage")
		botWantSent(t, got[1], 0, "⚠️ Сервис проверок недоступен", "👤 "+c.want)
		if strings.Contains(botHTML(got[1]), "6161") {
			t.Errorf("the reply shows the user id:\n%s", botHTML(got[1]))
		}
	}
	// The rights notice is for the admins, not for the author.
	if strings.Contains(ErrorCard(ErrNoDeleteRights, 0, nil, false).Rich, "👤") {
		t.Error("the rights notice names someone")
	}
}

// A reply to one of the bot's messages is a request without a mention: the
// key in it is taken, its message deleted, and the picker answers the author.
func TestReplyToBotIsARequest(t *testing.T) {
	h := newBotH(t)
	bot := &Message{ID: 501, Chat: Chat{ID: botChat}, Thread: botThread, From: &User{ID: botSelfID, Username: botName, IsBot: true}}
	m := h.say(botAlice, "а этот?"+"\n"+vlessR, bot)
	if got := h.hub.all(); len(got) == 0 || got[0].Body["target"] != vlessR {
		t.Fatalf("hub calls %v, want detect of the key in the reply", h.hub.paths())
	}
	calls := h.tg.all()
	botWant(t, calls, "deleteMessage", "sendRichMessage")
	if int(botInt(calls[0].Body["message_id"])) != m.ID {
		t.Errorf("deleted %v, want the reply with the key %d", calls[0].Body["message_id"], m.ID)
	}
	botWantSent(t, calls[1], 0, "@alice", pickerDeleted)
}
