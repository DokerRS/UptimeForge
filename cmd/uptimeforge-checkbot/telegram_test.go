package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const testBotToken = "123456:TEST-fake-token"

// tgCall is one request the fake Bot API server received.
type tgCall struct {
	Method string
	Body   map[string]any
}

// fakeBotAPI records every call and answers through reply, which gets the
// method and the number of earlier calls of that method. A nil reply, or a
// reply that returns "", answers {"ok":true,"result":{"message_id":77}}.
type fakeBotAPI struct {
	t     *testing.T
	srv   *httptest.Server
	reply func(method string, n int) (status int, body string)

	mu    sync.Mutex
	calls []tgCall
	count map[string]int
}

func newFakeBotAPI(t *testing.T, reply func(method string, n int) (int, string)) *fakeBotAPI {
	t.Helper()
	f := &fakeBotAPI{t: t, reply: reply, count: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeBotAPI) handle(w http.ResponseWriter, r *http.Request) {
	prefix := "/bot" + testBotToken + "/"
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, prefix) {
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		f.t.Errorf("Content-Type = %q, want application/json", ct)
	}
	method := strings.TrimPrefix(r.URL.Path, prefix)
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		f.t.Errorf("%s: body is not a JSON object: %v", method, err)
	}
	f.mu.Lock()
	n := f.count[method]
	f.count[method]++
	f.calls = append(f.calls, tgCall{Method: method, Body: body})
	f.mu.Unlock()

	status, answer := http.StatusOK, ""
	if f.reply != nil {
		status, answer = f.reply(method, n)
	}
	if answer == "" {
		status, answer = http.StatusOK, `{"ok":true,"result":{"message_id":77}}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, answer)
}

func (f *fakeBotAPI) Calls() []tgCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tgCall(nil), f.calls...)
}

func (f *fakeBotAPI) client() *TG {
	return &TG{Token: testBotToken, Base: f.srv.URL, HTTP: f.srv.Client()}
}

// tgFail is a Bot API error answer.
func tgFail(code int, desc string) (int, string) {
	b, _ := json.Marshal(map[string]any{"ok": false, "error_code": code, "description": desc})
	return code, string(b)
}

func jsonObj(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("bad expected JSON %s: %v", s, err)
	}
	return m
}

// wantCalls checks the exact sequence of methods and payloads.
func wantCalls(t *testing.T, got []tgCall, want ...tgCall) {
	t.Helper()
	if len(got) != len(want) {
		var names []string
		for _, c := range got {
			names = append(names, c.Method)
		}
		t.Fatalf("got %d calls %v, want %d", len(got), names, len(want))
	}
	for i := range want {
		if got[i].Method != want[i].Method {
			t.Errorf("call %d: method %s, want %s", i, got[i].Method, want[i].Method)
		}
		if !reflect.DeepEqual(got[i].Body, want[i].Body) {
			g, _ := json.Marshal(got[i].Body)
			w, _ := json.Marshal(want[i].Body)
			t.Errorf("call %d (%s) payload\n got: %s\nwant: %s", i, got[i].Method, g, w)
		}
	}
}

func call(t *testing.T, method, body string) tgCall {
	return tgCall{Method: method, Body: jsonObj(t, body)}
}

var testKB = &Keyboard{Rows: [][]Button{
	{{Text: "🇷🇺 Россия", Data: "p:1:n"}},
	{{Text: "Ростелеком", Data: "p:1:t:0"}, {Text: "✅ МТС", Data: "p:1:t:1"}},
}}

const testKBJSON = `{"inline_keyboard":[[{"text":"🇷🇺 Россия","callback_data":"p:1:n"}],` +
	`[{"text":"Ростелеком","callback_data":"p:1:t:0"},{"text":"✅ МТС","callback_data":"p:1:t:1"}]]}`

var testCard = Card{Rich: "<h3>🔎 Проверка</h3><footer>UptimeForge</footer>", Plain: "<b>🔎 Проверка</b>\nUptimeForge"}

func TestMe(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		return 200, `{"ok":true,"result":{"id":42,"is_bot":true,"first_name":"Check","username":"uf_check_bot"}}`
	})
	u, err := f.client().Me(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if u != (User{ID: 42, Username: "uf_check_bot", FirstName: "Check", IsBot: true}) {
		t.Fatalf("Me = %+v", u)
	}
	wantCalls(t, f.Calls(), call(t, "getMe", `{}`))
}

func TestUpdates(t *testing.T) {
	const answer = `{"ok":true,"result":[
	{"update_id":10,"message":{"message_id":5,"message_thread_id":8611,"chat":{"id":-1003820944879,"type":"supergroup"},
	  "from":{"id":7,"is_bot":false,"username":"alice"},"text":"@uf_check_bot vless://x",
	  "entities":[{"type":"mention","offset":0,"length":13},{"type":"text_link","offset":14,"length":9,"url":"https://e.x/"},
	              {"type":"text_mention","offset":0,"length":1,"user":{"id":9,"is_bot":false}}],
	  "reply_to_message":{"message_id":4,"chat":{"id":-1003820944879},"caption":"key","caption_entities":[{"type":"code","offset":0,"length":3}]}}},
	{"update_id":11,"callback_query":{"id":"cb1","data":"p:1:go","from":{"id":7,"is_bot":false,"username":"alice"},
	  "message":{"message_id":6,"message_thread_id":8611,"chat":{"id":-1003820944879}}}},
	{"update_id":12,"inline_query":{"id":"iq1","from":{"id":7,"is_bot":false,"username":"alice"},"query":"1.2.3.4","offset":"","chat_type":"sender"}},
	{"update_id":13,"message":{"message_id":7,"chat":{"id":7,"type":"private"},"from":{"id":7,"is_bot":false},"text":"x","via_bot":{"id":9,"is_bot":true,"username":"uf_check_bot"}}}]}`
	f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, answer })
	ups, err := f.client().Updates(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(), call(t, "getUpdates", `{"offset":10,"timeout":50,"allowed_updates":["message","callback_query","inline_query"]}`))

	want := []Update{
		{ID: 10, Message: &Message{
			ID: 5, Thread: 8611, Chat: Chat{ID: -1003820944879, Type: "supergroup"},
			From: &User{ID: 7, Username: "alice"},
			Text: "@uf_check_bot vless://x",
			Entities: []Entity{
				{Type: "mention", Offset: 0, Length: 13},
				{Type: "text_link", Offset: 14, Length: 9, URL: "https://e.x/"},
				{Type: "text_mention", Offset: 0, Length: 1, User: &User{ID: 9}},
			},
			ReplyTo: &Message{ID: 4, Chat: Chat{ID: -1003820944879}, Caption: "key",
				CaptionEntities: []Entity{{Type: "code", Offset: 0, Length: 3}}},
		}},
		{ID: 11, Callback: &Callback{ID: "cb1", Data: "p:1:go", From: User{ID: 7, Username: "alice"},
			Message: &Message{ID: 6, Thread: 8611, Chat: Chat{ID: -1003820944879}}}},
		{ID: 12, Inline: &InlineQuery{ID: "iq1", From: User{ID: 7, Username: "alice"}, Query: "1.2.3.4"}},
		{ID: 13, Message: &Message{ID: 7, Chat: Chat{ID: 7, Type: "private"}, From: &User{ID: 7}, Text: "x",
			ViaBot: &User{ID: 9, IsBot: true, Username: "uf_check_bot"}}},
	}
	if !reflect.DeepEqual(ups, want) {
		g, _ := json.Marshal(ups)
		w, _ := json.Marshal(want)
		t.Fatalf("updates\n got: %s\nwant: %s", g, w)
	}
}

// The long poll waits 50 s server side, so the HTTP call must be allowed to
// last longer than that, and the short calls must not be.
func TestUpdatesTimeoutAboveLongPoll(t *testing.T) {
	if longPoll != 50*time.Second {
		t.Fatalf("longPoll = %v, want 50s", longPoll)
	}
	if updatesTimeout <= longPoll {
		t.Fatalf("updatesTimeout %v must exceed longPoll %v", updatesTimeout, longPoll)
	}
	if callTimeout >= longPoll {
		t.Fatalf("callTimeout %v should be short", callTimeout)
	}
}

// Updates runs under updatesTimeout, the other calls under callTimeout: with
// the short timeout far below the server's delay, getUpdates still succeeds
// and getMe does not; with updatesTimeout below the delay, getUpdates fails.
func TestUpdatesUsesItsOwnTimeout(t *testing.T) {
	oldCall, oldUpd := callTimeout, updatesTimeout
	t.Cleanup(func() { callTimeout, updatesTimeout = oldCall, oldUpd })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, `{"ok":true,"result":[]}`)
	}))
	defer srv.Close()
	tg := &TG{Token: testBotToken, Base: srv.URL, HTTP: srv.Client()}

	callTimeout, updatesTimeout = 20*time.Millisecond, 5*time.Second
	if _, err := tg.Updates(context.Background(), 0); err != nil {
		t.Fatalf("Updates limited by callTimeout: %v", err)
	}
	if _, err := tg.Me(context.Background()); err == nil {
		t.Fatal("getMe not limited by callTimeout")
	}

	callTimeout, updatesTimeout = 5*time.Second, 20*time.Millisecond
	_, err := tg.Updates(context.Background(), 0)
	if err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("Updates past updatesTimeout: err = %v, want a timeout error", err)
	}
}

func TestSendCardRich(t *testing.T) {
	f := newFakeBotAPI(t, nil)
	ref, err := f.client().SendCard(context.Background(), -100500, 8611, testCard, testKB, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ref != (Ref{Chat: -100500, ID: 77, Rich: true}) {
		t.Fatalf("ref = %+v", ref)
	}
	wantCalls(t, f.Calls(), call(t, "sendRichMessage", `{"chat_id":-100500,"message_thread_id":8611,
		"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},
		"reply_parameters":{"message_id":5,"allow_sending_without_reply":true},
		"reply_markup":`+testKBJSON+`}`))
}

func TestSendCardRichMinimal(t *testing.T) {
	f := newFakeBotAPI(t, nil)
	if _, err := f.client().SendCard(context.Background(), -100500, 0, testCard, nil, 0); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(), call(t, "sendRichMessage",
		`{"chat_id":-100500,"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"}}`))
}

func TestEditCardRich(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, `{"ok":true,"result":true}` })
	tg := f.client()
	ref := Ref{Chat: -100500, ID: 77, Rich: true}
	if err := tg.EditCard(context.Background(), ref, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	if err := tg.EditCard(context.Background(), ref, testCard, nil); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":77,
			"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},"reply_markup":`+testKBJSON+`}`),
		// a nil keyboard removes the buttons
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":77,
			"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},"reply_markup":{"inline_keyboard":[]}}`),
	)
}

func TestEditCardPlain(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, `{"ok":true,"result":true}` })
	tg := f.client()
	ref := Ref{Chat: -100500, ID: 77}
	if err := tg.EditCard(context.Background(), ref, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	if err := tg.EditCard(context.Background(), ref, testCard, nil); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":77,"text":"<b>🔎 Проверка</b>\nUptimeForge",
			"parse_mode":"HTML","link_preview_options":{"is_disabled":true},"reply_markup":`+testKBJSON+`}`),
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":77,"text":"<b>🔎 Проверка</b>\nUptimeForge",
			"parse_mode":"HTML","link_preview_options":{"is_disabled":true},"reply_markup":{"inline_keyboard":[]}}`),
	)
}

// A card with no rich rendering goes out as plain HTML right away.
func TestSendCardPlainOnly(t *testing.T) {
	f := newFakeBotAPI(t, nil)
	ref, err := f.client().SendCard(context.Background(), -100500, 8611, Card{Plain: "⏳ Слишком часто"}, nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ref != (Ref{Chat: -100500, ID: 77}) {
		t.Fatalf("ref = %+v", ref)
	}
	wantCalls(t, f.Calls(), call(t, "sendMessage", `{"chat_id":-100500,"message_thread_id":8611,"text":"⏳ Слишком часто",
		"parse_mode":"HTML","link_preview_options":{"is_disabled":true},
		"reply_parameters":{"message_id":5,"allow_sending_without_reply":true}}`))
}

const (
	wantRichSend = `{"chat_id":-100500,"message_thread_id":8611,
		"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},
		"reply_parameters":{"message_id":5,"allow_sending_without_reply":true},"reply_markup":` + testKBJSON + `}`
	wantPlainSend = `{"chat_id":-100500,"message_thread_id":8611,"text":"<b>🔎 Проверка</b>\nUptimeForge",
		"parse_mode":"HTML","link_preview_options":{"is_disabled":true},
		"reply_parameters":{"message_id":5,"allow_sending_without_reply":true},"reply_markup":` + testKBJSON + `}`
	wantPlainEdit = `{"chat_id":-100500,"message_id":77,"text":"<b>🔎 Проверка</b>\nUptimeForge",
		"parse_mode":"HTML","link_preview_options":{"is_disabled":true},"reply_markup":` + testKBJSON + `}`
)

func TestRichFallback(t *testing.T) {
	// sendRichMessage: 1st call 400, 2nd call 404, never called a 3rd time.
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "sendRichMessage" {
			switch n {
			case 0:
				return tgFail(400, "Bad Request: can't parse rich message")
			case 1:
				return tgFail(404, "Not Found")
			}
			t.Errorf("sendRichMessage called after rich was switched off")
		}
		if method == "editMessageText" {
			return 200, `{"ok":true,"result":true}`
		}
		return 200, ""
	})
	tg := f.client()
	ctx := context.Background()

	// 400: this card goes out plain, with the same keyboard, thread and reply.
	ref, err := tg.SendCard(ctx, -100500, 8611, testCard, testKB, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Rich {
		t.Fatal("ref.Rich = true after the rich form was refused")
	}
	// ...and its edits stay plain.
	if err := tg.EditCard(ctx, ref, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "sendRichMessage", wantRichSend),
		call(t, "sendMessage", wantPlainSend),
		call(t, "editMessageText", wantPlainEdit),
	)

	// A 400 is about one card: the next card tries rich again. It gets a 404,
	// which means the server has no rich messages at all...
	if _, err := tg.SendCard(ctx, -100500, 8611, testCard, testKB, 5); err != nil {
		t.Fatal(err)
	}
	// ...so later cards go straight to plain.
	ref, err = tg.SendCard(ctx, -100500, 8611, testCard, testKB, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Rich {
		t.Fatal("ref.Rich = true with rich switched off")
	}
	wantCalls(t, f.Calls()[3:],
		call(t, "sendRichMessage", wantRichSend),
		call(t, "sendMessage", wantPlainSend),
		call(t, "sendMessage", wantPlainSend),
	)
}

// "method" in a 400 description also means rich is not there at all.
func TestRichFallbackMethodDescription(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "sendRichMessage" {
			if n > 0 {
				t.Errorf("sendRichMessage called after rich was switched off")
			}
			return tgFail(400, "Bad Request: unknown method")
		}
		return 200, ""
	})
	tg := f.client()
	for range 2 {
		if _, err := tg.SendCard(context.Background(), -100500, 8611, testCard, testKB, 5); err != nil {
			t.Fatal(err)
		}
	}
	wantCalls(t, f.Calls(),
		call(t, "sendRichMessage", wantRichSend),
		call(t, "sendMessage", wantPlainSend),
		call(t, "sendMessage", wantPlainSend),
	)
}

// Other refusals (no rights, server trouble) are not about rich: no plain
// retry, the error goes back to the caller.
func TestRichOtherErrorsNoFallback(t *testing.T) {
	for _, code := range []int{403, 500} {
		f := newFakeBotAPI(t, func(string, int) (int, string) { return tgFail(code, "Forbidden: bot was kicked") })
		_, err := f.client().SendCard(context.Background(), -100500, 8611, testCard, testKB, 5)
		var te *TGError
		if !errors.As(err, &te) || te.Code != code {
			t.Fatalf("code %d: err = %v, want *TGError", code, err)
		}
		wantCalls(t, f.Calls(), call(t, "sendRichMessage", wantRichSend))
	}
}

const wantRichEdit = `{"chat_id":-100500,"message_id":77,
	"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},"reply_markup":` + testKBJSON + `}`

// The result card is edited many times; if the server refuses the rich
// edit, the card must still change: it is retried as plain HTML once, and
// that message is edited plain from then on.
func TestRichEditRefusedRetriesPlain(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if n == 0 {
			return tgFail(400, "Bad Request: can't parse rich message")
		}
		return 200, `{"ok":true,"result":true}`
	})
	tg := f.client()
	ctx := context.Background()
	ref := Ref{Chat: -100500, ID: 77, Rich: true}
	if err := tg.EditCard(ctx, ref, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	if err := tg.EditCard(ctx, ref, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	// another rich card is not affected
	if err := tg.EditCard(ctx, Ref{Chat: -100500, ID: 78, Rich: true}, testCard, nil); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "editMessageText", wantRichEdit),
		call(t, "editMessageText", wantPlainEdit),
		call(t, "editMessageText", wantPlainEdit),
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":78,
			"rich_message":{"html":"<h3>🔎 Проверка</h3><footer>UptimeForge</footer>"},"reply_markup":{"inline_keyboard":[]}}`),
	)
}

// Refusals that are about the message, not the rich form, are returned:
// a plain edit would fail the same way.
func TestRichEditOtherErrorsNoPlainRetry(t *testing.T) {
	for _, c := range []struct {
		code int
		desc string
	}{
		{400, "Bad Request: message to edit not found"},
		{400, "Bad Request: message can't be edited"},
		{403, "Forbidden: bot was kicked from the supergroup chat"},
		{500, "Internal Server Error"},
	} {
		f := newFakeBotAPI(t, func(string, int) (int, string) { return tgFail(c.code, c.desc) })
		err := f.client().EditCard(context.Background(), Ref{Chat: -100500, ID: 77, Rich: true}, testCard, testKB)
		if te := asTG(err); te == nil || te.Code != c.code {
			t.Fatalf("%q: err = %v", c.desc, err)
		}
		wantCalls(t, f.Calls(), call(t, "editMessageText", wantRichEdit))
	}
}

// Once the server shows it has no rich messages, cards sent rich before are
// edited plain directly.
func TestRichOffEditsPlain(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		switch method {
		case "sendRichMessage":
			return tgFail(404, "Not Found")
		case "editMessageText":
			return 200, `{"ok":true,"result":true}`
		}
		return 200, ""
	})
	tg := f.client()
	if _, err := tg.SendCard(context.Background(), -100500, 8611, testCard, testKB, 5); err != nil {
		t.Fatal(err)
	}
	if err := tg.EditCard(context.Background(), Ref{Chat: -100500, ID: 77, Rich: true}, testCard, testKB); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "sendRichMessage", wantRichSend),
		call(t, "sendMessage", wantPlainSend),
		call(t, "editMessageText", wantPlainEdit),
	)
}

func TestPlainRefsBounded(t *testing.T) {
	var tg TG
	for i := range maxPlainRefs + 1 {
		tg.markPlain(Ref{Chat: -1, ID: i})
	}
	if tg.isPlain(Ref{Chat: -1, ID: 0}) {
		t.Fatal("the oldest entry was not dropped")
	}
	if !tg.isPlain(Ref{Chat: -1, ID: 1}) || !tg.isPlain(Ref{Chat: -1, ID: maxPlainRefs}) {
		t.Fatal("recent entries lost")
	}
	if tg.isPlain(Ref{Chat: -2, ID: 1}) {
		t.Fatal("keyed by message id only, not chat+id")
	}
	tg.markPlain(Ref{Chat: -1, ID: 5}) // already there: no duplicate in the queue
	if n := len(tg.plainOrder); n != maxPlainRefs {
		t.Fatalf("%d entries, want %d", n, maxPlainRefs)
	}
}

// A card with no plain rendering still has a text for the plain forms: the
// rich HTML without its tags (entities kept, parse_mode is HTML).
func TestEmptyPlainFromRich(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "sendRichMessage" {
			return tgFail(400, "Bad Request: can't parse rich message")
		}
		return 200, `{"ok":true,"result":{"message_id":77}}`
	})
	tg := f.client()
	card := Card{Rich: "<h3>🔎 A &amp; B</h3>\n<table bordered compact><tr><td>🎯 Что</td><td><b>VLESS</b></td></tr></table>" +
		"<blockquote>q<br>r</blockquote><footer>UptimeForge</footer>"}
	if _, err := tg.SendCard(context.Background(), -100500, 0, card, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := tg.EditCard(context.Background(), Ref{Chat: -100500, ID: 77}, Card{}, nil); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "sendRichMessage", `{"chat_id":-100500,"rich_message":{"html":`+mustQuote(card.Rich)+`}}`),
		call(t, "sendMessage", `{"chat_id":-100500,"text":"🔎 A &amp; B\n🎯 Что VLESS\nq\nr\nUptimeForge",
			"parse_mode":"HTML","link_preview_options":{"is_disabled":true}}`),
		// nothing at all: a minimal text, since Telegram refuses an empty one
		call(t, "editMessageText", `{"chat_id":-100500,"message_id":77,"text":"…",
			"parse_mode":"HTML","link_preview_options":{"is_disabled":true},"reply_markup":{"inline_keyboard":[]}}`),
	)
}

func mustQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestNotModifiedIgnored(t *testing.T) {
	for _, rich := range []bool{true, false} {
		f := newFakeBotAPI(t, func(string, int) (int, string) {
			return tgFail(400, "Bad Request: message is not modified: specified new message content and reply markup are exactly the same")
		})
		if err := f.client().EditCard(context.Background(), Ref{Chat: -1, ID: 2, Rich: rich}, testCard, nil); err != nil {
			t.Fatalf("rich=%v: err = %v, want nil", rich, err)
		}
	}
	// any other 400 is an error
	f := newFakeBotAPI(t, func(string, int) (int, string) { return tgFail(400, "Bad Request: message to edit not found") })
	err := f.client().EditCard(context.Background(), Ref{Chat: -1, ID: 2, Rich: true}, testCard, nil)
	var te *TGError
	if !errors.As(err, &te) || te.Code != 400 || te.Description != "Bad Request: message to edit not found" {
		t.Fatalf("err = %#v", err)
	}
}

func TestDelete(t *testing.T) {
	cases := []struct {
		name   string
		status int
		answer string
		want   error // nil, ErrNoRights, ErrNotDeletable, or errOther
	}{
		{"ok", 200, `{"ok":true,"result":true}`, nil},
		{"no rights", 400, "Bad Request: not enough rights to delete a message", ErrNoRights},
		// Too old (48 h) or a service message: not about the bot's rights.
		{"cannot", 400, "Bad Request: message can't be deleted", ErrNotDeletable},
		{"cannot for everyone", 400, "Bad Request: message can't be deleted for everyone", ErrNotDeletable},
		{"already gone", 400, "Bad Request: message to delete not found", nil},
		{"other", 400, "Bad Request: chat not found", errOther},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeBotAPI(t, func(string, int) (int, string) {
				if c.status == 200 {
					return 200, c.answer
				}
				return tgFail(c.status, c.answer)
			})
			err := f.client().Delete(context.Background(), -100500, 9)
			switch c.want {
			case nil:
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
			case ErrNoRights, ErrNotDeletable:
				if !errors.Is(err, c.want) || (c.want == ErrNotDeletable) == errors.Is(err, ErrNoRights) {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
			default:
				if err == nil || errors.Is(err, ErrNoRights) || errors.Is(err, ErrNotDeletable) {
					t.Fatalf("err = %v, want another error", err)
				}
			}
			wantCalls(t, f.Calls(), call(t, "deleteMessage", `{"chat_id":-100500,"message_id":9}`))
		})
	}
}

var errOther = errors.New("other")

func TestAnswer(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, `{"ok":true,"result":true}` })
	tg := f.client()
	if err := tg.Answer(context.Background(), "cb1", "Это не ваш запрос"); err != nil {
		t.Fatal(err)
	}
	if err := tg.Answer(context.Background(), "cb2", ""); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "answerCallbackQuery", `{"callback_query_id":"cb1","text":"Это не ваш запрос"}`),
		call(t, "answerCallbackQuery", `{"callback_query_id":"cb2"}`),
	)
}

func shortRetryUnit(t *testing.T) {
	old := retryUnit
	retryUnit = time.Millisecond
	t.Cleanup(func() { retryUnit = old })
}

func TestRetryOn429(t *testing.T) {
	shortRetryUnit(t)
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if n == 0 {
			return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 3","parameters":{"retry_after":3}}`
		}
		return 200, ""
	})
	ref, err := f.client().SendCard(context.Background(), -100500, 8611, testCard, testKB, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ref != (Ref{Chat: -100500, ID: 77, Rich: true}) {
		t.Fatalf("ref = %+v", ref)
	}
	wantCalls(t, f.Calls(), call(t, "sendRichMessage", wantRichSend), call(t, "sendRichMessage", wantRichSend))
}

func TestRetryOn429OnlyOnce(t *testing.T) {
	shortRetryUnit(t)
	f := newFakeBotAPI(t, func(string, int) (int, string) {
		return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`
	})
	err := f.client().Delete(context.Background(), -100500, 9)
	var te *TGError
	if !errors.As(err, &te) || te.Code != 429 || te.RetryAfter != 1 {
		t.Fatalf("err = %#v, want *TGError 429", err)
	}
	// exactly one retry: two calls, then the 429 goes back to the caller
	wantCalls(t, f.Calls(), call(t, "deleteMessage", `{"chat_id":-100500,"message_id":9}`),
		call(t, "deleteMessage", `{"chat_id":-100500,"message_id":9}`))
}

// A retry_after too long to wait for is returned at once.
func TestRetryOn429TooLong(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) {
		return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":3600}}`
	})
	start := time.Now()
	err := f.client().Delete(context.Background(), -100500, 9)
	var te *TGError
	if !errors.As(err, &te) || te.Code != 429 {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waited for a retry_after above the cap")
	}
	if n := len(f.Calls()); n != 1 {
		t.Fatalf("%d calls, want 1", n)
	}
}

// The token sits in the URL path; no error may carry it.
func TestErrorsHideToken(t *testing.T) {
	f := newFakeBotAPI(t, nil)
	tg := f.client()
	f.srv.Close()
	_, err := tg.SendCard(context.Background(), -1, 0, testCard, nil, 0)
	if err == nil {
		t.Fatal("no error from a closed server")
	}
	if strings.Contains(err.Error(), testBotToken) || strings.Contains(err.Error(), "TEST-fake") {
		t.Fatalf("error leaks the token: %v", err)
	}

	bad := &TG{Token: testBotToken, Base: "http://[::1]:namedport"}
	if _, err := bad.Me(context.Background()); err == nil || strings.Contains(err.Error(), "TEST-fake") {
		t.Fatalf("bad base URL: err = %v", err)
	}

	// a non-JSON answer (a proxy page, say)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer srv.Close()
	tg = &TG{Token: testBotToken, Base: srv.URL, HTTP: srv.Client()}
	if _, err := tg.Me(context.Background()); err == nil || strings.Contains(err.Error(), "TEST-fake") {
		t.Fatalf("non-JSON answer: err = %v", err)
	}
}

func TestCancelledContext(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	tg := &TG{Token: testBotToken, Base: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err := tg.Updates(ctx, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestEntityText(t *testing.T) {
	// "👋" is two UTF-16 units, Cyrillic letters one each.
	text := "Привет 👋 @uf_bot проверь vless://k@1.2.3.4:443?x=🔥#имя"
	cases := []struct {
		name string
		e    Entity
		want string
	}{
		{"mention after emoji", Entity{Type: "mention", Offset: 10, Length: 7}, "@uf_bot"},
		{"link with emoji inside", Entity{Type: "url", Offset: 26, Length: 30}, "vless://k@1.2.3.4:443?x=🔥#имя"},
		{"start", Entity{Offset: 0, Length: 6}, "Привет"},
		{"emoji itself", Entity{Offset: 7, Length: 2}, "👋"},
		{"whole", Entity{Offset: 0, Length: 56}, text},
		{"past the end", Entity{Offset: 50, Length: 8}, ""},
		{"offset past the end", Entity{Offset: 100, Length: 1}, ""},
		{"negative offset", Entity{Offset: -1, Length: 3}, ""},
		{"negative length", Entity{Offset: 2, Length: -1}, ""},
		{"overflow", Entity{Offset: 1, Length: int(^uint(0) >> 1)}, ""},
		{"empty", Entity{Offset: 3, Length: 0}, ""},
	}
	for _, c := range cases {
		if got := EntityText(text, c.e); got != c.want {
			t.Errorf("%s: EntityText = %q, want %q", c.name, got, c.want)
		}
	}
}

// ---- final review: the per-chat flood gate, press answers, old messages ----

// tgFakeTime gives tg a fake clock: Sleep moves it at once and records how
// long each wait was. Nothing waits on real time.
type tgFakeTime struct {
	mu    sync.Mutex
	now   time.Time
	slept []time.Duration
}

func useFakeTime(tg *TG) *tgFakeTime {
	ft := &tgFakeTime{now: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)}
	tg.Now = func() time.Time {
		ft.mu.Lock()
		defer ft.mu.Unlock()
		return ft.now
	}
	tg.Sleep = func(ctx context.Context, d time.Duration) error {
		ft.mu.Lock()
		defer ft.mu.Unlock()
		ft.slept = append(ft.slept, d)
		ft.now = ft.now.Add(d)
		return ctx.Err()
	}
	return ft
}

func (ft *tgFakeTime) sleeps() []time.Duration {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]time.Duration(nil), ft.slept...)
}

const tg429After2 = `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`

// TestFloodGatePerChat: a 429 on one call to a chat holds every later call
// to that chat (send, edit, delete) until retry_after has passed, and leaves
// other chats alone.
func TestFloodGatePerChat(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "editMessageText" && n < 2 {
			return 429, tg429After2
		}
		return 200, `{"ok":true,"result":{"message_id":77}}`
	})
	tg := f.client()
	ft := useFakeTime(tg)

	// The edit is refused twice (the call and its one retry).
	err := tg.EditCard(context.Background(), Ref{Chat: -100500, ID: 77}, testCard, nil)
	if te := asTG(err); te == nil || te.Code != 429 {
		t.Fatalf("EditCard err = %v, want the 429", err)
	}
	if got := ft.sleeps(); len(got) != 1 || got[0] != 2*time.Second {
		t.Fatalf("waits before the retry: %v, want [2s]", got)
	}
	// The next call to the chat waits out the second 429 first.
	if err := tg.Delete(context.Background(), -100500, 9); err != nil {
		t.Fatal(err)
	}
	if got := ft.sleeps(); len(got) != 2 || got[1] != 2*time.Second {
		t.Fatalf("waits before the delete: %v, want [2s 2s]", got)
	}
	// The gate is open now, and another chat never had one.
	if _, err := tg.SendCard(context.Background(), -100500, 0, testCard, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := tg.Delete(context.Background(), -100600, 3); err != nil {
		t.Fatal(err)
	}
	if got := ft.sleeps(); len(got) != 2 {
		t.Fatalf("waited again: %v", got)
	}
	var methods []string
	for _, c := range f.Calls() {
		methods = append(methods, c.Method)
	}
	if want := []string{"editMessageText", "editMessageText", "deleteMessage", "sendRichMessage", "deleteMessage"}; !reflect.DeepEqual(methods, want) {
		t.Fatalf("calls %v, want %v", methods, want)
	}
}

// TestFloodGateTooLong: while a chat is held for longer than the bot waits
// (maxRetryWait), its calls fail at once with a 429 instead of being sent.
func TestFloodGateTooLong(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) {
		return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":3600}}`
	})
	tg := f.client()
	ft := useFakeTime(tg)
	if err := tg.Delete(context.Background(), -100500, 9); asTG(err) == nil || asTG(err).Code != 429 {
		t.Fatalf("err = %v, want 429", err)
	}
	_, err := tg.SendCard(context.Background(), -100500, 0, testCard, nil, 0)
	te := asTG(err)
	if te == nil || te.Code != 429 || te.RetryAfter != 3600 {
		t.Fatalf("held send: err = %#v, want a 429 with retry_after 3600", err)
	}
	if n := len(f.Calls()); n != 1 {
		t.Fatalf("%d calls reached Telegram, want 1", n)
	}
	if got := ft.sleeps(); len(got) != 0 {
		t.Fatalf("waited %v", got)
	}
}

// TestFloodGateCancelled: a call held by the gate stops with its ctx.
func TestFloodGateCancelled(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if n < 2 {
			return 429, tg429After2
		}
		return 200, ""
	})
	tg := f.client()
	useFakeTime(tg)
	tg.Delete(context.Background(), -100500, 9)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tg.Delete(ctx, -100500, 9); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n := len(f.Calls()); n != 2 {
		t.Fatalf("%d calls, want 2 (the held one is not sent)", n)
	}
}

// TestAnswerNoFloodWait: a press answer never waits: not for its own 429
// (no retry), and not for a chat that is held.
func TestAnswerNoFloodWait(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "answerCallbackQuery" && n == 0 {
			return 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 3","parameters":{"retry_after":3}}`
		}
		if method == "deleteMessage" {
			return 429, tg429After2
		}
		return 200, `{"ok":true,"result":true}`
	})
	tg := f.client()
	ft := useFakeTime(tg)
	if err := tg.Answer(context.Background(), "cb1", ""); asTG(err) == nil || asTG(err).Code != 429 {
		t.Fatalf("err = %v, want the 429 back at once", err)
	}
	if got := ft.sleeps(); len(got) != 0 {
		t.Fatalf("Answer waited %v", got)
	}
	tg.Delete(context.Background(), -100500, 9) // holds the chat
	before := len(ft.sleeps())
	if err := tg.Answer(context.Background(), "cb2", "ok"); err != nil {
		t.Fatal(err)
	}
	if got := ft.sleeps(); len(got) != before {
		t.Fatalf("Answer waited for the chat: %v", got)
	}
	if n := len(f.Calls()); n != 4 {
		t.Fatalf("%d calls, want 4 (answer, delete ×2, answer)", n)
	}
}

// TestAnswerShortTimeout: a press answer gives up after answerTimeout (5 s),
// far below callTimeout, so a slow Telegram does not hold the poll loop.
func TestAnswerShortTimeout(t *testing.T) {
	if answerTimeout != 5*time.Second {
		t.Fatalf("answerTimeout = %v, want 5s", answerTimeout)
	}
	old := answerTimeout
	t.Cleanup(func() { answerTimeout = old })
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release) // before Close, which waits for the handler
	tg := &TG{Token: testBotToken, Base: srv.URL, HTTP: srv.Client()}
	answerTimeout = 20 * time.Millisecond
	start := time.Now()
	if err := tg.Answer(context.Background(), "cb", ""); err == nil {
		t.Fatal("Answer did not time out")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Answer took %v", d)
	}
}

// TestCanDelete reads the bot's own member record: the creator may delete,
// an admin when can_delete_messages says so, anyone else not.
func TestCanDelete(t *testing.T) {
	for _, c := range []struct {
		result string
		want   bool
	}{
		{`{"status":"creator","user":{"id":7}}`, true},
		{`{"status":"administrator","user":{"id":7},"can_delete_messages":true}`, true},
		{`{"status":"administrator","user":{"id":7},"can_delete_messages":false}`, false},
		{`{"status":"member","user":{"id":7}}`, false},
		{`{"status":"left","user":{"id":7}}`, false},
	} {
		f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, `{"ok":true,"result":` + c.result + `}` })
		got, err := f.client().CanDelete(context.Background(), -100500, 7)
		if err != nil || got != c.want {
			t.Errorf("%s: CanDelete = %v, %v; want %v", c.result, got, err, c.want)
		}
		wantCalls(t, f.Calls(), call(t, "getChatMember", `{"chat_id":-100500,"user_id":7}`))
	}
}

// TestMember: who counts as being in the group for a private chat.
func TestMember(t *testing.T) {
	for _, c := range []struct {
		status int
		answer string
		want   bool
		err    bool
	}{
		{200, `{"ok":true,"result":{"status":"creator","user":{"id":7}}}`, true, false},
		{200, `{"ok":true,"result":{"status":"administrator","user":{"id":7}}}`, true, false},
		{200, `{"ok":true,"result":{"status":"member","user":{"id":7}}}`, true, false},
		{200, `{"ok":true,"result":{"status":"restricted","user":{"id":7},"is_member":true}}`, true, false},
		{200, `{"ok":true,"result":{"status":"restricted","user":{"id":7},"is_member":false}}`, false, false},
		{200, `{"ok":true,"result":{"status":"left","user":{"id":7}}}`, false, false},
		{200, `{"ok":true,"result":{"status":"kicked","user":{"id":7}}}`, false, false},
		{400, `{"ok":false,"error_code":400,"description":"Bad Request: user not found"}`, false, false},
		{400, `{"ok":false,"error_code":400,"description":"Bad Request: PARTICIPANT_ID_INVALID"}`, false, false},
		{400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`, false, true},
		{500, `{"ok":false,"error_code":500,"description":"Internal Server Error"}`, false, true},
		{403, `{"ok":false,"error_code":403,"description":"Forbidden: bot was kicked"}`, false, true},
	} {
		f := newFakeBotAPI(t, func(string, int) (int, string) { return c.status, c.answer })
		got, err := f.client().Member(context.Background(), -100500, 7)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%s: Member = %v, %v; want %v, error %v", c.answer, got, err, c.want, c.err)
		}
		wantCalls(t, f.Calls(), call(t, "getChatMember", `{"chat_id":-100500,"user_id":7}`))
	}
}

// TestAnswerInline: personal, not cached, articles posting HTML, and the
// button when there is one.
func TestAnswerInline(t *testing.T) {
	f := newFakeBotAPI(t, func(string, int) (int, string) { return 200, `{"ok":true,"result":true}` })
	err := f.client().AnswerInline(context.Background(), "iq1",
		[]InlineArticle{{ID: "r1", Title: "T", Description: "D", Text: "<b>x</b>"}, {ID: "r2", Title: "U", Text: "y"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.client().AnswerInline(context.Background(), "iq2", nil, &InlineButton{Text: "B", Start: "members"}); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.Calls(),
		call(t, "answerInlineQuery", `{"inline_query_id":"iq1","cache_time":0,"is_personal":true,"results":[`+
			`{"type":"article","id":"r1","title":"T","description":"D","input_message_content":{"message_text":"<b>x</b>","parse_mode":"HTML","link_preview_options":{"is_disabled":true}}},`+
			`{"type":"article","id":"r2","title":"U","input_message_content":{"message_text":"y","parse_mode":"HTML","link_preview_options":{"is_disabled":true}}}]}`),
		call(t, "answerInlineQuery", `{"inline_query_id":"iq2","cache_time":0,"is_personal":true,"results":[],"button":{"text":"B","start_parameter":"members"}}`))
}

// TestMemberOwnFloodGate: a 429 on getChatMember (many private chats asking
// at once) holds membership lookups only, not the group's cards.
func TestMemberOwnFloodGate(t *testing.T) {
	f := newFakeBotAPI(t, func(method string, n int) (int, string) {
		if method == "getChatMember" {
			return 429, tg429After2
		}
		return 200, `{"ok":true,"result":true}`
	})
	tg := f.client()
	ft := useFakeTime(tg)
	if _, err := tg.Member(context.Background(), -100500, 7); asTG(err) == nil {
		t.Fatalf("err = %v, want the 429", err)
	}
	before := len(ft.sleeps())
	if err := tg.Delete(context.Background(), -100500, 9); err != nil {
		t.Fatal(err)
	}
	if got := ft.sleeps(); len(got) != before {
		t.Fatalf("the group waited for a membership lookup's 429: %v", got)
	}
	if err := tg.Delete(context.Background(), 0, 9); err != nil { // getMe/getUpdates' gate
		t.Fatal(err)
	}
	if got := ft.sleeps(); len(got) != before {
		t.Fatalf("polling waited for a membership lookup's 429: %v", got)
	}
	// The next lookup waits it out.
	tg.Member(context.Background(), -100500, 8)
	if got := ft.sleeps(); len(got) == before {
		t.Fatal("the next lookup did not wait for its gate")
	}
}
