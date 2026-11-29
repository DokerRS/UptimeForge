package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Hosts (an IP or a domain without a scheme, with or without a port): the
// picker comes from detect of the bare host, and «Проверить» runs ICMP, TCP
// 22/80/443, TLS on 443 and the message's own port, two at a time.

// hostHub makes the fake hub answer a host: detect says "ping", and every
// /checks target is answered by answer (nil: up from every point). It
// records the order the runs start and end in, and how many overlap.
type hostHub struct {
	mu      sync.Mutex
	events  []string // "start <target>", "end <target>"
	going   int
	maxGo   int
	answer  func(w http.ResponseWriter, target string, ids []string) bool // false: default
	targets []string
}

func (hh *hostHub) install(h *botH) {
	h.hub.set(func(hub *botHub) {
		hub.detect = func(target string) (int, string) {
			return 200, botDetectJSON("ping", target, false, botEligible)
		}
		hub.byTarget = func(w http.ResponseWriter, _ *http.Request, target string, ids []string) {
			hh.mu.Lock()
			hh.events = append(hh.events, "start "+target)
			hh.targets = append(hh.targets, target)
			hh.going++
			hh.maxGo = max(hh.maxGo, hh.going)
			answer := hh.answer
			hh.mu.Unlock()
			// The run is over for the hub before {"done":true} goes out (the
			// real hub frees a point's slot once it answered): the bot may
			// start the next run as soon as it reads that line, so "end" is
			// recorded before it, or when the handler returns for a stream
			// that never sends it (429, cut, held).
			var once sync.Once
			end := func() {
				once.Do(func() {
					hh.mu.Lock()
					hh.going--
					hh.events = append(hh.events, "end "+target)
					hh.mu.Unlock()
				})
			}
			defer end()
			w = &endBeforeDone{ResponseWriter: w, end: end}
			// Overlap: the other run of the pair gets a moment to start.
			time.Sleep(5 * time.Millisecond)
			if answer == nil || !answer(w, target, ids) {
				lines := []string{botHeader(ids)}
				for _, id := range ids {
					lines = append(lines, botUp(id, 10))
				}
				botWrite(w, append(lines, botDone)...)
			}
		}
	})
}

// endBeforeDone calls end just before the done line is written.
type endBeforeDone struct {
	http.ResponseWriter
	end func()
}

func (e *endBeforeDone) Write(p []byte) (int, error) {
	if strings.Contains(string(p), botDone) {
		e.end()
	}
	return e.ResponseWriter.Write(p)
}

func (e *endBeforeDone) Flush() { e.ResponseWriter.(http.Flusher).Flush() }

func (hh *hostHub) got() (targets, events []string, maxGo int) {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	return slices.Clone(hh.targets), slices.Clone(hh.events), hh.maxGo
}

func botDown(id, reason string) string {
	return fmt.Sprintf(`{"location":%q,"status":"down","ms":0,"reason":%q}`, id, reason)
}

// lastEdit is the last edit of the card.
func (h *botH) lastEdit(card int) botCall {
	h.t.Helper()
	var last botCall
	for _, c := range h.tg.all() {
		if c.Method == "editMessageText" && int(botInt(c.Body["message_id"])) == card {
			last = c
		}
	}
	return last
}

func TestHostCheckFlow(t *testing.T) {
	h := newBotH(t)
	hh := &hostHub{answer: func(w http.ResponseWriter, target string, ids []string) bool {
		lines := []string{botHeader(ids)}
		for _, id := range ids {
			switch {
			case id == "p_mts" && target == "8.8.8.8":
				lines = append(lines, botDown(id, "unavailable")) // no ICMP on that agent
			case id == "p_mts" && target == "8.8.8.8:22":
				lines = append(lines, botDown(id, "refused"))
			case target == "8.8.8.8:8443":
				lines = append(lines, botDown(id, "timeout"))
			default:
				lines = append(lines, botUp(id, 33))
			}
		}
		botWrite(w, append(lines, botDone)...)
		return true
	}}
	hh.install(h)

	m := h.say(botAlice, testBot+" пингани 8.8.8.8:8443 пожалуйста", nil)
	if got := h.hub.all(); len(got) != 2 || got[0].Body["target"] != "8.8.8.8" {
		t.Fatalf("hub calls %v, want detect of the bare host", h.hub.paths())
	}
	calls := h.tg.all()
	botWant(t, calls, "sendRichMessage") // a host carries no secret: nothing deleted
	botWantSent(t, calls[0], m.ID, "<b>Хост</b>", "<code>8.8.8.8</code>", "ICMP · 22 · 80 · 443 · TLS · 8443")
	if got := botKB(calls[0]); got != botPickerKB {
		t.Errorf("host picker keyboard\n got: %s\nwant: %s", got, botPickerKB)
	}
	card := calls[0].ID
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:t:1")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()

	targets, events, maxGo := hh.got()
	if maxGo > 2 {
		t.Errorf("%d runs at once, want at most 2", maxGo)
	}
	pairs := [][]string{{"8.8.8.8", "8.8.8.8:22"}, {"8.8.8.8:80", "8.8.8.8:443"}, {"tls://8.8.8.8:443", "8.8.8.8:8443"}}
	if len(targets) != 6 {
		t.Fatalf("checks %v, want 6", targets)
	}
	for i, p := range pairs {
		got := slices.Clone(targets[2*i : 2*i+2])
		slices.Sort(got)
		want := slices.Clone(p)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("pair %d = %v, want %v", i, got, want)
		}
	}
	// A pair starts once the one before it is over.
	pos := func(e string) int { return slices.Index(events, e) }
	for i := 1; i < len(pairs); i++ {
		for _, prev := range pairs[i-1] {
			for _, next := range pairs[i] {
				if pos("end "+prev) > pos("start "+next) {
					t.Errorf("%s started before %s ended: %v", next, prev, events)
				}
			}
		}
	}
	for _, r := range h.hub.all()[2:] {
		botWantChecks(t, r, fmt.Sprint(r.Body["target"]), "p_mts", "p_rt")
	}

	got := h.tg.since(n)
	if got[0].Method != "answerCallbackQuery" {
		t.Fatalf("calls %v", botMethods(got))
	}
	botWantEdit(t, got[1], card, "", "<h3>⏳ Хост 8.8.8.8 · проверяю с 2 точек…</h3>", "<td>⏳</td>")
	final := h.lastEdit(card)
	botWantEdit(t, final, card, botResultKB, "<h3>🖥 Хост 8.8.8.8</h3>",
		"<th>ICMP</th><th>22</th><th>80</th><th>443</th><th>TLS</th><th>8443</th>",
		"<td>МТС<br><i>AS8359</i></td><td>⚠️</td><td>❌</td><td>✅</td><td>✅</td><td>✅</td><td>❌</td>",
		"<td>Ростелеком<br><i>AS12389</i></td><td>✅</td><td>✅</td><td>✅</td><td>✅</td><td>✅</td><td>❌</td>")
	if html := botHTML(final); strings.Contains(html, "мс") || strings.Contains(html, "⏳") {
		t.Errorf("final host card:\n%s", html)
	}

	// «Ещё раз» runs all of it again.
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	if targets, _, _ := hh.got(); len(targets) != 12 {
		t.Errorf("%d checks after «Ещё раз», want 12", len(targets))
	}
}

// TestHostTargets: what each form of a host sends to the hub.
func TestHostTargets(t *testing.T) {
	for _, c := range []struct {
		text, detect string
		checks       []string
	}{
		{"example.com", "example.com", []string{"example.com", "example.com:22", "example.com:80", "example.com:443", "tls://example.com:443"}},
		{"1.2.3.4:443", "1.2.3.4", []string{"1.2.3.4", "1.2.3.4:22", "1.2.3.4:80", "1.2.3.4:443", "tls://1.2.3.4:443"}},
		{"[2a00::1]:8443", "2a00::1", []string{"2a00::1", "[2a00::1]:22", "[2a00::1]:80", "[2a00::1]:443", "tls://[2a00::1]:443", "[2a00::1]:8443"}},
		{"госуслуги.рф", "xn--c1aapkosapc.xn--p1ai", []string{"xn--c1aapkosapc.xn--p1ai", "xn--c1aapkosapc.xn--p1ai:22",
			"xn--c1aapkosapc.xn--p1ai:80", "xn--c1aapkosapc.xn--p1ai:443", "tls://xn--c1aapkosapc.xn--p1ai:443"}},
	} {
		t.Run(c.text, func(t *testing.T) {
			h := newBotH(t)
			hh := &hostHub{}
			hh.install(h)
			card := h.pickerFor(botAlice, testBot+" "+c.text)
			if got := h.hub.all()[0].Body["target"]; got != c.detect {
				t.Errorf("detect target %v, want %s", got, c.detect)
			}
			h.press(botAlice, card, "p:pk1:t:0")
			h.press(botAlice, card, "p:pk1:go")
			h.settle()
			got, _, _ := hh.got()
			slices.Sort(got)
			want := slices.Clone(c.checks)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("checks %v, want %v", got, want)
			}
		})
	}
	// A domain with a path is still a site.
	h := newBotH(t)
	h.say(botAlice, testBot+" rutracker.org/forum/index.php", nil)
	if got := h.hub.all()[0].Body["target"]; got != "https://rutracker.org/forum/index.php" {
		t.Errorf("detect target %v", got)
	}
}

func hub429(w http.ResponseWriter, after string) {
	w.Header().Set("Retry-After", after)
	w.WriteHeader(429)
	io.WriteString(w, `{"error":"too many runs for this token, see Retry-After"}`)
}

// TestHostLaterRefused: the hub refuses a check of a later pair (429 with a
// long wait): what ran shows, the rest is not run, and the card says so.
func TestHostLaterRefused(t *testing.T) {
	h := newBotH(t)
	hh := &hostHub{answer: func(w http.ResponseWriter, target string, _ []string) bool {
		if target == "8.8.8.8:80" {
			hub429(w, "7")
			return true
		}
		return false
	}}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8:8443")
	h.press(botAlice, card, "p:pk1:t:1")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	targets, _, _ := hh.got()
	slices.Sort(targets)
	if want := []string{"8.8.8.8", "8.8.8.8:22", "8.8.8.8:443", "8.8.8.8:80"}; !slices.Equal(targets, want) {
		t.Errorf("checks %v, want %v (no retry of a long wait, nothing after the refusal)", targets, want)
	}
	if sent := botMethodsOf(h.tg.since(n), "sendRichMessage"); len(sent) != 0 {
		t.Errorf("a reply was sent: the result card says it")
	}
	botWantEdit(t, h.lastEdit(card), card, botResultKB,
		"<td>✅</td><td>✅</td><td>—</td><td>✅</td><td>—</td><td>—</td>",
		"<blockquote>⚠️ Не проверено: 80, TLS, 8443 — слишком часто, попробуйте через 7 с</blockquote>")
	// Not stuck as running.
	h.b.mu.Lock()
	left := len(h.b.running)
	h.b.mu.Unlock()
	if left != 0 {
		t.Errorf("running = %d", left)
	}
}

// TestHostShortLimitRetried: a 429 with a short Retry-After (the token's
// runs at once) is waited out once, on the bot's clock.
func TestHostShortLimitRetried(t *testing.T) {
	h := newBotH(t)
	var mu sync.Mutex
	refusedAt, retriedAt := time.Time{}, time.Time{}
	hh := &hostHub{}
	hh.answer = func(w http.ResponseWriter, target string, _ []string) bool {
		mu.Lock()
		defer mu.Unlock()
		if target != "8.8.8.8:443" {
			return false
		}
		if refusedAt.IsZero() {
			refusedAt = h.clk.Now()
			hub429(w, "2")
			return true
		}
		retriedAt = h.clk.Now()
		return false
	}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8")
	h.press(botAlice, card, "p:pk1:t:1")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	targets, _, _ := hh.got()
	if c := strings.Count(strings.Join(targets, " "), "8.8.8.8:443"); c != 3 { // tls:// counts too
		t.Errorf("checks %v, want 443 twice", targets)
	}
	mu.Lock()
	gap := retriedAt.Sub(refusedAt)
	mu.Unlock()
	if gap < 2*time.Second {
		t.Errorf("retried after %v, want ≥ 2s", gap)
	}
	final := h.lastEdit(card)
	botWantEdit(t, final, card, botResultKB, "<td>✅</td><td>✅</td><td>✅</td><td>✅</td><td>✅</td></tr>")
	if strings.Contains(botHTML(final), "Не проверено") {
		t.Errorf("a note after a successful retry:\n%s", botHTML(final))
	}
}

// TestHostFirstPairRefused: nothing could run at all: as for any run, a
// short reply and the picker back.
func TestHostFirstPairRefused(t *testing.T) {
	h := newBotH(t)
	hh := &hostHub{answer: func(w http.ResponseWriter, _ string, _ []string) bool {
		hub429(w, "7")
		return true
	}}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8")
	h.press(botAlice, card, "p:pk1:t:0")
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	if targets, _, _ := hh.got(); len(targets) != 2 {
		t.Errorf("checks %v, want the first pair only", targets)
	}
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "editMessageText", "sendRichMessage", "editMessageText")
	botWantSent(t, got[2], h.msg, "⏳ Слишком часто. Попробуйте через 7 с")
	botWantEdit(t, got[3], card, "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n"+
		"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x", pickerTitle)
	h.b.mu.Lock()
	left, phase := len(h.b.running), h.b.sessions["pk1"].phase
	h.b.mu.Unlock()
	if left != 0 || phase != phasePicking {
		t.Errorf("running=%d phase=%v", left, phase)
	}
}

// TestHostStreamCut: a check whose stream ends early leaves ⚠️ for the
// points that did not answer; the rest goes on.
func TestHostStreamCut(t *testing.T) {
	h := newBotH(t)
	hh := &hostHub{answer: func(w http.ResponseWriter, target string, ids []string) bool {
		if target == "8.8.8.8:22" {
			botWrite(w, botHeader(ids), botUp("p_rt", 5)) // and no p_mts, no done
			return true
		}
		return false
	}}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8")
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:t:1")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	if targets, _, _ := hh.got(); len(targets) != 5 {
		t.Errorf("checks %v, want all 5", targets)
	}
	botWantEdit(t, h.lastEdit(card), card, botResultKB,
		"<td>МТС<br><i>AS8359</i></td><td>✅</td><td>⚠️</td><td>✅</td>",
		"<td>Ростелеком<br><i>AS12389</i></td><td>✅</td><td>✅</td><td>✅</td>")
}

// TestHostParallelOne: HOST_PARALLEL=1 (a hub whose points take one public
// run at a time) runs the checks one by one, in column order.
func TestHostParallelOne(t *testing.T) {
	h := newBotH(t)
	h.b.hostPair = 1
	hh := &hostHub{}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8:8443")
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	targets, events, maxGo := hh.got()
	if maxGo != 1 {
		t.Errorf("%d runs at once, want 1", maxGo)
	}
	want := []string{"8.8.8.8", "8.8.8.8:22", "8.8.8.8:80", "8.8.8.8:443", "tls://8.8.8.8:443", "8.8.8.8:8443"}
	if !slices.Equal(targets, want) {
		t.Errorf("checks %v, want %v", targets, want)
	}
	for i := 1; i < len(events); i += 2 {
		if !strings.HasPrefix(events[i], "end ") {
			t.Errorf("events %v: not one at a time", events)
			break
		}
	}
}

// TestHostPanicInStream: a panic while an answer is drawn ends the run the
// way any run's panic does: the slot is freed and a final card shows (the
// lock of the result is not left held).
func TestHostPanicInStream(t *testing.T) {
	h := newBotH(t)
	h.b.hostPair = 1
	var panics atomic.Int32
	h.b.onPanic = func(string, any) { panics.Add(1) }
	var boom atomic.Bool
	h.b.clock = func() time.Time {
		if boom.CompareAndSwap(true, false) {
			panic("boom")
		}
		return h.clk.Now()
	}
	hh := &hostHub{answer: func(w http.ResponseWriter, target string, ids []string) bool {
		if target == "8.8.8.8:22" {
			boom.Store(true) // the next time asked is for drawing this answer
		}
		return false
	}}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8")
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	h.waitFor("the panic", func() bool { return panics.Load() >= 1 })
	if panics.Load() != 1 {
		t.Fatalf("%d panics, want 1", panics.Load())
	}
	h.b.mu.Lock()
	left, phase := len(h.b.running), h.b.sessions["pk1"].phase
	h.b.mu.Unlock()
	if left != 0 || phase != phaseDone {
		t.Fatalf("running=%d phase=%v, want 0 and done", left, phase)
	}
	final := h.lastEdit(card)
	if botKB(final) != botResultKB || strings.Contains(botHTML(final), "проверяю") {
		t.Errorf("the card's last edit is not a final result:\n%s", botHTML(final))
	}
	if targets, _, _ := hh.got(); len(targets) != 2 {
		t.Errorf("checks after the panic: %v", targets)
	}
	// The user can run again.
	n := h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	if botToast(h.tg.since(n)[0]) == toastBusy {
		t.Fatal("the user is still locked out")
	}
}

// TestHostCellsWhileRunning: once a pair is over its cells are final (⚠️
// for a point it never answered) while the next pair runs; when the run
// stops, the checks never sent are "—".
func TestHostCellsWhileRunning(t *testing.T) {
	h := newBotH(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.ctx = ctx
	hh := &hostHub{answer: func(w http.ResponseWriter, target string, ids []string) bool {
		switch target {
		case "8.8.8.8:22":
			botWrite(w, botHeader(ids), botUp("p_rt", 5), botDone) // p_mts never answers
			return true
		case "8.8.8.8:80", "8.8.8.8:443":
			botWrite(w, botHeader(ids))
			<-ctx.Done() // hangs until the process stops
			return true
		}
		return false
	}}
	hh.install(h)
	card := h.pickerFor(botAlice, testBot+" 8.8.8.8")
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:t:1")
	h.press(botAlice, card, "p:pk1:go")
	mts := "<td>МТС<br><i>AS8359</i></td>"
	shown := func(want string) bool {
		return strings.Contains(h.pending("pk1"), want) || strings.Contains(botHTML(h.lastEdit(card)), want)
	}
	h.waitFor("the second pair", func() bool { targets, _, _ := hh.got(); return len(targets) == 4 })
	h.waitFor("final cells of the first pair", func() bool { return shown(mts + "<td>✅</td><td>⚠️</td><td>⏳</td><td>⏳</td><td>⏳</td>") })
	cancel()
	h.settle()
	botWantEdit(t, h.lastEdit(card), card, botResultKB, mts+"<td>✅</td><td>⚠️</td><td>⚠️</td><td>⚠️</td><td>—</td>")
}
