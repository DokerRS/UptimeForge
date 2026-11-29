package main

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Inline mode, from its review: one person cannot crowd the references out,
// the reference is the message's tail only, a typed look-alike is an
// ordinary request, references expire for good, the posted hint goes away
// in the group, and lookups of one person are shared.

// TestRefFloodOneUser: one member typing (every keystroke is a query)
// keeps at most maxUserRefs references, the newest; others' stay.
func TestRefFloodOneUser(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "member"})
	bob := botArticles(h.inline(botBob, vlessWS))[0]
	var last botArticle
	for i := range 3 * maxRefs {
		last = botArticles(h.inline(botAlice, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)))[0]
	}
	alice := 0
	for _, r := range h.b.refs {
		if r.user == botAlice.ID {
			alice++
		}
	}
	if alice != maxUserRefs {
		t.Errorf("Alice keeps %d references, want %d", alice, maxUserRefs)
	}
	if len(h.b.refOrder) != len(h.b.refs) {
		t.Errorf("order %d, refs %d", len(h.b.refOrder), len(h.b.refs))
	}
	// Bob's, and Alice's newest, still work.
	for _, c := range []struct {
		who User
		a   botArticle
	}{{botBob, bob}, {botAlice, last}} {
		n := h.tg.count()
		h.handle(Update{Message: h.posted(c.who, c.a)})
		if got := h.tg.since(n); len(got) != 1 || !strings.Contains(botHTML(got[0]), pickerTitle) {
			t.Errorf("the reference of %s: %v", c.who.Username, botMethods(got))
		}
	}
}

// TestInlineRefOtherUserDM: Bob posts Alice's reference in his own chat
// with the bot: not his.
func TestInlineRefOtherUserDM(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "member"})
	a := botArticles(h.inline(botAlice, vlessR))[0]
	m := h.dmMsg(botBob, html.UnescapeString(a.Text))
	m.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	n := h.tg.count()
	h.handle(Update{Message: m})
	got := h.tg.since(n)
	botWant(t, got, "getChatMember", "sendRichMessage")
	botWantDM(t, got[1], botBob.ID, m.ID, "🤔 Не понял, что проверить")
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked: %v", h.hub.paths())
	}
}

// TestInlineHashInLabel: a "#" in the label (a decoded %23 in a site's
// path) is not taken for the reference; the label goes without it.
func TestInlineHashInLabel(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	h.hub.set(func(h *botHub) {
		h.detect = func(string) (int, string) {
			return 200, botDetectJSON("http", "https://example.com/", false, botEligible)
		}
	})
	const site = "https://example.com/news%23Abcdefgh" // Where shows it as news#Abcdefgh
	a := botArticles(h.inline(botAlice, site))[0]
	if strings.Count(a.Text, "#") != 1 || !strings.HasSuffix(a.Text, "· #Rf000001") || !strings.Contains(a.Text, "example.com/newsAbcdefgh") {
		t.Fatalf("posted text %q: one # only, the reference's", a.Text)
	}
	n := h.tg.count()
	h.handle(Update{Message: h.posted(botAlice, a)})
	got := h.tg.since(n)
	if len(got) != 1 || !strings.Contains(botHTML(got[0]), pickerTitle) {
		t.Fatalf("calls %v", botMethods(got))
	}
	if h.hub.all()[0].Body["target"] != site {
		t.Errorf("detect %v", h.hub.all()[0].Body)
	}
	// Only the tail counts: a hashtag before the reference is not it, and a
	// reference followed by more text is none.
	via := &Message{ViaBot: &User{ID: botSelfID, IsBot: true}}
	if ref, ok := h.b.refIn(via, "🔎 @"+botName+" проверка сайта · x/#Zz99Yy88 · #Rf000001"); !ok || ref != "Rf000001" {
		t.Errorf("refIn = %q, %v", ref, ok)
	}
	if _, ok := h.b.refIn(via, "🔎 @"+botName+" · #Rf000001 и ещё текст"); ok {
		t.Error("a reference not at the end was taken")
	}
}

// TestInlineTypedHashtag: a message typed like the inline one ("🔎 @bot …
// #word") whose reference is unknown is read as an ordinary request; via
// the bot it stays "не понял".
func TestInlineTypedHashtag(t *testing.T) {
	h := newBotH(t)
	(&hostHub{}).install(h)
	n := h.tg.count()
	m := h.say(botAlice, "🔎 "+testBot+" 8.8.8.8 · #Abcdefgh", nil)
	got := h.tg.since(n)
	botWant(t, got, "sendRichMessage")
	botWantSent(t, got[0], m.ID, pickerTitle, "<code>8.8.8.8</code>")
	n = h.tg.count()
	via := h.topicMsg(botAlice, "🔎 "+testBot+" 8.8.8.8 · #Abcdefgh", nil)
	via.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	h.handle(Update{Message: via})
	if got := h.tg.since(n); len(got) != 1 || !strings.Contains(botHTML(got[0]), "Не понял") {
		t.Errorf("via the bot: %v", botMethods(got))
	}
}

// TestRefsPruned: an expired reference is forgotten when asked for, and
// the sweep drops the rest.
func TestRefsPruned(t *testing.T) {
	h := newBotH(t)
	a := h.b.storeRef(1, Target{Raw: "8.8.8.8", Kind: KindBareHost})
	h.b.storeRef(2, Target{Raw: "8.8.8.8", Kind: KindBareHost})
	h.clk.Advance(inlineTTL)
	if _, ok := h.b.takeRef(a, 1); ok {
		t.Fatal("an expired reference was taken")
	}
	if _, ok := h.b.refs[a]; ok {
		t.Error("the expired reference was kept after it was asked for")
	}
	h.b.Sweep(h.clk.Now())
	if len(h.b.refs) != 0 || len(h.b.refOrder) != 0 {
		t.Errorf("after the sweep: %d refs, %d in order", len(h.b.refs), len(h.b.refOrder))
	}
}

// TestRefCollision: a new reference never replaces a live one.
func TestRefCollision(t *testing.T) {
	h := newBotH(t)
	ids := []string{"Same0001", "Same0001", "Next0002"}
	h.b.newRef = func() string { r := ids[0]; ids = ids[1:]; return r }
	first := h.b.storeRef(1, Target{Raw: "1.1.1.1", Kind: KindBareHost})
	second := h.b.storeRef(2, Target{Raw: "8.8.8.8", Kind: KindBareHost})
	if first == second || second != "Next0002" {
		t.Fatalf("refs %q and %q", first, second)
	}
	if t1, ok := h.b.takeRef(first, 1); !ok || t1.Raw != "1.1.1.1" {
		t.Errorf("the first reference was replaced: %v %v", t1, ok)
	}
}

// TestInlineEchoDeletedInGroup: the hint or a refusal posted via the bot
// into the topic goes after a minute; in a private chat it stays.
func TestInlineEchoDeletedInGroup(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	hint := botArticles(h.inline(botAlice, ""))[0]
	refusal := botArticles(h.inline(botAlice, hy2Link))[0]
	g1, g2 := h.posted(botAlice, hint), h.posted(botAlice, refusal)
	d := h.dmMsg(botAlice, html.UnescapeString(hint.Text))
	d.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	n := h.tg.count()
	for _, m := range []*Message{g1, g2, d} {
		h.handle(Update{Message: m})
	}
	if got := h.tg.since(n); len(got) != 0 {
		t.Fatalf("calls at once: %v", botMethods(got))
	}
	h.clk.Advance(groupTTL)
	if got := botDeleted(h.tg.since(n)); len(got) != 2 || got[0] != g1.ID || got[1] != g2.ID {
		t.Errorf("deleted %v, want the two posted in the topic %d %d", got, g1.ID, g2.ID)
	}
}

// TestMemberLookupShared: queries of one person while a lookup is going
// wait for it instead of asking again; answers are logged at Debug.
func TestMemberLookupShared(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	gate := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(gate) }) })
	var asked atomic.Int32
	h.tg.mu.Lock()
	h.tg.hold = func(method string) {
		if method == "getChatMember" {
			asked.Add(1)
			<-gate
		}
	}
	h.tg.mu.Unlock()
	for i := range 3 {
		h.handleAsync(Update{Inline: &InlineQuery{ID: "q" + strconv.Itoa(i), From: botAlice, Query: "8.8.8.8"}})
	}
	h.waitFor("the lookup", func() bool { return asked.Load() >= 1 })
	h.waitFor("all three queries going", func() bool { return h.b.tasks.Load() == 3 })
	time.Sleep(50 * time.Millisecond) // a second lookup would be on its way by now
	once.Do(func() { close(gate) })
	h.waitFor("the answers", func() bool { return h.b.tasks.Load() == 0 })
	if n := asked.Load(); n != 1 {
		t.Errorf("%d lookups, want 1", n)
	}
	if n := len(botMethodsOf(h.tg.all(), "answerInlineQuery")); n != 3 {
		t.Errorf("%d answers, want 3", n)
	}
	for _, l := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(l, "inline answered") && !strings.Contains(l, "level=DEBUG") {
			t.Errorf("inline answers are logged above Debug: %s", l)
		}
	}
}
