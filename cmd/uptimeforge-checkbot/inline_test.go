package main

import (
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"testing"
)

// Inline mode: "@bot <target>" answered with one article that never
// carries the key; the message it posts brings a reference back.

type botArticle struct {
	ID, Title, Description, Text string
}

// inline sends an inline query and returns the answer's call.
func (h *botH) inline(from User, query string) botCall {
	h.t.Helper()
	h.cb++
	n := h.tg.count()
	h.handle(Update{Inline: &InlineQuery{ID: "iq" + strconv.Itoa(h.cb), From: from, Query: query}})
	for _, c := range h.tg.since(n) {
		if c.Method == "answerInlineQuery" {
			if c.Body["inline_query_id"] != "iq"+strconv.Itoa(h.cb) || c.Body["is_personal"] != true || botInt(c.Body["cache_time"]) > 5 {
				h.t.Errorf("answer %v", c.Body)
			}
			return c
		}
	}
	h.t.Fatalf("no answerInlineQuery; calls %v", botMethods(h.tg.since(n)))
	return botCall{}
}

func botArticles(c botCall) []botArticle {
	var out []botArticle
	rs, _ := c.Body["results"].([]any)
	for _, r := range rs {
		m := r.(map[string]any)
		imc, _ := m["input_message_content"].(map[string]any)
		a := botArticle{ID: fmt.Sprint(m["id"]), Title: fmt.Sprint(m["title"])}
		a.Description, _ = m["description"].(string)
		a.Text, _ = imc["message_text"].(string)
		out = append(out, a)
	}
	return out
}

func botButton(c botCall) string {
	b, ok := c.Body["button"].(map[string]any)
	if !ok {
		return ""
	}
	return fmt.Sprint(b["text"]) + "|" + fmt.Sprint(b["start_parameter"])
}

// posted is the message choosing the article posts in the topic: its HTML
// as Telegram shows it, sent via the bot, the mention as an entity.
func (h *botH) posted(from User, a botArticle) *Message {
	text := html.UnescapeString(a.Text)
	m := h.topicMsg(from, text, nil)
	m.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	return m
}

func TestInlineMembersOnly(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "left", 6161: "error"})
	c := h.inline(botBob, vlessR)
	if a := botArticles(c); len(a) != 0 {
		t.Errorf("a non-member got results: %v", a)
	}
	if got := botButton(c); got != "🔒 Только для участников чата|members" {
		t.Errorf("button %q", got)
	}
	c = h.inline(User{ID: 6161, Username: "carol"}, vlessR)
	if a := botArticles(c); len(a) != 0 || !strings.Contains(botButton(c), "попробуйте позже") {
		t.Errorf("membership error: results %v, button %q", a, botButton(c))
	}
	if len(h.hub.all()) != 0 || len(h.b.refs) != 0 {
		t.Errorf("something was run or kept for a non-member: hub %v, refs %d", h.hub.paths(), len(h.b.refs))
	}
	// A member gets a result; an admin without being asked.
	if a := botArticles(h.inline(botAlice, vlessR)); len(a) != 1 {
		t.Errorf("member: %v", a)
	}
	asks := len(botMethodsOf(h.tg.all(), "getChatMember"))
	if a := botArticles(h.inline(botOwner, vlessR)); len(a) != 1 {
		t.Errorf("admin: %v", a)
	}
	if n := len(botMethodsOf(h.tg.all(), "getChatMember")); n != asks {
		t.Errorf("an admin was looked up")
	}
	// The cache is the private chats': Alice is not asked again.
	h.inline(botAlice, "8.8.8.8")
	if n := len(botMethodsOf(h.tg.all(), "getChatMember")); n != asks {
		t.Errorf("%d membership checks, want %d (cached)", n, asks)
	}
	if len(h.hub.all()) != 0 {
		t.Errorf("an inline query reached the hub: %v", h.hub.paths())
	}
}

func TestInlineHint(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	for _, q := range []string{"", "   "} {
		a := botArticles(h.inline(botAlice, q))
		if len(a) != 1 || a[0].Title != "🔎 Проверю ключ, прокси, сайт или IP" || a[0].Description != "Вставьте его после @"+botName {
			t.Fatalf("hint %+v", a)
		}
		if a[0].Text != HelpCard().Plain {
			t.Errorf("hint posts %q", a[0].Text)
		}
	}
	a := botArticles(h.inline(botAlice, "привет, как дела"))
	if len(a) != 1 || a[0].Title != inlineUnknownTitle {
		t.Errorf("no target: %+v", a)
	}
	if len(h.b.refs) != 0 {
		t.Errorf("%d references kept without a target", len(h.b.refs))
	}
}

func TestInlineLabels(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	for _, c := range []struct {
		query, title, text string
		secrets            []string
	}{
		{"проверь " + vlessR, "🔑 Проверить VLESS · Reality · TCP · 194.26.229.27:443",
			"🔎 @uf_check_bot проверка VLESS · Reality · TCP · 194.26.229.27:443 · #Rf000001",
			[]string{uuidR, "Zr9kQe3vW1x", "vless://", "sni=", "pbk"}},
		{"8.8.8.8:8443", "🖥 ICMP + порты 22/80/443/8443 + TLS · 8.8.8.8",
			"🔎 @uf_check_bot проверка хоста · 8.8.8.8:8443 · #Rf000002", nil},
		{"example.com", "🖥 ICMP + порты 22/80/443 + TLS · example.com",
			"🔎 @uf_check_bot проверка хоста · example.com · #Rf000003", nil},
		{"https://admin:hunter2@panel.example.com/status?token=abc123", "🌐 Сайт · panel.example.com/status",
			"🔎 @uf_check_bot проверка сайта · panel.example.com/status · #Rf000004", []string{"hunter2", "admin", "abc123", "token"}},
		{tgProxy, "📡 MTProxy · 149.154.167.50:443",
			"🔎 @uf_check_bot проверка MTProxy · 149.154.167.50:443 · #Rf000005", []string{mtSecret, "secret"}},
	} {
		call := h.inline(botAlice, c.query)
		a := botArticles(call)
		if len(a) != 1 {
			t.Fatalf("%s: %+v", c.query, a)
		}
		if a[0].Title != c.title || a[0].Text != c.text {
			t.Errorf("%.30s:\n title %q\n want  %q\n text  %q\n want  %q", c.query, a[0].Title, c.title, a[0].Text, c.text)
		}
		raw, _ := json.Marshal(call.Body)
		for _, s := range c.secrets {
			if strings.Contains(string(raw), s) {
				t.Errorf("%.30s: the answer carries %q: %s", c.query, s, raw)
			}
		}
	}
	// Refused kinds: an explanation, nothing kept.
	n := len(h.b.refs)
	for q, want := range map[string]string{hy2Link: "🚫 Hysteria", "tg://socks?server=1.2.3.4&port=1080": "🚫 SOCKS"} {
		call := h.inline(botAlice, q)
		a := botArticles(call)
		if len(a) != 1 || !strings.HasPrefix(a[0].Title, want) || strings.Contains(a[0].Text, "#Rf") {
			t.Errorf("%s: %+v", want, a)
		}
		if raw, _ := json.Marshal(call.Body); strings.Contains(string(raw), hy2Pass) {
			t.Errorf("the answer carries the password: %s", raw)
		}
	}
	// A query Telegram may have cut: not kept.
	long := vlessR + "&x=" + strings.Repeat("a", 256-len(vlessR)-3)
	if a := botArticles(h.inline(botAlice, long)); len(a) != 1 || a[0].Title != inlineLongTitle {
		t.Errorf("long query: %+v", a)
	}
	if len(h.b.refs) != n {
		t.Errorf("references kept for refused or cut queries")
	}
	// Cut inside the remark: the key itself is whole.
	remark := vlessR + "#" + strings.Repeat("Г", 256)
	if a := botArticles(h.inline(botAlice, remark)); len(a) != 1 || !strings.HasPrefix(a[0].Title, "🔑 Проверить VLESS") {
		t.Errorf("long remark: %+v", a)
	}
}

func TestInlineRefInGroup(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	a := botArticles(h.inline(botAlice, vlessR))[0]
	n, hubN := h.tg.count(), len(h.hub.all())
	m := h.posted(botAlice, a)
	h.handle(Update{Message: m})
	if got := h.hub.all()[hubN:]; len(got) != 2 || got[0].Body["target"] != vlessR {
		t.Fatalf("hub calls %v, want detect of the kept key", h.hub.paths()[hubN:])
	}
	got := h.tg.since(n)
	// The key never was in the chat: nothing to delete; the picker answers
	// the posted message.
	botWant(t, got, "sendRichMessage")
	botWantSent(t, got[0], m.ID, pickerTitle, "VLESS · Reality · TCP", "@alice")
	for _, s := range []string{pickerDeleted, pickerUndeleted, uuidR} {
		if strings.Contains(botHTML(got[0]), s) {
			t.Errorf("the picker shows %q", s)
		}
	}
	card := got[0].ID
	h.press(botAlice, card, "p:pk1:t:0")
	h.press(botAlice, card, "p:pk1:go")
	h.settle()
	botWantChecks(t, h.hub.all()[len(h.hub.all())-1], vlessR, "p_mts")
	// The group's clean-up: the card and the posted message.
	n = h.tg.count()
	h.clk.Advance(groupTTL)
	if d := botDeleted(h.tg.since(n)); len(d) != 2 || d[0] != card || d[1] != m.ID {
		t.Errorf("deleted %v, want the card %d and the posted message %d", d, card, m.ID)
	}
	if strings.Contains(h.logs.String(), uuidR) || strings.Contains(h.logs.String(), "Rf000001") {
		t.Errorf("the logs carry the key or the reference:\n%s", h.logs.String())
	}
}

func TestInlineRefInDM(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	a := botArticles(h.inline(botAlice, trojanG))[0]
	m := h.dmMsg(botAlice, html.UnescapeString(a.Text))
	m.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	n := h.tg.count()
	h.handle(Update{Message: m})
	got := h.tg.since(n)
	botWant(t, got, "sendRichMessage") // membership cached from the query
	botWantDM(t, got[0], botAlice.ID, m.ID, pickerTitle, "Trojan · TLS · gRPC")
	if h.hub.all()[0].Body["target"] != trojanG {
		t.Errorf("detect %v", h.hub.all()[0].Body)
	}
}

// TestInlineRefRefused: someone else's reference, an expired one, an
// unknown one: "не понял", nothing checked.
func TestInlineRefRefused(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "member"})
	a := botArticles(h.inline(botAlice, vlessR))[0]
	check := func(name string, from User) {
		t.Helper()
		n := h.tg.count()
		m := h.posted(from, a)
		h.handle(Update{Message: m})
		got := h.tg.since(n)
		botWant(t, got, "sendRichMessage")
		botWantSent(t, got[0], m.ID, "🤔 Не понял, что проверить")
		if len(h.hub.all()) != 0 {
			t.Fatalf("%s: the hub was asked: %v", name, h.hub.paths())
		}
	}
	check("another user", botBob)
	unknown := a
	unknown.Text = strings.Replace(a.Text, "Rf000001", "Zz999999", 1)
	n := h.tg.count()
	h.handle(Update{Message: h.posted(botAlice, unknown)})
	if got := h.tg.since(n); len(got) != 1 || !strings.Contains(botHTML(got[0]), "Не понял") {
		t.Fatalf("unknown reference: %v", botMethods(got))
	}
	h.clk.Advance(inlineTTL)
	check("expired", botAlice)
}

// TestInlineEchoIgnored: the hint or a refusal posted via the bot carries
// no reference: the bot's own text, not a request (the hint lists
// "1.2.3.4:8443" as an example). Posted elsewhere, a reference is ignored.
func TestInlineEchoIgnored(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	hint := botArticles(h.inline(botAlice, ""))[0]
	n := h.tg.count()
	h.handle(Update{Message: h.posted(botAlice, hint)})
	m := h.dmMsg(botAlice, html.UnescapeString(hint.Text))
	m.ViaBot = &User{ID: botSelfID, IsBot: true, Username: botName}
	h.handle(Update{Message: m})
	if got := h.tg.since(n); len(got) != 0 || len(h.hub.all()) != 0 {
		t.Fatalf("the posted hint was handled: %v, hub %v", botMethods(got), h.hub.paths())
	}
	a := botArticles(h.inline(botAlice, vlessR))[0]
	n = h.tg.count()
	for _, where := range []func(m *Message){
		func(m *Message) { m.Chat.ID = -100777 },
		func(m *Message) { m.Thread = 1 },
		func(m *Message) { m.Chat = Chat{ID: botBob.ID, Type: "private"}; m.Thread = 0 },
	} {
		m := h.posted(botAlice, a)
		where(m)
		h.handle(Update{Message: m})
	}
	if got := h.tg.since(n); len(got) != 0 || len(h.hub.all()) != 0 {
		t.Fatalf("a reference posted elsewhere was handled: %v", botMethods(got))
	}
}

// TestRefStoreBounded: at most maxRefs references, the oldest dropped; an
// expired one goes when the next is kept.
func TestRefStoreBounded(t *testing.T) {
	h := newBotH(t)
	first := h.b.storeRef(1, Target{Raw: "8.8.8.8", Kind: KindBareHost})
	for i := range maxRefs {
		h.b.storeRef(int64(i+2), Target{Raw: "8.8.8.8", Kind: KindBareHost})
	}
	if len(h.b.refs) != maxRefs || len(h.b.refOrder) != maxRefs {
		t.Fatalf("%d references (%d in order), want %d", len(h.b.refs), len(h.b.refOrder), maxRefs)
	}
	if _, ok := h.b.takeRef(first, 1); ok {
		t.Error("the oldest reference was kept")
	}
	h.clk.Advance(inlineTTL)
	h.b.storeRef(9, Target{Raw: "8.8.8.8", Kind: KindBareHost})
	if len(h.b.refs) != 1 {
		t.Errorf("%d references after all expired, want 1", len(h.b.refs))
	}
}
