package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Private chats with members of the group, and the group's clean-up: a
// finished result and the request go after a minute, as do help and error
// replies with the message they answered.

func (f *botTG) setMembers(m map[int64]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members = m
}

// dmMsg is a message in the private chat of from with the bot.
func (h *botH) dmMsg(from User, text string) *Message {
	h.msg++
	return &Message{ID: h.msg, Chat: Chat{ID: from.ID, Type: "private"}, From: &from, Text: text, Entities: botMentions(text)}
}

func (h *botH) dm(from User, text string) *Message {
	m := h.dmMsg(from, text)
	h.handle(Update{Message: m})
	return m
}

func (h *botH) dmPress(from User, card int, data string) {
	h.cb++
	h.handle(Update{Callback: &Callback{ID: "cb" + strconv.Itoa(h.cb), Data: data, From: from,
		Message: &Message{ID: card, Chat: Chat{ID: from.ID, Type: "private"}}}})
}

// botWantDM: a card sent in the private chat of user, replying to replyTo.
func botWantDM(t *testing.T, c botCall, user int64, replyTo int, contains ...string) {
	t.Helper()
	if c.Method != "sendRichMessage" {
		t.Fatalf("call is %s, want sendRichMessage", c.Method)
	}
	if botInt(c.Body["chat_id"]) != user {
		t.Errorf("sent to %v, want the private chat %d", c.Body["chat_id"], user)
	}
	if _, ok := c.Body["message_thread_id"]; ok {
		t.Errorf("a private card carries a topic: %v", c.Body["message_thread_id"])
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

func TestDMMemberChecks(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	// A key with no mention: a request. Nothing is deleted.
	m := h.dm(botAlice, "вот ключ "+vlessR)
	got := h.tg.all()
	botWant(t, got, "getChatMember", "sendRichMessage")
	if botInt(got[0].Body["chat_id"]) != botChat || botInt(got[0].Body["user_id"]) != botAlice.ID {
		t.Errorf("getChatMember %v, want alice in the group", got[0].Body)
	}
	botWantDM(t, got[1], botAlice.ID, m.ID, pickerTitle, "VLESS · Reality · TCP", "@alice")
	for _, s := range []string{pickerDeleted, pickerUndeleted} {
		if strings.Contains(botHTML(got[1]), s) {
			t.Errorf("the DM picker says %q", s)
		}
	}
	if got := h.hub.all(); len(got) != 2 || got[0].Body["target"] != vlessR {
		t.Fatalf("hub calls %v", h.hub.paths())
	}
	card := got[1].ID

	// Its buttons work in the private chat.
	n := h.tg.count()
	h.dmPress(botAlice, card, "p:pk1:t:0")
	botWant(t, h.tg.since(n), "answerCallbackQuery", "editMessageText")
	n = h.tg.count()
	h.dmPress(botAlice, card, "p:pk1:go")
	h.settle()
	res := h.tg.since(n)
	botWant(t, res, "answerCallbackQuery", "editMessageText", "editMessageText")
	if botInt(res[2].Body["chat_id"]) != botAlice.ID {
		t.Errorf("result edited in %v", res[2].Body["chat_id"])
	}
	botWantChecks(t, h.hub.all()[2], vlessR, "p_mts")
	botWantEdit2(t, res[2], botAlice.ID, card, botResultKB, "✅ Доступно с 1 точки")

	// Nothing goes away in a private chat.
	n = h.tg.count()
	h.clk.Advance(5 * time.Minute)
	if got := botMethodsOf(h.tg.since(n), "deleteMessage"); len(got) != 0 {
		t.Errorf("deleted in a private chat: %v", got)
	}
	// «Ещё раз» still works there, after asking again (five minutes passed)
	// whether Alice is still in the group.
	n = h.tg.count()
	h.dmPress(botAlice, card, "p:pk1:again")
	h.settle()
	botWant(t, h.tg.since(n), "answerCallbackQuery", "getChatMember", "editMessageText", "editMessageText")
}

// botWantEdit2 is botWantEdit for a card in another chat.
func botWantEdit2(t *testing.T, c botCall, chat int64, card int, kb string, contains ...string) {
	t.Helper()
	if c.Method != "editMessageText" || botInt(c.Body["chat_id"]) != chat || int(botInt(c.Body["message_id"])) != card {
		t.Fatalf("call %s of %v/%v, want an edit of %d/%d", c.Method, c.Body["chat_id"], c.Body["message_id"], chat, card)
	}
	if got := botKB(c); got != kb {
		t.Errorf("keyboard\n got: %s\nwant: %s", got, kb)
	}
	for _, s := range contains {
		if !strings.Contains(botHTML(c), s) {
			t.Errorf("card does not contain %q:\n%s", s, botHTML(c))
		}
	}
}

func TestDMWhoMayUse(t *testing.T) {
	for _, c := range []struct {
		status string
		ok     bool
	}{
		{"creator", true}, {"administrator", true}, {"member", true}, {"restricted+member", true},
		{"restricted", false}, {"left", false}, {"kicked", false}, {"", false},
	} {
		t.Run(c.status, func(t *testing.T) {
			h := newBotH(t)
			h.tg.setMembers(map[int64]string{botBob.ID: c.status})
			m := h.dm(botBob, "https://example.com/")
			got := h.tg.all()
			if c.ok {
				botWant(t, got, "getChatMember", "sendRichMessage")
				botWantDM(t, got[1], botBob.ID, m.ID, pickerTitle)
				return
			}
			botWant(t, got, "getChatMember", "sendRichMessage")
			botWantDM(t, got[1], botBob.ID, m.ID, "🔒 Бот доступен только участникам чата")
			if len(h.hub.all()) != 0 {
				t.Errorf("the hub was asked for a non-member: %v", h.hub.paths())
			}
		})
	}
}

func TestDMMembershipCached(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botBob.ID: "left"})
	asks := func() int { return len(botMethodsOf(h.tg.all(), "getChatMember")) }
	h.dm(botBob, "8.8.8.8")
	// Bob joins: the "no" is kept for five minutes.
	h.tg.setMembers(map[int64]string{botBob.ID: "member"})
	h.dm(botBob, "8.8.8.8")
	if asks() != 1 {
		t.Fatalf("%d membership checks, want 1", asks())
	}
	if len(h.hub.all()) != 0 {
		t.Fatal("the hub was asked")
	}
	h.clk.Advance(5 * time.Minute)
	n := h.tg.count()
	h.dm(botBob, "8.8.8.8")
	botWant(t, h.tg.since(n), "getChatMember", "sendRichMessage")
	botWantDM(t, h.tg.since(n)[1], botBob.ID, h.msg, pickerTitle)
	// A "yes" is kept too.
	h.tg.setMembers(map[int64]string{botBob.ID: "kicked"})
	n = h.tg.count()
	h.dm(botBob, "8.8.8.8")
	botWant(t, h.tg.since(n), "sendRichMessage")
	botWantDM(t, h.tg.since(n)[0], botBob.ID, h.msg, pickerTitle)
}

func TestDMMembershipError(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botBob.ID: "error"})
	m := h.dm(botBob, vlessR)
	got := h.tg.all()
	botWant(t, got, "getChatMember", "sendRichMessage")
	botWantDM(t, got[1], botBob.ID, m.ID, "⚠️ Не удалось проверить, что вы в чате, попробуйте позже")
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked: %v", h.hub.paths())
	}
	// Not cached: the next message asks again.
	h.tg.setMembers(map[int64]string{botBob.ID: "member"})
	n := h.tg.count()
	h.dm(botBob, vlessR)
	botWant(t, h.tg.since(n), "getChatMember", "sendRichMessage")
	botWantDM(t, h.tg.since(n)[1], botBob.ID, h.msg, pickerTitle)
}

func TestDMAdminWithoutCheck(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{}) // the owner is not even in the group
	m := h.dm(botOwner, "https://example.com/")
	got := h.tg.all()
	botWant(t, got, "sendRichMessage")
	botWantDM(t, got[0], botOwner.ID, m.ID, pickerTitle)
}

func TestDMHelp(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	for _, text := range []string{"/start", "привет", testBot} {
		n := h.tg.count()
		m := h.dm(botAlice, text)
		got := h.tg.since(n)
		botWant(t, append([]botCall(nil), botMethodsOf(got, "sendRichMessage")...), "sendRichMessage")
		last := got[len(got)-1]
		botWantDM(t, last, botAlice.ID, m.ID, "<h3>🤖 Что я умею</h3>", helpLeadDM)
		if strings.Contains(botHTML(last), "Упомяните") {
			t.Errorf("DM help asks for a mention:\n%s", botHTML(last))
		}
	}
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked: %v", h.hub.paths())
	}
	// A non-member gets the lock, not the help.
	n := h.tg.count()
	h.dm(botBob, "/start")
	botWantDM(t, h.tg.since(n)[1], botBob.ID, h.msg, "🔒")
	// Nothing in a private chat is deleted later.
	n = h.tg.count()
	h.clk.Advance(5 * time.Minute)
	if got := botMethodsOf(h.tg.since(n), "deleteMessage"); len(got) != 0 {
		t.Errorf("deleted in a private chat: %v", got)
	}
}

// TestDMErrorStays: an error reply in a private chat stays, without naming
// the author, and the key there is not deleted.
func TestDMErrorStays(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	h.hub.set(func(h *botHub) { h.detect = func(string) (int, string) { return botFail(503, "unavailable") } })
	m := h.dm(botAlice, vlessR)
	got := h.tg.all()
	botWant(t, got, "getChatMember", "sendRichMessage")
	botWantDM(t, got[1], botAlice.ID, m.ID, "⚠️ Сервис проверок недоступен")
	if strings.Contains(botHTML(got[1]), "👤") {
		t.Errorf("a DM error names the author:\n%s", botHTML(got[1]))
	}
	n := h.tg.count()
	h.clk.Advance(5 * time.Minute)
	if got := h.tg.since(n); len(got) != 0 {
		t.Errorf("calls later: %v", botMethods(got))
	}
	// Hysteria is refused in a private chat too, and the link stays (the
	// membership is asked again: five minutes passed).
	n = h.tg.count()
	h.dm(botAlice, hy2Link)
	botWant(t, h.tg.since(n), "getChatMember", "sendRichMessage")
	botWantDM(t, h.tg.since(n)[1], botAlice.ID, h.msg, "🚫 Hysteria")
}

// TestDMShareLimit: the group and private chats share one run at a time per
// person; another person's private chat is not hers.
func TestDMShareLimit(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member", botBob.ID: "member"})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.hub.set(func(hub *botHub) {
		ok := hub.checks
		hub.checks = func(w http.ResponseWriter, r *http.Request, ids []string) {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			ok(w, r, ids)
		}
	})
	group := h.pickerFor(botAlice, testBot+" "+vlessR)
	h.press(botAlice, group, "p:pk1:t:0")
	h.press(botAlice, group, "p:pk1:go")
	h.waitFor("the group run", func() bool {
		h.b.mu.Lock()
		defer h.b.mu.Unlock()
		return h.b.running[botAlice.ID] == 1
	})
	h.dm(botAlice, vlessWS)
	private := h.tg.all()[len(h.tg.all())-1].ID
	h.dmPress(botAlice, private, "p:pk2:t:0")
	n := h.tg.count()
	h.dmPress(botAlice, private, "p:pk2:go")
	botWantToast(t, h.tg.since(n), toastBusy)

	// The picker in Alice's chat is not reachable from Bob's chat, nor
	// from the group under the same message id.
	n = h.tg.count()
	h.dmPress(botBob, private, "p:pk2:t:0")
	h.press(botAlice, private, "p:pk2:t:0")
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "answerCallbackQuery")
	for _, c := range got {
		if botToast(c) != toastStale {
			t.Errorf("toast %q, want %q", botToast(c), toastStale)
		}
	}
}

// ---- the group's clean-up ----

// runSite makes a picker for a site (nothing to delete at once), picks the
// first point and runs it; it returns the request and the card.
func (h *botH) runSite(from User) (*Message, int) {
	h.t.Helper()
	h.hub.set(func(h *botHub) {
		h.detect = func(string) (int, string) {
			return 200, botDetectJSON("http", "https://example.com/", false, botEligible)
		}
	})
	n := h.tg.count()
	m := h.say(from, testBot+" https://example.com/", nil)
	card := h.tg.since(n)[0].ID
	h.press(from, card, "p:pk1:t:0")
	h.press(from, card, "p:pk1:go")
	h.settle()
	return m, card
}

func botDeleted(cs []botCall) []int {
	var out []int
	for _, c := range botMethodsOf(cs, "deleteMessage") {
		out = append(out, int(botInt(c.Body["message_id"])))
	}
	return out
}

func TestGroupResultDeleted(t *testing.T) {
	h := newBotH(t)
	m, card := h.runSite(botAlice)
	n := h.tg.count()
	h.clk.Advance(groupTTL - time.Second)
	if got := h.tg.since(n); len(got) != 0 {
		t.Fatalf("calls before the minute: %v", botMethods(got))
	}
	h.clk.Advance(time.Second)
	got := h.tg.since(n)
	botWant(t, got, "deleteMessage", "deleteMessage")
	if d := botDeleted(got); d[0] != card || d[1] != m.ID {
		t.Errorf("deleted %v, want the card %d and the request %d", d, card, m.ID)
	}
	for _, c := range got {
		if botInt(c.Body["chat_id"]) != botChat {
			t.Errorf("deleted in %v", c.Body["chat_id"])
		}
	}
	// The card is forgotten.
	n = h.tg.count()
	h.press(botAlice, card, "p:pk1:again")
	botWantToast(t, h.tg.since(n), toastStale)
}

// TestGroupResultDeletedKeyGone: the message with a key went at once; only
// the card is left to delete.
func TestGroupResultDeletedKeyGone(t *testing.T) {
	h := newBotH(t)
	card := h.runToEnd(botAlice, 0)
	n := h.tg.count()
	h.clk.Advance(groupTTL)
	got := h.tg.since(n)
	botWant(t, got, "deleteMessage")
	if d := botDeleted(got); d[0] != card {
		t.Errorf("deleted %v, want the card %d", d, card)
	}
}

// TestGroupResultAgainDelays: «Ещё раз» within the minute starts it over.
func TestGroupResultAgainDelays(t *testing.T) {
	h := newBotH(t)
	m, card := h.runSite(botAlice)
	h.clk.Advance(30 * time.Second)
	h.press(botAlice, card, "p:pk1:again")
	h.settle()
	start := h.clk.Now()
	n := h.tg.count()
	h.clk.Advance(30 * time.Second) // the first minute is over
	if got := botMethodsOf(h.tg.since(n), "deleteMessage"); len(got) != 0 {
		t.Fatalf("deleted a minute after the first result: %v", botDeleted(got))
	}
	h.clk.Advance(groupTTL - h.clk.Now().Sub(start))
	if d := botDeleted(h.tg.since(n)); len(d) != 2 || d[0] != card || d[1] != m.ID {
		t.Errorf("deleted %v, want the card and the request a minute after the second result", d)
	}
}

// TestGroupMoreKeepsCard: «Другие точки» turns the result back into a
// picker; it is not deleted under the user, and expires as any picker.
func TestGroupMoreKeepsCard(t *testing.T) {
	h := newBotH(t)
	_, card := h.runSite(botAlice)
	h.press(botAlice, card, "p:pk1:more")
	n := h.tg.count()
	h.clk.Advance(2 * groupTTL)
	if got := botMethodsOf(h.tg.since(n), "deleteMessage"); len(got) != 0 {
		t.Fatalf("a picker was deleted: %v", botDeleted(got))
	}
	h.clk.Advance(pickerTTL)
	h.b.Sweep(h.clk.Now())
	botWantEdit(t, h.lastEdit(card), card, "", expiredTitle)
}

// TestGroupDeleteFailureLogged: a delete that fails is a warning without
// the text.
func TestGroupDeleteFailureLogged(t *testing.T) {
	h := newBotH(t)
	_, _ = h.runSite(botAlice)
	h.tg.setFail(func(method string, _ map[string]any) (int, string) {
		if method == "deleteMessage" {
			return tgFail(400, "Bad Request: not enough rights to delete a message")
		}
		return 0, ""
	})
	h.clk.Advance(groupTTL)
	logs := h.logs.String()
	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "not deleted") {
		t.Errorf("no warning for the failed deletes:\n%s", logs)
	}
	if strings.Contains(logs, "example.com") || strings.Contains(logs, "alice") {
		t.Errorf("the logs carry the text:\n%s", logs)
	}
}

// TestGroupCardDeleteFails: a result that cannot be deleted at least loses
// its buttons (they would answer "Запрос устарел" from now on).
func TestGroupCardDeleteFails(t *testing.T) {
	h := newBotH(t)
	m, card := h.runSite(botAlice)
	final := h.lastEdit(card)
	h.tg.setFail(func(method string, body map[string]any) (int, string) {
		if method == "deleteMessage" && int(botInt(body["message_id"])) == card {
			return tgFail(400, "Bad Request: message can't be deleted")
		}
		return 0, ""
	})
	n := h.tg.count()
	h.clk.Advance(groupTTL)
	got := h.tg.since(n)
	botWant(t, got, "deleteMessage", "editMessageText", "deleteMessage")
	botWantEdit(t, got[1], card, "")
	if botHTML(got[1]) != botHTML(final) {
		t.Errorf("the card is not the final result:\n%s", botHTML(got[1]))
	}
	if d := botDeleted(got); d[1] != m.ID {
		t.Errorf("deleted %v, want the request %d after the card", d, m.ID)
	}
}

// TestDMLockOnce: a non-member hears "🔒" once per memberTTL, however
// much they write.
func TestDMLockOnce(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botBob.ID: "left"})
	locks := func() int {
		n := 0
		for _, c := range botMethodsOf(h.tg.all(), "sendRichMessage") {
			if strings.Contains(botHTML(c), "🔒") {
				n++
			}
		}
		return n
	}
	for range 3 {
		h.dm(botBob, vlessR)
	}
	if locks() != 1 {
		t.Fatalf("%d lock replies, want 1", locks())
	}
	h.clk.Advance(memberTTL)
	h.dm(botBob, "/start")
	h.dm(botBob, "/start")
	if locks() != 2 {
		t.Fatalf("%d lock replies after memberTTL, want 2", locks())
	}
	if len(h.hub.all()) != 0 {
		t.Errorf("the hub was asked: %v", h.hub.paths())
	}
}

// TestDMRunRechecksMembership: a run from a private chat asks again (the
// cache allowing) whether its author is still in the group; someone who
// left gets the card closed, the session dropped and the slot freed.
func TestDMRunRechecksMembership(t *testing.T) {
	for _, host := range []bool{false, true} {
		t.Run(fmt.Sprint("host=", host), func(t *testing.T) {
			h := newBotH(t)
			h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
			text := vlessR
			if host {
				(&hostHub{}).install(h)
				text = "8.8.8.8"
			}
			h.dm(botAlice, text)
			card := h.tg.all()[1].ID
			h.dmPress(botAlice, card, "p:pk1:t:0")
			h.dmPress(botAlice, card, "p:pk1:go")
			h.settle()
			checks := func() int {
				n := 0
				for _, p := range h.hub.paths() {
					if strings.HasSuffix(p, "/checks") {
						n++
					}
				}
				return n
			}
			before := checks()
			if before == 0 {
				t.Fatal("the first run did not reach the hub")
			}
			// Alice leaves the group; once the cached "yes" is old, «Ещё раз»
			// asks again.
			h.tg.setMembers(map[int64]string{botAlice.ID: "kicked"})
			h.clk.Advance(memberTTL)
			n := h.tg.count()
			h.dmPress(botAlice, card, "p:pk1:again")
			// The session is gone at once, so settle does not see its edit.
			h.waitFor("the card closed", func() bool { return len(h.tg.since(n)) >= 3 })
			h.settle()
			got := h.tg.since(n)
			botWant(t, got, "answerCallbackQuery", "getChatMember", "editMessageText")
			botWantEdit2(t, got[2], botAlice.ID, card, "", expiredTitle)
			if checks() != before {
				t.Errorf("a run went to the hub for someone not in the group")
			}
			h.b.mu.Lock()
			left, s := len(h.b.running), h.b.sessions["pk1"]
			h.b.mu.Unlock()
			if left != 0 || s != nil {
				t.Errorf("running=%d session=%v, want the slot free and the session gone", left, s != nil)
			}
			n = h.tg.count()
			h.dmPress(botAlice, card, "p:pk1:more")
			botWantToast(t, h.tg.since(n), toastStale)
		})
	}
}

// TestDMRunMembershipError: the lookup fails at «Проверить»: "try later",
// the picker back, nothing run.
func TestDMRunMembershipError(t *testing.T) {
	h := newBotH(t)
	h.tg.setMembers(map[int64]string{botAlice.ID: "member"})
	h.dm(botAlice, vlessR)
	card := h.tg.all()[1].ID
	h.dmPress(botAlice, card, "p:pk1:t:0")
	h.tg.setMembers(map[int64]string{botAlice.ID: "error"})
	h.clk.Advance(memberTTL)
	n := h.tg.count()
	h.dmPress(botAlice, card, "p:pk1:go")
	h.settle()
	got := h.tg.since(n)
	botWant(t, got, "answerCallbackQuery", "getChatMember", "sendRichMessage", "editMessageText")
	botWantDM(t, got[2], botAlice.ID, h.msg, "⚠️ Не удалось проверить, что вы в чате")
	botWantEdit2(t, got[3], botAlice.ID, card, "✅ 🇷🇺 Россия · МТС=p:pk1:t:0\n🇷🇺 Россия · Ростелеком=p:pk1:t:1\n🏠 Хаб=p:pk1:t:2\n"+
		"☑️ Все=p:pk1:all | ▶️ Проверить · 1=p:pk1:go\n✖️ Отмена=p:pk1:x", pickerTitle)
	if len(h.hub.all()) != 2 {
		t.Errorf("hub calls %v", h.hub.paths())
	}
}
