package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
)

// Client for the Telegram Bot API: long polling, cards sent as rich messages
// with a plain-HTML fallback, edits, deletes and callback answers.

const (
	defaultTGBase = "https://api.telegram.org"

	// longPoll is how long getUpdates waits server side for an update.
	longPoll = 50 * time.Second
	// maxTGBody caps a Bot API answer (100 updates fit easily).
	maxTGBody = 16 << 20
	// maxRetryWait: a 429 asking to wait longer than this is returned to the
	// caller instead of being waited out; a person is waiting for the card.
	maxRetryWait = 60
)

// The HTTP call of getUpdates must outlive the long poll; the other calls are
// short. Vars so tests can shorten them.
var (
	updatesTimeout = longPoll + 20*time.Second
	callTimeout    = 30 * time.Second
	// answerTimeout: a press answer shows within seconds or is no use, and
	// the poll loop waits for it.
	answerTimeout = 5 * time.Second
	// retryUnit is one second of retry_after.
	retryUnit = time.Second
)

type TG struct {
	Token, Base string
	HTTP        *http.Client
	// Now and Sleep are the clock of the flood gate and the 429 retry
	// (tests); nil means real time. Sleep returns ctx's error if it ends first.
	Now   func() time.Time
	Sleep func(context.Context, time.Duration) error

	// richOff is set once the server shows it has no rich messages at all.
	richOff atomic.Bool

	// plain holds cards sent rich whose rich edit was refused: they are
	// edited plain from then on. Bounded; plainOrder drops the oldest.
	mu         sync.Mutex
	plain      map[msgKey]struct{}
	plainOrder []msgKey

	// flood: per chat, the time before which Telegram's last 429 asked to
	// send it nothing. Every call to that chat waits for it, not only the
	// refused one: any call before then is refused again.
	floodMu sync.Mutex
	flood   map[int64]time.Time
}

type msgKey struct {
	chat int64
	id   int
}

// maxPlainRefs bounds the plain set; a card edited long after 1000 others
// were refused is long finished.
const maxPlainRefs = 1000

// Card is one card in both renderings: Rich for sendRichMessage, Plain (HTML
// for parse_mode) when rich is refused.
type Card struct{ Rich, Plain string }

// Ref points at a sent card; Rich says how it was sent, so edits go the same way.
type Ref struct {
	Chat int64
	ID   int
	Rich bool
}

type User struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	IsBot     bool   `json:"is_bot"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"` // "private", "group", "supergroup", "channel"
}

// Entity offsets and lengths are in UTF-16 code units; use EntityText.
type Entity struct {
	Type   string `json:"type"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	URL    string `json:"url"`
	User   *User  `json:"user"`
}

type Message struct {
	ID              int      `json:"message_id"`
	Thread          int      `json:"message_thread_id"`
	Chat            Chat     `json:"chat"`
	From            *User    `json:"from"`
	Text            string   `json:"text"`
	Caption         string   `json:"caption"`
	Entities        []Entity `json:"entities"`
	CaptionEntities []Entity `json:"caption_entities"`
	ReplyTo         *Message `json:"reply_to_message"`
	ViaBot          *User    `json:"via_bot"` // posted through that bot's inline mode
}

// InlineQuery is what someone types after "@bot " in any chat.
type InlineQuery struct {
	ID    string `json:"id"`
	From  User   `json:"from"`
	Query string `json:"query"`
}

// InlineArticle is one result of an inline query; Text (HTML) is what
// choosing it posts.
type InlineArticle struct {
	ID, Title, Description, Text string
}

// InlineButton is shown above the results; it opens the bot's private chat
// with /start <Start>.
type InlineButton struct{ Text, Start string }

type Callback struct {
	ID      string   `json:"id"`
	Data    string   `json:"data"`
	From    User     `json:"from"`
	Message *Message `json:"message"`
}

type Update struct {
	ID       int          `json:"update_id"`
	Message  *Message     `json:"message"`
	Callback *Callback    `json:"callback_query"`
	Inline   *InlineQuery `json:"inline_query"`
}

type Button struct{ Text, Data string }

type Keyboard struct{ Rows [][]Button }

// MarshalJSON gives the Bot API's InlineKeyboardMarkup.
func (k Keyboard) MarshalJSON() ([]byte, error) {
	type button struct {
		Text string `json:"text"`
		Data string `json:"callback_data"`
	}
	rows := make([][]button, 0, len(k.Rows))
	for _, r := range k.Rows {
		row := make([]button, 0, len(r))
		for _, b := range r {
			row = append(row, button{b.Text, b.Data})
		}
		rows = append(rows, row)
	}
	return json.Marshal(struct {
		Rows [][]button `json:"inline_keyboard"`
	}{rows})
}

// markup is what reply_markup carries in an edit: a nil keyboard removes the
// buttons, which takes an explicitly empty one.
func markup(kb *Keyboard) Keyboard {
	if kb == nil {
		return Keyboard{}
	}
	return *kb
}

// TGError is a Bot API refusal ({"ok":false}).
type TGError struct {
	Method      string
	Code        int
	Description string
	RetryAfter  int
}

func (e *TGError) Error() string {
	return fmt.Sprintf("telegram: %s: %d %s", e.Method, e.Code, e.Description)
}

func (e *TGError) has(s string) bool {
	return strings.Contains(strings.ToLower(e.Description), s)
}

// ErrNoRights: the bot has no right to delete messages in the chat.
var ErrNoRights = errors.New("telegram: no rights to delete the message")

// ErrNotDeletable: this one message cannot be deleted (older than 48 hours,
// a service message), whatever the bot's rights.
var ErrNotDeletable = errors.New("telegram: the message can't be deleted")

func asTG(err error) *TGError {
	var te *TGError
	if errors.As(err, &te) {
		return te
	}
	return nil
}

func (t *TG) client() *http.Client {
	if t.HTTP != nil {
		return t.HTTP
	}
	return defaultTGHTTP
}

// No overall timeout here: each call sets its own through ctx, and the long
// poll needs more than a short call.
var defaultTGHTTP = &http.Client{Transport: &http.Transport{
	Proxy:               http.ProxyFromEnvironment,
	DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout: 10 * time.Second,
	MaxIdleConns:        4,
	IdleConnTimeout:     90 * time.Second,
}}

func (t *TG) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *TG) sleep(ctx context.Context, d time.Duration) error {
	if t.Sleep != nil {
		return t.Sleep(ctx, d)
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}

// call runs a method about chat (0: about no chat, getMe and getUpdates)
// behind the chat's flood gate, and retries once after a 429, which closes
// the gate for retry_after.
func (t *TG) call(ctx context.Context, method string, chat int64, params any, timeout time.Duration, out any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	for try := 0; ; try++ {
		if err := t.waitFlood(ctx, method, chat); err != nil {
			return err
		}
		err = t.callOnce(ctx, method, body, timeout, out)
		te := asTG(err)
		if te == nil || te.Code != http.StatusTooManyRequests {
			return err
		}
		t.holdFlood(chat, time.Duration(max(te.RetryAfter, 1))*retryUnit)
		if try > 0 || te.RetryAfter > maxRetryWait {
			return err
		}
	}
}

// waitFlood waits until the chat's gate opens. A gate further off than
// maxRetryWait is not waited out: the call fails at once with the 429
// Telegram would give it.
func (t *TG) waitFlood(ctx context.Context, method string, chat int64) error {
	t.floodMu.Lock()
	until, ok := t.flood[chat]
	t.floodMu.Unlock()
	if !ok {
		return nil
	}
	wait := until.Sub(t.now())
	switch {
	case wait <= 0:
		return nil
	case wait > maxRetryWait*retryUnit:
		secs := int((wait + retryUnit - 1) / retryUnit)
		return &TGError{Method: method, Code: http.StatusTooManyRequests,
			Description: "Too Many Requests: an earlier retry_after is not over", RetryAfter: secs}
	}
	return t.sleep(ctx, wait)
}

// holdFlood closes the chat's gate for d from now, never shortening it.
// Gates already open are dropped, so the map only holds chats on hold.
func (t *TG) holdFlood(chat int64, d time.Duration) {
	now := t.now()
	t.floodMu.Lock()
	defer t.floodMu.Unlock()
	if t.flood == nil {
		t.flood = make(map[int64]time.Time)
	}
	for c, until := range t.flood {
		if !until.After(now) {
			delete(t.flood, c)
		}
	}
	if until := now.Add(d); until.After(t.flood[chat]) {
		t.flood[chat] = until
	}
}

func (t *TG) callOnce(ctx context.Context, method string, body []byte, timeout time.Duration, out any) error {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	base := t.Base
	if base == "" {
		base = defaultTGBase
	}
	// The URL holds the token: it must never reach an error or a log.
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, strings.TrimRight(base, "/")+"/bot"+t.Token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram: bad Bot API base URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("telegram: %s: %w", method, err)
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		ErrorCode   int             `json:"error_code"`
		Description string          `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTGBody)).Decode(&r); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("telegram: %s: HTTP %d: unreadable answer", method, resp.StatusCode)
	}
	if !r.OK {
		code := r.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &TGError{Method: method, Code: code, Description: r.Description, RetryAfter: r.Parameters.RetryAfter}
	}
	if out != nil {
		if err := json.Unmarshal(r.Result, out); err != nil {
			return fmt.Errorf("telegram: %s: unexpected result: %w", method, err)
		}
	}
	return nil
}

func (t *TG) Me(ctx context.Context) (User, error) {
	var u User
	err := t.call(ctx, "getMe", 0, struct{}{}, callTimeout, &u)
	return u, err
}

// Updates long-polls for messages and button presses from offset on.
func (t *TG) Updates(ctx context.Context, offset int) ([]Update, error) {
	var ups []Update
	err := t.call(ctx, "getUpdates", 0, map[string]any{
		"offset":          offset,
		"timeout":         int(longPoll / time.Second),
		"allowed_updates": []string{"message", "callback_query", "inline_query"},
	}, updatesTimeout, &ups)
	return ups, err
}

// SendCard posts a card as a rich message, or as plain HTML when the server
// refuses the rich form or the card has none. replyTo > 0 replies to that
// message (and still sends if it is gone).
func (t *TG) SendCard(ctx context.Context, chat int64, thread int, card Card, kb *Keyboard, replyTo int) (Ref, error) {
	p := map[string]any{"chat_id": chat}
	if thread != 0 {
		p["message_thread_id"] = thread
	}
	if replyTo > 0 {
		p["reply_parameters"] = map[string]any{"message_id": replyTo, "allow_sending_without_reply": true}
	}
	if kb != nil {
		p["reply_markup"] = *kb
	}
	var msg struct {
		ID int `json:"message_id"`
	}
	if card.Rich != "" && !t.richOff.Load() {
		p["rich_message"] = map[string]any{"html": card.Rich}
		err := t.call(ctx, "sendRichMessage", chat, p, callTimeout, &msg)
		if err == nil {
			return Ref{Chat: chat, ID: msg.ID, Rich: true}, nil
		}
		if !t.richRefused(err) {
			return Ref{}, err
		}
		delete(p, "rich_message")
	}
	p["text"] = plainText(card)
	p["parse_mode"] = "HTML"
	p["link_preview_options"] = map[string]any{"is_disabled": true}
	if err := t.call(ctx, "sendMessage", chat, p, callTimeout, &msg); err != nil {
		return Ref{}, err
	}
	return Ref{Chat: chat, ID: msg.ID}, nil
}

// richRefused reports whether the server said no to the rich form itself
// (400: this content; 404: no such method), so plain HTML is the way. A 404
// or a description naming the method switches rich off for the process.
func (t *TG) richRefused(err error) bool {
	te := asTG(err)
	if te == nil || (te.Code != http.StatusBadRequest && te.Code != http.StatusNotFound) {
		return false
	}
	if te.Code == http.StatusNotFound || te.has("method") {
		if !t.richOff.Swap(true) {
			slog.Warn("telegram: this Bot API server has no rich messages, sending plain HTML", "code", te.Code, "description", te.Description)
		}
		return true
	}
	slog.Warn("telegram: rich message refused, sent as plain HTML", "code", te.Code, "description", te.Description)
	return true
}

// EditCard edits a card the way it was sent. A nil kb removes the buttons;
// an edit that changes nothing is not an error.
//
// A rich card whose rich edit is refused is edited plain instead, and stays
// plain: the result card is edited many times and its final state must show.
// With rich switched off for the process, rich cards are edited plain too.
func (t *TG) EditCard(ctx context.Context, ref Ref, card Card, kb *Keyboard) error {
	p := map[string]any{"chat_id": ref.Chat, "message_id": ref.ID, "reply_markup": markup(kb)}
	if ref.Rich && !t.richOff.Load() && !t.isPlain(ref) {
		p["rich_message"] = map[string]any{"html": card.Rich}
		err := t.call(ctx, "editMessageText", ref.Chat, p, callTimeout, nil)
		if !t.richEditRefused(err) {
			return ignoreNotModified(err)
		}
		t.markPlain(ref)
		delete(p, "rich_message")
	}
	p["text"] = plainText(card)
	p["parse_mode"] = "HTML"
	p["link_preview_options"] = map[string]any{"is_disabled": true}
	return ignoreNotModified(t.call(ctx, "editMessageText", ref.Chat, p, callTimeout, nil))
}

func ignoreNotModified(err error) error {
	if te := asTG(err); te != nil && te.Code == http.StatusBadRequest && te.has("message is not modified") {
		return nil
	}
	return err
}

// richEditRefused: a 400 on a rich edit that is about the rich content, not
// about the message (unchanged, gone, too old to edit), where a plain edit
// would fail the same way.
func (t *TG) richEditRefused(err error) bool {
	te := asTG(err)
	if te == nil || te.Code != http.StatusBadRequest ||
		te.has("message is not modified") || te.has("message to edit not found") || te.has("message can't be edited") {
		return false
	}
	if te.has("method") && !t.richOff.Swap(true) {
		slog.Warn("telegram: this Bot API server has no rich messages, sending plain HTML", "code", te.Code, "description", te.Description)
		return true
	}
	slog.Warn("telegram: rich edit refused, edited as plain HTML", "code", te.Code, "description", te.Description)
	return true
}

func (t *TG) markPlain(ref Ref) {
	k := msgKey{ref.Chat, ref.ID}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.plain == nil {
		t.plain = make(map[msgKey]struct{})
	}
	if _, ok := t.plain[k]; ok {
		return
	}
	if len(t.plainOrder) >= maxPlainRefs {
		delete(t.plain, t.plainOrder[0])
		t.plainOrder = t.plainOrder[1:]
	}
	t.plain[k] = struct{}{}
	t.plainOrder = append(t.plainOrder, k)
}

func (t *TG) isPlain(ref Ref) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.plain[msgKey{ref.Chat, ref.ID}]
	return ok
}

// plainText is the card's plain rendering. A card without one gets its rich
// HTML with the tags stripped (entities stay: parse_mode is HTML), so the
// plain forms never carry an empty text, which Telegram refuses.
func plainText(card Card) string {
	if card.Plain != "" {
		return card.Plain
	}
	var b strings.Builder
	s := card.Rich
	for s != "" {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		j := strings.IndexByte(s[i:], '>')
		if j < 0 { // a stray "<": escape it, the text is parsed as HTML
			b.WriteString("&lt;")
			s = s[i+1:]
			continue
		}
		tag := strings.ToLower(strings.TrimSpace(s[i+1 : i+j]))
		s = s[i+j+1:]
		closing := strings.HasPrefix(tag, "/")
		name, _, _ := strings.Cut(strings.Trim(tag, "/ "), " ")
		switch {
		case name == "br":
			b.WriteByte('\n')
		case closing && (name == "td" || name == "th"):
			b.WriteByte(' ')
		case closing && (name == "h3" || name == "p" || name == "tr" || name == "table" || name == "blockquote" || name == "footer"):
			b.WriteByte('\n')
		}
	}
	var lines []string
	for l := range strings.SplitSeq(b.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return "…"
	}
	return strings.Join(lines, "\n")
}

// Delete removes a message. ErrNoRights when the bot lacks the right,
// ErrNotDeletable when this message cannot go (too old); a message that is
// already gone counts as deleted.
func (t *TG) Delete(ctx context.Context, chat int64, msg int) error {
	err := t.call(ctx, "deleteMessage", chat, map[string]any{"chat_id": chat, "message_id": msg}, callTimeout, nil)
	te := asTG(err)
	if te == nil || te.Code != http.StatusBadRequest {
		return err
	}
	switch {
	case te.has("not enough rights"):
		return ErrNoRights
	case te.has("can't be deleted"):
		return ErrNotDeletable
	case te.has("message to delete not found"):
		return nil
	}
	return err
}

// CanDelete reports whether user (the bot itself) may delete others'
// messages in chat: the creator may, an admin with can_delete_messages may.
func (t *TG) CanDelete(ctx context.Context, chat, user int64) (bool, error) {
	var m struct {
		Status    string `json:"status"`
		CanDelete bool   `json:"can_delete_messages"`
	}
	if err := t.call(ctx, "getChatMember", chat, map[string]any{"chat_id": chat, "user_id": user}, callTimeout, &m); err != nil {
		return false, err
	}
	return m.Status == "creator" || (m.Status == "administrator" && m.CanDelete), nil
}

// memberGate is the flood gate of membership lookups: not a chat id (0 is
// getMe's and getUpdates'), so a 429 on many lookups at once holds neither
// the group's cards nor the poll.
const memberGate = math.MinInt64

// Member reports whether user is in chat now: its creator, an admin, a
// member, or restricted but still a member. A user Telegram does not know
// in the chat at all is not a member; any other failure is an error.
func (t *TG) Member(ctx context.Context, chat, user int64) (bool, error) {
	var m struct {
		Status   string `json:"status"`
		IsMember bool   `json:"is_member"`
	}
	err := t.call(ctx, "getChatMember", memberGate, map[string]any{"chat_id": chat, "user_id": user}, callTimeout, &m)
	if te := asTG(err); te != nil && te.Code == http.StatusBadRequest &&
		(te.has("user not found") || te.has("member not found") || te.has("participant_id_invalid")) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch m.Status {
	case "creator", "administrator", "member":
		return true, nil
	case "restricted":
		return m.IsMember, nil
	}
	return false, nil
}

// Answer answers a button press; a non-empty text shows as a toast. It goes
// out once, under answerTimeout, outside the flood gate and without waiting
// out a 429: the poll loop waits for it, and a late answer is no use.
func (t *TG) Answer(ctx context.Context, callbackID, text string) error {
	p := map[string]any{"callback_query_id": callbackID}
	if text != "" {
		p["text"] = text
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return t.callOnce(ctx, "answerCallbackQuery", body, answerTimeout, nil)
}

// AnswerInline answers an inline query: personal and not cached (each
// answer carries its own reference), with an optional button. Like Answer
// it goes out once, outside the flood gate: a late answer is no use.
func (t *TG) AnswerInline(ctx context.Context, queryID string, arts []InlineArticle, button *InlineButton) error {
	results := make([]map[string]any, 0, len(arts))
	for _, a := range arts {
		r := map[string]any{
			"type": "article", "id": a.ID, "title": a.Title,
			"input_message_content": map[string]any{
				"message_text": a.Text, "parse_mode": "HTML",
				"link_preview_options": map[string]any{"is_disabled": true},
			},
		}
		if a.Description != "" {
			r["description"] = a.Description
		}
		results = append(results, r)
	}
	p := map[string]any{"inline_query_id": queryID, "results": results, "cache_time": 0, "is_personal": true}
	if button != nil {
		p["button"] = map[string]any{"text": button.Text, "start_parameter": button.Start}
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return t.callOnce(ctx, "answerInlineQuery", body, answerTimeout, nil)
}

// EntityText is the part of text an entity covers. Telegram counts offsets in
// UTF-16 code units, so emoji and other astral characters before the entity
// shift it. An entity out of range gives "".
func EntityText(text string, e Entity) string {
	u := utf16.Encode([]rune(text))
	if e.Offset < 0 || e.Length <= 0 || e.Offset > len(u) || e.Length > len(u)-e.Offset {
		return ""
	}
	return string(utf16.Decode(u[e.Offset : e.Offset+e.Length]))
}
