package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The dialogue: which updates the bot listens to, what a mention starts, and
// what each button of a picker does. Runs and the throttled card edits are in
// run.go. State lives in memory only; a restart forgets every picker, and a
// press on one then gets "Запрос устарел".
//
// Logs carry update ids, chat and thread ids, picker ids and outcome codes,
// never the message text, the target, its labels or who wrote it.

type Config struct {
	Chat     int64
	Thread   int
	Admins   map[int64]bool // no limit of one run at a time
	Username string         // the bot's own, from getMe; a leading "@" is dropped
	BotID    int64          // the bot's user id, from getMe: text_mention and own cards
	Zone     *time.Location // time zone of the result footer; nil keeps cardZone
}

const (
	pickerTTL = 10 * time.Minute // a picker nobody presses expires
	resultTTL = 30 * time.Minute // a result keeps its buttons this long
	errorTTL  = 60 * time.Second // short error replies are deleted after this
)

type phase int

const (
	phasePicking phase = iota // the picker's buttons
	phaseRunning              // a run is editing the card
	phaseDone                 // the result with «Ещё раз» / «Другие точки»
)

// session is one picker card and what became of it. Its fields are guarded by
// Bot.mu; ref and ed never change, and ed has its own lock.
type session struct {
	p       *Picker
	ref     Ref
	replyTo int // what short replies answer: the author's message, or the card when that was deleted
	phase   phase
	touched time.Time // the last press, or the end of the last run
	result  Card      // the last result, kept to take its buttons off later
	ed      *editor
}

type Bot struct {
	cfg   Config
	api   *API
	tg    *TG
	clock func() time.Time

	// Seams for tests: timers (auto-delete, throttled edits), picker ids, logs.
	after func(time.Duration, func())
	newID func() string
	log   *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
	running  map[int64]int // runs going, per author
	noticed  bool          // the "give me delete rights" notice was shown

	runs sync.WaitGroup
}

// New makes the bot. clock nil means time.Now.
func New(cfg Config, api *API, tg *TG, clock func() time.Time) *Bot {
	if clock == nil {
		clock = time.Now
	}
	cfg.Username = strings.TrimPrefix(strings.TrimSpace(cfg.Username), "@")
	if cfg.Zone != nil {
		cardZone = cfg.Zone
	}
	return &Bot{
		cfg: cfg, api: api, tg: tg, clock: clock,
		after:    func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		newID:    randomID,
		log:      slog.Default(),
		sessions: make(map[string]*session),
		running:  make(map[int64]int),
	}
}

// randomID names a picker in callback data. Random, not a counter: a press on
// a card from before a restart must not reach a new picker with the same id.
func randomID() string {
	var b [6]byte
	rand.Read(b[:]) // never fails
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Wait returns once every run has finished; main calls it after the ctx given
// to Handle is cancelled.
func (b *Bot) Wait() { b.runs.Wait() }

// Handle answers one update. It is meant to be called from the poll loop, one
// update at a time; runs started by a press go on in their own goroutines
// under ctx, so ctx should live as long as the process.
func (b *Bot) Handle(ctx context.Context, u Update) {
	switch {
	case u.Callback != nil:
		b.onPress(ctx, u.ID, u.Callback)
	case u.Message != nil:
		b.onMessage(ctx, u.ID, u.Message)
	}
}

func (b *Bot) inTopic(m *Message) bool {
	return m != nil && m.Chat.ID == b.cfg.Chat && m.Thread == b.cfg.Thread
}

// content is a message's text, or the caption of a photo or file.
func content(m *Message) (string, []Entity) {
	if m.Text != "" {
		return m.Text, m.Entities
	}
	return m.Caption, m.CaptionEntities
}

func (b *Bot) mentioned(text string, ents []Entity) bool {
	for _, e := range ents {
		switch e.Type {
		case "mention":
			if b.cfg.Username != "" && strings.EqualFold(EntityText(text, e), "@"+b.cfg.Username) {
				return true
			}
		case "text_mention":
			if e.User != nil && b.cfg.BotID != 0 && e.User.ID == b.cfg.BotID {
				return true
			}
		}
	}
	return false
}

func (b *Bot) isSelf(u *User) bool {
	if u == nil {
		return false
	}
	if b.cfg.BotID != 0 {
		return u.ID == b.cfg.BotID
	}
	return u.IsBot && strings.EqualFold(u.Username, b.cfg.Username)
}

func isHysteria(t Target) bool {
	if t.Kind != KindShare {
		return false
	}
	scheme, _, _ := strings.Cut(t.Raw, "://")
	scheme = strings.ToLower(scheme)
	return scheme == "hy2" || scheme == "hysteria2"
}

// onMessage: a mention in the topic. The target comes from the message, else
// from the one it replies to; then detect, the key's message deleted when it
// carries a secret, the points, and the picker.
func (b *Bot) onMessage(ctx context.Context, upd int, m *Message) {
	if !b.inTopic(m) || m.From == nil || m.From.IsBot {
		return
	}
	text, ents := content(m)
	if !b.mentioned(text, ents) {
		return
	}
	lg := b.log.With("update", upd, "chat", m.Chat.ID, "thread", m.Thread)

	src := m // the message with the target
	t, ok := Extract(text, ents)
	if !ok && m.ReplyTo != nil && !b.isSelf(m.ReplyTo.From) {
		rt, re := content(m.ReplyTo)
		if t, ok = Extract(rt, re); ok {
			src = m.ReplyTo
		}
	}
	switch {
	case !ok:
		b.reply(ctx, lg, "help", HelpCard(), m.ID, false)
		return
	case t.Kind == KindTGSocks:
		b.fail(ctx, lg, ErrSocksLink, 0, m.ID)
		return
	case isHysteria(t):
		// The API cannot check it; no need to send it the password.
		b.fail(ctx, lg, ErrHysteria, 0, m.ID)
		return
	}

	det, err := b.api.Detect(ctx, t.APITarget())
	if err != nil {
		b.apiFailed(ctx, lg, "detect", err, m.ID)
		return
	}
	deleted := det.Secret && b.deleteSecret(ctx, lg, src)
	replyTo := m.ID
	if deleted && src == m {
		replyTo = 0
	}
	all, err := b.api.Locations(ctx)
	if err != nil {
		b.apiFailed(ctx, lg, "locations", err, replyTo)
		return
	}
	locs := pickerLocations(all, det)
	if len(locs) == 0 {
		b.fail(ctx, lg, ErrNoPoints, 0, replyTo)
		return
	}

	p := &Picker{
		ID: b.newID(), Author: *m.From, Target: t, Det: det,
		Locs: locs, Picked: make([]bool, len(locs)), Deleted: deleted, Note: t.Note, At: b.clock(),
	}
	card, kb := PickerCard(p)
	ref, err := b.tg.SendCard(ctx, b.cfg.Chat, b.cfg.Thread, card, kb, replyTo)
	if err != nil {
		lg.Warn("checkbot: picker not sent", "outcome", "send_failed", "err", err)
		return
	}
	s := &session{p: p, ref: ref, replyTo: replyTo, phase: phasePicking, touched: b.clock(), ed: newEditor(b, ref)}
	if s.replyTo == 0 {
		s.replyTo = ref.ID
	}
	b.mu.Lock()
	b.sessions[p.ID] = s
	b.mu.Unlock()
	lg.Info("checkbot: picker sent", "outcome", "picker", "picker", p.ID, "points", len(locs),
		"secret", det.Secret, "deleted", deleted)
}

// deleteSecret deletes the message with a key. Without the right to, the
// topic is told once per process, and the check goes on.
func (b *Bot) deleteSecret(ctx context.Context, lg *slog.Logger, m *Message) bool {
	err := b.tg.Delete(ctx, b.cfg.Chat, m.ID)
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrNoRights):
		b.mu.Lock()
		first := !b.noticed
		b.noticed = true
		b.mu.Unlock()
		lg.Warn("checkbot: may not delete the message with a key", "outcome", "no_delete_rights")
		if first {
			b.fail(ctx, lg, ErrNoDeleteRights, 0, m.ID)
		}
	default:
		lg.Warn("checkbot: message with a key not deleted", "outcome", "delete_failed", "err", err)
	}
	return false
}

// reply posts a short card answering replyTo (0: none). A temporary one is
// deleted after errorTTL.
func (b *Bot) reply(ctx context.Context, lg *slog.Logger, outcome string, card Card, replyTo int, temporary bool) {
	ref, err := b.tg.SendCard(ctx, b.cfg.Chat, b.cfg.Thread, card, nil, replyTo)
	if err != nil {
		lg.Warn("checkbot: reply not sent", "outcome", outcome, "err", err)
		return
	}
	lg.Info("checkbot: replied", "outcome", outcome)
	if !temporary {
		return
	}
	b.after(errorTTL, func() {
		if err := b.tg.Delete(context.Background(), ref.Chat, ref.ID); err != nil {
			b.log.Warn("checkbot: error reply not deleted", "chat", ref.Chat, "msg", ref.ID, "err", err)
		}
	})
}

func (b *Bot) fail(ctx context.Context, lg *slog.Logger, kind ErrKind, n int, replyTo int) {
	b.reply(ctx, lg, kindNames[kind], ErrorCard(kind, n), replyTo, true)
}

// apiFailed answers a failed API call, unless the process is stopping.
func (b *Bot) apiFailed(ctx context.Context, lg *slog.Logger, step string, err error, replyTo int) {
	if ctx.Err() != nil {
		return
	}
	kind, n := errKind(err)
	if kind == ErrServiceDown {
		// 401 is among these: the token needs a look.
		lg.Error("checkbot: checks API failed", "step", step, "err", safeErr(err))
	}
	b.fail(ctx, lg, kind, n, replyTo)
}

// errKind maps an API error to the reply people see.
func errKind(err error) (ErrKind, int) {
	var rl *RateLimited
	if errors.As(err, &rl) {
		return ErrRateLimited, int(math.Ceil(rl.After.Seconds()))
	}
	var ae *APIError
	if errors.As(err, &ae) {
		switch {
		case ae.IsHysteria():
			return ErrHysteria, 0
		case ae.IsRefusedAddr():
			return ErrRefusedAddr, 0
		case ae.IsNotUnderstood():
			return ErrNotUnderstood, 0
		case ae.IsNoLocation():
			return ErrNoPoints, 0
		}
	}
	return ErrServiceDown, 0
}

// safeErr is an error for the logs: an APIError by its status only, as its
// message is the hub's text, which is not ours to vouch for.
func safeErr(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return "checks API: status " + strconv.Itoa(ae.Status)
	}
	return err.Error()
}

var kindNames = map[ErrKind]string{
	ErrNotUnderstood:  "not_understood",
	ErrHysteria:       "hysteria",
	ErrSocksLink:      "socks_link",
	ErrRefusedAddr:    "refused_addr",
	ErrRateLimited:    "rate_limited",
	ErrServiceDown:    "service_down",
	ErrNoPoints:       "no_points",
	ErrBusy:           "busy",
	ErrNoDeleteRights: "no_delete_rights_notice",
}

// ---- buttons ----

// parseData reads "p:<id>:<action>" and "p:<id>:t:<index>".
func parseData(data string) (id, action string, idx int, ok bool) {
	parts := strings.Split(data, ":")
	if len(parts) < 3 || parts[0] != "p" || parts[1] == "" {
		return "", "", 0, false
	}
	id, action = parts[1], parts[2]
	switch {
	case action == cbToggle && len(parts) == 4:
		n, err := strconv.Atoi(parts[3])
		if err != nil || n < 0 {
			return "", "", 0, false
		}
		idx = n
	case action == cbToggle || len(parts) != 3:
		return "", "", 0, false
	}
	return id, action, idx, true
}

// press is what a button press leads to, worked out under the lock and done
// after it: Telegram and the API are never called with Bot.mu held.
type press struct {
	toast   string
	outcome string
	edit    bool // push card/kb to the card
	card    Card
	kb      *Keyboard
	run     *Picker // start a run of this snapshot
	reopen  bool    // «Другие точки»: refresh the points, show the picker
	cancel  bool    // «Отмена»: delete the card
}

func (b *Bot) onPress(ctx context.Context, upd int, cb *Callback) {
	if !b.inTopic(cb.Message) {
		return
	}
	lg := b.log.With("update", upd, "chat", cb.Message.Chat.ID, "thread", cb.Message.Thread)
	id, action, idx, ok := parseData(cb.Data)

	b.mu.Lock()
	s := b.sessions[id]
	var pr press
	switch {
	case !ok || s == nil || s.ref.ID != cb.Message.ID:
		pr = press{toast: toastStale, outcome: "stale"}
	case cb.From.ID != s.p.Author.ID:
		pr = press{toast: toastNotYours, outcome: "not_author"}
	default:
		pr = b.decide(s, action, idx)
	}
	b.mu.Unlock()

	if s != nil && pr.outcome != "stale" {
		lg = lg.With("picker", id)
	}
	if err := b.tg.Answer(ctx, cb.ID, pr.toast); err != nil {
		lg.Warn("checkbot: press not answered", "err", err)
	}
	lg.Info("checkbot: press", "outcome", pr.outcome)
	switch {
	case pr.edit:
		s.ed.push(pr.card, pr.kb)
	case pr.run != nil:
		b.runs.Add(1)
		go b.run(ctx, lg, s, pr.run)
	case pr.reopen:
		b.reopen(ctx, lg, s)
	case pr.cancel:
		b.cancel(ctx, lg, s)
	}
}

// decide applies a press of the author to the session. Called with b.mu held.
func (b *Bot) decide(s *session, action string, idx int) press {
	now := b.clock()
	p := s.p
	switch {
	case action == cbHeading:
		return press{outcome: "heading"}

	case action == cbToggle && s.phase == phasePicking:
		if idx >= len(p.Locs) {
			return press{toast: toastStale, outcome: "stale"}
		}
		p.Picked[idx] = !p.Picked[idx]
		s.touched = now
		card, kb := PickerCard(p)
		return press{outcome: "toggle", edit: true, card: card, kb: kb}

	case action == cbAll && s.phase == phasePicking:
		// «Все» picks every point, or clears them when all are picked.
		all := p.count() < len(p.Locs)
		for i := range p.Picked {
			p.Picked[i] = all
		}
		s.touched = now
		card, kb := PickerCard(p)
		return press{outcome: "all", edit: true, card: card, kb: kb}

	case action == cbGo && s.phase == phasePicking, action == cbAgain && s.phase == phaseDone:
		if p.count() == 0 {
			return press{toast: toastPickFirst, outcome: "pick_first"}
		}
		uid := p.Author.ID
		if b.running[uid] > 0 && !b.cfg.Admins[uid] {
			return press{toast: toastBusy, outcome: "busy"}
		}
		b.running[uid]++
		s.phase = phaseRunning
		return press{outcome: "run", run: p.clone()}

	case action == cbMore && s.phase == phaseDone:
		s.phase = phasePicking
		s.touched = now
		return press{outcome: "more", reopen: true}

	case action == cbCancel && s.phase == phasePicking:
		delete(b.sessions, p.ID)
		return press{outcome: "cancel", cancel: true}
	}
	// A button the card no longer shows (pressed twice, or during a run).
	return press{outcome: "ignored"}
}

// reopen shows the picker again after a result, with fresh points (some may
// have gone offline) and the picks kept.
func (b *Bot) reopen(ctx context.Context, lg *slog.Logger, s *session) {
	all, err := b.api.Locations(ctx)
	if err != nil {
		lg.Warn("checkbot: points not refreshed, showing the old ones", "err", safeErr(err))
	}
	b.mu.Lock()
	if locs := pickerLocations(all, s.p.Det); err == nil && len(locs) > 0 {
		picked := map[string]bool{}
		for i, l := range s.p.Locs {
			picked[l.ID] = s.p.picked(i)
		}
		s.p.Locs, s.p.Picked = locs, make([]bool, len(locs))
		for i, l := range locs {
			s.p.Picked[i] = picked[l.ID]
		}
	}
	s.touched = b.clock()
	card, kb := PickerCard(s.p)
	b.mu.Unlock()
	s.ed.push(card, kb)
}

// cancel deletes the picker; if that fails, its buttons go at least.
func (b *Bot) cancel(ctx context.Context, lg *slog.Logger, s *session) {
	err := b.tg.Delete(ctx, s.ref.Chat, s.ref.ID)
	if err == nil {
		s.ed.close()
		return
	}
	lg.Warn("checkbot: picker not deleted", "err", err)
	b.mu.Lock()
	card := ExpiredCard(s.p)
	b.mu.Unlock()
	s.ed.push(card, nil)
}

// Sweep closes what nobody uses: a picker untouched for pickerTTL turns into
// "⌛ Запрос истёк", a result older than resultTTL loses its buttons. Both
// are forgotten, so a later press gets "Запрос устарел". Runs are left alone.
func (b *Bot) Sweep(now time.Time) {
	type closing struct {
		s       *session
		card    Card
		outcome string
	}
	var out []closing
	b.mu.Lock()
	for id, s := range b.sessions {
		switch {
		case s.phase == phasePicking && now.Sub(s.touched) >= pickerTTL:
			out = append(out, closing{s, ExpiredCard(s.p), "expired"})
		case s.phase == phaseDone && now.Sub(s.touched) >= resultTTL:
			out = append(out, closing{s, s.result, "result_closed"})
		default:
			continue
		}
		delete(b.sessions, id)
	}
	b.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].s.ref.ID < out[j].s.ref.ID })
	for _, c := range out {
		c.s.ed.push(c.card, nil)
		b.log.Info("checkbot: swept", "outcome", c.outcome, "picker", c.s.p.ID, "chat", c.s.ref.Chat)
	}
}
