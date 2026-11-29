package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The dialogue: which updates the bot listens to, what a mention starts, and
// what each button of a picker does. Runs and the card edits are in run.go.
// State lives in memory only; a restart forgets every picker, and a press on
// one then gets "Запрос устарел".
//
// Handle never waits on the network beyond answering a press: Telegram wants
// a press answered within seconds, and the poll loop must not queue presses
// behind a slow hub. Everything else runs in goroutines that Wait covers.
//
// Logs carry update ids, chat and thread ids (a private chat, whose id is
// its user's, as "private"), picker ids and outcome codes, never the
// message text, the target, its labels or who wrote it.

type Config struct {
	Chat     int64
	Thread   int
	Admins   map[int64]bool // no limit of one run at a time
	Username string         // the bot's own, from getMe; a leading "@" is dropped
	BotID    int64          // the bot's user id, from getMe: text_mention and own cards
	Zone     *time.Location // time zone of the result footer; nil keeps cardZone
	// HostParallel: a host's checks run this many at a time (1 or 2; 0 is 2).
	HostParallel int
}

const (
	pickerTTL = 10 * time.Minute // a picker nobody presses expires
	resultTTL = 30 * time.Minute // a result keeps its buttons this long (private chats)
	// groupTTL: in the group, a finished result and its request, and a
	// help or error reply with the message it answers, are deleted after
	// this. Timers are in memory: a restart leaves what was due.
	groupTTL  = 60 * time.Second
	errorTTL  = groupTTL
	rightsTTL = 10 * time.Minute // the bot's own delete right, once asked, is trusted this long
	memberTTL = 5 * time.Minute  // whether someone is in the group, once asked, is trusted this long
	// maxMembers bounds the membership cache; expired answers go first.
	maxMembers = 4096
	// deleteTimeout bounds the delete of a message with a key, which goes
	// out even while the process stops.
	deleteTimeout = 15 * time.Second
)

type phase int

const (
	phasePicking phase = iota // the picker's buttons
	phaseRunning              // a run is editing the card
	phaseDone                 // the result with «Ещё раз» / «Другие точки»
)

// place is where the bot answers: the group's topic, or someone's private
// chat with the bot (chat id = their user id), where nothing is deleted.
type place struct {
	chat   int64
	thread int
	dm     bool
}

// logChat is a chat for the logs: a private chat's id is its user's id,
// and the logs never say who wrote.
func logChat(chat int64) any {
	if chat > 0 {
		return "private"
	}
	return chat
}

// session is one picker card and what became of it. Its fields are guarded by
// Bot.mu; ref, pl, request and ed never change, and ed has its own lock.
type session struct {
	p       *Picker
	ref     Ref
	pl      place
	replyTo int // what short replies answer: the author's message, or the card when that was deleted
	request int // the request message deleted with the result in the group; 0: none (gone already)
	phase   phase
	runs    int       // runs started: a later one cancels the deletion due after an earlier one
	touched time.Time // the last press, or the end of the last run
	result  Card      // the last result, kept to take its buttons off later
	ed      *editor
}

// membership is a cached answer of getChatMember.
type membership struct {
	ok bool
	at time.Time
}

// lookup is a getChatMember going; ok and err are set before done closes.
type lookup struct {
	done chan struct{}
	ok   bool
	err  error
}

type Bot struct {
	cfg   Config
	api   *API
	tg    *TG
	clock func() time.Time

	// Seams for tests: timers (auto-delete, paced edits), picker ids, logs.
	after  func(time.Duration, func())
	newID  func() string
	newRef func() string // inline references
	log    *slog.Logger
	// onPanic, if set, hears every recovered panic (tests).
	onPanic func(where string, r any)

	mu       sync.Mutex
	sessions map[string]*session
	running  map[int64]int // runs going, per author
	noticed  bool          // the "give me delete rights" notice was shown
	noticing bool          // ... is being sent
	rightsAt time.Time     // when the bot's delete right was last asked (zero: never)
	rightsOK bool          // ... and the answer
	members  map[int64]membership
	locked   map[int64]time.Time  // non-members last told "🔒"
	lookups  map[int64]*lookup    // membership lookups going, per person
	refs     map[string]inlineRef // inline mode: what a posted reference stands for
	refOrder []string             // ... oldest first

	seq      atomic.Uint64  // orders the states of the cards (editor.push)
	work     sync.WaitGroup // handlers and runs
	tasks    atomic.Int64   // handlers going (runs not counted)
	retrying atomic.Int32   // host runs waiting out a Retry-After (tests move the clock)
	hostPair int            // host checks at once (Config.HostParallel)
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
	b := &Bot{
		cfg: cfg, api: api, tg: tg, clock: clock,
		newID:    randomID,
		newRef:   randomRef,
		refs:     make(map[string]inlineRef),
		log:      slog.Default(),
		sessions: make(map[string]*session),
		running:  make(map[int64]int),
		members:  make(map[int64]membership),
		locked:   make(map[int64]time.Time),
		lookups:  make(map[int64]*lookup),
		hostPair: cfg.HostParallel,
	}
	if b.hostPair != 1 {
		b.hostPair = defaultHostPair
	}
	b.after = func(d time.Duration, f func()) {
		time.AfterFunc(d, func() {
			defer b.guard("timer")
			f()
		})
	}
	return b
}

// randomID names a picker in callback data. Random, not a counter: a press on
// a card from before a restart must not reach a new picker with the same id.
func randomID() string {
	var b [6]byte
	rand.Read(b[:]) // never fails
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Wait returns once every handler and run has finished; main calls it after
// the ctx given to Handle is cancelled.
func (b *Bot) Wait() { b.work.Wait() }

// guard is deferred at the top of every goroutine and loop step: a panic is
// logged (the value's type and the stack, never the value, which could carry
// message text) and swallowed, so one poison update cannot crash the process.
func guard(lg *slog.Logger, where string) {
	if r := recover(); r != nil {
		reportPanic(lg, where, r)
	}
}

func reportPanic(lg *slog.Logger, where string, r any) {
	lg.Error("panic", "where", where, "type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
}

// guard is the bot's: it also tells onPanic, which tests set to fail on a
// panic they do not expect.
func (b *Bot) guard(where string) {
	if r := recover(); r != nil {
		reportPanic(b.log, where, r)
		if b.onPanic != nil {
			b.onPanic(where, r)
		}
	}
}

// spawn runs f as a handler: counted in tasks and covered by Wait.
func (b *Bot) spawn(f func()) {
	b.work.Add(1)
	b.tasks.Add(1)
	go func() {
		defer b.work.Done()
		defer b.tasks.Add(-1)
		defer b.guard("handler")
		f()
	}()
}

// nextSeq numbers a state of a card; a higher number is a newer state.
func (b *Bot) nextSeq() uint64 { return b.seq.Add(1) }

// Handle takes one update from the poll loop. A press is answered before it
// returns; the rest goes on in goroutines under ctx, which should live as
// long as the process.
func (b *Bot) Handle(ctx context.Context, u Update) {
	switch {
	case u.Callback != nil:
		b.onPress(ctx, u.ID, u.Callback)
	case u.Message != nil && b.wanted(u.Message):
		m := u.Message
		b.spawn(func() { b.onMessage(ctx, u.ID, m) })
	case u.Inline != nil:
		q := u.Inline
		b.spawn(func() { b.onInline(ctx, u.ID, q) })
	}
}

func (b *Bot) inTopic(m *Message) bool {
	return m != nil && m.Chat.ID == b.cfg.Chat && m.Thread == b.cfg.Thread
}

// private: a message in someone's private chat with the bot, whose id is
// that person's user id.
func private(m *Message) bool {
	return m != nil && m.From != nil && m.Chat.ID > 0 && m.Chat.ID == m.From.ID &&
		(m.Chat.Type == "" || m.Chat.Type == "private")
}

// group is the topic the bot works in.
func (b *Bot) group() place { return place{chat: b.cfg.Chat, thread: b.cfg.Thread} }

// wanted: a person's message in their private chat with the bot, or one in
// the topic that mentions the bot or replies to one of the bot's own
// messages.
func (b *Bot) wanted(m *Message) bool {
	if m == nil || m.From == nil || m.From.IsBot {
		return false
	}
	if private(m) {
		return true
	}
	if !b.inTopic(m) {
		return false
	}
	text, ents := content(m)
	return b.mentioned(text, ents) || b.repliesToBot(m) || viaSelf(b, m)
}

// viaSelf: the message was posted through the bot's inline mode.
func viaSelf(b *Bot, m *Message) bool { return m.ViaBot != nil && b.isSelf(m.ViaBot) }

// member reports whether uid may use the bot in a private chat: an admin of
// the bot, or someone in the group now. Answers are cached for memberTTL;
// an error is not, and is never a yes.
func (b *Bot) member(ctx context.Context, uid int64) (bool, error) {
	if b.cfg.Admins[uid] {
		return true, nil
	}
	now := b.clock()
	b.mu.Lock()
	if a, ok := b.members[uid]; ok && now.Sub(a.at) < memberTTL {
		b.mu.Unlock()
		return a.ok, nil
	}
	// One lookup per person at a time: inline queries come per keystroke.
	if c := b.lookups[uid]; c != nil {
		b.mu.Unlock()
		select {
		case <-c.done:
			return c.ok, c.err
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	c := &lookup{done: make(chan struct{}), err: errors.New("checkbot: membership lookup failed")}
	b.lookups[uid] = c
	b.mu.Unlock()
	// Whatever happens (a panic too), the waiting ones are let go.
	defer close(c.done)
	defer func() {
		b.mu.Lock()
		delete(b.lookups, uid)
		b.mu.Unlock()
	}()
	ok, err := b.tg.Member(ctx, b.cfg.Chat, uid)
	c.ok, c.err = ok, err
	if err != nil {
		return false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.members) >= maxMembers {
		for id, a := range b.members {
			if now.Sub(a.at) >= memberTTL {
				delete(b.members, id)
			}
		}
		if len(b.members) >= maxMembers {
			clear(b.members) // a flood of strangers: asking again is cheap
		}
	}
	b.members[uid] = membership{ok: ok, at: now}
	return ok, nil
}

// repliesToBot: the message answers one of the bot's messages (a card), so it
// is addressed to the bot without a mention.
func (b *Bot) repliesToBot(m *Message) bool {
	return m.ReplyTo != nil && b.isSelf(m.ReplyTo.From)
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

// credentialed: the target itself carries a secret, whatever detect says or
// whether it can be asked. Keys (Hysteria too) and MTProxy links always do;
// a SOCKS link or a site with a login does.
func credentialed(t Target) bool {
	switch t.Kind {
	case KindShare, KindTGProxy:
		return true
	case KindTGSocks:
		_, q, _ := strings.Cut(t.Raw, "?")
		v, _ := url.ParseQuery(q)
		return v.Get("user") != "" || v.Get("pass") != ""
	case KindURL:
		u, err := url.Parse(t.Raw)
		return err == nil && u.User != nil
	}
	return false
}

// tellLocked reports whether uid, not in the group, should hear "🔒" now:
// once per memberTTL, so writing on does not make the bot write back.
func (b *Bot) tellLocked(uid int64) bool {
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if at, ok := b.locked[uid]; ok && now.Sub(at) < memberTTL {
		return false
	}
	if len(b.locked) >= maxMembers {
		for id, at := range b.locked {
			if now.Sub(at) >= memberTTL {
				delete(b.locked, id)
			}
		}
		if len(b.locked) >= maxMembers {
			clear(b.locked)
		}
	}
	b.locked[uid] = now
	return true
}

// onMessage: a mention in the topic, a reply to the bot's message, or any
// message in a private chat (from a member of the group only). The target
// comes from the message, else from the one it replies to (not the bot's
// own); then detect, the target's message deleted when it carries a secret
// (in the group), the points, and the picker.
func (b *Bot) onMessage(ctx context.Context, upd int, m *Message) {
	pl := b.group()
	if private(m) {
		pl = place{chat: m.Chat.ID, dm: true}
	}
	lg := b.log.With("update", upd, "chat", logChat(m.Chat.ID), "thread", m.Thread)
	author := *m.From
	// to is whom replies answer; in the group a reply goes after groupTTL
	// with the message it answers (to.del).
	to := addressee{pl: pl, msg: m.ID, who: &author, del: m.ID}
	if pl.dm {
		ok, err := b.member(ctx, author.ID)
		if err != nil {
			if ctx.Err() == nil {
				lg.Warn("checkbot: membership not checked", "outcome", kindNames[ErrMemberUnknown], "err", err)
				b.fail(ctx, lg, ErrMemberUnknown, 0, to)
			}
			return
		}
		if !ok {
			if b.tellLocked(author.ID) {
				b.fail(ctx, lg, ErrNotMember, 0, to)
			} else {
				lg.Debug("checkbot: not a member, told already", "outcome", kindNames[ErrNotMember])
			}
			return
		}
	}
	text, ents := content(m)
	src := m // the message with the target
	var t Target
	ok, inline := false, false
	inRef, hasRef := b.refIn(m, text)
	if hasRef {
		// Posted from inline mode: the target was kept when the query was
		// answered, and the key never appeared in the chat.
		t, inline = b.takeRef(inRef, author.ID)
		ok = inline
	}
	switch {
	case inline:
	case hasRef && viaSelf(b, m):
		// Someone else's, unknown or expired. Typed text that only looks
		// like an inline message is read as any other below.
		lg.Info("checkbot: inline reference unknown", "outcome", "ref_unknown")
		b.fail(ctx, lg, ErrNotUnderstood, 0, to)
		return
	case viaSelf(b, m):
		// The inline hint or refusal, posted: the bot's own text. In the
		// group it goes after a minute like any reply.
		lg.Debug("inline message without a reference, ignored")
		if !pl.dm {
			b.after(groupTTL, func() { b.deleteLater("inline_echo", pl.chat, m.ID) })
		}
		return
	default:
		t, ok = Extract(text, ents)
		if !ok && m.ReplyTo != nil && !b.isSelf(m.ReplyTo.From) {
			rt, re := content(m.ReplyTo)
			if t, ok = Extract(rt, re); ok {
				src = m.ReplyTo
			}
		}
	}
	if !ok {
		switch {
		case pl.dm: // /start, a greeting, a sticker
			b.reply(ctx, lg, pl, "help", HelpCardDM(), m.ID, false, 0)
		case b.mentioned(text, ents):
			b.reply(ctx, lg, pl, "help", HelpCard(), m.ID, true, m.ID)
		default:
			// A reply to a card without a target ("спасибо") is talk, not
			// a request: the help card is for a mention only.
			lg.Debug("reply to the bot without a target, ignored")
		}
		return
	}
	// hide deletes the target's message (once, in the group only); replies
	// then answer the mention, or nothing when the mention itself was
	// deleted. A delete that fails leaves the key visible, and the cards
	// say so.
	deleted, tried := false, false
	hide := func() {
		if tried || pl.dm || inline {
			return
		}
		tried = true
		deleted = b.deleteSecret(ctx, lg, src)
		to.undeleted = !deleted
		if deleted && src == m {
			to.msg, to.del = 0, 0
		}
	}
	// Credentials are known from the target itself: they go before anything
	// else is done with it, the hub's detect included.
	if credentialed(t) {
		hide()
	}
	if t.Kind == KindTGSocks || isHysteria(t) {
		// The API cannot check these; nothing is sent to it.
		kind := ErrHysteria
		if t.Kind == KindTGSocks {
			kind = ErrSocksLink
		}
		b.fail(ctx, lg, kind, 0, to)
		return
	}

	det, err := b.api.Detect(ctx, t.APITarget())
	if err != nil {
		b.apiFailed(ctx, lg, "detect", err, to)
		return
	}
	if det.Secret {
		hide()
	}
	all, err := b.api.Locations(ctx)
	if err != nil {
		b.apiFailed(ctx, lg, "locations", err, to)
		return
	}
	locs := pickerLocations(all, det)
	if len(locs) == 0 {
		b.fail(ctx, lg, ErrNoPoints, 0, to)
		return
	}

	p := &Picker{
		ID: b.newID(), Author: author, Target: t, Det: det,
		Locs: locs, Picked: make([]bool, len(locs)), Deleted: deleted, Undeleted: to.undeleted,
		Note: t.Note, At: b.clock(),
	}
	card, kb := PickerCard(p)
	ref, err := b.tg.SendCard(ctx, pl.chat, pl.thread, card, kb, to.msg)
	if err != nil {
		lg.Warn("checkbot: picker not sent", "outcome", "send_failed", "err", err)
		if deleted && ctx.Err() == nil {
			// The key is gone and nothing came instead: say something.
			b.fail(ctx, lg, ErrServiceDown, 0, to)
		}
		return
	}
	s := &session{p: p, ref: ref, pl: pl, replyTo: to.msg, request: to.del, phase: phasePicking,
		touched: b.clock(), ed: newEditor(b, ref)}
	if s.replyTo == 0 {
		s.replyTo = ref.ID
	}
	b.mu.Lock()
	b.sessions[p.ID] = s
	b.mu.Unlock()
	lg.Info("checkbot: picker sent", "outcome", "picker", "picker", p.ID, "points", len(locs),
		"secret", det.Secret, "deleted", deleted)
}

// deleteSecret deletes the message with a secret. Without the right to, the
// topic is told once per process (the notice stays: it is for the admins),
// and the check goes on. The delete goes out even when ctx ends (the
// process stops): the key must not stay because of that.
func (b *Bot) deleteSecret(ctx context.Context, lg *slog.Logger, m *Message) bool {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteTimeout)
	defer cancel()
	err := b.tg.Delete(dctx, b.cfg.Chat, m.ID)
	if errors.Is(err, ErrNotDeletable) && !b.mayDelete(dctx, lg) {
		// Telegram says "can't be deleted" also once the right is taken away.
		err = ErrNoRights
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrNotDeletable):
		// Too old to delete: no one could, rights would not help.
		lg.Warn("checkbot: message with a key can't be deleted", "outcome", "not_deletable")
	case errors.Is(err, ErrNoRights):
		lg.Warn("checkbot: may not delete the message with a key", "outcome", "no_delete_rights")
		b.mu.Lock()
		show := !b.noticed && !b.noticing
		b.noticing = b.noticing || show
		b.mu.Unlock()
		if show {
			// For the admins: it stays.
			sent := b.reply(ctx, lg, b.group(), kindNames[ErrNoDeleteRights], ErrorCard(ErrNoDeleteRights, 0, nil, false), m.ID, false, 0)
			b.mu.Lock()
			b.noticing = false
			b.noticed = b.noticed || sent
			b.mu.Unlock()
		}
	default:
		lg.Warn("checkbot: message with a key not deleted", "outcome", "delete_failed", "err", err)
	}
	return false
}

// mayDelete reports whether the bot holds the right to delete messages in
// the group, asked of Telegram at most once per rightsTTL. When it cannot be
// asked, the answer is yes: the notice is for a right known to be missing.
func (b *Bot) mayDelete(ctx context.Context, lg *slog.Logger) bool {
	now := b.clock()
	b.mu.Lock()
	if !b.rightsAt.IsZero() && now.Sub(b.rightsAt) < rightsTTL {
		defer b.mu.Unlock()
		return b.rightsOK
	}
	b.mu.Unlock()
	if b.cfg.BotID == 0 {
		return true
	}
	ok, err := b.tg.CanDelete(ctx, b.cfg.Chat, b.cfg.BotID)
	if err != nil {
		lg.Warn("checkbot: delete right not checked", "err", err)
		return true
	}
	b.mu.Lock()
	b.rightsAt, b.rightsOK = now, ok
	b.mu.Unlock()
	return ok
}

// addressee is whom a short reply answers: where, the message (0: none),
// its author (nil: no one), whether the author's key could not be deleted,
// and the message deleted with the reply in the group (0: none; a request
// whose picker is still there goes with its result instead).
type addressee struct {
	pl        place
	msg       int
	who       *User
	undeleted bool
	del       int
}

// reply posts a short card in pl answering replyTo (0: none). In the group
// a temporary one is deleted after groupTTL, and with it the message del
// (0: none). It reports whether the card went out.
func (b *Bot) reply(ctx context.Context, lg *slog.Logger, pl place, outcome string, card Card, replyTo int, temporary bool, del int) bool {
	ref, err := b.tg.SendCard(ctx, pl.chat, pl.thread, card, nil, replyTo)
	if err != nil {
		lg.Warn("checkbot: reply not sent", "outcome", outcome, "err", err)
		return false
	}
	lg.Info("checkbot: replied", "outcome", outcome)
	if temporary && !pl.dm {
		b.after(groupTTL, func() { b.deleteLater("reply", ref.Chat, ref.ID, del) })
	}
	return true
}

// deleteLater deletes the bot's message and then the one it answered (0:
// none), for the group's clean-up. A failure is a warning, without text; it
// reports whether all of them went.
func (b *Bot) deleteLater(what string, chat int64, ids ...int) bool {
	all := true
	for _, id := range ids {
		if id == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), deleteTimeout)
		err := b.tg.Delete(ctx, chat, id)
		cancel()
		if err != nil {
			all = false
			b.log.Warn("checkbot: message not deleted", "what", what, "chat", logChat(chat), "msg", id, "err", err)
		}
	}
	return all
}

func (b *Bot) fail(ctx context.Context, lg *slog.Logger, kind ErrKind, n int, to addressee) {
	card := ErrorCard(kind, n, to.who, to.undeleted)
	if to.pl.dm {
		card = DMErrorCard(kind, n)
	}
	b.reply(ctx, lg, to.pl, kindNames[kind], card, to.msg, true, to.del)
}

// apiFailed answers a failed API call, unless the process is stopping.
func (b *Bot) apiFailed(ctx context.Context, lg *slog.Logger, step string, err error, to addressee) {
	if ctx.Err() != nil {
		return
	}
	kind, n := errKind(err)
	logAPIError(lg, step, kind, err)
	b.fail(ctx, lg, kind, n, to)
}

// logAPIError: the hub down (401 among these: the token needs a look) is an
// error; a refusal is the user's target and only a warning.
func logAPIError(lg *slog.Logger, step string, kind ErrKind, err error) {
	if kind == ErrServiceDown {
		lg.Error("checkbot: checks API failed", "step", step, "outcome", kindNames[kind], "err", safeErr(err))
		return
	}
	lg.Warn("checkbot: checks API refused", "step", step, "outcome", kindNames[kind], "err", safeErr(err))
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
	ErrNotMember:      "not_member",
	ErrMemberUnknown:  "member_check_failed",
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
	edit    bool // show card/kb now
	seq     uint64
	card    Card
	kb      *Keyboard
	run     *Picker // start a run of this snapshot
	reopen  bool    // «Другие точки»: refresh the points, show the picker
	cancel  bool    // «Отмена»: delete the card
}

// onPress answers a press at once and leaves the rest to a handler.
func (b *Bot) onPress(ctx context.Context, upd int, cb *Callback) {
	// The presser's own private chat with the bot is theirs.
	own := cb.Message != nil && cb.From.ID > 0 && cb.Message.Chat.ID == cb.From.ID
	if !b.inTopic(cb.Message) && !own {
		// One of the bot's buttons on a message out of reach (older than
		// 48 hours, so Telegram sends it without its topic) still gets an
		// answer, so no spinner stays; anything else is not ours.
		if _, _, _, ok := parseData(cb.Data); ok {
			if err := b.tg.Answer(ctx, cb.ID, toastStale); err != nil {
				b.log.Warn("checkbot: press not answered", "update", upd, "err", err)
			}
			b.log.Info("checkbot: press", "update", upd, "outcome", "stale_elsewhere")
		}
		return
	}
	lg := b.log.With("update", upd, "chat", logChat(cb.Message.Chat.ID), "thread", cb.Message.Thread)
	id, action, idx, ok := parseData(cb.Data)

	var s *session
	var pr press
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		s = b.sessions[id]
		switch {
		case !ok || s == nil || s.ref.ID != cb.Message.ID || s.ref.Chat != cb.Message.Chat.ID:
			pr = press{toast: toastStale, outcome: "stale"}
		case cb.From.ID != s.p.Author.ID:
			pr = press{toast: toastNotYours, outcome: "not_author"}
		default:
			pr = b.decide(s, action, idx)
		}
	}()

	if pr.outcome != "stale" {
		lg = lg.With("picker", id)
	}
	if err := b.tg.Answer(ctx, cb.ID, pr.toast); err != nil {
		lg.Warn("checkbot: press not answered", "err", err)
	}
	lg.Info("checkbot: press", "outcome", pr.outcome)
	switch {
	case pr.edit:
		b.spawn(func() { s.ed.push(pr.seq, true, pr.card, pr.kb) })
	case pr.run != nil:
		b.work.Add(1)
		go func() {
			defer b.guard("run")
			b.run(ctx, lg, s, pr.run)
		}()
	case pr.reopen:
		b.spawn(func() { b.reopen(ctx, lg, s) })
	case pr.cancel:
		b.spawn(func() { b.cancel(ctx, lg, s) })
	}
}

// decide applies a press of the author to the session. Called with b.mu held.
func (b *Bot) decide(s *session, action string, idx int) press {
	now := b.clock()
	p := s.p
	picker := func(outcome string) press {
		card, kb := PickerCard(p)
		return press{outcome: outcome, edit: true, seq: b.nextSeq(), card: card, kb: kb}
	}
	switch {
	case action == cbHeading:
		return press{outcome: "heading"}

	case action == cbToggle && s.phase == phasePicking:
		if idx >= len(p.Locs) {
			return press{toast: toastStale, outcome: "stale"}
		}
		p.Picked[idx] = !p.Picked[idx]
		s.touched = now
		return picker("toggle")

	case action == cbAll && s.phase == phasePicking:
		// «Все» picks every point, or clears them when all are picked.
		all := p.count() < len(p.Locs)
		for i := range p.Picked {
			p.Picked[i] = all
		}
		s.touched = now
		return picker("all")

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
		s.runs++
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
// have gone offline) and the picks kept. With no point left, the result
// stays and a short reply says so; when the points cannot be fetched, the
// old ones are shown.
func (b *Bot) reopen(ctx context.Context, lg *slog.Logger, s *session) {
	all, err := b.api.Locations(ctx)
	if err != nil {
		lg.Warn("checkbot: points not refreshed, showing the old ones", "err", safeErr(err))
	}
	var card Card
	var kb *Keyboard
	var seq uint64
	noPoints := false
	var to addressee
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if err == nil {
			locs := pickerLocations(all, s.p.Det)
			if len(locs) == 0 {
				s.phase = phaseDone
				s.touched = b.clock()
				author := s.p.Author
				noPoints, to = true, addressee{pl: s.pl, msg: s.replyTo, who: &author}
				return
			}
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
		card, kb = PickerCard(s.p)
		seq = b.nextSeq()
	}()
	if noPoints {
		b.fail(ctx, lg, ErrNoPoints, 0, to)
		return
	}
	s.ed.push(seq, true, card, kb)
}

// cancel deletes the picker; if that fails, its buttons go at least.
func (b *Bot) cancel(ctx context.Context, lg *slog.Logger, s *session) {
	err := b.tg.Delete(ctx, s.ref.Chat, s.ref.ID)
	if err == nil {
		s.ed.close()
		return
	}
	lg.Warn("checkbot: picker not deleted", "err", err)
	card, seq := func() (Card, uint64) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return ExpiredCard(s.p), b.nextSeq()
	}()
	s.ed.push(seq, true, card, nil)
}

// Sweep closes what nobody uses: a picker untouched for pickerTTL turns into
// "⌛ Запрос истёк", a result older than resultTTL loses its buttons. Both
// are forgotten, so a later press gets "Запрос устарел". Runs are left alone.
// now should come from the clock given to New.
func (b *Bot) Sweep(now time.Time) {
	type closing struct {
		s       *session
		seq     uint64
		card    Card
		outcome string
	}
	var out []closing
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.pruneRefs(now, maxRefs)
		for id, s := range b.sessions {
			switch {
			case s.phase == phasePicking && now.Sub(s.touched) >= pickerTTL:
				out = append(out, closing{s, b.nextSeq(), ExpiredCard(s.p), "expired"})
			case s.phase == phaseDone && now.Sub(s.touched) >= resultTTL:
				out = append(out, closing{s, b.nextSeq(), s.result, "result_closed"})
			default:
				continue
			}
			delete(b.sessions, id)
		}
	}()
	sort.Slice(out, func(i, j int) bool { return out[i].s.ref.ID < out[j].s.ref.ID })
	for _, c := range out {
		c.s.ed.push(c.seq, true, c.card, nil)
		b.log.Info("checkbot: swept", "outcome", c.outcome, "picker", c.s.p.ID, "chat", logChat(c.s.ref.Chat))
	}
}
