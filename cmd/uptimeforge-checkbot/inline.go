package main

import (
	"context"
	"crypto/rand"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// Inline mode: "@bot <key>" in any chat. The answer is one article saying
// what will be checked, without the key; choosing it posts a short message
// that mentions the bot and carries a reference ("#k7Qm2xV9"). The bot
// keeps reference → (who, target) for inlineTTL, so when that message
// reaches it (in the topic or the person's private chat) the target comes
// from memory: the key never appears in the chat, so nothing is deleted.

const (
	inlineTTL = 10 * time.Minute // a reference is good this long
	maxRefs   = 1000             // references kept; the oldest go first
	// maxInlineQuery: Telegram cuts an inline query at 256 characters, so a
	// query that long may be a key cut short.
	maxInlineQuery = 256
	refLen         = 8
	// inlinePrefix starts every message the inline results post.
	inlinePrefix = "🔎 "
	// inlineStart is the /start parameter of the members-only button.
	inlineStart = "members"
)

type inlineRef struct {
	user   int64
	target Target
	at     time.Time
}

const refAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randomRef: letters and digits only, so Telegram reads "#ref" as one
// hashtag and nothing around it as part of it.
func randomRef() string {
	var b [refLen]byte
	rand.Read(b[:]) // never fails
	for i := range b {
		b[i] = refAlphabet[int(b[i])%len(refAlphabet)]
	}
	return string(b[:])
}

// refRe: the reference is the tail of the posted text ("… · #k7Qm2xV9"), so
// a hashtag in the label before it is never taken for it.
var refRe = regexp.MustCompile(`· #([A-Za-z0-9]{8})\s*$`)

// maxUserRefs: references kept per person, so one member typing (every
// keystroke is a query) cannot crowd the others' out.
const maxUserRefs = 5

// refIn finds the reference of a message posted from the bot's inline mode
// (sent via the bot, or in its form: "🔎 @bot … · #ref").
func (b *Bot) refIn(m *Message, text string) (string, bool) {
	if !viaSelf(b, m) && !strings.HasPrefix(text, inlinePrefix+"@") {
		return "", false
	}
	mm := refRe.FindStringSubmatch(text)
	if mm == nil {
		return "", false
	}
	return mm[1], true
}

// storeRef keeps t for uid under a new reference: expired ones and the
// oldest beyond maxRefs go first, and uid's own oldest beyond maxUserRefs.
func (b *Bot) storeRef(uid int64, t Target) string {
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneRefs(now, maxRefs-1)
	var mine []string
	for _, r := range b.refOrder {
		if b.refs[r].user == uid {
			mine = append(mine, r)
		}
	}
	for len(mine) >= maxUserRefs {
		b.dropRef(mine[0])
		mine = mine[1:]
	}
	ref := b.newRef()
	for tries := 0; tries < 8; tries++ { // a live reference is never replaced
		if _, taken := b.refs[ref]; !taken {
			break
		}
		ref = b.newRef()
	}
	if _, taken := b.refs[ref]; taken {
		b.dropRef(ref) // eight collisions in a row: the generator is broken
	}
	b.refOrder = append(b.refOrder, ref)
	b.refs[ref] = inlineRef{user: uid, target: t, at: now}
	return ref
}

// pruneRefs drops expired references and the oldest beyond keep. Called
// with b.mu held. The order is by time, so expired ones are at its front.
func (b *Bot) pruneRefs(now time.Time, keep int) {
	for len(b.refOrder) > 0 {
		r, ok := b.refs[b.refOrder[0]]
		if ok && len(b.refOrder) <= keep && now.Sub(r.at) < inlineTTL {
			return
		}
		delete(b.refs, b.refOrder[0])
		b.refOrder = b.refOrder[1:]
	}
}

// dropRef forgets ref. Called with b.mu held.
func (b *Bot) dropRef(ref string) {
	delete(b.refs, ref)
	if i := slices.Index(b.refOrder, ref); i >= 0 {
		b.refOrder = slices.Delete(b.refOrder, i, i+1)
	}
}

// takeRef is the target ref stands for, if it is uid's and not expired; an
// expired one is forgotten.
func (b *Bot) takeRef(ref string, uid int64) (Target, bool) {
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.refs[ref]
	if ok && now.Sub(r.at) >= inlineTTL {
		b.dropRef(ref)
		return Target{}, false
	}
	if !ok || r.user != uid {
		return Target{}, false
	}
	return r.target, true
}

// Inline texts.
const (
	inlineHintTitle    = "🔎 Проверю ключ, прокси, сайт или IP"
	inlineUnknownTitle = "🤔 Не понял, что проверить"
	inlineLongTitle    = "⚠️ Запрос длиннее 256 символов"
	inlineLongText     = "Telegram обрезает такой запрос, и ключ может прийти неполным. Пришлите его боту в личку."
	inlineLockButton   = "🔒 Только для участников чата"
	inlineErrorButton  = "⚠️ Не удалось проверить участие, попробуйте позже"
)

// onInline answers an inline query. Only members of the group get results;
// nothing is ever run here, only remembered.
func (b *Bot) onInline(ctx context.Context, upd int, q *InlineQuery) {
	lg := b.log.With("update", upd)
	answer := func(outcome string, arts []InlineArticle, button *InlineButton) {
		if err := b.tg.AnswerInline(ctx, q.ID, arts, button); err != nil {
			lg.Warn("checkbot: inline query not answered", "outcome", outcome, "err", err)
			return
		}
		lg.Debug("checkbot: inline answered", "outcome", outcome) // one per keystroke
	}
	ok, err := b.member(ctx, q.From.ID)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			lg.Warn("checkbot: membership not checked", "outcome", kindNames[ErrMemberUnknown], "err", err)
			answer(kindNames[ErrMemberUnknown], nil, &InlineButton{Text: inlineErrorButton, Start: inlineStart})
		}
		return
	case !ok:
		answer(kindNames[ErrNotMember], nil, &InlineButton{Text: inlineLockButton, Start: inlineStart})
		return
	}
	help := HelpCard().Plain
	query := strings.TrimSpace(q.Query)
	if query == "" {
		answer("inline_hint", []InlineArticle{{ID: "hint", Title: inlineHintTitle,
			Description: "Вставьте его после @" + b.cfg.Username, Text: help}}, nil)
		return
	}
	t, found := Extract(query, nil)
	switch {
	case !found:
		answer("inline_not_understood", []InlineArticle{{ID: "unknown", Title: inlineUnknownTitle,
			Description: "Ключ, прокси, сайт или IP после @" + b.cfg.Username, Text: help}}, nil)
		return
	case t.Kind == KindTGSocks || isHysteria(t):
		kind := ErrHysteria
		if t.Kind == KindTGSocks {
			kind = ErrSocksLink
		}
		answer("inline_"+kindNames[kind], []InlineArticle{{ID: "refused", Title: errTexts[kind],
			Text: "<b>" + errTexts[kind] + "</b>"}}, nil)
		return
	case maybeCut(q.Query, t):
		answer("inline_too_long", []InlineArticle{{ID: "long", Title: inlineLongTitle,
			Description: inlineLongText, Text: esc(inlineLongText)}}, nil)
		return
	}
	title, desc, label := inlineLabels(t)
	ref := b.storeRef(q.From.ID, t)
	// No "#" in the label (a decoded %23 in a path): the reference is the
	// only hashtag of the text.
	text := inlinePrefix + "@" + esc(b.cfg.Username) + " проверка " + esc(strings.ReplaceAll(label, "#", "")) + " · #" + ref
	answer("inline_target", []InlineArticle{{ID: ref, Title: title, Description: desc, Text: text}}, nil)
}

// maybeCut: Telegram cut the query at maxInlineQuery characters, and the
// cut may be inside the target: it runs to the end of the query and has no
// #remark (a cut remark leaves the key whole). A host is too short to cut.
func maybeCut(query string, t Target) bool {
	if len(utf16.Encode([]rune(query))) < maxInlineQuery {
		return false
	}
	if _, _, host := t.Host(); host {
		return false
	}
	return !strings.Contains(t.Raw, "#") && strings.HasSuffix(strings.TrimSpace(query), t.Raw)
}

// inlineLabels: the result's title and description and the posted label,
// from Describe and Where only: never a credential.
func inlineLabels(t Target) (title, desc, label string) {
	w := Where(t.Raw, "")
	if w == "" {
		w = "—"
	}
	if host, port, ok := t.Host(); ok {
		ports := strings.Join(hostPorts, "/")
		if port != "" && !slices.Contains(hostPorts, port) {
			ports += "/" + port
		}
		return "🖥 ICMP + порты " + ports + " + TLS · " + host, "Хост: ping, TCP и TLS с выбранных точек", "хоста · " + w
	}
	what := Describe(t.Raw, "")
	switch t.Kind {
	case KindShare:
		return "🔑 Проверить " + what + " · " + w, "Ключ не появится в чате", what + " · " + w
	case KindTGProxy:
		return "📡 MTProxy · " + w, "Секрет не появится в чате", "MTProxy · " + w
	}
	return "🌐 Сайт · " + w, "", "сайта · " + w
}
