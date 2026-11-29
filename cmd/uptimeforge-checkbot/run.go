package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"
)

// A run streams /checks into the picker's message; the editor sends a card's
// edits one at a time, in order, and paces the streaming ones.

const (
	// editEvery: at most one streaming edit of a card per this long.
	editEvery = time.Second
	// maxRun bounds a run whose stream never ends.
	maxRun = 5 * time.Minute
	// editTries: a failed edit that is the card's newest state is sent this
	// many times in all, so the final result is not lost to a hiccup.
	editTries = 3
)

func (p *Picker) clone() *Picker {
	c := *p
	c.Locs = slices.Clone(p.Locs)
	c.Picked = slices.Clone(p.Picked)
	return &c
}

// pickedIDs are the picked points' ids, in the picker's order.
func (p *Picker) pickedIDs() []string {
	var ids []string
	for i, l := range p.Locs {
		if p.picked(i) {
			ids = append(ids, l.ID)
		}
	}
	return ids
}

// run checks the snapshot's picked points and edits the card as answers
// come. The final state always reaches the card, also when the stream is cut
// or ctx ends; if the hub refused the run before any answer (429, refused
// address, hub down), the picker comes back with a short reply.
func (b *Bot) run(ctx context.Context, lg *slog.Logger, s *session, p *Picker) {
	defer b.work.Done()
	ctx, cancel := context.WithTimeout(ctx, maxRun)
	defer cancel()
	if s.pl.dm && !b.stillMember(ctx, lg, s, p) {
		return
	}
	if checks := hostChecks(p.Target); len(checks) > 0 {
		b.runHost(ctx, lg, s, p, checks)
		return
	}

	ids := p.pickedIDs()
	lines := make(map[string]Line, len(ids))
	got := 0
	// A panic below, from the first card on, must not leave the user locked
	// out or the card running: the cleanup frees the slot and shows the final
	// state. released is set, under b.mu, by the paths that do it themselves.
	released := false
	defer func() {
		if !released {
			b.panicked(s, p, func() (Card, *Keyboard) { return ResultCard(p, lines, true, b.clock()) })
		}
	}()
	card, kb := ResultCard(p, lines, false, b.clock())
	s.ed.push(b.nextSeq(), true, card, kb) // the answer to «Проверить»: at once
	done, err := b.api.Check(ctx, p.Target.APITarget(), ids, func(l Line) {
		lines[l.Location] = l
		got++
		card, kb := ResultCard(p, lines, false, b.clock())
		s.ed.push(b.nextSeq(), false, card, kb)
	})

	if err != nil && got == 0 && ctx.Err() == nil {
		b.refused(ctx, lg, s, p, err)
		released = true
		return
	}

	outcome := "done"
	switch {
	case ctx.Err() != nil:
		outcome = "stopped"
	case err != nil || !done:
		outcome = "cut"
	}
	card, kb = ResultCard(p, lines, true, b.clock())
	// Wait for the final card, so the run counts as going until it shows.
	<-s.ed.push(b.nextSeq(), false, card, kb)
	b.finished(s, p, card)
	released = true
	if err != nil {
		lg.Warn("checkbot: run ended", "outcome", outcome, "points", len(ids), "answers", got, "err", safeErr(err))
		return
	}
	lg.Info("checkbot: run ended", "outcome", outcome, "points", len(ids), "answers", got)
}

// panicked cleans up after a run that panicked: the slot is freed and the
// final state, as far as it got, shows.
func (b *Bot) panicked(s *session, p *Picker, final func() (Card, *Keyboard)) {
	b.mu.Lock()
	s.phase = phaseDone
	s.touched = b.clock()
	b.release(p.Author.ID)
	runs := s.runs
	b.mu.Unlock()
	b.dropLater(s, runs)
	defer b.guard("run cleanup")
	card, kb := final()
	b.mu.Lock()
	s.result = card
	seq := b.nextSeq()
	b.mu.Unlock()
	s.ed.push(seq, true, card, kb)
}

// stillMember: a run from a private chat goes only while its author is in
// the group (b.member, cached), as a card there lives on with each press.
// Someone who left gets the card closed as expired, the session dropped and
// the slot freed; a lookup that fails gives "try later" and the picker back.
func (b *Bot) stillMember(ctx context.Context, lg *slog.Logger, s *session, p *Picker) bool {
	ok, err := b.member(ctx, p.Author.ID)
	switch {
	case err != nil:
		lg.Warn("checkbot: membership not checked", "outcome", kindNames[ErrMemberUnknown], "err", err)
		b.backToPicker(ctx, lg, s, p, ErrMemberUnknown, 0)
		return false
	case ok:
		return true
	}
	card, seq := func() (Card, uint64) {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.sessions, s.p.ID)
		b.release(p.Author.ID)
		return ExpiredCard(s.p), b.nextSeq()
	}()
	<-s.ed.push(seq, true, card, nil)
	s.ed.close()
	lg.Info("checkbot: run refused", "outcome", kindNames[ErrNotMember], "picker", s.p.ID)
	return false
}

// refused answers a run the hub refused before any answer (429, refused
// address, hub down): the reply, then the picker back on the card, then the
// phase, so whoever sees the run over sees all of it done.
func (b *Bot) refused(ctx context.Context, lg *slog.Logger, s *session, p *Picker, err error) {
	kind, n := errKind(err)
	logAPIError(lg, "checks", kind, err)
	b.backToPicker(ctx, lg, s, p, kind, n)
}

// backToPicker ends a run that did not start: the reply, then the picker
// back on the card, then the phase.
func (b *Bot) backToPicker(ctx context.Context, lg *slog.Logger, s *session, p *Picker, kind ErrKind, n int) {
	b.fail(ctx, lg, kind, n, addressee{pl: s.pl, msg: s.replyTo, who: &p.Author})
	card, kb, seq := func() (Card, *Keyboard, uint64) {
		b.mu.Lock()
		defer b.mu.Unlock()
		card, kb := PickerCard(s.p)
		return card, kb, b.nextSeq()
	}()
	<-s.ed.push(seq, true, card, kb)
	b.mu.Lock()
	defer b.mu.Unlock()
	s.phase = phasePicking
	s.touched = b.clock()
	b.release(p.Author.ID)
}

// finished: the final card shows; the run is over.
func (b *Bot) finished(s *session, p *Picker, card Card) {
	b.mu.Lock()
	s.phase = phaseDone
	s.touched = b.clock()
	s.result = card
	b.release(p.Author.ID)
	runs := s.runs
	b.mu.Unlock()
	b.dropLater(s, runs)
}

// dropLater deletes, in the group, a finished result and its request after
// groupTTL, unless the card was used again by then (another run, or the
// picker back) or is already gone. In a private chat it stays.
func (b *Bot) dropLater(s *session, runs int) {
	if s.pl.dm {
		return
	}
	b.after(groupTTL, func() {
		b.mu.Lock()
		due := b.sessions[s.p.ID] == s && s.phase == phaseDone && s.runs == runs
		if due {
			delete(b.sessions, s.p.ID)
		}
		b.mu.Unlock()
		if !due {
			return
		}
		s.ed.close()
		outcome := "result_deleted"
		if !b.deleteLater("result", s.ref.Chat, s.ref.ID) {
			// It stays: at least without buttons that only answer "Запрос
			// устарел" now.
			outcome = "result_kept"
			ctx, cancel := context.WithTimeout(context.Background(), deleteTimeout)
			if err := b.tg.EditCard(ctx, s.ref, s.result, nil); err != nil {
				b.log.Warn("checkbot: card not edited", "chat", logChat(s.ref.Chat), "msg", s.ref.ID, "err", err)
			}
			cancel()
		}
		b.deleteLater("request", s.ref.Chat, s.request)
		b.log.Info("checkbot: result closed", "outcome", outcome, "picker", s.p.ID, "chat", logChat(s.ref.Chat))
	})
}

// hostRetryMax: a host check refused with a 429 asking to wait at most this
// long (the token's runs at once, Retry-After 2) is sent once more after
// the wait; a longer wait (the hourly limit) is reported instead.
const hostRetryMax = 5 * time.Second

// defaultHostPair: a point takes at most two public runs at once
// (public_api.point_runs), so a host's checks go two at a time; HOST_PARALLEL=1
// when the hub lowers that to one.
const defaultHostPair = 2

// runHost checks a host from the picked points: its checks two at a time
// (ICMP with 22, 80 with 443, TLS with the message's port), each pair once
// the one before is over, all of them editing one card. A refusal of the
// first pair with nothing answered is handled as for any run; a later one
// leaves the checks not run marked, with a note why, and stops there.
func (b *Bot) runHost(ctx context.Context, lg *slog.Logger, s *session, p *Picker, checks []HostCheck) {
	ids := p.pickedIDs()
	res := HostResult{Checks: checks, Lines: make([]map[string]Line, len(checks)), Skipped: make([]bool, len(checks)),
		Started: make([]bool, len(checks)), Finished: make([]bool, len(checks))}
	for i := range res.Lines {
		res.Lines[i] = map[string]Line{}
	}
	var mu sync.Mutex // res and got: two streams write them
	got := 0
	snapshot := func(done bool) (Card, *Keyboard) {
		mu.Lock()
		defer mu.Unlock()
		return HostResultCard(p, res, done, b.clock())
	}
	released := false
	defer func() {
		if !released {
			b.panicked(s, p, func() (Card, *Keyboard) { return snapshot(true) })
		}
	}()
	card, kb := snapshot(false)
	s.ed.push(b.nextSeq(), true, card, kb) // the answer to «Проверить»: at once

	var firstErr error
	cut := false
	// update changes res and pushes the card it makes; the lock is let go
	// even when drawing panics.
	update := func(change func()) {
		card, kb, seq := func() (Card, *Keyboard, uint64) {
			mu.Lock()
			defer mu.Unlock()
			change()
			card, kb := HostResultCard(p, res, false, b.clock())
			return card, kb, b.nextSeq()
		}()
		s.ed.push(seq, false, card, kb)
	}
	pair := max(b.hostPair, 1)
	for start := 0; start < len(checks) && ctx.Err() == nil; start += pair {
		end := min(start+pair, len(checks))
		errs := make([]error, end-start)
		answered := make([]int, end-start)
		mu.Lock()
		for i := start; i < end; i++ {
			res.Started[i] = true
		}
		mu.Unlock()
		// crash is the first panic of a check: raised again in the run once
		// the pair is over, so the run ends as any panicked run does.
		var crash any
		var crashMu sync.Mutex
		var wg sync.WaitGroup
		for i := start; i < end; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						reportPanic(b.log, "host check", r)
						crashMu.Lock()
						if crash == nil {
							crash = r
						}
						crashMu.Unlock()
					}
				}()
				var done bool
				answered[i-start], done, errs[i-start] = b.checkHost(ctx, checks[i].Target, ids, func(l Line) {
					update(func() {
						res.Lines[i][l.Location] = l
						got++
					})
				})
				err := errs[i-start]
				if !done && err == nil {
					errs[i-start] = errCut
				}
				if err == nil || answered[i-start] > 0 {
					// Over: its points that did not answer show ⚠️ now, not ⏳.
					update(func() { res.Finished[i] = true })
				}
			}()
		}
		wg.Wait()
		if crash != nil {
			panic(crash)
		}
		if ctx.Err() != nil {
			break
		}
		// A check the hub refused (an error before any answer) was not run;
		// one cut short shows what came, the points that did not answer ⚠️.
		refused := make([]bool, len(errs))
		var stopErr error
		for j, err := range errs {
			switch {
			case err == nil:
			case answered[j] > 0 || errors.Is(err, errCut):
				cut = true
			default:
				refused[j] = true
				if stopErr == nil {
					stopErr = err
				}
			}
		}
		if stopErr == nil {
			continue
		}
		mu.Lock()
		nothing := got == 0
		mu.Unlock()
		if start == 0 && nothing {
			b.refused(ctx, lg, s, p, stopErr)
			released = true
			return
		}
		// The rest would most likely be refused too: it is not sent.
		firstErr = stopErr
		kind, n := errKind(stopErr)
		mu.Lock()
		for i := start; i < len(checks); i++ {
			res.Skipped[i] = i >= end || refused[i-start]
		}
		res.Note = hostSkippedNote(res, kind, n)
		mu.Unlock()
		logAPIError(lg, "checks", kind, stopErr)
		break
	}

	outcome := "done"
	switch {
	case ctx.Err() != nil:
		outcome = "stopped"
	case firstErr != nil:
		outcome = "partial"
	case cut:
		outcome = "cut"
	}
	card, kb = snapshot(true)
	<-s.ed.push(b.nextSeq(), false, card, kb)
	b.finished(s, p, card)
	released = true
	mu.Lock()
	answers := got
	mu.Unlock()
	lg.Info("checkbot: run ended", "outcome", outcome, "kind", "host", "checks", len(checks), "points", len(ids), "answers", answers)
}

// errCut marks a stream that ended without {"done":true}.
var errCut = errors.New("checks API: stream cut short")

// checkHost runs one check of a host and reports how many answers came. A
// 429 before any answer that asks to wait at most hostRetryMax is waited
// out (on the bot's clock) and the check sent once more.
func (b *Bot) checkHost(ctx context.Context, target string, ids []string, each func(Line)) (int, bool, error) {
	n := 0
	count := func(l Line) { n++; each(l) }
	done, err := b.api.Check(ctx, target, ids, count)
	var rl *RateLimited
	if err == nil || n > 0 || !errors.As(err, &rl) || rl.After > hostRetryMax || ctx.Err() != nil {
		return n, done, err
	}
	if !b.wait(ctx, rl.After) {
		return n, false, ctx.Err()
	}
	done, err = b.api.Check(ctx, target, ids, count)
	return n, done, err
}

// wait waits d on the bot's clock, or until ctx ends; it reports whether
// the wait ran out.
func (b *Bot) wait(ctx context.Context, d time.Duration) bool {
	b.retrying.Add(1)
	defer b.retrying.Add(-1)
	ch := make(chan struct{})
	var once sync.Once
	b.after(d, func() { once.Do(func() { close(ch) }) })
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

// release ends a run of uid. Called with b.mu held.
func (b *Bot) release(uid int64) {
	if b.running[uid]--; b.running[uid] <= 0 {
		delete(b.running, uid)
	}
}

// editor sends the edits of one card one at a time. Each state carries a
// number from Bot.nextSeq: a state older than one already queued or sent is
// dropped, so states pushed from different goroutines cannot show out of
// order. An urgent state (the answer to a press) goes out as soon as the
// edit before it is done; a streaming one waits for editEvery since the last
// edit, and a newer state replaces the one waiting, so the newest is what
// goes out and the last one pushed always does.
type editor struct {
	b   *Bot
	ref Ref

	mu        sync.Mutex
	next      *edit     // the state waiting to be sent
	seq       uint64    // the newest state queued or sent
	last      time.Time // when the last edit (or the card itself) went out
	notBefore time.Time // Telegram asked to wait until then
	busy      bool      // a flush is sending
	waiting   bool      // a timer will look at next
	closed    bool      // the card is gone
}

type edit struct {
	card    Card
	kb      *Keyboard
	urgent  bool
	tries   int
	waiters []chan struct{} // closed once this state (or a newer one) was sent, or given up
}

// newEditor: the card was just sent, which counts as its last edit.
func newEditor(b *Bot, ref Ref) *editor { return &editor{b: b, ref: ref, last: b.clock()} }

// push queues state seq of the card. The channel closes once it, or a state
// pushed after it, has been sent or given up on.
func (e *editor) push(seq uint64, urgent bool, card Card, kb *Keyboard) <-chan struct{} {
	ch := make(chan struct{})
	e.mu.Lock()
	if e.closed || seq <= e.seq {
		e.mu.Unlock()
		close(ch)
		return ch
	}
	e.seq = seq
	ed := &edit{card: card, kb: kb, urgent: urgent, waiters: []chan struct{}{ch}}
	if e.next != nil {
		// What waited is not sent: its waiters wait for this one instead,
		// and an urgent wait stays urgent.
		ed.waiters = append(e.next.waiters, ch)
		ed.urgent = ed.urgent || e.next.urgent
	}
	e.next = ed
	start := e.schedule()
	e.mu.Unlock()
	if start {
		e.flush()
	}
	return ch
}

// schedule decides, with e.mu held, what becomes of e.next: true means the
// caller flushes now; else a timer is set, or a flush or timer already
// covers it.
func (e *editor) schedule() bool {
	if e.busy || e.next == nil {
		return false
	}
	now := e.b.clock()
	wait := e.notBefore.Sub(now)
	if !e.next.urgent {
		wait = max(wait, e.last.Add(editEvery).Sub(now))
	}
	if wait > 0 {
		if !e.waiting {
			e.waiting = true
			e.b.after(wait, e.fire)
		}
		return false
	}
	e.busy = true
	return true
}

func (e *editor) fire() {
	e.mu.Lock()
	e.waiting = false
	start := e.schedule()
	e.mu.Unlock()
	if start {
		e.flush()
	}
}

// flush sends e.next until nothing is due. Edits use their own ctx: the
// final state must show even when the process stops.
func (e *editor) flush() {
	for {
		e.mu.Lock()
		ed := e.next
		e.next = nil
		if ed == nil || e.closed {
			e.busy = false
			e.mu.Unlock()
			if ed != nil {
				ed.done()
			}
			return
		}
		e.last = e.b.clock()
		e.mu.Unlock()

		err := e.b.tg.EditCard(context.Background(), e.ref, ed.card, ed.kb)

		e.mu.Lock()
		e.busy = false
		if te := asTG(err); te != nil && te.Code == http.StatusTooManyRequests {
			// Whatever is sent next, newer state or retry, waits here for
			// retry_after, where newer states still replace it.
			e.notBefore = e.b.clock().Add(retryDelay(err))
		}
		retry := err != nil && e.next == nil && !e.closed && ed.tries+1 < editTries && retryable(err)
		if retry {
			// Still the newest state: send it again once Telegram allows.
			ed.tries++
			ed.urgent = false
			e.notBefore = e.b.clock().Add(retryDelay(err))
			e.next = ed
		}
		start := e.schedule()
		e.mu.Unlock()
		if err != nil {
			e.b.log.Warn("checkbot: card not edited", "chat", logChat(e.ref.Chat), "msg", e.ref.ID, "retry", retry, "err", err)
		}
		if !retry {
			ed.done()
		}
		if !start {
			return
		}
	}
}

// retryable: Telegram was busy or failed, or the network did; a refusal of
// the edit itself (400, 403) would fail again.
func retryable(err error) bool {
	if te := asTG(err); te != nil {
		return te.Code == http.StatusTooManyRequests || te.Code >= 500
	}
	return !errors.Is(err, context.Canceled)
}

// retryDelay is Telegram's retry_after, else editEvery.
func retryDelay(err error) time.Duration {
	if te := asTG(err); te != nil && te.RetryAfter > 0 {
		return time.Duration(te.RetryAfter) * time.Second
	}
	return editEvery
}

// close drops what waits: the card was deleted.
func (e *editor) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	if e.next != nil {
		e.next.done()
		e.next = nil
	}
}

func (ed *edit) done() {
	for _, w := range ed.waiters {
		close(w)
	}
}
