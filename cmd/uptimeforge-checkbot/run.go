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

	ids := p.pickedIDs()
	lines := make(map[string]Line, len(ids))
	got := 0
	// A panic below, from the first card on, must not leave the user locked
	// out or the card running: the cleanup frees the slot and shows the final
	// state. released is set, under b.mu, by the paths that do it themselves.
	released := false
	defer func() {
		if released {
			return
		}
		b.mu.Lock()
		s.phase = phaseDone
		s.touched = b.clock()
		b.release(p.Author.ID)
		b.mu.Unlock()
		func() {
			defer b.guard("run cleanup")
			card, kb := ResultCard(p, lines, true, b.clock())
			b.mu.Lock()
			s.result = card
			seq := b.nextSeq()
			b.mu.Unlock()
			s.ed.push(seq, true, card, kb)
		}()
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
		kind, n := errKind(err)
		logAPIError(lg, "checks", kind, err)
		// The reply, then the picker back on the card, then the phase:
		// whoever sees the run over sees all of it done.
		b.fail(ctx, lg, kind, n, addressee{msg: s.replyTo, who: &p.Author})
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
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		s.phase = phaseDone
		s.touched = b.clock()
		s.result = card
		b.release(p.Author.ID)
		released = true
	}()
	if err != nil {
		lg.Warn("checkbot: run ended", "outcome", outcome, "points", len(ids), "answers", got, "err", safeErr(err))
		return
	}
	lg.Info("checkbot: run ended", "outcome", outcome, "points", len(ids), "answers", got)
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
			e.b.log.Warn("checkbot: card not edited", "chat", e.ref.Chat, "msg", e.ref.ID, "retry", retry, "err", err)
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
