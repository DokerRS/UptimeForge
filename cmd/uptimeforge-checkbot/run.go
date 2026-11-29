package main

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// A run streams /checks into the picker's message, and the editor keeps the
// edits of one card within Telegram's pace.

const (
	// editEvery: at most one edit of a card per this long.
	editEvery = time.Second
	// maxRun bounds a run whose stream never ends.
	maxRun = 5 * time.Minute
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
	defer b.runs.Done()
	ctx, cancel := context.WithTimeout(ctx, maxRun)
	defer cancel()

	ids := p.pickedIDs()
	lines := make(map[string]Line, len(ids))
	card, kb := ResultCard(p, lines, false, b.clock())
	s.ed.push(card, kb)
	got := 0
	done, err := b.api.Check(ctx, p.Target.APITarget(), ids, func(l Line) {
		lines[l.Location] = l
		got++
		card, kb := ResultCard(p, lines, false, b.clock())
		s.ed.push(card, kb)
	})

	if err != nil && got == 0 && ctx.Err() == nil {
		kind, n := errKind(err)
		lg.Warn("checkbot: run refused", "outcome", kindNames[kind], "err", safeErr(err))
		// The reply first, then the picker, then the phase: whoever sees the
		// run over sees all of it done.
		b.fail(ctx, lg, kind, n, s.replyTo)
		b.mu.Lock()
		card, kb := PickerCard(s.p)
		b.mu.Unlock()
		s.ed.push(card, kb)
		b.mu.Lock()
		s.phase = phasePicking
		s.touched = b.clock()
		b.release(p.Author.ID)
		b.mu.Unlock()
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
	<-s.ed.push(card, kb)
	b.mu.Lock()
	s.phase = phaseDone
	s.touched = b.clock()
	s.result = card
	b.release(p.Author.ID)
	b.mu.Unlock()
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

// editor sends the edits of one card one at a time, at most one per
// editEvery. A state pushed while an edit waits replaces the waiting one, so
// what goes out is always the newest, and the last state pushed always goes
// out.
type editor struct {
	b   *Bot
	ref Ref

	mu      sync.Mutex
	next    *edit     // the state waiting to be sent
	last    time.Time // when the last edit (or the card itself) went out
	busy    bool      // a flush is sending
	waiting bool      // a timer will flush
	closed  bool      // the card is gone
}

type edit struct {
	card    Card
	kb      *Keyboard
	waiters []chan struct{} // closed once this state (or a newer one) was sent
}

// newEditor: the card was just sent, which counts as its first edit.
func newEditor(b *Bot, ref Ref) *editor { return &editor{b: b, ref: ref, last: b.clock()} }

// push queues a state of the card. The channel closes once it, or a state
// pushed after it, has been sent (or failed to be).
func (e *editor) push(card Card, kb *Keyboard) <-chan struct{} {
	ch := make(chan struct{})
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		close(ch)
		return ch
	}
	ed := &edit{card: card, kb: kb, waiters: []chan struct{}{ch}}
	if e.next != nil {
		ed.waiters = append(e.next.waiters, ch)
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
	if e.busy || e.waiting || e.next == nil {
		return false
	}
	if wait := e.last.Add(editEvery).Sub(e.b.clock()); wait > 0 {
		e.waiting = true
		e.b.after(wait, e.fire)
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

// flush sends e.next until nothing is waiting or the pace says wait. Edits
// use their own ctx: the final state must show even when the process stops.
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

		if err := e.b.tg.EditCard(context.Background(), e.ref, ed.card, ed.kb); err != nil {
			e.b.log.Warn("checkbot: card not edited", "chat", e.ref.Chat, "msg", e.ref.ID, "err", err)
		}
		ed.done()

		e.mu.Lock()
		e.busy = false
		start := e.schedule()
		e.mu.Unlock()
		if !start {
			return
		}
	}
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
