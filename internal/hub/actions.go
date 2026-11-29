package hub

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/model"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
	"github.com/wh3r3ar3you/uptimeforge/internal/runner"
)

func newID() string {
	b := make([]byte, 5)
	rand.Read(b)
	return strings.ToLower(fmt.Sprintf("%x", b))
}

// Ack marks an incident as handled: no more reminders.
func (h *Hub) Ack(id, by string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc := h.byID(id)
	if inc == nil {
		return fmt.Errorf("incident is already resolved")
	}
	inc.AckBy = by
	h.persist(inc) // emit persists only announced incidents; this one may still be settling
	h.emit(model.Event{Type: model.EventRefresh, Incident: *inc})
	return nil
}

// Mute silences an incident's key (the check or probe) for d.
func (h *Hub) Mute(id string, d time.Duration, by string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc := h.byID(id)
	if inc == nil {
		return fmt.Errorf("incident is already resolved")
	}
	until := time.Now().Add(d)
	h.mutes[inc.Key] = until
	inc.MutedUntil, inc.MutedBy = until, by
	if h.rec != nil {
		h.rec.Mutes(cloneMutes(h.mutes))
	}
	h.persist(inc) // emit persists only announced incidents; this one may still be settling
	h.emit(model.Event{Type: model.EventRefresh, Incident: *inc})
	return nil
}

// untilRecovered marks a key closed by hand: nothing is raised for it until
// it recovers, then the mark goes. It lives with the mutes, so it survives a
// restart the same way.
var untilRecovered = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Resolve closes an open incident by hand ("it's fixed, stop telling me").
// If the thing is in fact still broken, no new incident opens until it has
// recovered and broken again.
func (h *Hub) Resolve(id, by string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc := h.byID(id)
	if inc == nil {
		return fmt.Errorf("incident is already resolved")
	}
	key := inc.Key
	inc.ResolvedBy, inc.Note = by, "manual"
	downAt, wasDown := h.downAt[key]
	h.transition(key, model.KindOK, "", nil, meta{}, time.Now())
	h.mutes[key] = untilRecovered // after the close, which would lift it as a recovery
	if wasDown {
		h.downAt[key] = downAt // still explains its children while it stays down
	}
	if h.rec != nil {
		h.rec.Mutes(cloneMutes(h.mutes))
	}
	return nil
}

// closedByHand reports a key under a manual resolve that has not recovered yet.
func (h *Hub) closedByHand(key string) bool { return h.mutes[key].Equal(untilRecovered) }

// recovered lifts a manual resolve once the thing is fine again.
func (h *Hub) recovered(key string) {
	if h.closedByHand(key) {
		delete(h.mutes, key)
		delete(h.downAt, key)
		if h.rec != nil {
			h.rec.Mutes(cloneMutes(h.mutes))
		}
	}
}

// forgetClosed drops the manual-close marks of keys that are gone (a check,
// probe or node removed): nothing can recover them any more, and a new
// thing reusing the id must not start silenced.
func (h *Hub) forgetClosed(gone func(key string) bool) {
	changed := false
	for key := range h.mutes {
		if h.closedByHand(key) && gone(key) {
			delete(h.mutes, key)
			delete(h.downAt, key)
			changed = true
		}
	}
	if changed && h.rec != nil {
		h.rec.Mutes(cloneMutes(h.mutes))
	}
}

func (h *Hub) byID(id string) *model.Incident {
	for _, inc := range h.incidents {
		if inc.ID == id {
			return inc
		}
	}
	return nil
}

// IngestSysInfo keeps what an agent says about its host. A checker's is
// dropped, like its metrics.
func (h *Hub) IngestSysInfo(probeID string, si proto.SysInfo) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.probes[probeID]; p != nil && !p.cfg.Checker() {
		p.sysinfo = &si
	}
}

// IngestMetrics takes a host snapshot of a probe: it becomes the probe's
// latest, goes to its live watchers, and, at the usual rate, to storage and
// host alerts (see storeDue; while live, what is stored is the aggregate of
// the points since the last stored one).
func (h *Hub) IngestMetrics(probeID string, m proto.Metrics) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[probeID]
	if p == nil || p.cfg.Checker() {
		return // a checker is someone else's machine: its host is none of our business
	}
	at, ok := measuredAt(h.now(), m.Age)
	if !ok || at.Before(p.metricsAt) {
		return
	}
	prev := p.metricsAt
	p.metrics, p.metricsAt = &m, at
	fanOut(p, m)
	gap := at.Sub(prev)
	covers := max(gap, time.Millisecond)
	if prev.IsZero() {
		gap, covers = localMetricsInt, localMetricsInt
	}
	p.agg.add(m, covers.Seconds())
	if !storeDue(p, at, gap) {
		return
	}
	s := p.agg.result()
	p.agg, p.storedAt = liveAgg{}, at
	if h.rec != nil {
		h.rec.System(probeID, s)
	}
	h.evalHost(p, s, at)
}

// RunOutcome is one probe's answer to a run-once request.
type RunOutcome struct {
	Probe  string         `json:"probe"`
	Name   string         `json:"name"`
	Region string         `json:"region,omitempty"`
	Result *checks.Result `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// errNeedsTrusted is the run-once answer of an untrusted checker to a check
// that carries secrets.
const errNeedsTrusted = "needs a trusted agent: the check carries secrets"

// RunOptions are how a run was asked for. Public marks a run for the public
// Checks API: it runs only on check points (checkers that are not proxy
// probes, and the hub's own probe), on agents only when they confine it to
// public addresses (proto.CapPublicDial), with "http" redirects off, and every
// connection it makes is judged at dial time (checks.Env.Public) against the
// point's own addresses, the hub's and (on trusted points) the operator's
// deny list too (pointDeny). A point takes PublicAPI.PointRuns public runs at
// once; more are answered busy.
type RunOptions struct {
	Public bool
}

// errUnavailable is the outcome of a public run on a probe that may not or
// cannot take it.
const errUnavailable = "unavailable"

// errBusy is the outcome of a public run on a point already taking
// PublicAPI.PointRuns of them: it is not sent, so the owner's own runs keep
// the rest of the point's slots.
const errBusy = "busy"

// pointDeny is what a public run on p must not reach beyond the interfaces
// of the machine it runs on: p's own public addresses (where the hub sees it
// connect from, what its "what is my address" services answered), the
// hub's own (self: where its public URL leads, no secret) and, for the
// hub's own runner and trusted checkers only, the operator's deny list,
// which names the owner's infrastructure. An untrusted checker is not told
// it: the API's pre-flight (PublicDeny) holds its runs to the list. Another
// point's addresses are never in it: they are none of p's business.
// Callers hold h.mu.
func (h *Hub) pointDeny(p *probe, self []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	if p.trustedPoint() {
		out = slices.Clone(h.cfg.PublicAPI.denyNets())
	}
	host := func(a netip.Addr) {
		if a = a.Unmap(); a.IsValid() && !slices.Contains(out, netip.PrefixFrom(a, a.BitLen())) {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	host(p.addr)
	for _, r := range p.hello.PublicIPs {
		if a, err := netip.ParseAddr(r.IP); err == nil {
			host(a)
		}
	}
	for _, s := range self {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// trustedPoint says p is the hub's own probe or a checker the owner vouched
// for: one that may know the owner's infrastructure.
func (p *probe) trustedPoint() bool {
	return p.cfg.Local || p.cfg.Checker() && p.cfg.Trusted
}

// PublicDeny is what the API checks a public run's target against before
// the run (checks.PublicTargetFor), whichever points it goes to: the deny
// list, the hub's own addresses (its interfaces, where its public URL
// leads), the address the hub sees every check point at (chosen or not,
// online or not: a refusal then does not tie a location to an address) and
// what trusted points reported. What an untrusted checker reports, or
// claims as its address, is left out: it could name any address and so
// block every run to it. That point refuses its own addresses itself, at
// dial time. It never leaves the hub.
func (h *Hub) PublicDeny() []netip.Prefix {
	out := checks.HostPrefixes(checks.InterfaceNets())
	out = append(out, h.publicURLAddrs()...)
	h.mu.Lock()
	defer h.mu.Unlock()
	out = append(out, h.cfg.PublicAPI.denyNets()...)
	host := func(a netip.Addr) {
		if a = a.Unmap(); a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, id := range h.probeOrder {
		p := h.probes[id]
		if p == nil || !publicPoint(p) {
			continue
		}
		trusted := p.trustedPoint()
		if !p.addrClaimed || trusted {
			host(p.addr)
		}
		if trusted {
			for _, r := range p.hello.PublicIPs {
				if a, err := netip.ParseAddr(r.IP); err == nil {
					host(a)
				}
			}
		}
	}
	return out
}

// takePublicSlot holds one of p's public run slots, false when all are
// taken. Callers hold h.mu.
func (h *Hub) takePublicSlot(id string) bool {
	if h.publicRuns[id] >= h.cfg.PublicAPI.pointRuns() {
		return false
	}
	if h.publicRuns == nil {
		h.publicRuns = map[string]int{}
	}
	h.publicRuns[id]++
	return true
}

// freePublicSlot gives back a slot takePublicSlot held.
func (h *Hub) freePublicSlot(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.publicRuns[id]--; h.publicRuns[id] <= 0 {
		delete(h.publicRuns, id)
	}
}

// publicPoint reports whether p may take a public run now: what was listed
// when the run was asked for may have changed since (a checker turned
// server, a proxy added).
func publicPoint(p *probe) bool {
	return p.cfg.Local || p.cfg.Checker() && !p.cfg.Virtual()
}

// publicSpec is spec as a public run sends it: an "http" check (spec.HTTP)
// follows no redirect, so even a runner that failed to judge the next hop
// would not reach it. Other types that speak HTTP (websocket-upgrade,
// rabbitmq, ...) have no such setting and rely on the runner's dial guard
// for every hop. The caller's spec is not changed.
func publicSpec(spec checks.Spec) checks.Spec {
	if spec.HTTP != nil {
		hp := *spec.HTTP
		zero := 0
		hp.MaxRedirects = &zero
		spec.HTTP = &hp
	}
	return spec
}

// RunOnce runs spec right now on the given probes and waits for every
// answer: the "check this config from there" tool. No probes means every
// probe but the checkers, which take part only when picked by id. An
// untrusted checker is not sent a spec that carries secrets. The outcomes
// come in the order the probes were given (see RunStream).
func (h *Hub) RunOnce(ctx context.Context, spec checks.Spec, probeIDs []string) []RunOutcome {
	type indexed struct {
		i   int
		out RunOutcome
	}
	var got []indexed
	h.runStream(ctx, spec, probeIDs, RunOptions{}, func(i int, o RunOutcome) { got = append(got, indexed{i, o}) })
	slices.SortFunc(got, func(a, b indexed) int { return a.i - b.i })
	out := make([]RunOutcome, len(got))
	for k, g := range got {
		out[k] = g.out
	}
	return out
}

// RunStream is RunOnce that reports each probe as it answers: each is called
// once for every probe of probeIDs that exists (an offline one, or an
// untrusted checker refused a secret, at once), never concurrently. It
// returns when all have answered, or when ctx ends: the ones still out are
// then reported with the error "timeout" (or the context's error).
func (h *Hub) RunStream(ctx context.Context, spec checks.Spec, probeIDs []string, opts RunOptions, each func(RunOutcome)) {
	h.runStream(ctx, spec, probeIDs, opts, func(_ int, o RunOutcome) { each(o) })
}

// runStream is RunStream with each told the outcome's place among the
// probes that exist.
func (h *Hub) runStream(ctx context.Context, spec checks.Spec, probeIDs []string, opts RunOptions, each func(int, RunOutcome)) {
	if opts.Public {
		spec = publicSpec(spec)
	}
	if spec.ID == "" {
		spec.ID = "_run"
	}
	timeout := spec.Timeout.D()
	if timeout <= 0 {
		timeout = 25 * time.Second
		spec.Timeout = checks.Duration(timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	var self []netip.Prefix // where the hub's public URL leads
	if opts.Public {
		self = h.publicURLAddrs()
	}

	h.mu.Lock()
	if len(probeIDs) == 0 {
		for _, id := range h.probeOrder {
			if p := h.probes[id]; p != nil && !p.cfg.Checker() {
				probeIDs = append(probeIDs, id)
			}
		}
	}
	type target struct {
		out    RunOutcome
		runner *runner.Runner
		conn   *agentConn
		slot   bool           // holds a public run slot of the point
		deny   []netip.Prefix // a public run's pointDeny
	}
	var targets []target
	secret := checks.CarriesSecrets(&spec)
	for _, id := range probeIDs {
		p := h.probes[id]
		if p == nil {
			continue
		}
		t := target{out: RunOutcome{Probe: id, Name: p.cfg.Name, Region: p.cfg.Labels[h.cfg.RegionLabel]}}
		switch {
		case opts.Public && !publicPoint(p):
			t.out.Error = errUnavailable
		case secret && p.cfg.Checker() && !p.cfg.Trusted:
			// Someone else's machine nobody vouched for gets no secrets, even on request.
			t.out.Result = &checks.Result{CheckID: spec.ID, Status: checks.Down, Reason: "unavailable", At: time.Now(),
				Error: errNeedsTrusted}
		case p.runner != nil:
			t.runner = p.runner
		case p.conn != nil && opts.Public && !slices.Contains(p.hello.Caps, proto.CapPublicDial):
			// An agent that would run it without confining it gets nothing.
			t.out.Error = errUnavailable
		case p.conn != nil:
			t.conn = p.conn
		default:
			t.out.Error = "offline"
		}
		if opts.Public && (t.runner != nil || t.conn != nil) {
			if h.takePublicSlot(id) {
				t.slot, t.deny = true, h.pointDeny(p, self)
			} else {
				t.runner, t.conn, t.out.Error = nil, nil, errBusy
			}
		}
		targets = append(targets, t)
	}
	h.mu.Unlock()

	// Every request goes out before anything is reported, so a slow each
	// delays no probe; a request to an agent is sent here, not later.
	type answer struct {
		i   int
		out RunOutcome
	}
	answers := make(chan answer, len(targets))
	open := make([]bool, len(targets)) // still waiting for an answer
	left := 0
	var now []int
	for i, t := range targets {
		o := t.out
		free := func() {
			if t.slot {
				h.freePublicSlot(t.out.Probe)
			}
		}
		switch {
		case t.runner != nil:
			r := t.runner
			go func() {
				defer free()
				var res checks.Result
				if opts.Public {
					res = r.RunPublic(ctx, spec, t.deny)
				} else {
					res = r.RunOnce(ctx, spec, false)
				}
				o.Result = &res
				answers <- answer{i, o}
			}()
		case t.conn != nil:
			wait, err := h.sendRun(t.conn, spec, opts.Public, t.deny)
			if err != nil {
				free()
				targets[i].out.Error = err.Error()
				now = append(now, i)
				continue
			}
			go func() {
				defer free()
				res, err := wait(ctx)
				if err != nil {
					o.Error = err.Error()
				} else {
					o.Result = &res
				}
				answers <- answer{i, o}
			}()
		default:
			now = append(now, i)
			continue
		}
		open[i] = true
		left++
	}
	for _, i := range now {
		each(i, targets[i].out)
	}
	report := func(a answer) {
		open[a.i] = false
		left--
		each(a.i, a.out)
	}
	for left > 0 {
		select {
		case a := <-answers:
			report(a)
		case <-ctx.Done():
			for drained := false; !drained; { // what already came is reported as it came
				select {
				case a := <-answers:
					report(a)
				default:
					drained = true
				}
			}
			reason := "timeout"
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				reason = ctx.Err().Error()
			}
			for i, waiting := range open {
				if waiting {
					o := targets[i].out
					o.Error = reason
					each(i, o)
				}
			}
			return
		}
	}
}

// sendRun asks an agent to run spec now and returns how to wait for its
// answer.
func (h *Hub) sendRun(conn *agentConn, spec checks.Spec, public bool, deny []netip.Prefix) (wait func(context.Context) (checks.Result, error), err error) {
	id := newID()
	ch := make(chan checks.Result, 1)
	h.pmu.Lock()
	h.pending[id] = ch
	h.pmu.Unlock()
	forget := func() {
		h.pmu.Lock()
		delete(h.pending, id)
		h.pmu.Unlock()
	}
	run := proto.Run{ID: id, Spec: spec, Public: public}
	for _, p := range deny {
		run.Deny = append(run.Deny, p.String())
	}
	msg, err := proto.Encode(proto.TypeRun, run)
	if err != nil {
		forget()
		return nil, err
	}
	if !conn.send(msg) {
		forget()
		return nil, fmt.Errorf("agent is busy")
	}
	return func(ctx context.Context) (checks.Result, error) {
		defer forget()
		select {
		case r := <-ch:
			return r, nil
		case <-ctx.Done():
			return checks.Result{}, fmt.Errorf("no answer from the agent")
		}
	}, nil
}

func (h *Hub) runResult(rr proto.RunResult) {
	h.pmu.Lock()
	ch := h.pending[rr.ID]
	h.pmu.Unlock()
	if ch != nil {
		select {
		case ch <- rr.Result:
		default:
		}
	}
}
