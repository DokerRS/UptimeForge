package hub

import (
	"context"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/model"
)

// heavyTypes are check types a light mobile probe never runs.
var heavyTypes = map[string]bool{"real-browser": true}

// mobileSpec is spec as a mobile probe runs it: a light one downloads
// nothing through xray checks, and none runs more often than MinInterval.
func mobileSpec(m *MobileConfig, s checks.Spec) checks.Spec {
	if m == nil {
		return s
	}
	if m.IsLight() && s.Xray != nil {
		x := *s.Xray
		x.HeavyEvery = -1
		s.Xray = &x
	}
	if mi := m.MinInterval; mi.D() > 0 && s.Interval.D() < mi.D() {
		s.Interval = mi
	}
	return s
}

// ExitView is where a mobile proxy probe's traffic leaves the internet:
// what its last lookup saw.
type ExitView struct {
	IP       string    `json:"ip,omitempty"`
	Country  string    `json:"country,omitempty"`
	ASN      string    `json:"asn,omitempty"`
	Org      string    `json:"org,omitempty"`
	Operator string    `json:"operator,omitempty"` // mobile operator id, "other", or "" unknown
	Expected string    `json:"expected,omitempty"` // MobileConfig.Operator
	Mismatch bool      `json:"mismatch,omitempty"` // Operator is known and is not Expected
	Error    string    `json:"error,omitempty"`    // the lookup failed: the rest is the previous one
	At       time.Time `json:"at"`
	Since    time.Time `json:"since,omitzero"` // the exit address has been IP since then
	Changes  int       `json:"changes,omitempty"`
}

// keepExitLabel puts a mobile probe's operator label back on a new config
// (the app composes it from the saved probe), and forgets the exit of a
// probe that is no mobile one any more. Callers hold h.mu.
func keepExitLabel(p *probe) {
	if p.cfg.Mobile == nil {
		p.exit, p.wrongExit = nil, false
		return
	}
	if p.exit != nil && p.exit.Operator != "" && p.cfg.Labels["operator"] != p.exit.Operator && !slices.Contains(p.cfg.LabelsLocked, "operator") {
		labels := maps.Clone(p.cfg.Labels)
		if labels == nil {
			labels = map[string]string{}
		}
		labels["operator"] = p.exit.Operator
		p.cfg.Labels = labels
	}
	if p.exit != nil {
		// Operator or strictness may have changed with the config.
		p.exit.Expected = p.cfg.Mobile.Operator
		p.exit.Mismatch = p.exit.Expected != "" && p.exit.Operator != "" && p.exit.Operator != p.exit.Expected
		p.wrongExit = p.exit.Mismatch && p.cfg.Mobile.Strict
	}
}

// settleExits closes the wrong-operator incident of a probe that is gone,
// is no mobile one any more or no longer has an operator to miss: a config
// change, not the exit, ended it. Callers hold h.mu.
func (h *Hub) settleExits(now time.Time) {
	for key := range h.incidents {
		id, ok := strings.CutPrefix(key, "exit:")
		if !ok {
			continue
		}
		if p := h.probes[id]; p == nil || p.exit == nil || !p.exit.Mismatch {
			h.transition(key, model.KindOK, "", nil, meta{}, now)
		}
	}
}

// MobileProbe is a mobile probe whose exit is due a lookup.
type MobileProbe struct {
	ID    string
	Every time.Duration
	Last  time.Time
}

// MobileProbes lists the online mobile probes and when each was looked up.
func (h *Hub) MobileProbes() []MobileProbe {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []MobileProbe
	for _, id := range h.probeOrder {
		p := h.probes[id]
		if p.cfg.Mobile == nil || p.runner == nil {
			continue
		}
		mp := MobileProbe{ID: id, Every: p.cfg.Mobile.EveryD()}
		if p.exit != nil {
			mp.Last = p.exit.At
		}
		out = append(out, mp)
	}
	return out
}

// DialVia connects through a proxy probe's upstream; false when id is no
// running proxy probe.
func (h *Hub) DialVia(id string) (func(ctx context.Context, network, addr string) (net.Conn, error), bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[id]
	if p == nil || p.runner == nil || p.cfg.Via == "" {
		return nil, false
	}
	return p.runner.Dial, true
}

// SetExit records a mobile probe's exit lookup: a failed one (e.Error)
// keeps what is known and only stamps the time. A probe whose exit leaves
// on another operator than bought is reported (an incident "exit:<id>"),
// and under Strict its rows stay out of verdicts until it is back.
func (h *Hub) SetExit(id string, e ExitView) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[id]
	if p == nil || p.cfg.Mobile == nil {
		return
	}
	now := e.At
	if now.IsZero() {
		now = time.Now()
		e.At = now
	}
	prev := p.exit
	if e.Error != "" {
		if prev == nil {
			p.exit = &ExitView{Error: e.Error, At: now, Expected: p.cfg.Mobile.Operator}
			return
		}
		x := *prev
		x.Error, x.At = e.Error, now
		p.exit = &x
		return
	}
	e.Expected = p.cfg.Mobile.Operator
	e.Mismatch = e.Expected != "" && e.Operator != "" && e.Operator != e.Expected
	e.Since, e.Changes = now, 0
	if prev != nil && prev.IP != "" {
		e.Changes = prev.Changes
		if prev.IP == e.IP {
			e.Since = prev.Since
		} else {
			e.Changes++
		}
	}
	p.exit = &e

	relabel := false
	if e.Operator != "" && p.cfg.Labels["operator"] != e.Operator && !slices.Contains(p.cfg.LabelsLocked, "operator") {
		labels := maps.Clone(p.cfg.Labels)
		labels["operator"] = e.Operator
		h.setLabels(id, labels)
		relabel = true
	}
	wrong := e.Mismatch && p.cfg.Mobile.Strict
	changed := wrong != p.wrongExit
	p.wrongExit = wrong
	wasMismatch := prev != nil && prev.Mismatch
	if e.Mismatch != wasMismatch {
		kind := model.KindOK
		if e.Mismatch {
			kind = model.KindExitMismatch
		}
		line := h.probeLine(p, !e.Mismatch, "exit_operator", e.Operator+" ≠ "+e.Expected)
		if !e.Mismatch {
			line.Reason, line.Error = "", ""
		}
		h.transition("exit:"+id, kind, "", []model.ProbeLine{line}, meta{name: p.cfg.Name, typ: "probe", severity: "warning"}, now)
	}
	if relabel {
		h.rebuild()
	}
	if relabel || changed {
		h.evaluateAll(now)
	}
}
