package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/wh3r3ar3you/uptimeforge/internal/abuse"
	"github.com/wh3r3ar3you/uptimeforge/internal/agent"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/geoip"
	"github.com/wh3r3ar3you/uptimeforge/internal/model"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
	"github.com/wh3r3ar3you/uptimeforge/internal/trials"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

type recorder struct {
	mu     sync.Mutex
	events []model.Event
}

func (r *recorder) Notify(ev model.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *recorder) find(typ model.EventType, key string) *model.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.events {
		if r.events[i].Type == typ && r.events[i].Incident.Key == key {
			return &r.events[i]
		}
	}
	return nil
}

func testHub(t *testing.T) (*Hub, *recorder) {
	t.Helper()
	cfg := &Config{
		DataDir:  t.TempDir(),
		Baseline: []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: "77.88.8.8:53"}}},
		Probes: []ProbeConfig{
			{ID: "ru-a", Token: "token-ru-a-0123456789", Probing: true, Labels: map[string]string{"country": "ru"}},
			{ID: "ru-b", Token: "token-ru-b-0123456789", Probing: true, Labels: map[string]string{"country": "ru"}},
			{ID: "de", Token: "token-de-00123456789", Probing: true, Labels: map[string]string{"country": "de"}},
		},
		Checks: []CheckConfig{{Spec: checks.Spec{ID: "node", Type: "tcp", TCP: &checks.TCPParams{Address: "node.example:443"}}}},
	}
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	h, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	h.mu.Lock()
	for _, p := range h.probes {
		p.online = true
	}
	h.rebuild()
	h.mu.Unlock()
	return h, rec
}

func res(id string, up bool) checks.Result {
	r := checks.Result{CheckID: id, Status: checks.Up}
	if !up {
		r.Status, r.Reason, r.Error = checks.Down, "timeout", "i/o timeout"
	}
	return r
}

func TestProbeWithoutInternetCausesNoFalseAlarm(t *testing.T) {
	h, rec := testHub(t)
	for range 2 { // retries = 2
		h.Ingest("ru-a", []checks.Result{res("_baseline/0", false), res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("_baseline/0", true), res("node", true)})
		h.Ingest("de", []checks.Result{res("_baseline/0", true), res("node", true)})
	}
	if ev := rec.find(model.EventOpen, "node"); ev != nil {
		t.Fatalf("probe without internet produced an alert for the node: %+v", ev.Incident)
	}
	ev := rec.find(model.EventOpen, "probe-net:ru-a")
	if ev == nil || ev.Incident.Kind != model.KindProbeNoNet {
		t.Fatal("expected a 'probe has no internet' incident")
	}

	// Internet is back: the probe's failure now counts and the node is partially down.
	h.Ingest("ru-a", []checks.Result{res("_baseline/0", true), res("node", false)})
	if rec.find(model.EventResolve, "probe-net:ru-a") == nil {
		t.Fatal("probe-net incident should resolve")
	}
	if rec.find(model.EventOpen, "node") != nil {
		t.Fatal("a partial outage must settle before it is announced")
	}
	h.mu.Lock()
	h.incidents["node"].Started = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	ev = rec.find(model.EventOpen, "node")
	if ev == nil || ev.Incident.Kind != model.KindPartial {
		t.Fatalf("expected partial outage after settling, got %+v", ev)
	}
}

func TestRetriesAndEscalation(t *testing.T) {
	h, rec := testHub(t)
	for _, p := range []string{"ru-a", "ru-b"} {
		h.Ingest(p, []checks.Result{res("node", false)})
	}
	h.Ingest("de", []checks.Result{res("node", true)})
	if rec.find(model.EventOpen, "node") != nil {
		t.Fatal("a single failure must not alert (retries=2)")
	}
	for _, p := range []string{"ru-a", "ru-b"} {
		h.Ingest(p, []checks.Result{res("node", false)})
	}
	// ru-a crossed retries first (partial for a moment), ru-b followed: one
	// message, already "blocked".
	ev := rec.find(model.EventOpen, "node")
	if ev == nil || ev.Incident.Kind != model.KindBlocked || ev.Incident.Severity != model.Critical {
		t.Fatalf("expected critical 'blocked in ru', got %+v", ev)
	}
	if n := len(rec.events); n != 1 {
		t.Fatalf("expected exactly one notification so far, got %d", n)
	}
	// Germany fails too: blocked -> down is an escalation.
	h.Ingest("de", []checks.Result{res("node", false)})
	h.Ingest("de", []checks.Result{res("node", false)})
	up := rec.find(model.EventUpdate, "node")
	if up == nil || up.Incident.Kind != model.KindDown || !up.Escalated {
		t.Fatalf("expected escalation to down, got %+v", up)
	}
	// One success per probe clears it.
	for _, p := range []string{"ru-a", "ru-b", "de"} {
		h.Ingest(p, []checks.Result{res("node", true)})
	}
	r := rec.find(model.EventResolve, "node")
	if r == nil || r.Incident.Worst != model.KindDown || r.Incident.PeakFailing != 3 {
		t.Fatalf("expected resolve with worst=down peak=3, got %+v", r)
	}
}

func TestOfflineProbeAndMute(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	p := h.probes["de"]
	p.online, p.since = false, time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	ev := rec.find(model.EventOpen, "probe:de")
	if ev == nil || ev.Incident.Severity != model.Warning {
		t.Fatal("expected a warning about the offline probe")
	}

	if err := h.Mute(ev.Incident.ID, time.Hour, "@leo"); err != nil {
		t.Fatal(err)
	}
	// With DE offline both RU probes failing is a plain "down"; the probe is muted, the check is not.
	for _, p := range []string{"ru-a", "ru-b"} {
		h.Ingest(p, []checks.Result{res("node", false), res("node", false)})
	}
	if ev := rec.find(model.EventOpen, "node"); ev == nil || ev.Incident.Kind != model.KindDown {
		t.Fatal("muting a probe incident must not mute checks")
	}
}

func TestSilentWitnessDoesNotResolve(t *testing.T) {
	h, rec := testHub(t)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("node", true)})
		h.Ingest("de", []checks.Result{res("node", true)})
	}
	h.mu.Lock()
	h.incidents["node"].Started = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	if rec.find(model.EventOpen, "node") == nil {
		t.Fatal("expected a partial outage")
	}
	// The only failing probe disconnects: no evidence of recovery.
	h.mu.Lock()
	h.probes["ru-a"].online = false
	h.evaluateAll(time.Now())
	h.mu.Unlock()
	if rec.find(model.EventResolve, "node") != nil {
		t.Fatal("incident resolved because its only witness went offline")
	}
	// It comes back and reports success: now it is a real recovery.
	h.mu.Lock()
	h.probes["ru-a"].online = true
	h.mu.Unlock()
	h.Ingest("ru-a", []checks.Result{res("node", true)})
	if rec.find(model.EventResolve, "node") == nil {
		t.Fatal("expected resolve after the witness reported success")
	}
}

// A silent witness must survive a change of the failing set: a hiccup on
// another probe clearing up is not evidence that the witness recovered.
func TestSilentWitnessKeptWhenLinesChange(t *testing.T) {
	h, rec := testHub(t)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("node", true)})
		h.Ingest("de", []checks.Result{res("node", true)})
	}
	h.mu.Lock()
	h.incidents["node"].Started = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	if rec.find(model.EventOpen, "node") == nil {
		t.Fatal("expected a partial outage")
	}
	// ru-a (home router) drops off the hub; the node stays broken for it.
	h.mu.Lock()
	h.probes["ru-a"].online = false
	h.evaluateAll(time.Now())
	h.mu.Unlock()
	// Another ISP has a short hiccup.
	h.Ingest("ru-b", []checks.Result{res("node", false)})
	h.Ingest("ru-b", []checks.Result{res("node", false)})
	h.Ingest("ru-b", []checks.Result{res("node", true)})
	if ev := rec.find(model.EventResolve, "node"); ev != nil {
		t.Fatalf("resolved while the witness ru-a never reported success: %+v", ev.Incident.Lines)
	}
	h.mu.Lock()
	kept := false
	for _, l := range h.incidents["node"].Lines {
		kept = kept || (l.Probe == "ru-a" && !l.OK)
	}
	h.mu.Unlock()
	if !kept {
		t.Fatal("the incident forgot its silent witness")
	}
	// The witness comes back and reports success: a real recovery.
	h.mu.Lock()
	h.probes["ru-a"].online = true
	h.mu.Unlock()
	h.Ingest("ru-a", []checks.Result{res("node", true)})
	if rec.find(model.EventResolve, "node") == nil {
		t.Fatal("expected resolve after the witness reported success")
	}
}

func restoredNoNet(h *Hub) {
	h.Restore([]model.Incident{{ID: "old1", Key: "probe-net:ru-a", Kind: model.KindProbeNoNet, Worst: model.KindProbeNoNet,
		Severity: model.Warning, Type: "probe", Name: "ru-a", Started: time.Now().Add(-time.Hour), Notified: true,
		Lines: []model.ProbeLine{{Probe: "ru-a", Reason: "baseline"}}}}, nil)
}

// A "probe has no internet" incident restored after a restart resolves on
// the next good baseline, and a later real loss is announced again.
func TestRestoredProbeNetResolves(t *testing.T) {
	h, rec := testHub(t)
	restoredNoNet(h)
	for range 3 {
		h.Ingest("ru-a", []checks.Result{res("_baseline/0", true), res("node", true)})
		h.tick()
	}
	if rec.find(model.EventResolve, "probe-net:ru-a") == nil {
		t.Fatal("restored 'probe has no internet' incident did not resolve although the baseline is up")
	}
	n := len(rec.events)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("_baseline/0", false)})
	}
	h.tick()
	if len(rec.events) == n || rec.events[n].Type != model.EventOpen || rec.events[n].Incident.Key != "probe-net:ru-a" {
		t.Fatalf("a real loss of internet was not announced: %+v", rec.events[n:])
	}
}

// Right after a restart there are no baseline results yet: that is not
// evidence that the probe has internet again.
func TestRestoredProbeNetWaitsForBaseline(t *testing.T) {
	h, rec := testHub(t)
	restoredNoNet(h)
	h.tick()
	h.tick()
	if ev := rec.find(model.EventResolve, "probe-net:ru-a"); ev != nil {
		t.Fatal("resolved before any baseline result arrived")
	}
	// The probe is still excluded from verdicts meanwhile: its failure is not
	// counted against the node.
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
	}
	h.tick()
	if rec.find(model.EventOpen, "node") != nil {
		t.Fatal("a probe without internet produced an alert for the node")
	}
	// Baseline results that never arrive do not keep it excluded forever.
	h.mu.Lock()
	h.probes["ru-a"].since = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	if rec.find(model.EventResolve, "probe-net:ru-a") == nil {
		t.Fatal("a probe without baseline results stayed 'no internet' forever")
	}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// tcpListener accepts and closes connections: a TCP service that is up.
func tcpListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// eventually polls cond until it holds or d passes.
func eventually(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A connected agent probe turned into a virtual one (local/via) must count
// as online: no false "probe offline", and its failures raise alerts.
func TestAgentTurnedVirtualStaysOnline(t *testing.T) {
	up := tcpListener(t)
	svcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := svcLn.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	svc := svcLn.Addr().String()
	const token = "x-token-0123456789abcdef"
	mk := func(local bool) *Config {
		p := ProbeConfig{ID: "x", Labels: map[string]string{"country": "nl"}}
		if local {
			p.Local = true
		} else {
			p.Token = token
			p.Probing = true
		}
		return &Config{
			DataDir:      t.TempDir(),
			OfflineGrace: checks.Duration(time.Second),
			Baseline:     []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: up}}},
			Probes:       []ProbeConfig{p},
			Checks: []CheckConfig{{Spec: checks.Spec{ID: "c", Type: "tcp", Interval: checks.Duration(2 * time.Second),
				TCP: &checks.TCPParams{Address: svc}}, Retries: 1}},
		}
	}
	h, err := New(mk(false), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: token, MetricsInterval: -1}, quietLog()).Run(ctx)
	if !eventually(10*time.Second, func() bool { return h.Snapshot().Probes[0].Online }) {
		t.Fatal("agent never connected")
	}

	// The admin switches the probe to "run from the hub itself", and the
	// monitored service dies right after.
	if err := h.Apply(mk(true)); err != nil {
		t.Fatal(err)
	}
	converted := time.Now()
	svcLn.Close()
	if !eventually(20*time.Second, func() bool { return rec.find(model.EventOpen, "c") != nil }) {
		t.Fatalf("the service is down on the local probe but no alert was raised: %+v", h.Snapshot().Checks)
	}
	// Let at least one tick pass after the offline grace.
	if !eventually(20*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.lastTick.After(converted.Add(h.cfg.OfflineGrace.D()))
	}) {
		t.Fatal("no tick")
	}
	if st := h.Snapshot(); !st.Probes[0].Online || st.Probes[0].Mode != "local" {
		t.Fatalf("the local probe is not online: %+v", st.Probes[0])
	}
	if ev := rec.find(model.EventOpen, "probe:x"); ev != nil {
		t.Fatalf("false 'probe offline' for a running local probe: %+v", ev.Incident)
	}
}

// An offline agent probe turned virtual resolves its "probe offline".
func TestOfflineAgentTurnedVirtualResolves(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	p := h.probes["de"]
	p.online, p.since = false, time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	if rec.find(model.EventOpen, "probe:de") == nil {
		t.Fatal("expected a 'probe offline' incident")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.mu.Lock()
	h.ctx = ctx // as Run sets it
	h.mu.Unlock()
	cfg := h.Config().Clone()
	cfg.Probes[2].Token, cfg.Probes[2].TokenHash, cfg.Probes[2].Local = "", "", true
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		h.mu.Lock()
		h.stopVirtual(h.probes["de"], time.Now())
		h.mu.Unlock()
	}()
	if rec.find(model.EventResolve, "probe:de") == nil {
		t.Fatal("the probe runs on the hub now, but 'probe offline' stayed open")
	}
	h.tick()
	if n := len(rec.events); rec.events[n-1].Type != model.EventResolve {
		t.Fatalf("unexpected events after the switch: %+v", rec.events)
	}
}

// A token rotated (or a probe removed) while an agent is still in the
// handshake must not attach that agent and hand it the check list.
func TestRotatedTokenRejectedDuringHandshake(t *testing.T) {
	mk := func(tok string) *Config {
		return &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
			Probes: []ProbeConfig{{ID: "x", Token: tok}},
			Checks: []CheckConfig{{Spec: checks.Spec{ID: "secret-link", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}}}}
	}
	for _, tc := range []struct {
		name   string
		change *Config // applied between connect and hello; nil: no change
	}{
		{"unchanged", nil},
		{"rotated", mk("new-secret-token-0123456789")},
		{"removed", &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := New(mk("old-leaked-token-0123456789"), quietLog())
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h.Handler())
			defer srv.Close()
			ctx := context.Background()
			conn, _, err := websocket.Dial(ctx, "ws"+srv.URL[4:]+"/api/agent/ws", &websocket.DialOptions{
				HTTPHeader: http.Header{"Authorization": {"Bearer old-leaked-token-0123456789"}}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseNow()
			if tc.change != nil {
				if err := h.Apply(tc.change); err != nil {
					t.Fatal(err)
				}
			}
			hello, _ := proto.Encode(proto.TypeHello, proto.Hello{Proto: proto.Version, Version: "evil"})
			conn.Write(ctx, websocket.MessageText, hello)
			rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			_, data, err := conn.Read(rctx)
			if tc.change == nil {
				var env proto.Envelope
				if err != nil || json.Unmarshal(data, &env) != nil || env.Type != proto.TypeAssign {
					t.Fatalf("a valid agent must get its assignment: %v %s", err, data)
				}
				return
			}
			if err == nil {
				t.Fatalf("revoked token attached and received %s", data)
			}
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("expected a policy-violation close, got %v", err)
			}
			for _, p := range h.Snapshot().Probes {
				if p.Online {
					t.Fatalf("probe %s is online", p.ID)
				}
			}
		})
	}
}

// memRecorder keeps what the hub persists, like the database does.
type memRecorder struct {
	mu        sync.Mutex
	incidents map[string]model.Incident
	mutes     map[string]time.Time
}

func (r *memRecorder) Results(string, []checks.Result) {}
func (r *memRecorder) System(string, proto.Metrics)    {}
func (r *memRecorder) Incident(inc model.Incident) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.incidents == nil {
		r.incidents = map[string]model.Incident{}
	}
	r.incidents[inc.ID] = inc
}
func (r *memRecorder) Mutes(m map[string]time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mutes = m
}

// restart builds a new hub from what was persisted, as the app does.
func (r *memRecorder) restart(t *testing.T) (*Hub, *recorder) {
	r.mu.Lock()
	var open []model.Incident
	for _, inc := range r.incidents {
		if inc.Resolved.IsZero() {
			inc.Started = inc.Started.Add(-time.Hour) // the restart took a while
			open = append(open, inc)
		}
	}
	mutes := r.mutes
	r.mu.Unlock()
	h, rec := testHub(t)
	h.Restore(open, mutes)
	return h, rec
}

// Mute and ack on an incident that was not announced yet (a partial outage
// still settling) must survive a restart: no alert for a muted incident, no
// reminders for an acknowledged one.
func TestMuteAndAckBeforeNotifySurviveRestart(t *testing.T) {
	h, _ := testHub(t)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("node", true)})
		h.Ingest("de", []checks.Result{res("node", true)})
	}
	inc := h.Snapshot().Incidents
	if len(inc) != 1 || inc[0].Notified {
		t.Fatalf("expected one settling incident: %+v", inc)
	}
	if err := h.Mute(inc[0].ID, time.Hour, "@leo"); err != nil {
		t.Fatal(err)
	}
	if err := h.Ack(inc[0].ID, "@ann"); err != nil {
		t.Fatal(err)
	}

	h2, rec2 := mem.restart(t)
	h2.tick()
	if ev := rec2.find(model.EventOpen, "node"); ev != nil {
		t.Fatalf("a muted incident was announced after a restart: %+v", ev.Incident)
	}
	got := h2.Snapshot().Incidents
	if len(got) != 1 || got[0].MutedBy != "@leo" || got[0].MutedUntil.IsZero() || got[0].AckBy != "@ann" {
		t.Fatalf("mute/ack lost across the restart: %+v", got)
	}
}

func subscriptionHub(t *testing.T, url string) *Hub {
	t.Helper()
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{{ID: "hub", Local: true}},
		Checks: []CheckConfig{{Spec: checks.Spec{ID: "canary", Type: "xray", Xray: &checks.XrayParams{Subscription: url}}}}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.Run(ctx)
	return h
}

// One failed subscription fetch after a restart (the panel restarting) used
// to leave all its configs unmonitored until the next 10 min refresh. The
// fetch is retried soon, and a single failure is no alert.
func TestSubscriptionRetriedAfterFailedFetch(t *testing.T) {
	var n atomic.Int32
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			http.Error(w, "panel restarting", 502)
			return
		}
		io.WriteString(w, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:1?type=tcp#node\n")
	}))
	defer sub.Close()
	h := subscriptionHub(t, sub.URL)
	if !eventually(20*time.Second, func() bool { return len(h.Snapshot().Checks) > 0 }) {
		t.Fatalf("no config of the subscription is monitored after %d fetches", n.Load())
	}
	for _, inc := range h.Snapshot().Incidents {
		if inc.Key == "sub:canary" {
			t.Fatalf("one failed fetch raised an alert: %+v", inc)
		}
	}
}

// A malformed line in a subscription used to panic in the watcher and take
// the hub down; now it costs only that line.
func TestSubscriptionWithBadLine(t *testing.T) {
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@ok.example.com:443?type=tcp#ok\n"+
			"vless://b831381d-6324-4d53-ad4f-8cda48b30811@bad.example.com:?type=tcp#bad\n")
	}))
	defer sub.Close()
	h := subscriptionHub(t, sub.URL)
	if !eventually(20*time.Second, func() bool { return len(h.Snapshot().Checks) > 0 }) {
		t.Fatal("the subscription was never expanded")
	}
	if st := h.Snapshot(); len(st.Checks) != 1 || st.Checks[0].Name != "ok" {
		t.Fatalf("checks: %+v", st.Checks)
	}
}

// The UI reads incidents.length: nothing open must be [], not null.
func TestSnapshotEmptyListsAreArrays(t *testing.T) {
	h, err := New(&Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(h.Snapshot())
	for _, k := range []string{`"probes":[]`, `"checks":[]`, `"incidents":[]`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("snapshot %s: want %s", b, k)
		}
	}
}

// An agent only reports metrics until probing is switched on: it gets no
// checks, counts in no verdict, and turning it off forgets what it reported.
// A check that names a node runs there with probing off, and only that check:
// the node's other checks and the baseline stay away.
func TestCheckNamesAgentWithoutProbing(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: "77.88.8.8:53"}}},
		Probes: []ProbeConfig{{ID: "hub", Local: true}, {ID: "node", Token: "token-node-0123456789", Labels: map[string]string{"country": "de"}}},
		Checks: []CheckConfig{
			{Spec: checks.Spec{ID: "named", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}, Probes: []string{"id=node"}},
			{Spec: checks.Spec{ID: "named-excluded", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}, Probes: []string{"id=node"}, Exclude: []string{"country=de"}},
			{Spec: checks.Spec{ID: "by-country", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.2:443"}}, Probes: []string{"country=de"}},
			{Spec: checks.Spec{ID: "everywhere", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.3:443"}}},
		}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	a := h.assignmentFor(h.probes["node"])
	h.mu.Unlock()
	if len(a.Checks) != 1 || a.Checks[0].ID != "named" {
		t.Fatalf("the node must run only the check that names it, got %+v", a.Checks)
	}
	h.mu.Lock()
	h.probes["node"].online = true
	h.mu.Unlock()
	h.Ingest("node", []checks.Result{res("named", true)})
	for _, c := range h.Snapshot().Checks {
		if c.ID != "named" {
			continue
		}
		if len(c.Probes) != 1 || c.Probes[0].Probe != "node" || c.Probes[0].Last == nil {
			t.Fatalf("the named check must count this node's results: %+v", c.Probes)
		}
	}
}

// A passive check waits for something to reach the hub. On an agent it would
// report silence for ever, so even naming the agent must not send it there.
func TestPassiveChecksRunOnTheHubOnly(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{{ID: "hub", Local: true}, {ID: "node", Token: "token-node-0123456789", Probing: true}},
		Checks: []CheckConfig{
			{Spec: checks.Spec{ID: "cron", Type: "push", Params: map[string]string{"token": "tok-1234567890"}}, Probes: []string{"id=node"}},
			{Spec: checks.Spec{ID: "by-hand", Type: "manual", Params: map[string]string{"status": "up"}}},
		}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := h.assignmentFor(h.probes["node"]); len(a.Checks) != 0 {
		t.Fatalf("an agent got passive checks: %+v", a.Checks)
	}
	if a := h.assignmentFor(h.probes["hub"]); len(a.Checks) != 2 {
		t.Fatalf("the hub must run both, got %+v", a.Checks)
	}
}

func TestAgentProbesOnlyWhenEnabled(t *testing.T) {
	mk := func(probing bool) *Config {
		return &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: "77.88.8.8:53"}}},
			Probes: []ProbeConfig{{ID: "hub", Local: true}, {ID: "node", Token: "token-node-0123456789", Probing: probing}},
			Checks: []CheckConfig{{Spec: checks.Spec{ID: "c", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}}}}
	}
	assigned := func(h *Hub, probe string) int {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.assignmentFor(h.probes[probe]).Checks)
	}
	h, err := New(mk(false), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if n := assigned(h, "node"); n != 0 {
		t.Fatalf("an agent without probing got %d checks", n)
	}
	if n := assigned(h, "hub"); n != 2 {
		t.Fatalf("the hub itself must run the check and the baseline, got %d", n)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	h.mu.Lock()
	h.probes["node"].online = true
	// Run is not called, so the hub's own probe never starts: make it one
	// long offline, not one still expected after a restart.
	h.probes["hub"].since = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.Ingest("node", []checks.Result{res("c", false), res("c", false)})
	if len(h.Snapshot().Incidents) != 0 {
		t.Fatal("results of an agent without probing must not count")
	}

	if err := h.Apply(mk(true)); err != nil {
		t.Fatal(err)
	}
	if n := assigned(h, "node"); n != 2 {
		t.Fatalf("probing on: got %d checks", n)
	}
	h.Ingest("node", []checks.Result{res("c", false), res("c", false)})
	if len(h.Snapshot().Incidents) != 1 {
		t.Fatal("expected an incident from the probing agent")
	}
	if err := h.Apply(mk(false)); err != nil {
		t.Fatal(err)
	}
	if n := assigned(h, "node"); n != 0 {
		t.Fatalf("probing off: got %d checks", n)
	}
	// The hub still runs the check: its success is the recovery.
	h.mu.Lock()
	h.probes["hub"].online = true
	h.mu.Unlock()
	h.Ingest("hub", []checks.Result{res("c", true)})
	if len(h.Snapshot().Incidents) != 0 {
		t.Fatalf("switching probing off must not leave its incident open: %+v", h.Snapshot().Incidents)
	}

	// A check only that agent ran: nobody is left to confirm a recovery, so the
	// incident closes instead of hanging forever.
	only := func(probing bool) *Config {
		c := mk(probing)
		c.Probes[1].Labels = map[string]string{"kind": "edge"}
		c.Checks[0].Probes = []string{"kind=edge"}
		return c
	}
	if err := h.Apply(only(true)); err != nil {
		t.Fatal(err)
	}
	h.Ingest("node", []checks.Result{res("c", false), res("c", false)})
	if len(h.Snapshot().Incidents) != 1 {
		t.Fatal("expected an incident from the probing agent")
	}
	if err := h.Apply(only(false)); err != nil {
		t.Fatal(err)
	}
	if st := h.Snapshot(); len(st.Incidents) != 0 {
		t.Fatalf("incident of a check nobody runs stayed open: %+v", st.Incidents)
	}
}

// feedHost runs one snapshot of probe pid through the threshold rules at a given time.
func feedHost(h *Hub, pid string, at time.Time, m proto.Metrics) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.evalHost(h.probes[pid], m, at)
}

func cpuAt(v float64) proto.Metrics {
	return proto.Metrics{CPU: v, MemUsed: 1, MemTotal: 10, DiskUsed: 1, DiskTotal: 10}
}

func countEvents(rec *recorder, typ model.EventType, key string) (n int) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, e := range rec.events {
		if e.Type == typ && e.Incident.Key == key {
			n++
		}
	}
	return n
}

// A spike, or a run of spikes shorter than the window, is not an alert; a
// sustained run is one alert; hovering at the line neither resolves nor
// re-alerts; staying under the recovery line resolves it with the peak.
func TestHostThresholdNeedsSustainedRun(t *testing.T) {
	h, rec := testHub(t)
	const key = "host:ru-a:cpu"
	t0 := time.Now().Add(-time.Hour)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	for _, s := range []struct {
		min int
		cpu float64
	}{{0, 95}, {2, 96}, {4, 50}, {5, 97}, {8, 98}} { // runs of 4 and 3 minutes
		feedHost(h, "ru-a", at(s.min), cpuAt(s.cpu))
	}
	if rec.find(model.EventOpen, key) != nil {
		t.Fatal("runs shorter than 5 minutes must not alert")
	}
	for m := 10; m <= 16; m++ {
		feedHost(h, "ru-a", at(m), cpuAt(float64(91+m)))
	}
	ev := rec.find(model.EventOpen, key)
	if ev == nil || ev.Incident.Kind != model.KindHost || ev.Incident.Severity != model.Warning || ev.Incident.Host == nil || ev.Incident.Host.Above != 90 {
		t.Fatalf("a 5-minute run must alert once: %+v", ev)
	}
	feedHost(h, "ru-a", at(17), cpuAt(88)) // inside the hysteresis band
	feedHost(h, "ru-a", at(19), cpuAt(89))
	if rec.find(model.EventResolve, key) != nil {
		t.Fatal("a value between the recovery line and the threshold must not resolve")
	}
	feedHost(h, "ru-a", at(20), cpuAt(40))
	feedHost(h, "ru-a", at(21), cpuAt(40))
	if rec.find(model.EventResolve, key) != nil {
		t.Fatal("one minute under the line is not a recovery yet")
	}
	feedHost(h, "ru-a", at(22), cpuAt(40))
	res := rec.find(model.EventResolve, key)
	if res == nil || res.Incident.Host == nil || res.Incident.Host.Peak != 107 {
		t.Fatalf("two minutes under the line resolve, keeping the peak: %+v", res)
	}
	if n := countEvents(rec, model.EventOpen, key); n != 1 {
		t.Fatalf("one sustained run is one alert, got %d", n)
	}
}

// Old agents send no steal or iowait: no alert, and no false "recovered".
func TestHostOldAgentHasNoDetail(t *testing.T) {
	h, rec := testHub(t)
	t0 := time.Now().Add(-time.Hour)
	for m := 0; m < 30; m++ {
		feedHost(h, "ru-a", t0.Add(time.Duration(m)*time.Minute), cpuAt(10))
	}
	for _, metric := range []string{"steal", "iowait", "swap", "load"} {
		if ev := rec.find(model.EventOpen, "host:ru-a:"+metric); ev != nil {
			t.Fatalf("%s alerted without data", metric)
		}
	}
	m := cpuAt(10)
	m.Ext = &proto.HostExt{CPUSteal: 35}
	for i := 0; i <= 10; i++ {
		feedHost(h, "ru-a", t0.Add(time.Duration(40+i)*time.Minute), m)
	}
	if rec.find(model.EventOpen, "host:ru-a:steal") == nil {
		t.Fatal("10 minutes of 35% steal must alert")
	}
}

// Load is per core: 7 on 4 cores is over 1.5, 7 on 8 cores is not.
func TestHostLoadPerCore(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	h.probes["ru-a"].sysinfo = &proto.SysInfo{Cores: 4}
	h.probes["ru-b"].sysinfo = &proto.SysInfo{Cores: 8}
	h.mu.Unlock()
	t0 := time.Now().Add(-time.Hour)
	m := cpuAt(10)
	m.Load1 = 7
	for i := 0; i <= 10; i++ {
		feedHost(h, "ru-a", t0.Add(time.Duration(i)*time.Minute), m)
		feedHost(h, "ru-b", t0.Add(time.Duration(i)*time.Minute), m)
	}
	if rec.find(model.EventOpen, "host:ru-a:load") == nil || rec.find(model.EventOpen, "host:ru-b:load") != nil {
		t.Fatal("load must be judged per core")
	}
}

// Switching a rule off closes its open incidents; overrides replace defaults by metric.
func TestHostRuleOffResolves(t *testing.T) {
	h, rec := testHub(t)
	full := proto.Metrics{CPU: 1, MemUsed: 1, MemTotal: 10, DiskUsed: 99, DiskTotal: 100}
	t0 := time.Now().Add(-time.Hour)
	feedHost(h, "de", t0, full)
	feedHost(h, "de", t0.Add(time.Minute), full)
	if rec.find(model.EventOpen, "host:de:disk") == nil {
		t.Fatal("a full disk for a minute must alert")
	}
	h.mu.Lock()
	h.cfg.Alerts.Host = []HostRule{{Metric: "disk", Off: true}}
	h.rebuild()
	h.mu.Unlock()
	ev := rec.find(model.EventResolve, "host:de:disk")
	if ev == nil || ev.Incident.Note != "removed" {
		t.Fatalf("turning the rule off must close the incident: %+v", ev)
	}
	feedHost(h, "de", t0.Add(3*time.Minute), full)
	if countEvents(rec, model.EventOpen, "host:de:disk") != 1 {
		t.Fatal("an off rule must not alert again")
	}
	rules := (&Config{Alerts: Alerts{Host: []HostRule{{Metric: "cpu", Above: 50, For: checks.Duration(time.Minute)}}}}).HostRules()
	if len(rules) != len(HostMetrics) || rules[0].Above != 50 || rules[1].Above != 90 {
		t.Fatalf("overrides: %+v", rules)
	}
}

func TestHostRulesValidate(t *testing.T) {
	for _, bad := range [][]HostRule{
		{{Metric: "temp", Above: 80}},
		{{Metric: "cpu", Above: 0}},
		{{Metric: "cpu", Above: 120}},
		{{Metric: "cpu", Above: 80}, {Metric: "cpu", Above: 70}},
		{{Metric: "mem", Above: 80, For: checks.Duration(48 * time.Hour)}},
	} {
		if validateHostRules(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := validateHostRules([]HostRule{{Metric: "load", Above: 2}, {Metric: "disk", Off: true}}); err != nil {
		t.Fatal(err)
	}
}

// dropHub is a hub with the Remnawave drop alert on (defaults: 80%, 30 users, 1h).
func dropHub(t *testing.T) (*Hub, *recorder) {
	h, rec := testHub(t)
	h.mu.Lock()
	h.cfg.Remnawave = &Remnawave{URL: "https://panel.example", Token: "x"}
	h.mu.Unlock()
	return h, rec
}

// feedUsers polls every 30 seconds from t0; users(i) gives the nodes at poll i.
func feedUsers(h *Hub, t0 time.Time, from, to int, users func(i int) []NodeUsers) {
	for i := from; i < to; i++ {
		h.ObserveUsers(t0.Add(time.Duration(i)*30*time.Second), users(i))
	}
}

func node(id string, users int) NodeUsers {
	return NodeUsers{ID: id, Name: id, Country: "DE", Users: users, Connected: true}
}

// A node collapsing while the rest of the fleet stays is an alert once the
// cliff has held five minutes; half the users back for two polls resolves
// it, keeping the low.
func TestUsersDropAlertsAndRecovers(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(de int) []NodeUsers { return []NodeUsers{node("de", de), node("nl", 900), node("se", 700)} }
	feedUsers(h, t0, 0, 120, func(i int) []NodeUsers { return fleet(1000 + i%7) }) // an hour of normal
	feedUsers(h, t0, 120, 130, func(int) []NodeUsers { return fleet(2) })
	if rec.find(model.EventOpen, "rw:de") != nil {
		t.Fatal("a cliff of four and a half minutes is not enough")
	}
	feedUsers(h, t0, 130, 131, func(int) []NodeUsers { return fleet(1) })
	ev := rec.find(model.EventOpen, "rw:de")
	if ev == nil || ev.Incident.Kind != model.KindUsersDrop || ev.Incident.Severity != model.Critical || ev.Incident.Note != "" {
		t.Fatalf("a collapse must alert: %+v", ev)
	}
	if d := ev.Incident.Drop; d == nil || d.Before < 1000 || d.Now != 1 || !d.Connected {
		t.Fatalf("drop details: %+v", d)
	}
	feedUsers(h, t0, 131, 132, func(int) []NodeUsers { return fleet(600) })
	if rec.find(model.EventResolve, "rw:de") != nil {
		t.Fatal("one poll back is not a recovery")
	}
	feedUsers(h, t0, 132, 133, func(int) []NodeUsers { return fleet(640) })
	res := rec.find(model.EventResolve, "rw:de")
	if res == nil || res.Incident.Drop == nil || res.Incident.Drop.Low != 1 {
		t.Fatalf("recovery: %+v", res)
	}
}

// What happens on a real node: a ban does not empty a node in one poll; users
// drain over tens of minutes as clients reconnect elsewhere. The 45- and
// 90-minute slides from 800 to 39 while the fleet holds must alert; a
// 10-minute baseline missed them, as it missed a real ban.
func TestUsersDropCatchesASlowDrain(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl int) []NodeUsers { return []NodeUsers{node("pl", pl), node("swe", 880), node("de", 650)} }
	for _, mins := range []int{45, 90} {
		h, rec = dropHub(t)
		n := mins * 2
		feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(800) })
		feedUsers(h, t0, 120, 120+n, func(i int) []NodeUsers { return fleet(800 - (i-120)*761/n) })
		feedUsers(h, t0, 120+n, 124+n, func(int) []NodeUsers { return fleet(39) })
		if rec.find(model.EventOpen, "rw:pl") == nil {
			t.Fatalf("a node drained over %d minutes while the fleet held must alert", mins)
		}
	}
}

// What must not alert: the evening (every node falls, one a bit more), a
// small node, a single bad poll, and a node without enough history.
func TestUsersDropIgnoresWhatIsNotACollapse(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-5 * time.Hour)
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers {
		return []NodeUsers{node("a", 1000), node("b", 1000), node("c", 1000), node("x", 1000), node("small", 25), node("blip", 800)}
	})
	feedUsers(h, t0, 120, 150, func(i int) []NodeUsers { // 10 minutes: everyone -70%, x -88%
		f := float64(min(i-120, 20)) / 20
		all := func(drop float64) int { return int(1000 * (1 - drop*f)) }
		blip := 800
		if i == 135 {
			blip = 0
		}
		return []NodeUsers{node("a", all(0.7)), node("b", all(0.7)), node("c", all(0.7)), node("x", all(0.88)), node("small", 0), node("blip", blip)}
	})
	h.mu.Lock() // x did cross the absolute line: only its share kept it quiet
	base, _ := median(h.users["x"].samples, t0.Add(149*30*time.Second), time.Hour)
	now := h.users["x"].samples[len(h.users["x"].samples)-1].users
	h.mu.Unlock()
	if float64(now) > float64(base)*0.2 {
		t.Fatalf("test setup: x %d vs usual %d does not cross the line", now, base)
	}
	for _, id := range []string{"a", "b", "c", "x", "small", "blip"} {
		if rec.find(model.EventOpen, "rw:"+id) != nil {
			t.Errorf("%s must not alert", id)
		}
	}
	h2, rec2 := dropHub(t) // a fresh hub with 20 minutes of history has no baseline yet
	feedUsers(h2, t0, 0, 44, func(i int) []NodeUsers {
		de := 1000
		if i >= 40 {
			de = 0
		}
		return []NodeUsers{node("de", de), node("nl", 900)}
	})
	if rec2.find(model.EventOpen, "rw:de") != nil {
		t.Fatal("no baseline, no alert")
	}
}

// After a restart the stored history is the baseline: a collapse right after
// boot is caught, not missed for half an hour.
func TestUsersDropSeededHistory(t *testing.T) {
	h, rec := dropHub(t)
	now := time.Now()
	var hist []UsersHistory
	for i := 120; i > 0; i-- {
		at := now.Add(-time.Duration(i) * 30 * time.Second)
		hist = append(hist, UsersHistory{"de", at, 1000}, UsersHistory{"nl", at, 900})
	}
	h.SeedUsers(hist)
	for i := range 11 { // the cliff holds five minutes
		h.ObserveUsers(now.Add(time.Duration(i)*30*time.Second), []NodeUsers{node("de", 3), node("nl", 900)})
	}
	if rec.find(model.EventOpen, "rw:de") == nil {
		t.Fatal("seeded history must make the first polls count")
	}
}

// A node that is most of the fleet cannot lose share; it is judged alone.
func TestUsersDropDominantNode(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return []NodeUsers{node("big", 1000), node("tiny", 40)} })
	feedUsers(h, t0, 120, 131, func(int) []NodeUsers { return []NodeUsers{node("big", 10), node("tiny", 40)} })
	if rec.find(model.EventOpen, "rw:big") == nil {
		t.Fatal("a dominant node collapsing must alert")
	}
}

// Most nodes collapsing together says "panel or network", not "this node is
// banned"; a node gone from the panel closes its incident; switching the
// alert off closes the rest.
func TestUsersDropMassAndRemoved(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	ids := []string{"a", "b", "c", "d"}
	all := func(n int) []NodeUsers {
		var out []NodeUsers
		for _, id := range ids {
			out = append(out, node(id, n))
		}
		return out
	}
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return all(500) })
	feedUsers(h, t0, 120, 131, func(int) []NodeUsers { return all(3) })
	ev := rec.find(model.EventOpen, "rw:a")
	if ev == nil || ev.Incident.Note != "mass" {
		t.Fatalf("mass drop: %+v", ev)
	}
	feedUsers(h, t0, 131, 132, func(int) []NodeUsers { return all(3)[1:] }) // "a" deleted in the panel
	if res := rec.find(model.EventResolve, "rw:a"); res == nil || res.Incident.Note != "removed" {
		t.Fatalf("removed node: %+v", res)
	}
	h.mu.Lock()
	h.cfg.Remnawave.Drop = &UsersDrop{Off: true}
	h.rebuild()
	h.mu.Unlock()
	if rec.find(model.EventResolve, "rw:b") == nil {
		t.Fatal("switching the alert off closes its incidents")
	}
}

// lost is a node the panel cannot reach, as Remnawave reports it.
func lost(id string) NodeUsers {
	return NodeUsers{ID: id, Name: id, Country: "PL", Status: "Failed to get system stats"}
}

// A reboot: the panel shows zero users for a
// minute and a half while it still calls the node connected, then loses it,
// then the node is back and users return over a few minutes. That is not a
// users drop at any point. A short reboot is no alert at all; one that lasts
// is "node down", closed when the node is back.
func TestUsersDropNotForAReboot(t *testing.T) {
	t0 := time.Now().Add(-3 * time.Hour)
	run := func(downPolls int) *recorder {
		h, rec := dropHub(t)
		fleet := func(pl NodeUsers) []NodeUsers { return []NodeUsers{pl, node("swe", 880), node("de", 650)} }
		feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 470)) })
		feedUsers(h, t0, 120, 123, func(int) []NodeUsers { return fleet(node("pl", 0)) })
		end := 123 + downPolls
		feedUsers(h, t0, 123, end, func(int) []NodeUsers { return fleet(lost("pl")) })
		feedUsers(h, t0, end, end+12, func(i int) []NodeUsers { // users come back over five minutes
			n := node("pl", min(470, (i-end)*45))
			n.Uptime = time.Duration(i-end) * 30 * time.Second
			return fleet(n)
		})
		feedUsers(h, t0, end+12, end+40, func(int) []NodeUsers { return fleet(node("pl", 470)) })
		for _, ev := range rec.events {
			if ev.Incident.Kind == model.KindUsersDrop || ev.Incident.Worst == model.KindUsersDrop {
				t.Fatalf("a reboot of %d polls raised a users drop: %+v", downPolls, ev.Incident)
			}
		}
		return rec
	}
	if rec := run(4); len(rec.events) != 0 {
		t.Fatalf("a two-minute reboot is no alert: %+v", rec.events)
	}
	rec := run(10)
	open := rec.find(model.EventOpen, "rw:pl")
	if open == nil || open.Incident.Kind != model.KindNodeDown || open.Incident.Severity != model.Critical {
		t.Fatalf("a node lost for five minutes is down: %+v", open)
	}
	if d := open.Incident.Drop; d == nil || d.Before != 470 {
		t.Fatalf("it says how many were on it: %+v", d)
	}
	if l := open.Incident.Lines; len(l) != 1 || l[0].Reason != "node_down" || l[0].Error != "Failed to get system stats" {
		t.Fatalf("with the panel's reason: %+v", l)
	}
	if rec.find(model.EventResolve, "rw:pl") == nil {
		t.Fatal("back on the panel closes it")
	}
}

// A node emptied in one poll and back within two minutes, while the panel
// still calls it connected, is the panel or xray hiccuping, not a ban. The
// same cliff that holds for five minutes is a ban.
func TestUsersDropCliffMustHold(t *testing.T) {
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl int) []NodeUsers { return []NodeUsers{node("pl", pl), node("swe", 880), node("de", 650)} }
	h, rec := dropHub(t)
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(450) })
	for blip := range 4 { // as seen on a real node: eight such falls in an evening
		at := 120 + blip*20
		feedUsers(h, t0, at, at+4, func(int) []NodeUsers { return fleet(0) })
		feedUsers(h, t0, at+4, at+20, func(int) []NodeUsers { return fleet(440) })
	}
	if len(rec.events) != 0 {
		t.Fatalf("two-minute falls to zero are not bans: %+v", rec.events[0].Incident)
	}
	feedUsers(h, t0, 200, 209, func(int) []NodeUsers { return fleet(0) })
	if rec.find(model.EventOpen, "rw:pl") != nil {
		t.Fatal("alerted before the cliff held five minutes")
	}
	feedUsers(h, t0, 209, 212, func(int) []NodeUsers { return fleet(0) })
	if ev := rec.find(model.EventOpen, "rw:pl"); ev == nil || ev.Incident.Kind != model.KindUsersDrop {
		t.Fatalf("a cliff that holds is a ban: %+v", ev)
	}
}

// Right after xray restarts, clients are still reconnecting: not judged.
func TestUsersDropQuietAfterXrayRestart(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl NodeUsers) []NodeUsers { return []NodeUsers{pl, node("swe", 880), node("de", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 450)) })
	feedUsers(h, t0, 120, 128, func(i int) []NodeUsers {
		n := node("pl", 20)
		n.Uptime = time.Duration(i-119) * 30 * time.Second
		return fleet(n)
	})
	if len(rec.events) != 0 {
		t.Fatalf("a fresh xray is not a ban: %+v", rec.events[0].Incident)
	}
}

// A server with an agent of the same name says it is down itself; the panel
// losing the node then adds nothing. One server down, one alert.
func TestNodeDownDefersToTheAgent(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	h.mu.Lock()
	h.probes["de"].online = false // the agent "de" is on the panel's node "DE (main)"
	h.mu.Unlock()
	nd := func(n NodeUsers) NodeUsers { n.Name = "DE (main)"; return n }
	fleet := func(de NodeUsers) []NodeUsers { return []NodeUsers{de, node("swe", 880), node("pl", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(nd(node("de", 470))) })
	feedUsers(h, t0, 120, 140, func(int) []NodeUsers { return fleet(nd(lost("de"))) })
	if rec.find(model.EventOpen, "rw:de") != nil {
		t.Fatal("the agent's alert already says this server is down")
	}
	h.mu.Lock()
	h.probes["de"].online = true // the server is up, only the panel lost the node
	h.mu.Unlock()
	feedUsers(h, t0, 140, 141, func(int) []NodeUsers { return fleet(nd(lost("de"))) })
	if ev := rec.find(model.EventOpen, "rw:de"); ev == nil || ev.Incident.Kind != model.KindNodeDown {
		t.Fatalf("with the agent up, the node down is news: %+v", ev)
	}
}

// A server linked to its panel node by hand (its name differs) is the
// node's agent as a namesake is; a server linked to another node is not,
// whatever its name.
func TestNodeDownDefersToTheLinkedAgent(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	h.mu.Lock()
	h.probes["de"].online = false
	h.probes["de"].cfg.RemnawaveNode = "de" // the panel's uuid of the node named "provider-de"
	h.mu.Unlock()
	nd := func(n NodeUsers) NodeUsers { n.Name = "provider-de"; return n }
	fleet := func(de NodeUsers) []NodeUsers { return []NodeUsers{de, node("swe", 880), node("pl", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(nd(node("de", 470))) })
	feedUsers(h, t0, 120, 140, func(int) []NodeUsers { return fleet(nd(lost("de"))) })
	if rec.find(model.EventOpen, "rw:de") != nil {
		t.Fatal("the linked agent's alert already says this server is down")
	}

	h2, rec2 := dropHub(t)
	h2.mu.Lock()
	h2.probes["de"].online = false
	h2.probes["de"].cfg.RemnawaveNode = "another-node" // the same name, linked elsewhere
	h2.mu.Unlock()
	feedUsers(h2, t0, 0, 120, func(int) []NodeUsers { return fleet(node("de", 470)) })
	feedUsers(h2, t0, 120, 140, func(int) []NodeUsers { return fleet(lost("de")) })
	if ev := rec2.find(model.EventOpen, "rw:de"); ev == nil || ev.Incident.Kind != model.KindNodeDown {
		t.Fatalf("a server linked to another node says nothing about this one: %+v", ev)
	}
}

// A ban in progress, then the node is lost: the open drop becomes "node
// down" in place rather than a second alert; most nodes lost at once say so.
func TestNodeDownTakesOverAndMass(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl NodeUsers) []NodeUsers { return []NodeUsers{pl, node("swe", 880), node("de", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 800)) })
	feedUsers(h, t0, 120, 240, func(i int) []NodeUsers { return fleet(node("pl", 800-(i-120)*6)) })
	feedUsers(h, t0, 240, 244, func(int) []NodeUsers { return fleet(node("pl", 40)) })
	open := rec.find(model.EventOpen, "rw:pl")
	if open == nil || open.Incident.Drop == nil {
		t.Fatal("the drain must alert")
	}
	feedUsers(h, t0, 244, 245, func(int) []NodeUsers { return fleet(lost("pl")) })
	up := rec.find(model.EventUpdate, "rw:pl")
	if up == nil || up.Incident.Kind != model.KindNodeDown || up.Incident.Drop.Before != open.Incident.Drop.Before {
		t.Fatalf("the drop turns into node down, keeping the baseline: %+v", up)
	}

	h, rec = dropHub(t)
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 800)) })
	feedUsers(h, t0, 120, 130, func(int) []NodeUsers { return []NodeUsers{lost("pl"), lost("swe"), lost("de")} })
	for _, id := range []string{"pl", "swe", "de"} {
		if ev := rec.find(model.EventOpen, "rw:"+id); ev == nil || ev.Incident.Note != "mass" {
			t.Fatalf("%s: the panel losing every node is marked mass: %+v", id, ev)
		}
	}
}

func TestUsersDropRule(t *testing.T) {
	if r := (&Remnawave{}).DropRule(); r.Percent != 80 || r.MinUsers != 30 || r.Window.D() != time.Hour {
		t.Fatalf("defaults: %+v", r)
	}
	if r := (&Remnawave{Drop: &UsersDrop{Percent: 60}}).DropRule(); r.Percent != 60 || r.MinUsers != 30 {
		t.Fatalf("override: %+v", r)
	}
	for _, bad := range []*UsersDrop{{Percent: 5}, {Percent: 101}, {MinUsers: -1}, {Window: checks.Duration(5 * time.Minute)}, {Window: checks.Duration(7 * time.Hour)}} {
		if validateDrop(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// After a hub restart every agent reconnects at once with backoff: two
// minutes without one is not an outage yet, four minutes is. And an agent
// with stored history is not "never connected" just because the hub restarted.
func TestRestartGivesAgentsTimeAndRemembersThem(t *testing.T) {
	h, rec := testHub(t)
	h.MarkSeen([]string{"de"})
	setBoot := func(ago time.Duration) {
		h.mu.Lock()
		h.started = time.Now().Add(-ago)
		for _, id := range []string{"de", "ru-a"} {
			p := h.probes[id]
			p.online, p.since, p.hello = false, h.started, proto.Hello{}
		}
		h.mu.Unlock()
	}
	setBoot(2 * time.Minute)
	h.tick()
	if rec.find(model.EventOpen, "probe:de") != nil || rec.find(model.EventOpen, "probe:ru-a") != nil {
		t.Fatal("two minutes after a restart is not an outage")
	}
	setBoot(4 * time.Minute)
	h.tick()
	de, ru := rec.find(model.EventOpen, "probe:de"), rec.find(model.EventOpen, "probe:ru-a")
	if de == nil || ru == nil {
		t.Fatal("four minutes after a restart is an outage")
	}
	if de.Incident.Note == "never" {
		t.Fatal("an agent with stored history must not be called never connected")
	}
	if ru.Incident.Note != "never" {
		t.Fatalf("an agent never seen is never connected: %q", ru.Incident.Note)
	}
}

// "Resolved" by hand closes the incident at once; while the check keeps
// failing nothing reopens; once it has recovered, the next failure is a new
// incident. The mark survives a restart with the mutes.
func TestResolveByHandStaysQuietUntilRecovered(t *testing.T) {
	h, rec := testHub(t)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	fail := func() {
		for _, p := range []string{"ru-a", "ru-b", "de"} {
			h.Ingest(p, []checks.Result{res("node", false), res("node", false)})
		}
	}
	fail()
	ev := rec.find(model.EventOpen, "node")
	if ev == nil {
		t.Fatal("setup: no incident")
	}
	if err := h.Resolve(ev.Incident.ID, "@leo"); err != nil {
		t.Fatal(err)
	}
	closed := rec.find(model.EventResolve, "node")
	if closed == nil || closed.Incident.ResolvedBy != "@leo" || closed.Incident.Note != "manual" {
		t.Fatalf("manual resolve: %+v", closed)
	}
	if err := h.Resolve(ev.Incident.ID, "@leo"); err == nil {
		t.Fatal("a closed incident cannot be closed again")
	}
	fail()
	h.tick()
	if countEvents(rec, model.EventOpen, "node") != 1 {
		t.Fatal("still failing after a manual close must stay quiet")
	}

	// A restarted hub keeps the mark.
	h2, rec2 := testHub(t)
	mem.mu.Lock()
	saved := mem.mutes
	mem.mu.Unlock()
	h2.Restore(nil, saved)
	for _, p := range []string{"ru-a", "ru-b", "de"} {
		h2.Ingest(p, []checks.Result{res("node", false), res("node", false)})
	}
	if rec2.find(model.EventOpen, "node") != nil {
		t.Fatal("the manual close must survive a restart")
	}

	// Recovery lifts it: the next failure is news again.
	for _, p := range []string{"ru-a", "ru-b", "de"} {
		h.Ingest(p, []checks.Result{res("node", true)})
	}
	fail()
	if countEvents(rec, model.EventOpen, "node") != 2 {
		t.Fatal("after recovery a new failure must alert")
	}
}

// A check's tags travel with its incident, sorted, for routing and templates.
func TestTagsReachIncident(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	h.cfg.Checks[0].Tags = []string{"de", "critical"}
	if err := h.cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	h.rebuild()
	h.mu.Unlock()
	for range 2 {
		for _, p := range []string{"ru-a", "ru-b", "de"} {
			h.Ingest(p, []checks.Result{res("_baseline/0", true), res("node", false)})
		}
	}
	ev := rec.find(model.EventOpen, "node")
	if ev == nil || !slices.Equal(ev.Incident.Tags, []string{"critical", "de"}) {
		t.Fatalf("incident tags: %+v", ev)
	}
}

// The configs of a subscription carry its tags, as they carry its group.
func TestSubscriptionConfigsInheritTags(t *testing.T) {
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@ok.example.com:443?type=tcp#ok\n")
	}))
	defer sub.Close()
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{{ID: "hub", Local: true}},
		Checks: []CheckConfig{{Spec: checks.Spec{ID: "canary", Type: "xray", Xray: &checks.XrayParams{Subscription: sub.URL}}, Tags: []string{"vless", "de"}}}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if !eventually(20*time.Second, func() bool { return len(h.Snapshot().Checks) > 0 }) {
		t.Fatal("the subscription was never expanded")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, c := range h.checks {
		if c.cfg.parent == "canary" && !slices.Equal(c.cfg.Tags, []string{"de", "vless"}) {
			t.Fatalf("%s tags: %v", id, c.cfg.Tags)
		}
	}
}

// depsHub has a node "de-node-1" (panel uuid-de, de1.example.com) with a TCP
// check on its SSH port and an HTTPS service on it, plus an unrelated check.
func depsHub(t *testing.T, mod func(*Config)) *Hub {
	t.Helper()
	tcp := func(id, addr string) CheckConfig {
		return CheckConfig{Spec: checks.Spec{ID: id, Type: "tcp", TCP: &checks.TCPParams{Address: addr}}}
	}
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{{ID: "hub", Local: true}},
		Checks: []CheckConfig{
			tcp("de-tcp", "de1.example.com:443"),
			tcp("de-ssh", "de1.example.com:22"),
			{Spec: checks.Spec{ID: "de-web", Type: "http", HTTP: &checks.HTTPParams{URL: "https://de1.example.com/"}}},
			tcp("other", "nl.example.com:443"),
		},
		Remnawave: &Remnawave{URL: "https://panel.example", Token: "x"}}
	if mod != nil {
		mod(cfg)
	}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	for _, p := range h.probes {
		p.online = true
	}
	h.rebuild()
	h.mu.Unlock()
	h.ObserveUsers(time.Now(), []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: true, Users: 100}})
	return h
}

func parentsOf(h *Hub, id string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.checks[id].parents
}

// A service on a node depends on the node's reachability check and on the
// panel's view of the node, found by address.
func TestParentsAuto(t *testing.T) {
	h := depsHub(t, nil)
	if got := parentsOf(h, "de-web"); !slices.Equal(got, []string{"de-tcp", "rw:uuid-de"}) {
		t.Fatalf("de-web parents: %v", got)
	}
	if got := parentsOf(h, "other"); len(got) != 0 {
		t.Fatalf("other: %v", got)
	}
	// A reachability check is no parent of another on the same host.
	if got := parentsOf(h, "de-tcp"); slices.Contains(got, "de-web") || slices.Contains(got, "de-tcp") {
		t.Fatalf("de-tcp parents: %v", got)
	}
}

// A hand-set dependency replaces the automatic ones; "none" clears them.
func TestParentsManualWinsAndNone(t *testing.T) {
	h := depsHub(t, func(c *Config) {
		for i := range c.Checks {
			switch c.Checks[i].ID {
			case "de-web":
				c.Checks[i].DependsOn = []string{"node:De-Node-1"}
			case "other":
				c.Checks[i].DependsOn = []string{"none"}
			}
		}
	})
	if got := parentsOf(h, "de-web"); !slices.Equal(got, []string{"rw:uuid-de"}) {
		t.Fatalf("manual: %v", got)
	}
	if got := parentsOf(h, "other"); len(got) != 0 {
		t.Fatalf("none: %v", got)
	}
}

func TestDependsOnValidation(t *testing.T) {
	tcp := func(id string, deps ...string) CheckConfig {
		return CheckConfig{Spec: checks.Spec{ID: id, Type: "tcp", TCP: &checks.TCPParams{Address: "x:1"}}, DependsOn: deps}
	}
	for name, cs := range map[string][]CheckConfig{
		"dependency cycle a → b → a": {tcp("a", "b"), tcp("b", "a")},
		`unknown check "zz"`:         {tcp("a", "zz")},
		`"none" must be alone`:       {tcp("a", "none", "probe:x")},
	} {
		c := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, Checks: cs}
		if err := c.normalize(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// downHub is depsHub with five more services on the node, all on hub.
func downHub(t *testing.T, mod func(*Config)) (*Hub, *recorder) {
	t.Helper()
	h := depsHub(t, func(c *Config) {
		for i := 2; i <= 6; i++ {
			c.Checks = append(c.Checks, CheckConfig{Spec: checks.Spec{ID: fmt.Sprintf("de-web%d", i), Type: "http",
				HTTP: &checks.HTTPParams{URL: fmt.Sprintf("https://de1.example.com/%d", i)}}})
		}
		if mod != nil {
			mod(c)
		}
	})
	rec := &recorder{}
	h.AddNotifier(rec)
	return h, rec
}

var services = []string{"de-web", "de-web2", "de-web3", "de-web4", "de-web5", "de-web6"}

func fail(h *Hub, ids ...string) {
	for range 2 { // retries = 2
		var rs []checks.Result
		for _, id := range ids {
			rs = append(rs, res(id, false))
		}
		h.Ingest("hub", rs)
	}
}

func pass(h *Hub, ids ...string) {
	var rs []checks.Result
	for _, id := range ids {
		rs = append(rs, res(id, true))
	}
	h.Ingest("hub", rs)
}

// expire ends the wait of key's held-back incident and runs a tick.
func expire(h *Hub, key string) {
	h.mu.Lock()
	h.holdUntil[key] = time.Now().Add(-time.Second)
	h.mu.Unlock()
	h.tick()
}

// The node's reachability check is down: its six services fail too, and
// that is one alert, the node's, saying six were affected.
func TestNodeDownSilencesItsConfigs(t *testing.T) {
	h, rec := downHub(t, nil)
	fail(h, "de-tcp")
	if rec.find(model.EventOpen, "de-tcp") == nil {
		t.Fatal("the node's check must alert")
	}
	fail(h, services...)
	for _, id := range services {
		expire(h, id)
		if rec.find(model.EventOpen, id) != nil {
			t.Fatalf("%s alerted while its node is down", id)
		}
	}
	var last *model.Event
	for i := range rec.events {
		if ev := rec.events[i]; ev.Incident.Key == "de-tcp" && ev.Type == model.EventRefresh {
			last = &rec.events[i]
		}
	}
	if last == nil || len(last.Incident.Affected) != 6 || !last.Silent {
		t.Fatalf("the node's card must quietly list six affected: %+v", last)
	}
}

// A service that fails before its node is confirmed down waits, and stays
// quiet once the node is down.
func TestConfigFailingBeforeNodeWaits(t *testing.T) {
	h, rec := downHub(t, nil)
	fail(h, "de-web")
	h.tick()
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("a service with a parent waits before alerting")
	}
	fail(h, "de-tcp")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("the node went down within the wait: the service stays quiet")
	}
}

// The node is fine and the service fails: it alerts once the wait is over.
func TestConfigFailingAloneAlertsAfterWait(t *testing.T) {
	h, rec := downHub(t, nil)
	fail(h, "de-web")
	pass(h, "de-tcp")
	h.tick()
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("alerted before the wait")
	}
	h.mu.Lock()
	wait := time.Until(h.holdUntil["de-web"])
	h.mu.Unlock()
	if wait <= 0 || wait > 3*time.Minute {
		t.Fatalf("wait %v, want up to 3 min", wait)
	}
	expire(h, "de-web")
	if ev := rec.find(model.EventOpen, "de-web"); ev == nil || ev.Incident.CauseKey != "" {
		t.Fatalf("a service failing on a live node must alert: %+v", ev)
	}
}

// The node is back but the service is still down: now it is its own problem.
func TestNodeBackConfigStillDownAlerts(t *testing.T) {
	h, rec := downHub(t, nil)
	fail(h, "de-tcp")
	fail(h, "de-web")
	expire(h, "de-web")
	pass(h, "de-tcp")
	if rec.find(model.EventResolve, "de-tcp") == nil {
		t.Fatal("the node recovered")
	}
	h.tick()
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("the service waits again after its node recovers")
	}
	expire(h, "de-web")
	if ev := rec.find(model.EventOpen, "de-web"); ev == nil || ev.Incident.CauseKey != "" {
		t.Fatalf("the service is still down on a live node: %+v", ev)
	}
}

// Two panel nodes behind one address: one of them down does not explain a
// service failing there.
func TestSharedAddressTwoParents(t *testing.T) {
	h, rec := downHub(t, func(c *Config) {
		c.Checks = slices.DeleteFunc(c.Checks, func(x CheckConfig) bool { return x.ID == "de-tcp" })
	})
	h.ObserveUsers(time.Now(), []NodeUsers{
		{ID: "a", Name: "de-a", Address: "de1.example.com", Connected: true, Users: 100},
		{ID: "b", Name: "de-b", Address: "de1.example.com", Connected: true, Users: 100},
	})
	if got := parentsOf(h, "de-web"); !slices.Equal(got, []string{"rw:a", "rw:b"}) {
		t.Fatalf("parents: %v", got)
	}
	h.mu.Lock()
	h.transition("rw:a", model.KindNodeDown, "", nil, meta{name: "de-a", typ: "users", severity: "critical"}, time.Now())
	h.mu.Unlock()
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("one of two nodes down must not silence the service")
	}
}

// A service that recovers under its down node never said anything, so it
// does not announce a recovery either.
func TestSuppressedChildResolvesQuietly(t *testing.T) {
	h, rec := downHub(t, nil)
	fail(h, "de-tcp")
	fail(h, "de-web")
	expire(h, "de-web")
	pass(h, "de-web")
	if rec.find(model.EventResolve, "de-web") != nil || rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("a silenced service must stay silent")
	}
}

// A reachability check of another port says nothing about this one: SSH
// closed on a node must not silence its web service on 443.
func TestParentsOtherPortIsNoParent(t *testing.T) {
	h := depsHub(t, nil)
	if got := parentsOf(h, "de-web"); slices.Contains(got, "de-ssh") || !slices.Contains(got, "de-tcp") {
		t.Fatalf("de-web parents: %v", got)
	}
	h2, rec := downHub(t, nil)
	fail(h2, "de-ssh")
	fail(h2, "de-web")
	expire(h2, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("SSH down must not silence the web service")
	}
}

// A panel node and its agent match by name or id, ignoring case and a "(…)"
// note; a server linked to a node by hand matches that node only.
func TestIsNodeProbe(t *testing.T) {
	addr := netip.MustParseAddr
	uk := NodeRef{ID: "u1", Name: "provider-uk", Address: "uk.example.com", IPs: []string{"203.0.113.7"}}
	for _, c := range []struct {
		p    ProbeRef
		n    NodeRef
		want bool
	}{
		{ProbeRef{ID: "nl-1", Name: "NL-1"}, NodeRef{ID: "u1", Name: "nl-1 (Amsterdam)"}, true},
		{ProbeRef{ID: "x", Name: " de-node "}, NodeRef{ID: "u1", Name: "DE-node"}, true},
		{ProbeRef{ID: "de-wl", Name: "de-wl"}, NodeRef{ID: "u1", Name: "de-wl(spare)"}, true},
		{ProbeRef{ID: "a", Name: "a"}, NodeRef{ID: "u1", Name: "b"}, false},
		{ProbeRef{ID: "a", Name: "a"}, NodeRef{ID: "u1", Name: " (note)"}, false},
		// linked by hand: that node only, whatever the names
		{ProbeRef{Link: "u1", ID: "uk-1", Name: "uk-1"}, uk, true},
		{ProbeRef{Link: "u2", ID: "de", Name: "de"}, NodeRef{ID: "u1", Name: "de"}, false},
		// the agent's host name is the node's address
		{ProbeRef{ID: "uk-1", Name: "uk-1", Host: "UK.example.com"}, uk, true},
		// the agent connects from the node's public address (resolved or the panel's)
		{ProbeRef{ID: "uk-1", Name: "uk-1", Addr: addr("203.0.113.7")}, uk, true},
		{ProbeRef{ID: "s", Name: "s", Addr: addr("::ffff:198.51.100.4")}, NodeRef{ID: "u3", Name: "n", Address: "198.51.100.4"}, true},
		// a private or CGNAT address is the hub's own NAT, not the node
		{ProbeRef{ID: "s", Name: "s", Addr: addr("192.168.1.1")}, NodeRef{ID: "u3", Name: "n", Address: "192.168.1.1"}, false},
		{ProbeRef{ID: "s", Name: "s", Addr: addr("100.64.1.1")}, NodeRef{ID: "u3", Name: "n", IPs: []string{"100.64.1.1"}}, false},
		{ProbeRef{ID: "s", Name: "s", Addr: addr("203.0.113.8")}, uk, false},
		// a checker agent is a volunteer's machine, never a node: its name and
		// the host name it reports are not ours to trust
		{ProbeRef{Checker: true, ID: "provider-uk", Name: "provider-uk"}, uk, false},
		{ProbeRef{Checker: true, ID: "v", Name: "v", Host: "uk.example.com", Addr: addr("203.0.113.7")}, uk, false},
	} {
		if got := IsNodeProbe(c.p, c.n); got != c.want {
			t.Errorf("IsNodeProbe(%+v, %+v) = %v", c.p, c.n, got)
		}
	}
	// A name beats an address: the server named after one node and behind
	// another's address is the named one's.
	nodes := []NodeRef{{ID: "a", Name: "a", Address: "203.0.113.9"}, {ID: "b", Name: "b"}}
	if n, ok := MatchNode(ProbeRef{ID: "b", Name: "b", Addr: addr("203.0.113.9")}, nodes); !ok || n.ID != "b" {
		t.Fatalf("MatchNode = %+v, %v", n, ok)
	}
	if _, ok := MatchNode(ProbeRef{ID: "z", Name: "z"}, nodes); ok {
		t.Fatal("no match must say so")
	}
}

// A parent only blocked from some networks does not explain a service that
// is down from everywhere: Reality broken under a DPI-blocked port alerts.
func TestBlockedParentDoesNotExplainDownChild(t *testing.T) {
	h, rec := downHub(t, nil)
	h.mu.Lock()
	h.transition("de-tcp", model.KindBlocked, "ru", nil, meta{name: "de-tcp", typ: "tcp", severity: "critical"}, time.Now())
	h.mu.Unlock()
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("a blocked parent must not silence a service that is down")
	}
}

// A parent open for hours does not explain a service that starts failing
// now: that is a new problem, not the old outage spreading.
func TestLongOpenParentDoesNotExplainNewFailure(t *testing.T) {
	h, rec := downHub(t, nil)
	h.mu.Lock()
	h.transition("de-tcp", model.KindDown, "", nil, meta{name: "de-tcp", typ: "tcp", severity: "critical"}, time.Now().Add(-6*time.Hour))
	h.mu.Unlock()
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("a failure hours after the parent opened must alert")
	}
}

// A service folded into a blocked parent that then goes down from
// everywhere is no longer explained: it alerts and leaves the parent's list.
func TestFoldedChildEscalatesAlerts(t *testing.T) {
	h, rec := downHub(t, nil)
	now := time.Now()
	h.mu.Lock()
	h.transition("de-tcp", model.KindBlocked, "ru", nil, meta{name: "de-tcp", typ: "tcp", severity: "critical"}, now)
	h.transition("de-web", model.KindBlocked, "ru", nil, meta{name: "de-web", typ: "http", severity: "critical"}, now)
	cause := h.incidents["de-web"].CauseKey
	h.mu.Unlock()
	if cause != "de-tcp" {
		t.Fatalf("blocked under blocked folds: %q", cause)
	}
	h.mu.Lock()
	h.transition("de-web", model.KindDown, "", nil, meta{name: "de-web", typ: "http", severity: "critical"}, now.Add(time.Minute))
	affected := slices.Clone(h.incidents["de-tcp"].Affected)
	h.mu.Unlock()
	if slices.Contains(affected, "de-web") {
		t.Fatalf("an escalated service leaves its parent's list: %v", affected)
	}
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("the escalation must alert")
	}
}

// The panel has lost the node but not yet for the 3 minutes node_down
// needs: the node's services keep waiting for it, then fold into it.
func TestServicesWaitForPendingNodeDown(t *testing.T) {
	h, rec := downHub(t, func(c *Config) {
		c.Checks = slices.DeleteFunc(c.Checks, func(x CheckConfig) bool { return x.ID == "de-tcp" })
	})
	start := time.Now()
	h.ObserveUsers(start, []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: false}})
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("the panel lost the node: its services wait for node_down")
	}
	h.ObserveUsers(start.Add(nodeDownAfter+time.Second), []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: false}})
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") != nil || rec.find(model.EventOpen, "rw:uuid-de") == nil {
		t.Fatal("one alert, the node's")
	}
}

// After a restart the panel's nodes are not known until its first poll:
// services that could depend on a node wait for it.
func TestRestartWaitsForPanelNodes(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}, Probes: []ProbeConfig{{ID: "hub", Local: true}},
		Checks:    []CheckConfig{{Spec: checks.Spec{ID: "de-web", Type: "http", HTTP: &checks.HTTPParams{URL: "https://de1.example.com/"}}}},
		Remnawave: &Remnawave{URL: "https://panel.example", Token: "x"}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	for _, p := range h.probes {
		p.online = true
	}
	h.rebuild()
	h.mu.Unlock()
	rec := &recorder{}
	h.AddNotifier(rec)
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("before the panel's first poll the service waits")
	}
	h.ObserveUsers(time.Now(), []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: true, Users: 10}})
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("the node is up: the service alerts")
	}
}

// After a hub restart agents reconnect one by one. The first one back with
// a failure of its own (DPI at one Russian ISP) is not "down from
// everywhere": the probes that have not reported yet are still expected,
// and the verdict waits for them. Once they report it is the partial it is;
// a probe that never comes back stops being waited for after the grace.
func TestRestartFirstProbeBackIsNotDown(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	for _, id := range []string{"ru-b", "de"} {
		h.probes[id].online = false // not reconnected yet
	}
	h.mu.Unlock()
	h.Ingest("ru-a", []checks.Result{res("node", false)})
	h.Ingest("ru-a", []checks.Result{res("node", false)})
	h.tick()
	for _, ev := range rec.events {
		if ev.Incident.Key == "node" {
			t.Fatalf("one probe back after a restart decided the verdict: %s %s", ev.Type, ev.Incident.Kind)
		}
	}
	h.mu.Lock()
	h.probes["ru-b"].online, h.probes["de"].online = true, true
	h.mu.Unlock()
	h.Ingest("ru-b", []checks.Result{res("node", true)})
	h.Ingest("de", []checks.Result{res("node", true)})
	h.mu.Lock()
	kind := model.KindOK
	if inc := h.incidents["node"]; inc != nil {
		kind = inc.Kind
	}
	h.mu.Unlock()
	if kind != model.KindPartial {
		t.Fatalf("with every probe back it is a partial outage, got %s", kind)
	}
	if ev := rec.find(model.EventOpen, "node"); ev != nil && ev.Incident.Kind != model.KindPartial {
		t.Fatalf("announced as %s", ev.Incident.Kind)
	}

	// A probe that does not come back is not waited for forever.
	h2, rec2 := testHub(t)
	h2.mu.Lock()
	for _, id := range []string{"ru-b", "de"} {
		h2.probes[id].online = false
	}
	h2.mu.Unlock()
	h2.Ingest("ru-a", []checks.Result{res("node", false), res("node", false)})
	h2.mu.Lock()
	h2.started = time.Now().Add(-10 * time.Minute)
	for _, id := range []string{"ru-a", "ru-b", "de"} {
		h2.probes[id].since = h2.started
	}
	h2.mu.Unlock()
	h2.Ingest("ru-a", []checks.Result{res("node", false)})
	h2.tick()
	if rec2.find(model.EventOpen, "node") == nil {
		t.Fatal("after the grace the probes that never came back are offline, and the failure is reported")
	}
}

// A node_down closed by hand on a node too small for the drop rule (or one
// without history yet) is lifted when the node is back on the panel, so its
// next outage is news.
func TestNodeDownClosedByHandLiftedWhenBack(t *testing.T) {
	h, rec := dropHub(t)
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl NodeUsers) []NodeUsers { return []NodeUsers{pl, node("swe", 880), node("de", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 10)) })
	feedUsers(h, t0, 120, 130, func(int) []NodeUsers { return fleet(lost("pl")) })
	ev := rec.find(model.EventOpen, "rw:pl")
	if ev == nil || ev.Incident.Kind != model.KindNodeDown {
		t.Fatalf("setup: %+v", ev)
	}
	if err := h.Resolve(ev.Incident.ID, "@leo"); err != nil {
		t.Fatal(err)
	}
	feedUsers(h, t0, 130, 200, func(int) []NodeUsers { return fleet(node("pl", 10)) })
	feedUsers(h, t0, 200, 220, func(int) []NodeUsers { return fleet(lost("pl")) })
	if n := countEvents(rec, model.EventOpen, "rw:pl"); n != 2 {
		t.Fatalf("the second node_down after the node was back was swallowed: opens=%d", n)
	}
}

// A parent partial for hours (one ISP) that now goes down from everywhere
// takes its services down with it: what counts is when it became down, not
// when its incident opened.
func TestParentDownAfterLongPartialFoldsChildren(t *testing.T) {
	h, rec := downHub(t, nil)
	h.mu.Lock()
	h.transition("de-tcp", model.KindPartial, "", nil, meta{name: "de-tcp", typ: "tcp"}, time.Now().Add(-3*time.Hour))
	h.incidents["de-tcp"].Notified = true
	h.transition("de-tcp", model.KindDown, "", []model.ProbeLine{{Probe: "hub"}}, meta{name: "de-tcp", typ: "tcp"}, time.Now())
	h.mu.Unlock()
	if up := rec.find(model.EventUpdate, "de-tcp"); up == nil || up.Incident.Kind != model.KindDown {
		t.Fatalf("setup: the parent escalates to down: %+v", up)
	}
	fail(h, services...)
	for _, id := range services {
		expire(h, id)
		if rec.find(model.EventOpen, id) != nil {
			t.Fatalf("%s alerted while its node is down", id)
		}
	}
	// And the other way: a parent down for hours still does not explain a
	// service that fails only now.
	h2, rec2 := downHub(t, nil)
	h2.mu.Lock()
	h2.transition("de-tcp", model.KindDown, "", nil, meta{name: "de-tcp", typ: "tcp"}, time.Now().Add(-3*time.Hour))
	h2.transition("de-tcp", model.KindBlocked, "ru", nil, meta{name: "de-tcp", typ: "tcp"}, time.Now().Add(-2*time.Hour))
	h2.transition("de-tcp", model.KindDown, "", nil, meta{name: "de-tcp", typ: "tcp"}, time.Now().Add(-time.Hour))
	h2.mu.Unlock()
	fail(h2, "de-web")
	expire(h2, "de-web")
	if rec2.find(model.EventOpen, "de-web") == nil {
		t.Fatal("a parent down for an hour does not explain a failure that starts now")
	}
}

// Closing the node's incident by hand ("I know, it's being reinstalled")
// does not release its services one by one while the node is still down.
// Once the node is back, they are judged on their own again.
func TestParentClosedByHandKeepsChildrenFolded(t *testing.T) {
	setup := func() (*Hub, *recorder) {
		h, rec := downHub(t, nil)
		fail(h, "de-tcp")
		fail(h, services...)
		for _, id := range services {
			expire(h, id)
		}
		p := rec.find(model.EventOpen, "de-tcp")
		if p == nil {
			t.Fatal("setup: the node alerts")
		}
		if err := h.Resolve(p.Incident.ID, "@leo"); err != nil {
			t.Fatal(err)
		}
		fail(h, "de-tcp")
		fail(h, services...)
		h.tick()
		for _, id := range services {
			expire(h, id)
			if rec.find(model.EventOpen, id) != nil {
				t.Fatalf("%s alerted: its node, closed by hand, is still down", id)
			}
		}
		return h, rec
	}

	// The node is back, one service is not: that one is news.
	h, rec := setup()
	pass(h, "de-tcp")
	pass(h, services[1:]...)
	fail(h, "de-web")
	h.tick() // no longer explained: it waits again, as any service would
	if rec.find(model.EventOpen, "de-web") != nil {
		t.Fatal("the service waits for its parent like any other")
	}
	expire(h, "de-web")
	if ev := rec.find(model.EventOpen, "de-web"); ev == nil || ev.Incident.CauseKey != "" {
		t.Fatalf("a service down on a live node must alert: %+v", ev)
	}
	for _, id := range services[1:] {
		if rec.find(model.EventOpen, id) != nil || rec.find(model.EventResolve, id) != nil {
			t.Fatalf("%s never alerted, so it does not announce a recovery either", id)
		}
	}

	// Everything recovers, then the node fails again: business as usual.
	h, rec = setup()
	pass(h, "de-tcp")
	pass(h, services...)
	fail(h, "de-tcp")
	if countEvents(rec, model.EventOpen, "de-tcp") != 2 {
		t.Fatal("the node recovered: its next outage alerts")
	}
	fail(h, services...)
	for _, id := range services {
		expire(h, id)
		if rec.find(model.EventOpen, id) != nil {
			t.Fatalf("%s alerted under its down node", id)
		}
	}
}

// The same for a node the panel lost: its node_down closed by hand keeps
// its configs quiet while the node stays lost.
func TestNodeDownClosedByHandKeepsConfigsFolded(t *testing.T) {
	h, rec := downHub(t, func(c *Config) {
		c.Checks = slices.DeleteFunc(c.Checks, func(x CheckConfig) bool { return x.ID == "de-tcp" })
	})
	lostDE := []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: false}}
	// Lost 4.5 minutes ago: node_down is 1.5 minutes old, and the services'
	// wait for a pending node_down (lost + 4 min) is over.
	start := time.Now().Add(-nodeDownAfter - 90*time.Second)
	h.ObserveUsers(start, lostDE)
	h.ObserveUsers(start.Add(nodeDownAfter+time.Second), lostDE)
	nd := rec.find(model.EventOpen, "rw:uuid-de")
	if nd == nil {
		t.Fatal("setup: node_down")
	}
	fail(h, services...)
	if err := h.Resolve(nd.Incident.ID, "@leo"); err != nil {
		t.Fatal(err)
	}
	h.ObserveUsers(start.Add(nodeDownAfter+time.Minute), lostDE)
	for _, id := range services {
		expire(h, id)
		if rec.find(model.EventOpen, id) != nil {
			t.Fatalf("%s alerted: its node, closed by hand, is still lost", id)
		}
	}
	h.ObserveUsers(start.Add(nodeDownAfter+2*time.Minute), []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: true, Users: 100}})
	h.tick()
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("the node is back and the service is still down: news")
	}
}

// node_down yields to the agent's alert only when there is one that says
// the same: open, announced, not muted, and about this outage. An agent
// closed by hand, muted or offline since long before is no such alert.
func TestNodeDownYieldsOnlyToALiveAgentAlert(t *testing.T) {
	cases := map[string]func(h *Hub, inc *model.Incident){
		"closed by hand": func(h *Hub, inc *model.Incident) {
			if err := h.Resolve(inc.ID, "@leo"); err != nil {
				t.Fatal(err)
			}
		},
		"muted": func(h *Hub, inc *model.Incident) {
			if err := h.Mute(inc.ID, 24*time.Hour, "@leo"); err != nil {
				t.Fatal(err)
			}
		},
		"offline long before": func(h *Hub, inc *model.Incident) {
			h.mu.Lock()
			h.incidents[inc.Key].Started = time.Now().Add(-48 * time.Hour)
			h.mu.Unlock()
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			h, rec := dropHub(t)
			h.mu.Lock()
			p := h.probes["de"]
			p.online, p.since = false, time.Now().Add(-48*time.Hour)
			h.mu.Unlock()
			h.tick()
			ev := rec.find(model.EventOpen, "probe:de")
			if ev == nil {
				t.Fatal("setup")
			}
			prepare(h, &ev.Incident)
			t0 := time.Now().Add(-3 * time.Hour)
			fleet := func(de NodeUsers) []NodeUsers { return []NodeUsers{de, node("swe", 880), node("nl", 650)} }
			feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("de", 400)) })
			feedUsers(h, t0, 120, 160, func(int) []NodeUsers { return fleet(lost("de")) })
			if rec.find(model.EventOpen, "rw:de") == nil {
				t.Fatal("node_down swallowed: no live agent alert says the server is down")
			}
		})
	}
	t.Run("live agent alert", func(t *testing.T) {
		h, rec := dropHub(t)
		t0 := time.Now().Add(-90 * time.Minute)
		fleet := func(de NodeUsers) []NodeUsers { return []NodeUsers{de, node("swe", 880), node("nl", 650)} }
		feedUsers(h, t0, 0, 160, func(int) []NodeUsers { return fleet(node("de", 400)) })
		h.mu.Lock()
		p := h.probes["de"]
		p.online, p.since = false, time.Now().Add(-10*time.Minute)
		h.mu.Unlock()
		h.tick()
		if rec.find(model.EventOpen, "probe:de") == nil {
			t.Fatal("setup")
		}
		feedUsers(h, t0, 160, 180, func(int) []NodeUsers { return fleet(lost("de")) })
		if rec.find(model.EventOpen, "rw:de") != nil {
			t.Fatal("the agent's alert already says this server is down")
		}
	})
}

// The German probe that saw the node fine goes offline in the middle of a
// "blocked in ru": that is no evidence the node is now down from
// everywhere. The incident stays blocked; only DE failing makes it down.
func TestSilentOKWitnessDoesNotEscalate(t *testing.T) {
	h, rec := testHub(t)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("node", false)})
		h.Ingest("de", []checks.Result{res("node", true)})
	}
	if ev := rec.find(model.EventOpen, "node"); ev == nil || ev.Incident.Kind != model.KindBlocked {
		t.Fatalf("setup %+v", ev)
	}
	h.mu.Lock()
	h.probes["de"].online = false
	h.evaluateAll(time.Now())
	h.mu.Unlock()
	h.mu.Lock()
	h.checks["node"].state["de"].at = time.Now().Add(-10 * time.Minute) // long silent
	h.mu.Unlock()
	h.Ingest("ru-a", []checks.Result{res("node", false)})
	if up := rec.find(model.EventUpdate, "node"); up != nil {
		t.Fatalf("an OK probe going silent changed the incident: %s escalated=%v", up.Incident.Kind, up.Escalated)
	}
	// DE back and failing: now it is down.
	h.mu.Lock()
	h.probes["de"].online = true
	h.mu.Unlock()
	h.Ingest("de", []checks.Result{res("node", false), res("node", false)})
	h.Ingest("ru-a", []checks.Result{res("node", false)})
	h.Ingest("ru-b", []checks.Result{res("node", false)})
	if up := rec.find(model.EventUpdate, "node"); up == nil || up.Incident.Kind != model.KindDown || !up.Escalated {
		t.Fatalf("DE failing escalates to down: %+v", up)
	}
}

// Configs of one subscription that share an endpoint (one CDN front, many
// SNIs) keep their ids when the panel reorders them, and never share one.
func TestSubscriptionSharedEndpointIDs(t *testing.T) {
	h, _ := testHub(t)
	parent := CheckConfig{Spec: checks.Spec{ID: "sub", Type: "xray", Xray: &checks.XrayParams{Subscription: "https://x/y"}}}
	e := func(name, sni string) xray.Entry {
		return xray.Entry{Name: name, Endpoint: "cdn.example:443", Outbound: map[string]any{"protocol": "vless", "sni": sni}}
	}
	ids := func(cs []CheckConfig) map[string]string {
		out := map[string]string{}
		for _, c := range cs {
			if prev, dup := out[c.ID]; dup {
				t.Fatalf("%s and %s share id %s", prev, c.Name, c.ID)
			}
			out[c.ID] = c.Name
		}
		return out
	}
	h.mu.Lock()
	ab := ids(h.expand(parent, []xray.Entry{e("A", "a"), e("B", "b")}))
	ba := ids(h.expand(parent, []xray.Entry{e("B", "b"), e("A", "a")}))
	same := h.expand(parent, []xray.Entry{e("DE", "a"), e("DE", "b"), e("DE", "c"), e("DE", "c")})
	h.mu.Unlock()
	if !maps.Equal(ab, ba) {
		t.Fatalf("ids depend on the order: %v vs %v", ab, ba)
	}
	ids(same)
	if len(same) != 4 {
		t.Fatalf("configs lost: %d", len(same))
	}
}

// A check id with ':' reads as a system key (probe:, rw:, host:): its
// incident would never count as orphaned, and "probe:x" would clash with a
// probe's. Config refuses it.
func TestCheckIDWithColonRejected(t *testing.T) {
	for _, id := range []string{"de1:443", "probe:de", "rw:x"} {
		c := &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}},
			Checks: []CheckConfig{{Spec: checks.Spec{ID: id, Type: "tcp", TCP: &checks.TCPParams{Address: "x:1"}}}}}
		if err := c.normalize(); err == nil || !strings.Contains(err.Error(), "':'") {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// readerNotifier reads each event's incident in a goroutine, as the
// Telegram and webhook notifiers do.
type readerNotifier struct{ wg sync.WaitGroup }

func (r *readerNotifier) Notify(ev model.Event) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for range 200 {
			json.Marshal(ev.Incident)
		}
	}()
}

// What the hub hands out (events, the recorder, snapshots) is a copy: a
// child leaving its parent's list must not rewrite a card already sent, a
// row being written or a snapshot being encoded (a data race under -race).
func TestIncidentCopiesDoNotShareSlices(t *testing.T) {
	h, rec := downHub(t, nil)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	rd := &readerNotifier{}
	h.AddNotifier(rd)
	fail(h, "de-tcp")
	fail(h, services...)
	for _, id := range services {
		expire(h, id)
	}
	var sent *model.Event
	for i := range rec.events {
		if ev := rec.events[i]; ev.Incident.Key == "de-tcp" && ev.Type == model.EventRefresh {
			sent = &rec.events[i]
		}
	}
	if sent == nil || len(sent.Incident.Affected) != 6 {
		t.Fatalf("setup: %+v", sent)
	}
	before := slices.Clone(sent.Incident.Affected)
	h.mu.Lock()
	parentID := h.incidents["de-tcp"].ID
	h.mu.Unlock()
	mem.mu.Lock()
	stored := slices.Clone(mem.incidents[parentID].Affected)
	storedRef := mem.incidents[parentID].Affected
	mem.mu.Unlock()
	snap := h.Snapshot()
	var snapAffected []string
	for _, inc := range snap.Incidents {
		if inc.Key == "de-tcp" {
			snapAffected = inc.Affected
		}
	}
	snapBefore := slices.Clone(snapAffected)

	h.mu.Lock()
	for _, id := range services[:3] {
		h.detachCause(h.incidents[id])
	}
	h.mu.Unlock()
	rd.wg.Wait()
	if !slices.Equal(sent.Incident.Affected, before) {
		t.Fatalf("a sent event changed under the notifier: %v, was %v", sent.Incident.Affected, before)
	}
	if !slices.Equal(storedRef, stored) {
		t.Fatalf("a persisted copy changed: %v, was %v", storedRef, stored)
	}
	if !slices.Equal(snapAffected, snapBefore) {
		t.Fatalf("a snapshot changed: %v, was %v", snapAffected, snapBefore)
	}
}

// A probe without internet that was offline for a while reconnects: its
// baseline results from before are no news either way. "No internet" stays
// until a fresh baseline says otherwise, rather than resolving on the next
// tick and reopening with the first fresh failure.
func TestProbeNetDoesNotFlapOnReconnect(t *testing.T) {
	h, rec := testHub(t)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("_baseline/0", false)})
	}
	if rec.find(model.EventOpen, "probe-net:ru-a") == nil {
		t.Fatal("setup")
	}
	h.mu.Lock()
	for _, ch := range h.checks {
		if st := ch.state["ru-a"]; st != nil {
			st.at = st.at.Add(-10 * time.Minute)
		}
	}
	h.probes["ru-a"].since = time.Now() // reconnected after 10 minutes away
	h.mu.Unlock()
	h.tick()
	if rec.find(model.EventResolve, "probe-net:ru-a") != nil {
		t.Fatal("probe-net resolved without a single fresh baseline result")
	}
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("_baseline/0", false)})
	}
	if n := countEvents(rec, model.EventOpen, "probe-net:ru-a"); n != 1 {
		t.Fatalf("probe-net flapped: %d opens", n)
	}
	h.Ingest("ru-a", []checks.Result{res("_baseline/0", true)})
	if rec.find(model.EventResolve, "probe-net:ru-a") == nil {
		t.Fatal("a fresh good baseline resolves it")
	}
}

// Severity changed in the config applies to the open incident: critical
// to warning is a quiet update, warning to critical an escalation.
func TestSeverityChangeAppliesToOpenIncident(t *testing.T) {
	h, rec := testHub(t)
	failAll := func() {
		for _, p := range []string{"ru-a", "ru-b", "de"} {
			h.Ingest(p, []checks.Result{res("node", false), res("node", false)})
		}
	}
	setSeverity := func(s string) {
		h.mu.Lock()
		h.cfg.Checks[0].Severity = s
		h.rebuild()
		h.mu.Unlock()
	}
	failAll()
	if ev := rec.find(model.EventOpen, "node"); ev == nil || ev.Incident.Severity != model.Critical {
		t.Fatalf("setup: %+v", ev)
	}
	setSeverity("warning")
	failAll()
	up := rec.find(model.EventUpdate, "node")
	if up == nil || up.Incident.Severity != model.Warning || up.Escalated {
		t.Fatalf("critical to warning: %+v", up)
	}
	setSeverity("critical")
	failAll()
	var last model.Event
	for _, e := range rec.events {
		if e.Type == model.EventUpdate && e.Incident.Key == "node" {
			last = e
		}
	}
	if last.Incident.Severity != model.Critical || !last.Escalated {
		t.Fatalf("warning to critical is an escalation: %+v", last)
	}
}

// What an open incident learns without changing its verdict (a new error,
// the peak of a metric, the lowest users count) reaches the database too.
func TestUnchangedIncidentDetailIsPersisted(t *testing.T) {
	h, _ := testHub(t)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	stored := func(key string) model.Incident {
		h.mu.Lock()
		id := h.incidents[key].ID
		h.mu.Unlock()
		mem.mu.Lock()
		defer mem.mu.Unlock()
		return mem.incidents[id]
	}
	for _, p := range []string{"ru-a", "ru-b", "de"} {
		h.Ingest(p, []checks.Result{res("node", false), res("node", false)})
	}
	r := res("node", false)
	r.Reason, r.Error = "refused", "connection refused"
	h.Ingest("de", []checks.Result{r})
	for _, l := range stored("node").Lines {
		if l.Probe == "de" && l.Error != "connection refused" {
			t.Fatalf("the new error was not persisted: %+v", l)
		}
	}

	now := time.Now()
	h.mu.Lock()
	m := meta{name: "de", typ: "probe", severity: "warning"}
	m.host = &model.HostValue{Metric: "cpu", Value: 95, Above: 90}
	h.transition("host:de:cpu", model.KindHost, "", nil, m, now)
	m.host = &model.HostValue{Metric: "cpu", Value: 99, Above: 90}
	h.transition("host:de:cpu", model.KindHost, "", nil, m, now.Add(time.Minute))
	d := meta{name: "pl", typ: "users", severity: "critical"}
	d.drop = &model.UsersDrop{Before: 800, Now: 60}
	h.transition("rw:pl", model.KindUsersDrop, "", nil, d, now)
	d.drop = &model.UsersDrop{Before: 800, Now: 20}
	h.transition("rw:pl", model.KindUsersDrop, "", nil, d, now.Add(time.Minute))
	h.mu.Unlock()
	if hv := stored("host:de:cpu").Host; hv == nil || hv.Peak != 99 {
		t.Fatalf("host peak not persisted: %+v", hv)
	}
	if dv := stored("rw:pl").Drop; dv == nil || dv.Low != 20 {
		t.Fatalf("drop low not persisted: %+v", dv)
	}
}

// A manual close of a check, probe or node that no longer exists goes with
// it, instead of staying in the mutes forever (and silencing a new check
// that reuses the id).
func TestClosedByHandMarksOfRemovedThingsAreCleaned(t *testing.T) {
	h, rec := dropHub(t)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	for _, p := range []string{"ru-a", "ru-b", "de"} {
		h.Ingest(p, []checks.Result{res("node", false), res("node", false)})
	}
	h.mu.Lock()
	p := h.probes["de"]
	p.online, p.since = false, time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	t0 := time.Now().Add(-3 * time.Hour)
	fleet := func(pl NodeUsers) []NodeUsers { return []NodeUsers{pl, node("swe", 880), node("nl", 650)} }
	feedUsers(h, t0, 0, 120, func(int) []NodeUsers { return fleet(node("pl", 10)) })
	feedUsers(h, t0, 120, 130, func(int) []NodeUsers { return fleet(lost("pl")) })
	for _, key := range []string{"node", "probe:de", "rw:pl"} {
		ev := rec.find(model.EventOpen, key)
		if ev == nil {
			t.Fatalf("setup: %s", key)
		}
		if err := h.Resolve(ev.Incident.ID, "@leo"); err != nil {
			t.Fatal(err)
		}
	}
	// The node leaves the panel; the check and the probe leave the config.
	feedUsers(h, t0, 130, 131, func(int) []NodeUsers { return []NodeUsers{node("swe", 880), node("nl", 650)} })
	h.mu.Lock()
	cfg := *h.cfg
	h.mu.Unlock()
	cfg.Checks = nil
	cfg.Probes = slices.DeleteFunc(slices.Clone(cfg.Probes), func(p ProbeConfig) bool { return p.ID == "de" })
	if err := h.Apply(&cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, key := range []string{"node", "probe:de", "rw:pl"} {
		if h.closedByHand(key) {
			t.Errorf("%s: the manual close outlived what it closed", key)
		}
	}
	mem.mu.Lock()
	defer mem.mu.Unlock()
	if len(mem.mutes) != 0 {
		t.Errorf("stored mutes still hold them: %v", mem.mutes)
	}
}

// A parent blocked in ru explains a service failing in ru, not one blocked
// in another region or failing on networks elsewhere.
func TestBlockedParentExplainsOnlyItsRegion(t *testing.T) {
	line := func(probe, region string, ok bool) model.ProbeLine {
		return model.ProbeLine{Probe: probe, Region: region, OK: ok}
	}
	cases := []struct {
		name   string
		kind   model.Kind
		region string
		lines  []model.ProbeLine
		folded bool
	}{
		{"blocked in ru", model.KindBlocked, "ru", []model.ProbeLine{line("a", "ru", false), line("b", "de", true)}, true},
		{"blocked in de", model.KindBlocked, "de", []model.ProbeLine{line("a", "ru", true), line("b", "de", false)}, false},
		{"partial in ru", model.KindPartial, "", []model.ProbeLine{line("a", "ru", false), line("c", "ru", true), line("b", "de", true)}, true},
		{"partial in de", model.KindPartial, "", []model.ProbeLine{line("a", "ru", true), line("b", "de", false), line("c", "de", true)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _ := downHub(t, nil)
			now := time.Now()
			h.mu.Lock()
			defer h.mu.Unlock()
			h.transition("de-tcp", model.KindBlocked, "ru", nil, meta{name: "de-tcp", typ: "tcp", severity: "critical"}, now)
			h.transition("de-web", c.kind, c.region, c.lines, meta{name: "de-web", typ: "http"}, now)
			if got := h.incidents["de-web"].CauseKey == "de-tcp"; got != c.folded {
				t.Fatalf("folded=%v, want %v", got, c.folded)
			}
		})
	}
}

// With the users-drop rule off no node_down ever opens, so the services of
// a node the panel lost do not wait for one.
func TestNoNodePendingWhenDropRuleOff(t *testing.T) {
	h, rec := downHub(t, func(c *Config) {
		c.Checks = slices.DeleteFunc(c.Checks, func(x CheckConfig) bool { return x.ID == "de-tcp" })
		c.Remnawave.Drop = &UsersDrop{Off: true}
	})
	h.ObserveUsers(time.Now(), []NodeUsers{{ID: "uuid-de", Name: "de-node-1", Address: "de1.example.com", Connected: false}})
	fail(h, "de-web")
	expire(h, "de-web")
	if rec.find(model.EventOpen, "de-web") == nil {
		t.Fatal("nothing will ever explain it: the service alerts after its own wait")
	}
}

// countRecorder counts the results the hub records.
type countRecorder struct {
	memRecorder
	results []checks.Result
}

func (r *countRecorder) Results(_ string, rs []checks.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, rs...)
}

// An agent's message is not trusted to be sane: a negative age (a result
// from the future) must not lock out honest results, an absurd one is
// dropped, strings and maps are capped, and so is the batch.
func TestIngestRejectsInsaneResults(t *testing.T) {
	h, _ := testHub(t)
	cr := &countRecorder{}
	h.SetRecorder(cr)
	last := func() (checks.Result, time.Time) {
		h.mu.Lock()
		defer h.mu.Unlock()
		st := h.checks["node"].state["ru-a"]
		return st.last, st.at
	}

	future := res("node", false)
	future.Age = -86400
	h.Ingest("ru-a", []checks.Result{future})
	if _, at := last(); at.After(time.Now()) {
		t.Fatalf("a result was placed in the future: %v", at)
	}
	h.Ingest("ru-a", []checks.Result{res("node", true)})
	if r, _ := last(); r.Status != checks.Up {
		t.Fatal("an honest result after a negative age was refused")
	}

	for _, age := range []float64{1e300, 7200, math.NaN(), math.Inf(1)} {
		old := res("node", false)
		old.Age = age
		h.Ingest("ru-a", []checks.Result{old})
		if r, at := last(); r.Status != checks.Up || at.After(time.Now()) {
			t.Fatalf("age %v: taken as %s at %v", age, r.Status, at)
		}
	}

	big := res("node", false)
	big.Error, big.Reason = strings.Repeat("e", 100_000), strings.Repeat("r", 1000)
	big.Info, big.Phases = map[string]string{}, map[string]float64{}
	for i := range 1000 {
		big.Info[fmt.Sprint("k", i)] = strings.Repeat("v", 10_000)
		big.Phases[fmt.Sprint("p", i)] = 1
	}
	h.Ingest("ru-a", []checks.Result{big})
	r, _ := last()
	if len(r.Error) > 2048 || len(r.Reason) > 128 || len(r.Info) > 32 || len(r.Phases) > 32 {
		t.Fatalf("not capped: error %d, reason %d, info %d, phases %d", len(r.Error), len(r.Reason), len(r.Info), len(r.Phases))
	}
	for k, v := range r.Info {
		if len(k) > 128 || len(v) > 1024 {
			t.Fatalf("info entry not capped: %d/%d", len(k), len(v))
		}
	}

	cr.mu.Lock()
	cr.results = nil
	cr.mu.Unlock()
	flood := make([]checks.Result, maxResultsPerBatch+1000)
	for i := range flood {
		flood[i] = res("node", true)
	}
	flood[len(flood)-1] = res("node", false) // the newest
	h.Ingest("ru-a", flood)
	cr.mu.Lock()
	n := len(cr.results)
	cr.mu.Unlock()
	if n > maxResultsPerBatch {
		t.Fatalf("%d results recorded from one batch", n)
	}
	if r, _ := last(); r.Status == checks.Up {
		t.Fatal("a capped batch keeps the newest results")
	}

	// Host metrics carry an age too.
	m := cpuAt(99)
	m.Age = -86400
	h.IngestMetrics("ru-a", m)
	h.IngestMetrics("ru-a", cpuAt(5))
	h.mu.Lock()
	cpu, at := h.probes["ru-a"].metrics.CPU, h.probes["ru-a"].metricsAt
	h.mu.Unlock()
	if cpu != 5 || at.After(time.Now()) {
		t.Fatalf("metrics from the future locked out honest ones: cpu %v at %v", cpu, at)
	}
}

// The largest batch an honest agent sends (its whole buffer after a long
// disconnect) fits under the agent read limit. Errors are not clipped on the
// agent, so this assumes typical ones; see agentReadLimit.
func TestHonestAgentBatchFitsReadLimit(t *testing.T) {
	const agentBuffer = 5000 // internal/agent bufferLimit
	rs := make([]checks.Result, agentBuffer)
	for i := range rs {
		rs[i] = checks.Result{CheckID: fmt.Sprintf("subscription-%d/cdn-example-com-443-a1b2c3", i), Status: checks.Down,
			Reason: "timeout", Error: strings.Repeat("proxy/vless/outbound: failed to dial: i/o timeout ", 10)[:500], LatencyMS: 25000.123,
			Phases: map[string]float64{"dns": 1.5, "connect": 20.25, "tls": 40.5, "ttfb": 120.75, "total": 25000.5},
			Info:   map[string]string{"egress_ip": "203.0.113.10", "egress_loc": "Frankfurt, DE", "status_code": "200"}, Age: 12345.678}
	}
	msg, err := proto.Encode(proto.TypeResults, proto.Results{Results: rs})
	if err != nil {
		t.Fatal(err)
	}
	if len(msg) >= agentReadLimit {
		t.Fatalf("a full honest batch is %d bytes, the limit %d", len(msg), agentReadLimit)
	}
	t.Logf("full batch: %.1f MB of %.0f MB", float64(len(msg))/(1<<20), float64(agentReadLimit)/(1<<20))
}

// A "blocked in ru" open before the restart must not turn into "down" just
// because the German probe has not reported yet.
func TestRestoredBlockedDoesNotEscalateOnPartialSet(t *testing.T) {
	h, rec := testHub(t)
	mem := &memRecorder{}
	h.SetRecorder(mem)
	for range 2 {
		h.Ingest("ru-a", []checks.Result{res("node", false)})
		h.Ingest("ru-b", []checks.Result{res("node", false)})
		h.Ingest("de", []checks.Result{res("node", true)})
	}
	if ev := rec.find(model.EventOpen, "node"); ev == nil || ev.Incident.Kind != model.KindBlocked {
		t.Fatalf("setup %+v", ev)
	}
	h2, rec2 := mem.restart(t)
	h2.Ingest("ru-a", []checks.Result{res("node", false)})
	h2.Ingest("ru-a", []checks.Result{res("node", false)})
	h2.tick()
	for _, e := range rec2.events {
		if e.Incident.Key == "node" && (e.Escalated || e.Incident.Kind != model.KindBlocked) {
			t.Fatalf("restored blocked changed on a partial set: %s kind=%s escalated=%v", e.Type, e.Incident.Kind, e.Escalated)
		}
	}
	h2.mu.Lock()
	k := h2.incidents["node"].Kind
	h2.mu.Unlock()
	if k != model.KindBlocked {
		t.Fatalf("kind %s", k)
	}
}

func TestCheckerRoleValidation(t *testing.T) {
	cases := []struct {
		name string
		p    ProbeConfig
		want string
	}{
		{"via checker", ProbeConfig{ID: "v", Via: "socks5://127.0.0.1:1080", Role: RoleChecker}, "role is only for agents"},
		{"local checker", ProbeConfig{ID: "l", Local: true, Role: RoleChecker}, "role is only for agents"},
		{"trusted server", ProbeConfig{ID: "s", Token: "token-s-0123456789", Trusted: true}, "trusted"},
		{"unknown role", ProbeConfig{ID: "u", Token: "token-u-0123456789", Role: "boss"}, "role"},
		{"linked checker", ProbeConfig{ID: "k", Token: "token-k-0123456789", Role: RoleChecker, RemnawaveNode: "u1"}, "remnawave_node"},
		{"unknown class", ProbeConfig{ID: "c", Token: "token-c-0123456789", Class: "boss"}, "class"},
		{"classed checker", ProbeConfig{ID: "d", Token: "token-d-0123456789", Role: RoleChecker, Class: ClassInfra}, "class"},
	}
	for _, tc := range cases {
		c := &Config{Probes: []ProbeConfig{tc.p}}
		if err := c.normalize(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error with %q, got %v", tc.name, tc.want, err)
		}
	}
	c := &Config{Probes: []ProbeConfig{
		{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker, Trusted: true},
		// A stale label from when it was a checker must not keep it in "role=checker".
		{ID: "srv", Token: "token-srv-0123456789", Role: RoleServer, Labels: map[string]string{"role": RoleChecker}},
		{ID: "lnk", Token: "token-lnk-0123456789", RemnawaveNode: "5b0c1c9e-2f8a-4c3e-9d41-7a2b6e0f1d23"},
		{ID: "inf", Token: "token-inf-0123456789", Class: ClassInfra},
		{ID: "loc", Local: true, Class: ClassNode},
	}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if p := c.Probes[0]; !p.Checker() || p.Labels["role"] != RoleChecker || !p.RunsChecks() {
		t.Fatalf("checker: role %q labels %v", p.Role, p.Labels)
	}
	if p := c.Probes[1]; p.Checker() || p.Labels["role"] != "" || p.RunsChecks() {
		t.Fatalf("server: role %q labels %v", p.Role, p.Labels)
	}
}

// checkerHub has a checker with isp=mts and a probing server agent; checks is
// what they are offered.
func checkerHub(t *testing.T, trusted bool, cs ...CheckConfig) *Hub {
	t.Helper()
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{
			{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker, Trusted: trusted, Labels: map[string]string{"isp": "mts"}},
			{ID: "srv", Token: "token-srv-0123456789", Probing: true, Labels: map[string]string{"isp": "mts"}},
		},
		Checks: cs}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func assignedIDs(h *Hub, probe string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var ids []string
	for _, s := range h.assignmentFor(h.probes[probe]).Checks {
		ids = append(ids, s.ID)
	}
	return ids
}

func tcpCheck(id string, probes ...string) CheckConfig {
	return CheckConfig{Spec: checks.Spec{ID: id, Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}, Probes: probes}
}

// A checker is someone else's machine: "everywhere" must not reach it, only a
// selector that picks it out.
func TestCheckerGetsOnlyExplicitChecks(t *testing.T) {
	h := checkerHub(t, false,
		tcpCheck("all"), tcpCheck("star", "*"),
		tcpCheck("role", "role=checker"), tcpCheck("isp", "isp=mts"), tcpCheck("id", "id=chk"),
		tcpCheck("other-isp", "isp=beeline"),
		CheckConfig{Spec: checks.Spec{ID: "excluded", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}, Probes: []string{"isp=mts"}, Exclude: []string{"role=checker"}},
	)
	if got, want := assignedIDs(h, "chk"), []string{"role", "isp", "id"}; !slices.Equal(got, want) {
		t.Fatalf("checker got %v, want %v", got, want)
	}
	if got, want := assignedIDs(h, "srv"), []string{"all", "star", "isp", "excluded"}; !slices.Equal(got, want) {
		t.Fatalf("server agent got %v, want %v", got, want)
	}
}

func TestUntrustedCheckerGetsNoSecrets(t *testing.T) {
	vpn := CheckConfig{Spec: checks.Spec{ID: "vpn", Type: "xray", Xray: &checks.XrayParams{
		Link: "vless://b831381d-6324-4d53-ad4f-8cda48b30811@ok.example.com:443?type=tcp#ok"}}, Probes: []string{"isp=mts"}}
	plain := tcpCheck("plain", "isp=mts")
	if got, want := assignedIDs(checkerHub(t, false, vpn, plain), "chk"), []string{"plain"}; !slices.Equal(got, want) {
		t.Fatalf("untrusted checker got %v, want %v", got, want)
	}
	if got, want := assignedIDs(checkerHub(t, true, vpn, plain), "chk"), []string{"vpn", "plain"}; !slices.Equal(got, want) {
		t.Fatalf("trusted checker got %v, want %v", got, want)
	}
	if got, want := assignedIDs(checkerHub(t, false, vpn, plain), "srv"), []string{"vpn", "plain"}; !slices.Equal(got, want) {
		t.Fatalf("server agent got %v, want %v", got, want)
	}
}

// A subscription page or a ?token= URL is a credential too: an untrusted
// checker picked by its operator must not get it, a trusted one may.
func TestUntrustedCheckerGetsNoSecretURLs(t *testing.T) {
	httpCheck := func(id, url string) CheckConfig {
		return CheckConfig{Spec: checks.Spec{ID: id, Type: "http", HTTP: &checks.HTTPParams{URL: url, Method: "GET"}}, Probes: []string{"isp=mts"}}
	}
	sub := httpCheck("sub", "https://sub.example.com/p_q7Xk2LmN9vRt4Z")
	tok := httpCheck("tok", "https://x.example.com/?token=abc")
	login := httpCheck("login", "https://u:p@host/")
	plain := httpCheck("plain", "https://example.com/health")
	browser := CheckConfig{Spec: checks.Spec{ID: "browser", Type: "real-browser",
		Params: map[string]string{"url": "https://sub.example.com/p_q7Xk2LmN9vRt4Z"}}, Probes: []string{"isp=mts"}}
	if got, want := assignedIDs(checkerHub(t, false, sub, tok, login, plain, browser), "chk"), []string{"plain"}; !slices.Equal(got, want) {
		t.Fatalf("untrusted checker got %v, want %v", got, want)
	}
	if got, want := assignedIDs(checkerHub(t, true, sub, tok, login, plain, browser), "chk"), []string{"sub", "tok", "login", "plain", "browser"}; !slices.Equal(got, want) {
		t.Fatalf("trusted checker got %v, want %v", got, want)
	}
}

func TestCheckerAssignHasNoMetrics(t *testing.T) {
	h := checkerHub(t, false)
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.assignmentFor(h.probes["chk"]).Metrics; m == nil || *m {
		t.Fatalf("checker assign metrics = %v, want false", m)
	}
	if m := h.assignmentFor(h.probes["srv"]).Metrics; m != nil {
		t.Fatalf("server assign metrics = %v, want nil", *m)
	}
}

// sysRecorder counts the host snapshots that reach storage.
type sysRecorder struct {
	memRecorder
	mu2 sync.Mutex
	n   int
}

func (r *sysRecorder) System(string, proto.Metrics) {
	r.mu2.Lock()
	r.n++
	r.mu2.Unlock()
}

func (r *sysRecorder) systems() int {
	r.mu2.Lock()
	defer r.mu2.Unlock()
	return r.n
}

// A checker is a volunteer's machine: it goes away when its owner turns it
// off, and that is no incident. The same silence of a server agent is.
func TestCheckerOfflineIsQuiet(t *testing.T) {
	h := checkerHub(t, false)
	rec := &recorder{}
	h.AddNotifier(rec)
	h.mu.Lock()
	for _, id := range []string{"chk", "srv"} {
		p := h.probes[id]
		p.hello.Version = "test"
		p.online = false
		p.since = time.Now().Add(-48 * time.Hour)
	}
	h.mu.Unlock()
	h.tick()
	if ev := rec.find(model.EventOpen, "probe:chk"); ev != nil {
		t.Fatalf("a checker going offline was announced: %+v", ev.Incident)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.incidents["probe:chk"] != nil {
		t.Fatalf("a checker going offline raised an incident: %+v", h.incidents["probe:chk"])
	}
	if h.incidents["probe:srv"] == nil {
		t.Fatal("a server agent going offline must still raise probe_offline")
	}
}

// A checker behind a dead home connection is no alert either, and its rows
// still drop out of the verdicts.
func TestCheckerWithoutInternetIsQuiet(t *testing.T) {
	probe := func(role string) ProbeConfig {
		return ProbeConfig{ID: "p-" + role, Token: "token-" + role + "-0123456789", Role: role, Probing: role != RoleChecker,
			Baseline: []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.2:443"}}}}
	}
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{probe(RoleChecker), probe(RoleServer)},
		Checks: []CheckConfig{
			{Spec: checks.Spec{ID: "node", Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}, Probes: []string{"id=p-checker", "id=p-server"}},
		}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	h.mu.Lock()
	for _, p := range h.probes {
		p.online = true
		p.since = time.Now().Add(-time.Hour)
	}
	h.rebuild()
	h.mu.Unlock()

	for range 3 {
		for _, id := range []string{"p-checker", "p-server"} {
			h.Ingest(id, []checks.Result{res("_baseline/"+id+"/0", false), res("node", false)})
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.probes["p-server"].noNet || h.incidents["probe-net:p-server"] == nil {
		t.Fatal("a server agent without internet must still raise probe-net")
	}
	if c := h.probes["p-checker"]; !c.noNet {
		t.Fatal("the checker's lost internet must still keep its rows out of verdicts")
	}
	if h.incidents["probe-net:p-checker"] != nil {
		t.Fatalf("a checker without internet raised an incident: %+v", h.incidents["probe-net:p-checker"])
	}
}

func TestCheckerMetricsDropped(t *testing.T) {
	h := checkerHub(t, false)
	rec := &sysRecorder{}
	h.SetRecorder(rec)
	h.IngestMetrics("chk", cpuAt(99))
	h.mu.Lock()
	if h.probes["chk"].metrics != nil || len(h.probes["chk"].host) != 0 {
		t.Fatal("a checker's host metrics were kept or fed to host alerts")
	}
	h.mu.Unlock()
	if n := rec.systems(); n != 0 {
		t.Fatalf("recorder got %d points from a checker", n)
	}
	h.IngestMetrics("srv", cpuAt(5))
	if n := rec.systems(); n != 1 {
		t.Fatalf("a server agent's metrics must be stored, recorder got %d", n)
	}
}

// The global internet baseline is offered to every checker whatever its
// selectors say: it carries no secrets and it is what tells a dead home line
// from a dead node.
func TestCheckerGetsGlobalBaseline(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(),
		Baseline: []checks.Spec{{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.2:443"}}},
		Probes: []ProbeConfig{
			{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker, Labels: map[string]string{"isp": "mts"}},
			{ID: "srv", Token: "token-srv-0123456789", Probing: true, Labels: map[string]string{"isp": "mts"}},
		},
		Checks: []CheckConfig{tcpCheck("node", "isp=mts")}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	h.AddNotifier(rec)
	if got, want := assignedIDs(h, "chk"), []string{"_baseline/0", "node"}; !slices.Equal(got, want) {
		t.Fatalf("checker got %v, want %v", got, want)
	}
	if got, want := assignedIDs(h, "srv"), []string{"_baseline/0", "node"}; !slices.Equal(got, want) {
		t.Fatalf("server agent got %v, want %v", got, want)
	}
	h.mu.Lock()
	for _, p := range h.probes {
		p.online = true
		p.since = time.Now().Add(-time.Hour)
	}
	h.mu.Unlock()
	for range 3 {
		h.Ingest("chk", []checks.Result{res("_baseline/0", false), res("node", false)})
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.probes["chk"].noNet {
		t.Fatal("a checker without internet must be noNet, so its failures stay out of verdicts")
	}
	if h.incidents["probe-net:chk"] != nil || h.incidents["node"] != nil {
		t.Fatalf("a checker without internet raised alerts: %v", h.incidents)
	}
}

// A probe that becomes a checker never alerts on its own health, so what it
// had open is closed without a word.
func TestProbeBecomingCheckerClosesItsIncidentsQuietly(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	now := time.Now()
	h.transition("probe:ru-a", model.KindProbeOffline, "", nil, meta{name: "ru-a", typ: "probe", severity: "warning"}, now)
	h.transition("probe-net:ru-a", model.KindProbeNoNet, "", nil, meta{name: "ru-a", typ: "probe", severity: "warning"}, now)
	h.mu.Unlock()
	if rec.find(model.EventOpen, "probe:ru-a") == nil || rec.find(model.EventOpen, "probe-net:ru-a") == nil {
		t.Fatal("setup: the incidents were not announced")
	}
	h.mu.Lock()
	cfg := h.cfg.Clone()
	h.mu.Unlock()
	for i := range cfg.Probes {
		if cfg.Probes[i].ID == "ru-a" {
			cfg.Probes[i].Role = RoleChecker
		}
	}
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.incidents["probe:ru-a"] != nil || h.incidents["probe-net:ru-a"] != nil {
		t.Fatal("a checker's own-health incidents must be closed")
	}
	if rec.find(model.EventResolve, "probe:ru-a") != nil || rec.find(model.EventResolve, "probe-net:ru-a") != nil {
		t.Fatal("closing them must not notify")
	}
}

// A server turned checker stops sending metrics, so nothing would ever close
// its host incidents: they are closed without a word with the rest, and the
// threshold timers go.
func TestServerBecomingCheckerClosesHostIncidentsQuietly(t *testing.T) {
	h, rec := testHub(t)
	h.mu.Lock()
	now := time.Now()
	mt := meta{name: "ru-a", typ: "host", severity: "warning"}
	h.transition("host:ru-a:cpu", model.KindHost, "", nil, mt, now)
	h.transition("host:ru-a:disk", model.KindHost, "", nil, mt, now)
	h.transition("host:ru-b:cpu", model.KindHost, "", nil, meta{name: "ru-b", typ: "host", severity: "warning"}, now)
	h.probes["ru-a"].host = map[string]*hostState{"cpu": {above: now}}
	h.mu.Unlock()
	if rec.find(model.EventOpen, "host:ru-a:cpu") == nil || rec.find(model.EventOpen, "host:ru-a:disk") == nil {
		t.Fatal("setup: the incidents were not announced")
	}
	h.mu.Lock()
	cfg := h.cfg.Clone()
	h.mu.Unlock()
	for i := range cfg.Probes {
		if cfg.Probes[i].ID == "ru-a" {
			cfg.Probes[i].Role = RoleChecker
		}
	}
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.incidents["host:ru-a:cpu"] != nil || h.incidents["host:ru-a:disk"] != nil {
		t.Fatal("a checker's host incidents must be closed")
	}
	if rec.find(model.EventResolve, "host:ru-a:cpu") != nil || rec.find(model.EventResolve, "host:ru-a:disk") != nil {
		t.Fatal("closing them must not notify")
	}
	if h.probes["ru-a"].host != nil {
		t.Fatal("a checker keeps no host threshold timers")
	}
	if h.incidents["host:ru-b:cpu"] == nil {
		t.Fatal("another server's host incident was closed")
	}
}

// A checker is someone else's machine: the hub keeps nothing of its host,
// whether it was a server before or says something about its host now.
func TestCheckerKeepsNoHostData(t *testing.T) {
	h := checkerHub(t, false)
	si := proto.SysInfo{Cores: 4, OS: "linux"}
	h.IngestSysInfo("chk", si)
	h.IngestSysInfo("srv", si)
	h.IngestMetrics("srv", cpuAt(5))
	h.mu.Lock()
	if h.probes["chk"].sysinfo != nil {
		t.Fatal("a checker's sysinfo was kept")
	}
	if h.probes["srv"].sysinfo == nil || h.probes["srv"].metrics == nil {
		t.Fatal("setup: a server agent's sysinfo and metrics must be kept")
	}
	cfg := h.cfg.Clone()
	h.mu.Unlock()
	for i := range cfg.Probes {
		if cfg.Probes[i].ID == "srv" {
			cfg.Probes[i].Role, cfg.Probes[i].Probing = RoleChecker, false
		}
	}
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	if p := h.probes["srv"]; p.sysinfo != nil || p.metrics != nil || !p.metricsAt.IsZero() {
		h.mu.Unlock()
		t.Fatal("a server turned checker kept its host data")
	}
	// Whatever slips in, the snapshot (and so every viewer) does not show it.
	h.probes["chk"].sysinfo, h.probes["chk"].metrics = &si, &proto.Metrics{CPU: 1}
	h.mu.Unlock()
	for _, ps := range h.Snapshot().Probes {
		if (ps.ID == "chk" || ps.ID == "srv") && (ps.SysInfo != nil || ps.Metrics != nil || !ps.MetricsAt.IsZero()) {
			t.Fatalf("snapshot shows host data of checker %s", ps.ID)
		}
	}
}

// Agents connected while the geo databases were missing are looked up again
// once they arrive: those online with an address and nothing known about it.
func TestUnknownNetworks(t *testing.T) {
	h := checkerHub(t, false)
	if got := h.UnknownNetworks(); len(got) != 0 {
		t.Fatalf("nobody connected yet: %v", got)
	}
	ip := netip.MustParseAddr("203.0.113.7")
	h.mu.Lock()
	for _, id := range []string{"chk", "srv"} {
		p := h.probes[id]
		p.online, p.addr = true, ip
		p.network = &NetworkView{IP: ip.String(), At: time.Now()} // what attach leaves before the lookup
	}
	h.mu.Unlock()
	if got := h.UnknownNetworks(); len(got) != 2 || got["chk"] != ip || got["srv"] != ip {
		t.Fatalf("both are unknown: %v", got)
	}
	h.SetNetwork("chk", mtsNet())
	h.SetNetwork("srv", geoip.Network{IP: ip}) // the lookup failed: still unknown
	if got := h.UnknownNetworks(); len(got) != 1 || got["srv"] != ip {
		t.Fatalf("only srv is unknown: %v", got)
	}
	h.mu.Lock()
	h.probes["srv"].online = false
	h.mu.Unlock()
	if got := h.UnknownNetworks(); len(got) != 0 {
		t.Fatalf("an offline agent is looked up when it connects: %v", got)
	}
}

func mtsNet() geoip.Network {
	return geoip.Network{IP: netip.MustParseAddr("203.0.113.7"), Country: "ru", ASN: "as8359", Org: "MTS PJSC"}
}

// A checker is labelled by the network it connects from, so a check can pick
// "the MTS subscribers"; a label the admin set by hand stays.
func TestSetNetworkLabelsChecker(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{
			{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker},
			{ID: "kz", Token: "token-kz-00123456789", Role: RoleChecker, Labels: map[string]string{"country": "kz"}, LabelsLocked: []string{"country"}},
		},
		Checks: []CheckConfig{tcpCheck("mts", "isp=mts")}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if got := assignedIDs(h, "chk"); len(got) != 0 {
		t.Fatalf("before its network is known the checker got %v", got)
	}
	before := h.Snapshot()
	h.SetNetwork("chk", mtsNet())
	h.SetNetwork("kz", mtsNet())

	h.mu.Lock()
	chk, kz := maps.Clone(h.probes["chk"].cfg.Labels), maps.Clone(h.probes["kz"].cfg.Labels)
	h.mu.Unlock()
	if chk["country"] != "ru" || chk["asn"] != "as8359" || chk["isp"] != "mts" {
		t.Fatalf("checker labels %v", chk)
	}
	if kz["country"] != "kz" || kz["isp"] != "mts" {
		t.Fatalf("a locked label was overwritten: %v", kz)
	}
	if got := assignedIDs(h, "chk"); !slices.Equal(got, []string{"mts"}) {
		t.Fatalf("checker on MTS got %v, want [mts]", got)
	}
	// What was handed out before is a copy: the API marshals it unlocked.
	for _, p := range before.Probes {
		if p.Labels["isp"] != "" {
			t.Fatalf("an earlier snapshot changed under its reader: %v", p.Labels)
		}
	}
	snap := h.Snapshot()
	for _, p := range snap.Probes {
		if n := p.Network; p.ID == "chk" && (n == nil || n.IP != "203.0.113.7" || n.Country != "ru" || n.ASN != "as8359" || n.Org != "MTS PJSC" || n.ISP != "mts") {
			t.Fatalf("network view %+v", n)
		}
	}
}

// A checker that moves to another operator stops running what was meant for
// the old one, and what it measured there is no evidence any more: its line
// leaves the check, and the incident it alone kept open closes as soon as the
// remaining probes say so, not earlier.
func TestCheckerNetworkChangeDropsOldState(t *testing.T) {
	h := checkerHub(t, false, tcpCheck("node", "isp=mts"))
	rec := &recorder{}
	h.AddNotifier(rec)
	h.SetNetwork("chk", mtsNet())
	h.mu.Lock()
	for _, p := range h.probes {
		p.online, p.since = true, time.Now().Add(-time.Hour)
	}
	h.mu.Unlock()
	for range 2 {
		h.Ingest("chk", []checks.Result{res("node", false)})
		h.Ingest("srv", []checks.Result{res("node", true)})
	}
	h.mu.Lock()
	h.incidents["node"].Started = time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.tick()
	if ev := rec.find(model.EventOpen, "node"); ev == nil || len(failingSet(ev.Incident.Lines)) != 1 {
		t.Fatalf("setup: expected an outage seen by the checker alone, got %+v", ev)
	}

	// The server agent goes quiet, then the checker moves to Beeline.
	h.mu.Lock()
	h.probes["srv"].online = false
	h.mu.Unlock()
	h.SetNetwork("chk", geoip.Network{IP: netip.MustParseAddr("198.51.100.4"), Country: "ru", ASN: "as3216", Org: "Beeline"})

	if got := assignedIDs(h, "chk"); slices.Contains(got, "node") {
		t.Fatalf("the checker still runs the MTS check after moving to Beeline: %v", got)
	}
	h.mu.Lock()
	_, kept := h.checks["node"].state["chk"]
	h.mu.Unlock()
	if kept {
		t.Fatal("the checker's MTS result is still part of the check")
	}
	h.tick()
	if ev := rec.find(model.EventResolve, "node"); ev != nil {
		t.Fatalf("resolved with nobody left to say the node works: %+v", ev.Incident.Lines)
	}

	// The server agent is back and the node works for it: a real recovery.
	h.mu.Lock()
	h.probes["srv"].online = true
	h.mu.Unlock()
	h.Ingest("srv", []checks.Result{res("node", true)})
	ev := rec.find(model.EventResolve, "node")
	if ev == nil {
		t.Fatal("the incident stayed open on the line of a probe that no longer runs the check")
	}
	for _, l := range ev.Incident.Lines {
		if !l.OK {
			t.Fatalf("resolved with a failing line: %+v", ev.Incident.Lines)
		}
	}
}

// Our own servers keep the labels the admin gave them; their network is only
// shown.
func TestServerAgentNetworkNoLabels(t *testing.T) {
	h := checkerHub(t, false, tcpCheck("node", "isp=mts"))
	h.SetNetwork("srv", geoip.Network{IP: netip.MustParseAddr("198.51.100.4"), Country: "de", ASN: "as24940", Org: "Hetzner Online GmbH"})
	h.mu.Lock()
	labels := maps.Clone(h.probes["srv"].cfg.Labels)
	h.mu.Unlock()
	if labels["isp"] != "mts" || labels["country"] != "" || labels["asn"] != "" {
		t.Fatalf("a server agent was relabelled: %v", labels)
	}
	if got := assignedIDs(h, "srv"); !slices.Equal(got, []string{"node"}) {
		t.Fatalf("server agent got %v", got)
	}
	for _, p := range h.Snapshot().Probes {
		if n := p.Network; p.ID == "srv" && (n == nil || n.IP != "198.51.100.4" || n.Country != "de" || n.ASN != "as24940" || n.ISP != "hetzner-online") {
			t.Fatalf("server agent network view %+v", n)
		}
	}
}

// The app may apply a config composed from a probe object saved before the
// network was known: the checker keeps its labels. A lookup for an address
// the agent has since left is ignored.
func TestNetworkLabelsKeptAcrossApply(t *testing.T) {
	h := checkerHub(t, false, tcpCheck("node", "isp=mts"))
	h.SetNetwork("chk", geoip.Network{IP: netip.MustParseAddr("198.51.100.4"), Country: "ru", ASN: "as3216", Org: "Beeline"})
	h.mu.Lock()
	cfg := h.cfg.Clone()
	h.mu.Unlock()
	cfg.Probes[0].Labels = map[string]string{"isp": "mts"} // the stale object
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	isp := h.probes["chk"].cfg.Labels["isp"]
	h.probes["chk"].addr = netip.MustParseAddr("192.0.2.1") // reconnected from elsewhere
	h.mu.Unlock()
	if isp != "beeline" {
		t.Fatalf("Apply dropped the network label: isp=%s", isp)
	}
	h.SetNetwork("chk", mtsNet()) // the lookup for the old address finishes late
	h.mu.Lock()
	defer h.mu.Unlock()
	if isp := h.probes["chk"].cfg.Labels["isp"]; isp != "beeline" {
		t.Fatalf("a stale lookup relabelled the checker: isp=%s", isp)
	}
}

// rtkNet and h2Net are one checker's two faces: its home ISP, as a domestic
// service sees it, and the VPN exit its router sends foreign traffic through.
func rtkNet() geoip.Network {
	return geoip.Network{IP: netip.MustParseAddr("203.0.113.7"), Country: "ru", ASN: "as12389", Org: "Rostelecom"}
}

func h2Net() geoip.Network {
	return geoip.Network{IP: netip.MustParseAddr("198.51.100.9"), Country: "es", ASN: "as215540", Org: "H2nexus"}
}

// splitConnected is a checker connected from the VPN exit that reported both
// addresses, as attach leaves it before the lookup.
func splitConnected(h *Hub, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.probes[id]
	p.online, p.addr = true, h2Net().IP
	p.network = &NetworkView{IP: p.addr.String(), At: time.Now()}
	p.hello.PublicIPs = []proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
}

func probeLabels(h *Hub, id string) map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.probes[id].cfg.Labels)
}

func probeView(h *Hub, id string) *NetworkView {
	for _, p := range h.Snapshot().Probes {
		if p.ID == id {
			return p.Network
		}
	}
	return nil
}

// A trusted checker whose router sends foreign traffic through a VPN is
// labelled by its home network, which is what the country's sites see; the
// foreign exit is shown as via. It is reassigned like any checker whose
// labels change.
func TestSplitNetworkLabelsByLocal(t *testing.T) {
	h := checkerHub(t, true, tcpCheck("rt", "isp=rostelecom"), tcpCheck("spain", "country=es"))
	splitConnected(h, "chk")
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())

	if l := probeLabels(h, "chk"); l["country"] != "ru" || l["asn"] != "as12389" || l["isp"] != "rostelecom" {
		t.Fatalf("labels %v, want the home network's", l)
	}
	if got := assignedIDs(h, "chk"); !slices.Equal(got, []string{"rt"}) {
		t.Fatalf("assigned %v, want [rt]", got)
	}
	n := probeView(h, "chk")
	if n == nil || n.IP != "203.0.113.7" || n.Country != "ru" || n.ISP != "rostelecom" || !n.Reported || n.Hint != nil {
		t.Fatalf("network view %+v", n)
	}
	if v := n.Via; v == nil || v.IP != "198.51.100.9" || v.Country != "es" || v.ASN != "as215540" || v.ISP != "h2nexus" || v.Reported || v.Via != nil {
		t.Fatalf("via %+v", n.Via)
	}

	// A lookup for addresses the agent no longer reports is ignored.
	h.mu.Lock()
	h.probes["chk"].hello.PublicIPs = []proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
	h.mu.Unlock()
	other := geoip.Network{IP: netip.MustParseAddr("192.0.2.80"), Country: "kz", ASN: "as9198", Org: "Kazakhtelecom"}
	h.SetSplitNetwork("chk", h2Net(), other, h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "ru" {
		t.Fatalf("a split with an address the agent never reported relabelled it: %v", l)
	}
}

// Labels follow the domestic answer alone: what the global services say may
// change via, never the labels. A dual-stack line whose IPv6 goes direct
// answers the global services from home one time and from the VPN the next
// (Happy Eyeballs): the checker keeps its labels and what it measured.
func TestSplitViaFlapKeepsLabels(t *testing.T) {
	h := checkerHub(t, true, tcpCheck("rt", "isp=rostelecom"))
	splitConnected(h, "chk")
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())
	h.mu.Lock()
	h.probes["chk"].online, h.probes["chk"].since = true, time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.Ingest("chk", []checks.Result{res("rt", true)})
	home6 := geoip.Network{IP: netip.MustParseAddr("2001:db8::7"), Country: "ru", ASN: "as12389", Org: "Rostelecom"}
	for i, via := range []geoip.Network{{}, h2Net(), {}, h2Net()} {
		seen := home6
		if via.IP.IsValid() {
			seen = h2Net()
		}
		h.mu.Lock()
		p := h.probes["chk"]
		p.addr = seen.IP
		p.hello.PublicIPs = []proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal},
			{IP: "2001:db8::7", Group: proto.PublicIPGlobal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
		h.mu.Unlock()
		h.SetSplitNetwork("chk", seen, rtkNet(), via)
		if l := probeLabels(h, "chk"); l["country"] != "ru" || l["isp"] != "rostelecom" {
			t.Fatalf("round %d relabelled: %v", i, l)
		}
		if n := probeView(h, "chk"); (n.Via != nil) != via.IP.IsValid() {
			t.Fatalf("round %d: via %+v", i, n.Via)
		}
		h.mu.Lock()
		_, kept := h.checks["rt"].state["chk"]
		h.mu.Unlock()
		if !kept {
			t.Fatalf("round %d dropped what the checker measured", i)
		}
	}
}

// A trusted checker's verified home network sticks: a later report without
// a domestic answer (its domestic service failed after a restart) or one the
// hub cannot tie to the connection keeps the home labels and what the
// checker measured; only the view (via) follows the address the hub sees.
// Untrusting the checker ends it.
func TestVerifiedHomeSticks(t *testing.T) {
	h := checkerHub(t, true, tcpCheck("rt", "isp=rostelecom"))
	splitConnected(h, "chk")
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())
	h.mu.Lock()
	h.probes["chk"].online, h.probes["chk"].since = true, time.Now().Add(-time.Hour)
	h.mu.Unlock()
	h.Ingest("chk", []checks.Result{res("rt", true)})
	kept := func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		_, ok := h.checks["rt"].state["chk"]
		return ok
	}

	// Reconnected from elsewhere, the hello without a domestic answer.
	kz := geoip.Network{IP: netip.MustParseAddr("192.0.2.80"), Country: "kz", ASN: "as9198", Org: "Kazakhtelecom"}
	h.mu.Lock()
	p := h.probes["chk"]
	p.addr, p.network = kz.IP, &NetworkView{IP: kz.IP.String(), At: time.Now()} // as attach leaves it
	p.hello.PublicIPs = []proto.PublicIP{{IP: "192.0.2.80", Group: proto.PublicIPGlobal}}
	h.mu.Unlock()
	h.SetNetwork("chk", kz)
	if l := probeLabels(h, "chk"); l["country"] != "ru" || l["isp"] != "rostelecom" || !kept() {
		t.Fatalf("a report without a domestic answer relabelled the checker: %v kept=%v", l, kept())
	}
	if n := probeView(h, "chk"); n == nil || n.Country != "ru" || n.Via == nil || n.Via.Country != "kz" {
		t.Fatalf("view %+v", n)
	}

	// An untied report (its global answer is not where the hub sees it
	// connect from) keeps the home too, and shows its domestic answer.
	beeline := geoip.Network{IP: netip.MustParseAddr("192.0.2.90"), Country: "ru", ASN: "as3216", Org: "Beeline"}
	h.mu.Lock()
	p.hello.PublicIPs = []proto.PublicIP{{IP: "192.0.2.90", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
	h.mu.Unlock()
	h.SetSplitNetwork("chk", kz, beeline, h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "ru" || l["isp"] != "rostelecom" || !kept() {
		t.Fatalf("an untied report relabelled the checker: %v", l)
	}
	if n := probeView(h, "chk"); n == nil || n.ISP != "rostelecom" || n.Hint == nil || n.Hint.ISP != "beeline" {
		t.Fatalf("view after an untied report %+v", n)
	}

	// No longer trusted: labelled by what the hub sees again.
	h.mu.Lock()
	cfg := h.cfg.Clone()
	h.mu.Unlock()
	cfg.Probes[0].Trusted = false
	if err := h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	h.SetNetwork("chk", kz)
	if l := probeLabels(h, "chk"); l["country"] != "kz" {
		t.Fatalf("an untrusted checker kept a home it cannot prove: %v", l)
	}
}

// A volunteer reports its domestic answer itself: an untrusted checker could
// pick its own labels by lying. Its home network is only shown as a hint;
// the labels come from where the hub sees it, and nothing is reassigned.
func TestUntrustedSplitIsAHint(t *testing.T) {
	h := checkerHub(t, false, tcpCheck("rt", "isp=rostelecom"))
	splitConnected(h, "chk")
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "es" || l["isp"] != "h2nexus" {
		t.Fatalf("labels %v, want the network the hub sees", l)
	}
	if got := assignedIDs(h, "chk"); len(got) != 0 {
		t.Fatalf("assigned %v by a network the agent claims", got)
	}
	n := probeView(h, "chk")
	if n == nil || n.Country != "es" || n.Via != nil || n.Hint == nil || n.Hint.Country != "ru" || n.Hint.ISP != "rostelecom" || !n.Hint.Reported {
		t.Fatalf("network %+v", n)
	}
}

// Even a trusted checker is relabelled only when the hub can tie its report
// to the connection: one of its global answers is the public address the hub
// sees it connect from.
func TestTrustedSplitNeedsMatchingAddress(t *testing.T) {
	h := checkerHub(t, true)
	splitConnected(h, "chk")
	seen := geoip.Network{IP: netip.MustParseAddr("192.0.2.80"), Country: "kz", ASN: "as9198", Org: "Kazakhtelecom"}
	h.mu.Lock()
	h.probes["chk"].addr = seen.IP // the connection comes from elsewhere
	h.mu.Unlock()
	h.SetSplitNetwork("chk", seen, rtkNet(), h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "kz" {
		t.Fatalf("labels %v, want the connection's network", l)
	}
	if n := probeView(h, "chk"); n.Hint == nil || n.Hint.Country != "ru" || n.Via != nil {
		t.Fatalf("network %+v", n)
	}

	// Behind NAT the hub sees no public address: nothing to tie to, the
	// trusted report stands.
	h.mu.Lock()
	h.probes["chk"].addr, h.probes["chk"].addrClaimed = h2Net().IP, true
	h.mu.Unlock()
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "ru" {
		t.Fatalf("behind NAT: labels %v", l)
	}
}

// A label the admin set by hand stays whatever the split says.
func TestLockedLabelsWinOverSplit(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker, Trusted: true,
			Labels: map[string]string{"country": "ge", "isp": "magti"}, LabelsLocked: []string{"country", "isp"}}}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	splitConnected(h, "chk")
	h.SetSplitNetwork("chk", h2Net(), rtkNet(), h2Net())
	if l := probeLabels(h, "chk"); l["country"] != "ge" || l["isp"] != "magti" || l["asn"] != "as12389" {
		t.Fatalf("labels %v: locked ones must stay, the rest from the home network", l)
	}
	if n := probeView(h, "chk"); n.Via == nil || n.Via.Country != "es" {
		t.Fatalf("via %+v", n.Via)
	}
}

// Our own servers are matched to panel nodes by the address they connect
// from: they are never split, nor given a hint, nor asked for domestic
// answers.
func TestServerAgentNotSplit(t *testing.T) {
	h := checkerHub(t, true)
	splitConnected(h, "srv")
	h.SetSplitNetwork("srv", h2Net(), rtkNet(), h2Net())
	n := probeView(h, "srv")
	if l := probeLabels(h, "srv"); n == nil || n.Via != nil || n.Hint != nil || n.IP != "198.51.100.9" || n.Country != "es" || l["country"] != "" {
		t.Fatalf("server agent split: %+v %v", n, l)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.assignmentFor(h.probes["chk"]).LocalIP || h.assignmentFor(h.probes["srv"]).LocalIP {
		t.Fatal("only checkers are asked for their domestic answers")
	}
}

// The public API shows a checker's foreign exit, but not its address.
func TestLocationsCarryVia(t *testing.T) {
	h := locHub(t)
	connectFake(h, "chk-vasya")
	splitConnected(h, "chk-vasya")
	h.SetSplitNetwork("chk-vasya", h2Net(), rtkNet(), h2Net())
	var got *Location
	for _, l := range h.Locations([]byte("0123456789abcdef0123456789abcdef"), false) {
		if l.Country == "ru" && l.ASN == "as12389" && l.Secrets {
			got = &l
		}
	}
	if got == nil {
		t.Fatal("the split checker is not listed by its home network")
	}
	if v := got.Via; v == nil || v.Country != "es" || v.ASN != "as215540" || v.ISP != "h2nexus" || v.IP != "" || v.Reported {
		t.Fatalf("location via %+v", got.Via)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "198.51.100.9") || strings.Contains(string(b), "203.0.113.7") {
		t.Fatalf("location gives away an address: %s", b)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.probes["chk-vasya"].network.Via.IP == "" {
		t.Fatal("Locations cleared the hub's own view")
	}
}

// An agent that learns it is a checker sends its domestic answers after the
// hello: the hub keeps at most MaxPublicIPs of them (as from a hello) and
// looks the agent up again. Answers over an older connection are ignored.
func TestPublicAddrsMessage(t *testing.T) {
	h := checkerHub(t, true)
	type call struct {
		ip     netip.Addr
		others []proto.PublicIP
	}
	got := make(chan call, 4)
	h.OnAgentAddr = func(id string, ip netip.Addr, others []proto.PublicIP) { got <- call{ip, others} }
	ac := &agentConn{assign: make(chan []byte, 1), out: make(chan []byte, 16)}
	h.mu.Lock()
	p := h.probes["chk"]
	p.conn, p.addr = ac, h2Net().IP
	h.mu.Unlock()
	var many []proto.PublicIP
	for i := range 12 {
		many = append(many, proto.PublicIP{IP: fmt.Sprintf("192.0.2.%d", i+1), Group: proto.PublicIPLocal})
	}
	h.publicAddrs("chk", ac, many)
	select {
	case c := <-got:
		if c.ip != h2Net().IP || len(c.others) != proto.MaxPublicIPs || c.others[0].IP != "192.0.2.1" {
			t.Fatalf("lookup %v %+v", c.ip, c.others)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no lookup after public_addrs")
	}
	if n := len(h.PublicIPs("chk")); n != proto.MaxPublicIPs {
		t.Fatalf("kept %d answers", n)
	}
	h.publicAddrs("chk", ac, many[:1]) // a second message on one connection
	select {
	case c := <-got:
		t.Fatalf("a second public_addrs on one connection was looked up: %+v", c)
	case <-time.After(100 * time.Millisecond):
	}
	h.publicAddrs("chk", &agentConn{}, many[:1]) // an older connection
	select {
	case c := <-got:
		t.Fatalf("a stale connection's answers were looked up: %+v", c)
	case <-time.After(100 * time.Millisecond):
	}
	if len(capPublicIPs(many)) != proto.MaxPublicIPs || len(capPublicIPs(many[:3])) != 3 {
		t.Fatal("capPublicIPs")
	}
}

// "Check this config from there" may pick any checker, but a config with a
// secret is not handed to one nobody vouched for: the answer says why, and
// the agent sees nothing. A trusted checker, or a check without secrets,
// still goes out.
func TestRunOnceRefusesSecretsOnUntrustedChecker(t *testing.T) {
	vpn := checks.Spec{Type: "xray", Xray: &checks.XrayParams{
		Link: "vless://b831381d-6324-4d53-ad4f-8cda48b30811@ok.example.com:443?type=tcp#ok"}}
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}
	connect := func(h *Hub) chan []byte {
		out := make(chan []byte, 16)
		h.mu.Lock()
		h.probes["chk"].conn = &agentConn{assign: make(chan []byte, 1), out: out}
		h.mu.Unlock()
		return out
	}

	h := checkerHub(t, false)
	out := connect(h)
	got := h.RunOnce(context.Background(), vpn, []string{"chk"})
	if len(got) != 1 || got[0].Result == nil || got[0].Result.Status != checks.Down || got[0].Result.Reason != "unavailable" ||
		got[0].Result.Error != "needs a trusted agent: the check carries secrets" {
		t.Fatalf("untrusted checker, xray: %+v (result %+v)", got, got[0].Result)
	}
	if n := len(out); n != 0 {
		t.Fatalf("%d messages went to the untrusted checker", n)
	}

	// The same checker still runs what carries no secret; a trusted one runs
	// both. A cancelled context returns once the request went out.
	done, cancel := context.WithCancel(context.Background())
	cancel()
	h.RunOnce(done, plain, []string{"chk"})
	if n := len(out); n != 1 {
		t.Fatalf("a plain check sent %d messages to the checker, want 1", n)
	}
	h = checkerHub(t, true)
	out = connect(h)
	h.RunOnce(done, vpn, []string{"chk"})
	if n := len(out); n != 1 {
		t.Fatalf("a trusted checker got %d messages for xray, want 1", n)
	}
}

// "Run from everywhere" (no probes picked) means our own infrastructure: a
// checker takes part only when it is picked by id.
func TestRunOnceEverywhereSkipsCheckers(t *testing.T) {
	h := checkerHub(t, true)
	outs := map[string]chan []byte{}
	h.mu.Lock()
	for _, id := range []string{"chk", "srv"} {
		outs[id] = make(chan []byte, 16)
		h.probes[id].conn = &agentConn{assign: make(chan []byte, 1), out: outs[id]}
	}
	h.mu.Unlock()
	done, cancel := context.WithCancel(context.Background())
	cancel() // each run returns once its request went out

	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}
	var probes []string
	for _, o := range h.RunOnce(done, plain, nil) {
		probes = append(probes, o.Probe)
	}
	if !slices.Equal(probes, []string{"srv"}) || len(outs["chk"]) != 0 || len(outs["srv"]) != 1 {
		t.Fatalf("run everywhere: outcomes from %v, %d messages to the checker, %d to the server", probes, len(outs["chk"]), len(outs["srv"]))
	}
	if got := h.RunOnce(done, plain, []string{"chk"}); len(got) != 1 || len(outs["chk"]) != 1 {
		t.Fatalf("a checker picked by id: %+v, %d messages", got, len(outs["chk"]))
	}
}

// liveRig is a hub with a fake agent connection on "srv" and a hand-driven
// renewal ticker, so a test can play out 10 s renewals without waiting.
type liveRig struct {
	h     *Hub
	conn  *agentConn
	tick  chan time.Time
	stops atomic.Int32
	every atomic.Int64
}

func newLiveRig(t *testing.T) *liveRig {
	t.Helper()
	return newLiveRigWith(t, liveCfg(t, nil))
}

// liveCfg is checkerHub's config: "chk" a checker, "srv" a server agent;
// mod changes it.
func liveCfg(t *testing.T, mod func(*Config)) *Config {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{
			{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker, Labels: map[string]string{"isp": "mts"}},
			{ID: "srv", Token: "token-srv-0123456789", Probing: true, Labels: map[string]string{"isp": "mts"}},
		}}
	if mod != nil {
		mod(cfg)
	}
	return cfg
}

func newLiveRigWith(t *testing.T, cfg *Config) *liveRig {
	t.Helper()
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	r := &liveRig{h: h, tick: make(chan time.Time),
		conn: &agentConn{assign: make(chan []byte, 1), out: make(chan []byte, 16), cancel: func() {}}}
	r.h.liveTicker = func(d time.Duration) (<-chan time.Time, func()) {
		r.every.Store(int64(d))
		return r.tick, func() { r.stops.Add(1) }
	}
	r.h.mu.Lock()
	p := r.h.probes["srv"]
	p.conn, p.online, p.since = r.conn, true, time.Now()
	r.h.mu.Unlock()
	return r
}

// live waits for a message to the agent and returns it as a live command.
func (r *liveRig) live(t *testing.T) (proto.Live, bool) {
	t.Helper()
	select {
	case msg := <-r.conn.out:
		var env proto.Envelope
		var l proto.Live
		if json.Unmarshal(msg, &env) != nil || env.Type != proto.TypeLive || json.Unmarshal(env.Data, &l) != nil {
			t.Fatalf("not a live command: %s", msg)
		}
		return l, true
	case <-time.After(2 * time.Second):
		return proto.Live{}, false
	}
}

// quiet reports that nothing more was sent to the agent.
func (r *liveRig) quiet() bool {
	select {
	case <-r.conn.out:
		return false
	case <-time.After(150 * time.Millisecond):
		return true
	}
}

// fire plays one renewal tick; false if no renewal loop took it.
func (r *liveRig) fire(wait time.Duration) bool {
	select {
	case r.tick <- time.Now():
		return true
	case <-time.After(wait):
		return false
	}
}

// Review Focus 4: two windows on one server, one closes, the other keeps
// its stream; both close and the agent is no longer asked for live points.
func TestWatchRenewsLive(t *testing.T) {
	r := newLiveRig(t)
	want := proto.Live{IntervalMS: 1000, TTLMS: 15000}

	c1, stop1, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	if l, ok := r.live(t); !ok || l != want {
		t.Fatalf("first watcher: agent got %+v (sent %v), want %+v", l, ok, want)
	}
	if d := time.Duration(r.every.Load()); d != 10*time.Second {
		t.Fatalf("renewal every %v, want 10s", d)
	}
	c2, stop2, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	if !r.fire(2 * time.Second) {
		t.Fatal("no renewal loop")
	}
	if l, ok := r.live(t); !ok || l != want {
		t.Fatalf("renewal after 10 s: agent got %+v (sent %v)", l, ok)
	}

	stop1()
	stop1() // closing twice is harmless
	if _, open := <-c1; open {
		t.Fatal("the closed watcher's channel still delivers")
	}
	if !r.fire(2 * time.Second) {
		t.Fatal("renewals stopped while a watcher remains")
	}
	if l, ok := r.live(t); !ok || l != want {
		t.Fatalf("renewal with one watcher left: agent got %+v (sent %v)", l, ok)
	}
	r.h.IngestMetrics("srv", cpuAt(42))
	select {
	case m := <-c2:
		if m.CPU != 42 {
			t.Fatalf("the remaining watcher got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the remaining watcher got no point")
	}

	stop2()
	if _, open := <-c2; open {
		t.Fatal("the last watcher's channel still delivers")
	}
	r.fire(200 * time.Millisecond) // a tick already in flight must not renew either
	if !r.quiet() {
		t.Fatal("the agent is still asked for live points with nobody watching")
	}
	if !eventually(2*time.Second, func() bool { return r.stops.Load() == 1 }) {
		t.Fatalf("renewal ticker stopped %d times, want 1", r.stops.Load())
	}

	// Watching again starts over at once.
	_, stop3, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop3()
	if l, ok := r.live(t); !ok || l != want {
		t.Fatalf("watching again: agent got %+v (sent %v)", l, ok)
	}
}

// A slow viewer loses points; it never holds up the agent's connection.
func TestWatchSlowViewerDoesNotBlock(t *testing.T) {
	r := newLiveRig(t)
	_, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	done := make(chan struct{})
	go func() {
		for i := range 500 {
			r.h.IngestMetrics("srv", cpuAt(float64(i%100)))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("IngestMetrics blocked on a viewer that reads nothing")
	}
}

// An agent that connects while someone already watches is asked for live
// points right away, not at the next renewal.
func TestWatchAgentConnectsLater(t *testing.T) {
	r := newLiveRig(t)
	r.h.mu.Lock()
	p := r.h.probes["srv"]
	p.conn, p.online = nil, false
	r.h.mu.Unlock()
	_, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if !r.h.attach(p, r.conn, proto.Hello{Proto: proto.Version}, HashToken("token-srv-0123456789"), netip.Addr{}, false) {
		t.Fatal("attach refused")
	}
	if _, ok := r.live(t); !ok {
		t.Fatal("an agent connecting during a watch was not asked for live points")
	}
}

func TestLiveMetricsStoredAtUsualRate(t *testing.T) {
	r := newLiveRig(t)
	rec := &sysRecorder{}
	r.h.SetRecorder(rec)
	var cmu sync.Mutex
	clock := time.Now()
	r.h.now = func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	advance := func(d time.Duration) { cmu.Lock(); clock = clock.Add(d); cmu.Unlock() }

	c, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	r.live(t)
	for i := range 30 {
		if i > 0 && i%10 == 0 { // the 10 s renewal
			if !r.fire(2*time.Second) || func() bool { _, ok := r.live(t); return !ok }() {
				t.Fatal("no renewal")
			}
		}
		r.h.IngestMetrics("srv", cpuAt(float64(i)))
		select {
		case <-c:
		case <-time.After(2 * time.Second):
			t.Fatalf("point %d not fanned out", i)
		}
		advance(time.Second)
	}
	n := rec.systems()
	if n == 0 || n > 3 {
		t.Fatalf("30 live points in 30 s stored %d times, want at most 3", n)
	}
	if st := r.h.Snapshot(); st.Probes[1].Metrics == nil || st.Probes[1].Metrics.CPU != 29 {
		t.Fatalf("the snapshot must still show the newest point: %+v", st.Probes[1].Metrics)
	}
	stop()

	// Once the live window is over, every point is stored again: the agent
	// is back to its own interval, whatever that is.
	advance(30 * time.Second)
	r.h.IngestMetrics("srv", cpuAt(1))
	advance(5 * time.Second)
	r.h.IngestMetrics("srv", cpuAt(2))
	if got := rec.systems(); got != n+2 {
		t.Fatalf("after the live window %d of 2 points were stored", got-n)
	}
}

func TestWatchRefusesCheckers(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{
			{ID: "hub", Local: true},
			{ID: "via", Via: "socks5://127.0.0.1:1080"},
			{ID: "chk", Token: "token-chk-0123456789", Role: RoleChecker},
		}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"chk", "via", "nope"} {
		if c, stop, err := h.Watch(id); !errors.Is(err, ErrNoLive) || c != nil || stop != nil {
			t.Fatalf("Watch(%q) = %v, %v; want ErrNoLive", id, c, err)
		}
	}

	// The hub's own host needs no agent: watching it switches its collector
	// to the live rate (a 15 s collector would send nothing in 5 s).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	c, stop, err := h.Watch("hub")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for i := range 2 {
		select {
		case m := <-c:
			if m.MemTotal == 0 {
				t.Fatalf("point %d is not the hub host's: %+v", i, m)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no live point %d from the hub's own host", i)
		}
	}
}

// valRecorder keeps the host points it is given.
type valRecorder struct {
	memRecorder
	mu2 sync.Mutex
	ms  []proto.Metrics
}

func (r *valRecorder) System(_ string, m proto.Metrics) {
	r.mu2.Lock()
	r.ms = append(r.ms, m)
	r.mu2.Unlock()
}

func (r *valRecorder) points() []proto.Metrics {
	r.mu2.Lock()
	defer r.mu2.Unlock()
	return slices.Clone(r.ms)
}

// fakeClock makes the rig's hub read time from a clock the test advances.
func (r *liveRig) fakeClock() (advance func(time.Duration)) {
	var mu sync.Mutex
	clock := time.Now()
	r.h.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	return func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
}

// feed sends points spaced by the gaps (the first one at once), renewing
// the live window as the hub would every 10 s while c watches. c may be nil.
func (r *liveRig) feed(t *testing.T, advance func(time.Duration), c <-chan proto.Metrics, ms []proto.Metrics, gap func(i int) time.Duration) {
	t.Helper()
	var sinceRenew time.Duration
	for i, m := range ms {
		if i > 0 {
			advance(gap(i))
			sinceRenew += gap(i)
		}
		if c != nil && sinceRenew >= 10*time.Second {
			sinceRenew = 0
			if !r.fire(2 * time.Second) {
				t.Fatal("no renewal loop")
			}
			if _, ok := r.live(t); !ok {
				t.Fatal("no renewal sent")
			}
		}
		r.h.IngestMetrics("srv", m)
		if c != nil {
			select {
			case <-c:
			case <-time.After(2 * time.Second):
				t.Fatalf("point %d not fanned out", i)
			}
		}
	}
}

func cpuRule(above float64, d time.Duration) func(*Config) {
	return func(c *Config) {
		c.Alerts.Host = []HostRule{{Metric: "cpu", Above: above, For: checks.Duration(d)}}
	}
}

// Host alerts must not depend on whether someone has the page open: live
// points that swing 80/100 average to 90, like the 15 s points they replace.
func TestLiveHostAlertSeesAggregate(t *testing.T) {
	const key = "host:srv:cpu"
	opened := func(r *liveRig) bool {
		r.h.mu.Lock()
		defer r.h.mu.Unlock()
		return r.h.incidents[key] != nil
	}

	plain := newLiveRigWith(t, liveCfg(t, cpuRule(85, 30*time.Second)))
	adv := plain.fakeClock()
	plain.feed(t, adv, nil, slices.Repeat([]proto.Metrics{cpuAt(90)}, 6), func(int) time.Duration { return 15 * time.Second })
	if !opened(plain) {
		t.Fatal("reference: 75 s of cpu 90 at 15 s points must alert on cpu > 85 for 30s")
	}

	live := newLiveRigWith(t, liveCfg(t, cpuRule(85, 30*time.Second)))
	adv = live.fakeClock()
	c, stop, err := live.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	live.live(t)
	ms := make([]proto.Metrics, 76)
	for i := range ms {
		ms[i] = cpuAt(80 + 20*float64(i%2))
	}
	live.feed(t, adv, c, ms, func(int) time.Duration { return time.Second })
	if !opened(live) {
		t.Fatal("the same load seen live (80/100 every second) did not alert")
	}
}

// What is stored and evaluated while live is the aggregate since the last
// stored point: rates averaged, gauges the newest. A 1 s spike is no alert.
func TestLivePointsNeverReachHostAlertsAlone(t *testing.T) {
	r := newLiveRigWith(t, liveCfg(t, cpuRule(85, 0)))
	rec := &valRecorder{}
	r.h.SetRecorder(rec)
	adv := r.fakeClock()
	c, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	r.live(t)
	ms := make([]proto.Metrics, 16)
	for i := range ms {
		cpu := 10.0
		if i == 15 {
			cpu = 100
		}
		ms[i] = cpuAt(cpu)
		ms[i].MemUsed = uint64(i)
		ms[i].Ext = &proto.HostExt{CPUSteal: cpu / 10, Procs: i}
	}
	r.feed(t, adv, c, ms, func(int) time.Duration { return time.Second })

	r.h.mu.Lock()
	inc := r.h.incidents["host:srv:cpu"]
	r.h.mu.Unlock()
	if inc != nil {
		t.Fatalf("a single 1 s spike between stored points opened %+v", inc.Host)
	}
	got := rec.points()
	if len(got) != 2 {
		t.Fatalf("stored %d points, want 2", len(got))
	}
	want := (14*10.0 + 100) / 15
	if a := got[1]; math.Abs(a.CPU-want) > 1e-9 || a.Ext == nil || math.Abs(a.Ext.CPUSteal-want/10) > 1e-9 || a.MemUsed != 15 || a.Ext.Procs != 15 {
		t.Fatalf("stored %+v ext %+v; want cpu %.3f steal %.3f, newest gauges 15", a, a.Ext, want, want/10)
	}
}

// An agent that ignores live (old version, a lost renewal, back from
// offline) sends at its usual 15 s with jitter: every point is stored.
func TestLiveOldAgentKeepsEveryPoint(t *testing.T) {
	r := newLiveRig(t)
	rec := &sysRecorder{}
	r.h.SetRecorder(rec)
	adv := r.fakeClock()
	c, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	r.live(t)
	r.feed(t, adv, c, slices.Repeat([]proto.Metrics{cpuAt(5)}, 10), func(i int) time.Duration {
		return 15*time.Second + time.Duration(1-2*(i%2))*time.Second // 14 s, 16 s, ...
	})
	if n := rec.systems(); n != 10 {
		t.Fatalf("an agent at 15 s ± 1 s had %d of 10 points stored while watched", n)
	}
}

// A watched probe that goes away or can no longer be watched ends its
// streams and its renewals.
func TestApplyClosesWatchers(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"removed": func(c *Config) { c.Probes = c.Probes[:1] },
		"checker": func(c *Config) { c.Probes[1].Role, c.Probes[1].Probing = RoleChecker, false },
		"via":     func(c *Config) { c.Probes[1].Token, c.Probes[1].Via = "", "socks5://127.0.0.1:1080" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newLiveRig(t)
			c, stop, err := r.h.Watch("srv")
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			r.live(t)
			if err := r.h.Apply(liveCfg(t, mod)); err != nil {
				t.Fatal(err)
			}
			select {
			case _, open := <-c:
				if open {
					t.Fatal("the stream still delivers")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the stream was not closed")
			}
			r.fire(200 * time.Millisecond)
			if !r.quiet() {
				t.Fatal("renewals continue")
			}
			if !eventually(2*time.Second, func() bool { return r.stops.Load() == 1 }) {
				t.Fatalf("renewal ticker stopped %d times, want 1", r.stops.Load())
			}
		})
	}
}

// Streams and renewals end with the hub.
func TestWatchEndsWithHub(t *testing.T) {
	r := newLiveRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { r.h.Run(ctx); close(done) }()
	c, stop, err := r.h.Watch("srv")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	cancel()
	<-done
	select {
	case _, open := <-c:
		if open {
			t.Fatal("the stream still delivers")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream outlived the hub")
	}
	if !eventually(2*time.Second, func() bool { return r.stops.Load() == 1 }) {
		t.Fatalf("renewal ticker stopped %d times, want 1", r.stops.Load())
	}
}

// Watchers counts the open streams of a probe, so callers (and tests) can
// see that a closed stream was really unsubscribed.
func TestWatchersCount(t *testing.T) {
	r := newLiveRig(t)
	if n := r.h.Watchers("srv"); n != 0 {
		t.Fatalf("Watchers before any Watch = %d", n)
	}
	_, stop1, _ := r.h.Watch("srv")
	_, stop2, _ := r.h.Watch("srv")
	if n := r.h.Watchers("srv"); n != 2 {
		t.Fatalf("Watchers = %d, want 2", n)
	}
	stop1()
	stop1()
	if n := r.h.Watchers("srv"); n != 1 {
		t.Fatalf("Watchers after one stop = %d, want 1", n)
	}
	stop2()
	if n := r.h.Watchers("srv"); n != 0 {
		t.Fatalf("Watchers after both stops = %d, want 0", n)
	}
	if n := r.h.Watchers("nope"); n != 0 {
		t.Fatalf("Watchers of an unknown probe = %d", n)
	}
}

// rollRig drives agent updates: agents on fake connections, the hub's clock
// in the test's hands, ticks called directly.
type rollRig struct {
	t     *testing.T
	h     *Hub
	rec   *recorder
	mu    sync.Mutex
	clock time.Time
	conns map[string]*agentConn
}

const rollTarget = "0.2.0"

func rollToken(id string) string { return "token-" + id + "-0123456789" }

// rolloutCfg has agents a01..aNN; mod changes it.
func rolloutCfg(t *testing.T, n int, mod func(*Config)) *Config {
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}}
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("a%02d", i)
		cfg.Probes = append(cfg.Probes, ProbeConfig{ID: id, Token: rollToken(id)})
	}
	if mod != nil {
		mod(cfg)
	}
	return cfg
}

func newRollRig(t *testing.T, cfg *Config) *rollRig {
	t.Helper()
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	r := &rollRig{t: t, h: h, rec: &recorder{}, clock: time.Now(), conns: map[string]*agentConn{}}
	h.version = rollTarget
	h.SetAgentFiles(&fakeAgentFiles{signed: true})
	h.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.clock }
	h.AddNotifier(r.rec)
	return r
}

func (r *rollRig) advance(d time.Duration) { r.mu.Lock(); r.clock = r.clock.Add(d); r.mu.Unlock() }
func (r *rollRig) tick()                   { r.h.tick() }

// start lets the agents' reconnect window after the hub start pass and ticks.
func (r *rollRig) start() {
	r.advance(startupGrace)
	r.tick()
}

func (r *rollRig) connect(id, ver string, launcher bool) {
	r.t.Helper()
	r.connectOn(id, ver, launcher, "linux", "amd64")
}

// connectOn is connect from an agent of a given platform (GOOS, GOARCH).
func (r *rollRig) connectOn(id, ver string, launcher bool, goos, goarch string) {
	r.t.Helper()
	r.h.mu.Lock()
	p := r.h.probes[id]
	r.h.mu.Unlock()
	if old := r.conns[id]; old != nil {
		r.h.detach(p, old)
	}
	ac := &agentConn{assign: make(chan []byte, 1), out: make(chan []byte, 16), cancel: func() {}}
	if !r.h.attach(p, ac, proto.Hello{Proto: proto.Version, Version: ver, Launcher: launcher, OS: goos, Arch: goarch}, HashToken(rollToken(id)), netip.Addr{}, false) {
		r.t.Fatalf("attach %s refused", id)
	}
	r.conns[id] = ac
}

func (r *rollRig) drop(id string) {
	r.h.mu.Lock()
	p := r.h.probes[id]
	r.h.mu.Unlock()
	r.h.detach(p, r.conns[id])
	delete(r.conns, id)
}

// restart is an agent coming back on the target after installing it.
func (r *rollRig) restart(ids ...string) {
	for _, id := range ids {
		r.drop(id)
		r.connect(id, rollTarget, true)
	}
}

// sent drains every agent's queue and returns, sorted, who was told to update.
func (r *rollRig) sent() []string {
	r.t.Helper()
	var got []string
	for _, id := range slices.Sorted(maps.Keys(r.conns)) {
		for {
			var msg []byte
			select {
			case msg = <-r.conns[id].out:
			default:
			}
			if msg == nil {
				break
			}
			var env proto.Envelope
			var u proto.Update
			if json.Unmarshal(msg, &env) != nil || env.Type != proto.TypeUpdate || json.Unmarshal(env.Data, &u) != nil {
				r.t.Fatalf("%s got something other than an update: %s", id, msg)
			}
			if u.Version != rollTarget {
				r.t.Fatalf("%s told to update to %q", id, u.Version)
			}
			got = append(got, id)
		}
	}
	return got
}

func (r *rollRig) expectSent(want ...string) {
	r.t.Helper()
	if got := r.sent(); !slices.Equal(got, want) {
		r.t.Fatalf("updates went to %v, want %v (status %+v)", got, want, r.h.Rollout())
	}
}

// fakeAgentFiles is the hub's agents dir: signed or not, and the release
// files in it (nil: every platform).
type fakeAgentFiles struct {
	mu     sync.Mutex
	signed bool
	names  map[string]bool
}

func (f *fakeAgentFiles) Signed() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.signed }
func (f *fakeAgentFiles) Has(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.names == nil || f.names[name]
}

func ids(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("a%02d", i))
	}
	return out
}

// One agent first, then 10%, then everyone, each after the previous stage is
// back on the new version and ran 10 minutes on it.
func TestRolloutStages(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 21, nil))
	for _, id := range ids(1, 20) { // a21 is offline for now
		r.connect(id, "0.1.0", true)
	}
	r.expectSent() // agents are still reconnecting after the hub start
	r.start()
	r.expectSent("a01")
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); st.Version != rollTarget || st.Mode != "all" || st.Stage != 1 || !slices.Equal(st.InFlight, []string{"a01"}) ||
		st.Updated != 0 || st.Pending != 19 || st.Halted {
		t.Fatalf("stage 1 status %+v", st)
	}

	r.advance(time.Minute)
	r.restart("a01")
	r.tick()
	r.expectSent()
	r.advance(10*time.Minute - time.Second)
	r.tick()
	r.expectSent() // the soak is not over
	r.advance(time.Second)
	r.tick()
	r.expectSent("a02", "a03") // 10% of 20
	if st := r.h.Rollout(); st.Stage != 2 || st.Updated != 1 || st.Pending != 17 || !slices.Equal(st.InFlight, []string{"a02", "a03"}) {
		t.Fatalf("stage 2 status %+v", st)
	}

	r.advance(time.Minute)
	r.restart("a02")
	r.advance(time.Minute)
	r.tick()
	r.expectSent() // a03 is not back yet
	r.restart("a03")
	r.advance(10*time.Minute - time.Second)
	r.tick()
	r.expectSent() // 10 minutes count from the last one back
	r.advance(time.Second)
	r.tick()
	r.expectSent(ids(4, 20)...)
	if st := r.h.Rollout(); st.Stage != 3 || st.Updated != 3 || st.Pending != 0 || len(st.InFlight) != 17 {
		t.Fatalf("stage 3 status %+v", st)
	}

	// From now on an agent that turns up on an old version is updated at once.
	r.connect("a21", "0.1.0", true)
	r.expectSent("a21")
	r.restart(ids(4, 21)...)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); st.Updated != 21 || st.Pending != 0 || len(st.InFlight) != 0 || st.Halted || len(st.Failed) != 0 {
		t.Fatalf("final status %+v", st)
	}
	if ev := r.rec.find(model.EventOpen, rolloutKey); ev != nil {
		t.Fatalf("a rollout that went fine raised %+v", ev.Incident)
	}
}

// haltedRig is a rollout of 20 agents halted because a01, updated first, is
// not back on the new version 10 minutes later.
func haltedRig(t *testing.T, back func(r *rollRig)) *rollRig {
	t.Helper()
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.drop("a01")
	if back != nil {
		r.advance(3 * time.Minute)
		back(r)
		r.advance(7*time.Minute - time.Second)
	} else {
		r.advance(10*time.Minute - time.Second)
	}
	r.tick()
	if r.h.Rollout().Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatal("halted before 10 minutes")
	}
	r.advance(time.Second)
	r.tick()
	st := r.h.Rollout()
	if !st.Halted || !slices.Equal(st.InFlight, []string{"a01"}) {
		t.Fatalf("not halted: %+v", st)
	}
	return r
}

func TestRolloutHaltsOnMissingAgent(t *testing.T) {
	r := haltedRig(t, nil)
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if ev == nil {
		t.Fatal("no incident for an agent that did not come back")
	}
	inc := ev.Incident
	if inc.Severity != model.Warning || inc.Kind != model.KindAgentUpdate || !strings.Contains(inc.Name, rollTarget) ||
		len(inc.Lines) != 1 || inc.Lines[0].Probe != "a01" || inc.Lines[0].OK || inc.Lines[0].Reason != "update_missing" ||
		inc.Lines[0].Error != "not back on 0.2.0 within 10 m" {
		t.Fatalf("incident %+v", inc)
	}
	r.advance(time.Hour)
	r.tick()
	r.expectSent() // halted: nobody else gets it

	r.h.ResumeRollout("leo")
	st := r.h.Rollout()
	if st.Halted || len(st.Failed) != 1 || st.Failed[0].Probe != "a01" || st.Failed[0].Error != "not back on 0.2.0 within 10 m of the update" || len(st.InFlight) != 1 {
		t.Fatalf("after resume %+v", st)
	}
	if r.rec.find(model.EventResolve, rolloutKey) == nil {
		t.Fatal("resume did not close the incident")
	}
	// Nothing is proven yet: stage 1 again, with the next agent.
	r.expectSent("a02")
	// The straggler turning up later on its old version is not sent the
	// version again.
	r.connect("a01", "0.1.0", true)
	r.restart("a02")
	r.advance(10 * time.Minute)
	r.tick()
	r.expectSent("a03", "a04")
}

// The launcher rolled the update back: the agent is back, on its old version.
func TestRolloutHaltsOnRolledBackAgent(t *testing.T) {
	r := haltedRig(t, func(r *rollRig) { r.connect("a01", "0.1.0", true) })
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if ev == nil || len(ev.Incident.Lines) != 1 || ev.Incident.Lines[0].Reason != "update_rolled_back" {
		t.Fatalf("incident %+v", ev)
	}
	r.tick()
	r.expectSent()
}

// The straggler arriving late on the new version closes the incident; the
// rollout stays halted until someone resumes it.
func TestRolloutStragglerBackClosesIncident(t *testing.T) {
	r := haltedRig(t, nil)
	r.advance(5 * time.Minute)
	r.connect("a01", rollTarget, true)
	if r.rec.find(model.EventResolve, rolloutKey) == nil {
		t.Fatal("the straggler is back on the new version, the incident is still open")
	}
	r.advance(time.Hour)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); !st.Halted || st.Updated != 1 || len(st.InFlight) != 0 {
		t.Fatalf("status %+v", st)
	}
	r.h.ResumeRollout("leo")
	r.expectSent("a02", "a03") // a01 proved the version: on to 10%
}

func TestRolloutStragglerDeletedClosesIncident(t *testing.T) {
	r := haltedRig(t, nil)
	cfg := rolloutCfg(t, 20, func(c *Config) { c.Probes = c.Probes[1:] })
	if err := r.h.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if r.rec.find(model.EventResolve, rolloutKey) == nil {
		t.Fatal("the straggler was deleted, the incident is still open")
	}
	if st := r.h.Rollout(); len(st.InFlight) != 0 {
		t.Fatalf("status %+v", st)
	}
}

// A hub restart forgets the rollout, but not a halt: the open incident says
// which agents did not come back.
func TestRolloutHaltSurvivesRestart(t *testing.T) {
	r := haltedRig(t, nil)
	open := r.h.Snapshot().Incidents
	r2 := newRollRig(t, rolloutCfg(t, 20, nil))
	r2.h.Restore(open, nil)
	r2.connect("a01", "0.1.0", true)
	for _, id := range ids(2, 20) {
		r2.connect(id, "0.1.0", true)
	}
	r2.start()
	r2.expectSent()
	if st := r2.h.Rollout(); !st.Halted || !slices.Equal(st.InFlight, []string{"a01"}) {
		t.Fatalf("after restart %+v", st)
	}
	if r2.rec.find(model.EventResolve, rolloutKey) != nil {
		t.Fatal("the restart closed the incident while a01 is still not back")
	}
	r2.connect("a01", rollTarget, true)
	if r2.rec.find(model.EventResolve, rolloutKey) == nil {
		t.Fatal("a01 is back on the new version, the incident is still open")
	}

	// A hub of another version leaves the old rollout behind.
	r3 := newRollRig(t, rolloutCfg(t, 2, nil))
	r3.h.version = "0.3.0"
	r3.h.Restore(open, nil)
	r3.start()
	if r3.h.Rollout().Halted || len(r3.h.Snapshot().Incidents) != 0 {
		t.Fatalf("a 0.3.0 hub kept the 0.2.0 halt: %+v", r3.h.Rollout())
	}
}

func TestRolloutModes(t *testing.T) {
	mixed := func(mode string) func(*Config) {
		return func(c *Config) {
			c.AgentUpdate = mode
			c.Probes = []ProbeConfig{
				{ID: "chk1", Token: rollToken("chk1"), Role: RoleChecker},
				{ID: "chk2", Token: rollToken("chk2"), Role: RoleChecker},
				{ID: "srv", Token: rollToken("srv")},
				{ID: "hub", Local: true},
			}
		}
	}
	connectAll := func(r *rollRig) {
		for _, id := range []string{"chk1", "chk2", "srv"} {
			r.connect(id, "0.1.0", true)
		}
	}

	t.Run("checkers", func(t *testing.T) {
		r := newRollRig(t, rolloutCfg(t, 0, mixed(RoleChecker+"s")))
		connectAll(r)
		r.start()
		r.expectSent("chk1")
		r.restart("chk1")
		r.advance(10 * time.Minute)
		r.tick()
		r.expectSent("chk2")
		r.restart("chk2")
		r.advance(time.Hour)
		r.tick()
		r.expectSent() // the server agent is not in scope
		if st := r.h.Rollout(); st.Mode != "checkers" || st.Updated != 2 || st.Pending != 0 || len(st.NeedReinstall) != 0 {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("off", func(t *testing.T) {
		r := newRollRig(t, rolloutCfg(t, 0, mixed("off")))
		connectAll(r)
		r.start()
		r.advance(time.Hour)
		r.tick()
		r.expectSent()
		if st := r.h.Rollout(); st.Mode != "off" || st.Stage != 0 || st.Pending != 0 {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("dev hub", func(t *testing.T) {
		for _, v := range []string{"dev", "", "v0.2.0", "0.2.0-3-gabcdef1+dirty"} {
			r := newRollRig(t, rolloutCfg(t, 0, mixed("")))
			r.h.version = v
			connectAll(r)
			r.start()
			r.advance(time.Hour)
			r.tick()
			r.expectSent()
			if st := r.h.Rollout(); st.Mode != "all" || st.Stage != 0 || st.Pending != 0 {
				t.Fatalf("hub %q: status %+v", v, st)
			}
		}
	})
	t.Run("default is all", func(t *testing.T) {
		r := newRollRig(t, rolloutCfg(t, 0, mixed("")))
		connectAll(r)
		r.start()
		r.expectSent("srv") // a server agent before the checkers
	})
	t.Run("switched off mid-rollout", func(t *testing.T) {
		r := haltedRig(t, nil)
		cfg := rolloutCfg(t, 20, func(c *Config) { c.AgentUpdate = "off" })
		if err := r.h.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		r.tick()
		if r.rec.find(model.EventResolve, rolloutKey) == nil {
			t.Fatal("updates switched off, the halt incident is still open")
		}
		r.advance(time.Hour)
		r.tick()
		r.expectSent()
	})
	t.Run("validation", func(t *testing.T) {
		for _, mode := range []string{"", "all", "checkers", "off"} {
			if err := (&Config{AgentUpdate: mode}).Normalize(); err != nil {
				t.Fatalf("agent_update %q: %v", mode, err)
			}
		}
		if err := (&Config{AgentUpdate: "servers"}).Normalize(); err == nil || !strings.Contains(err.Error(), "agent_update") {
			t.Fatalf("agent_update servers: %v", err)
		}
	})
}

// Agents that cannot update themselves are listed for a reinstall; dev
// builds and newer versions are left alone.
func TestRolloutSkipsOldAgents(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 5, nil))
	r.connect("a01", "0.1.0", false)
	r.connect("a02", "0.1.0", true)
	r.connect("a03", "dev", true)
	r.connect("a04", "0.3.0", true)
	r.connect("a05", "0.2.0-rc1", true)
	r.start()
	r.expectSent("a02")
	if st := r.h.Rollout(); !slices.Equal(st.NeedReinstall, []string{"a01"}) || st.Pending != 1 {
		t.Fatalf("status %+v", st)
	}
	r.restart("a02")
	r.advance(10 * time.Minute)
	r.tick()
	r.expectSent("a05") // a pre-release of the target is older than it
	r.restart("a05")
	r.advance(time.Hour)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); !slices.Equal(st.NeedReinstall, []string{"a01"}) || st.Updated != 2 || st.Pending != 0 {
		t.Fatalf("status %+v", st)
	}
}

// An agent that refuses the update (a signature it cannot verify, a failed
// download) says so: it is not sent the version again, and the rollout goes
// on. The refusal travels over the real agent connection.
func TestRolloutUpdateError(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	srv := httptest.NewServer(r.h.Handler())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/agent/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + rollToken("a01")}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	hello, _ := proto.Encode(proto.TypeHello, proto.Hello{Proto: proto.Version, Version: "0.1.0", Launcher: true})
	if err := c.Write(ctx, websocket.MessageText, hello); err != nil {
		t.Fatal(err)
	}
	updates := make(chan proto.Update, 8)
	go func() {
		for {
			_, msg, err := c.Read(ctx)
			if err != nil {
				return
			}
			var env proto.Envelope
			var u proto.Update
			if json.Unmarshal(msg, &env) == nil && env.Type == proto.TypeUpdate && json.Unmarshal(env.Data, &u) == nil {
				updates <- u
			}
		}
	}()
	if !eventually(5*time.Second, func() bool { return r.h.Snapshot().Probes[0].Online }) {
		t.Fatal("a01 never connected")
	}
	for _, id := range ids(2, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	select {
	case u := <-updates:
		if u.Version != rollTarget {
			t.Fatalf("a01 told to update to %q", u.Version)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a01 got no update")
	}
	r.expectSent()

	refusal, _ := proto.Encode(proto.TypeUpdateResult, proto.UpdateResult{Version: rollTarget, Error: "checksums: bad signature " + strings.Repeat("x", 2000)})
	if err := c.Write(ctx, websocket.MessageText, refusal); err != nil {
		t.Fatal(err)
	}
	if !eventually(5*time.Second, func() bool { return len(r.h.Rollout().Failed) == 1 }) {
		t.Fatalf("the refusal was not recorded: %+v", r.h.Rollout())
	}
	st := r.h.Rollout()
	if f := st.Failed[0]; f.Probe != "a01" || !strings.HasPrefix(f.Error, "checksums: bad signature") || len([]rune(f.Error)) > maxUpdateErrLen {
		t.Fatalf("failure %+v", f)
	}
	if st.Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatalf("a refused update halted the rollout: %+v", st)
	}
	// a01 proved nothing: stage 1 again, with the next agent.
	r.expectSent("a02")
	r.restart("a02")
	r.advance(10 * time.Minute)
	r.tick()
	r.expectSent("a03", "a04")
	r.restart("a03", "a04")
	r.advance(10 * time.Minute)
	r.tick()
	r.expectSent(ids(5, 20)...)
	select {
	case u := <-updates:
		t.Fatalf("a01 was sent %q again after refusing it", u.Version)
	case <-time.After(200 * time.Millisecond):
	}
	if st := r.h.Rollout(); len(st.Failed) != 1 || st.Halted {
		t.Fatalf("final status %+v", st)
	}
}

// Once everyone is being updated, a halt still stops what is sent to agents
// that turn up on an old version.
func TestRolloutHaltStopsOpenRollout(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 4, nil))
	for _, id := range ids(1, 3) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02") // 10% of 3, at least one
	r.restart("a02")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a03")
	r.drop("a03")
	r.advance(updateWait)
	r.tick()
	if !r.h.Rollout().Halted {
		t.Fatalf("not halted: %+v", r.h.Rollout())
	}
	r.connect("a04", "0.1.0", true)
	r.tick()
	r.expectSent()
	r.h.ResumeRollout("leo")
	r.expectSent("a04")
}

// The canary came back on the new version and died 30 s later: the next
// stage must not go out on its 10 minutes, and its absence halts the rollout
// 10 minutes after it went missing.
func TestRolloutCanaryDiesDuringSoak(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(30 * time.Second)
	r.drop("a01")
	r.advance(10*time.Minute - time.Second)
	r.tick()
	r.expectSent() // the canary is gone: no stage 2
	if st := r.h.Rollout(); st.Halted || st.Stage != 1 {
		t.Fatalf("halted before 10 minutes missing: %+v", st)
	}
	r.advance(time.Second)
	r.tick()
	st := r.h.Rollout()
	if !st.Halted || !slices.Equal(st.InFlight, []string{"a01"}) {
		t.Fatalf("not halted 10 minutes after the canary went missing: %+v", st)
	}
	if ev := r.rec.find(model.EventOpen, rolloutKey); ev == nil || ev.Incident.Lines[0].Reason != "update_missing" {
		t.Fatalf("incident %+v", ev)
	}
	r.expectSent()
}

// The canary reported the new version, then came back on its old one: that
// is a rollback. It halts at once and is never sent the version again.
func TestRolloutCanaryBackOnOldHalts(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(time.Minute)
	r.drop("a01")
	r.connect("a01", "0.1.0", true)
	r.expectSent() // not the same version again
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if ev == nil || len(ev.Incident.Lines) != 1 || ev.Incident.Lines[0].Reason != "update_rolled_back" {
		t.Fatalf("a rolled-back canary raised %+v", ev)
	}
	r.advance(10 * time.Minute)
	r.tick()
	r.expectSent()
	r.h.ResumeRollout("leo")
	r.expectSent("a02") // stage 1 again, never a01
	r.advance(time.Hour)
	r.tick()
	r.expectSent()
}

// A member that comes and goes during the soak runs the 10 minutes again
// from its return.
func TestRolloutSoakRestartsOnFlap(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(5 * time.Minute)
	r.drop("a01")
	r.advance(time.Minute)
	r.connect("a01", rollTarget, true)
	r.advance(5 * time.Minute)
	r.tick()
	r.expectSent() // 11 minutes since the first return, 5 since the last
	r.advance(5 * time.Minute)
	r.tick()
	r.expectSent("a02", "a03")
}

// An agent told to update that turns up on a dev build or a newer release
// was taken over by someone: it leaves the rollout, it did not roll back.
func TestRolloutAgentLeavesForOtherVersion(t *testing.T) {
	for _, v := range []string{"dev", "0.3.0"} {
		r := newRollRig(t, rolloutCfg(t, 20, nil))
		for _, id := range ids(1, 20) {
			r.connect(id, "0.1.0", true)
		}
		r.start()
		r.expectSent("a01")
		r.drop("a01")
		r.connect("a01", v, true)
		r.expectSent("a02") // a01 proved nothing: stage 1 again with the next one
		r.restart("a02")
		r.advance(time.Hour)
		r.tick()
		r.sent()
		if st := r.h.Rollout(); st.Halted || slices.Contains(st.InFlight, "a01") || r.rec.find(model.EventOpen, rolloutKey) != nil {
			t.Fatalf("%s: %+v", v, st)
		}
	}
}

// Closing the incident says why: resumed by someone, or updates stopped.
func TestRolloutIncidentClosedWithReason(t *testing.T) {
	r := haltedRig(t, nil)
	r.h.ResumeRollout("leo")
	ev := r.rec.find(model.EventResolve, rolloutKey)
	if ev == nil || ev.Incident.ResolvedBy != "leo" || ev.Incident.Note != "resumed" {
		t.Fatalf("resume closed %+v", ev)
	}

	r = haltedRig(t, nil)
	if err := r.h.Apply(rolloutCfg(t, 20, func(c *Config) { c.AgentUpdate = AgentUpdateOff })); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if ev := r.rec.find(model.EventResolve, rolloutKey); ev == nil || ev.Incident.Note != "update_stopped" {
		t.Fatalf("off closed %+v", ev)
	}

	r = haltedRig(t, nil)
	r.h.mu.Lock()
	r.h.version = "dev"
	r.h.mu.Unlock()
	r.tick()
	if ev := r.rec.find(model.EventResolve, rolloutKey); ev == nil || ev.Incident.Note != "update_stopped" {
		t.Fatalf("dev hub closed %+v", ev)
	}

	r = haltedRig(t, nil)
	if err := r.h.Apply(rolloutCfg(t, 20, func(c *Config) { c.Probes = c.Probes[1:] })); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if ev := r.rec.find(model.EventResolve, rolloutKey); ev == nil || ev.Incident.Note != "removed" {
		t.Fatalf("deleted straggler closed %+v", ev)
	}
}

// Once every agent in scope is on the new version the rollout says it is
// done, whatever stage it got to.
func TestRolloutDone(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 3, nil))
	r.connect("a01", "0.1.0", true)
	r.connect("a02", rollTarget, true)
	r.connect("a03", "0.1.0", false)
	r.start()
	r.expectSent("a01")
	if r.h.Rollout().Done {
		t.Fatal("done while a01 is updating")
	}
	r.restart("a01")
	r.tick()
	if r.h.Rollout().Done {
		t.Fatal("done before a01 ran on the new version")
	}
	r.advance(rolloutSoak)
	r.tick()
	if st := r.h.Rollout(); !st.Done || st.Stage != 1 || st.Updated != 2 || !slices.Equal(st.NeedReinstall, []string{"a03"}) {
		t.Fatalf("status %+v", st)
	}
	// Stage 1 proved the version: an old agent turning up later is stage 2.
	r.connect("a03", "0.1.0", true)
	r.expectSent("a03")
	if st := r.h.Rollout(); st.Done || st.Stage != 2 {
		t.Fatalf("status %+v", st)
	}
}

// An agent that ran the new version through its soak is no longer the
// rollout's business: switching it off later is no update incident.
func TestRolloutProvenAgentOfflineIsQuiet(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 3, nil))
	for _, id := range ids(1, 3) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02")
	r.restart("a02")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a03")
	r.restart("a03")
	r.advance(rolloutSoak)
	r.tick()
	for _, id := range ids(1, 3) {
		r.drop(id)
	}
	r.advance(time.Hour)
	r.tick()
	if st := r.h.Rollout(); st.Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatalf("agents switched off after proving the version halted the rollout: %+v", st)
	}
}

// An agent is told a version once per hub run: one that proved it and later
// turns up on its old version is not told again.
func TestRolloutNeverResends(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02", "a03")
	r.drop("a01")
	r.connect("a01", "0.1.0", true)
	r.restart("a02", "a03")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent(ids(4, 20)...)
	r.connect("a01", "0.1.0", true)
	r.tick()
	r.expectSent()
}

// Closing the halt by hand silences it until the stragglers are dealt with,
// not forever: a later halt alerts again.
func TestRolloutClosedByHandAlertsOnNextHalt(t *testing.T) {
	r := haltedRig(t, nil)
	inc := r.rec.find(model.EventOpen, rolloutKey).Incident
	if err := r.h.Resolve(inc.ID, "leo"); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if len(r.h.Snapshot().Incidents) != 0 {
		t.Fatal("the incident closed by hand reopened")
	}
	r.h.ResumeRollout("leo")
	r.expectSent("a02")
	r.drop("a02")
	r.advance(updateWait)
	r.tick()
	n := 0
	for _, ev := range r.rec.events {
		if ev.Type == model.EventOpen && ev.Incident.Key == rolloutKey {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("a new halt after a manual close raised %d alerts in all, want 2", n)
	}
}

// An agent that refuses a version it was never told in this hub run (the
// hub restarted while it was installing) is not told it afterwards.
func TestRolloutRefusalFromUntoldAgent(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.h.updateResult("a05", proto.UpdateResult{Version: rollTarget, Error: "checksums: bad signature"})
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02", "a03")
	r.restart("a02", "a03")
	r.advance(rolloutSoak)
	r.tick()
	want := slices.DeleteFunc(ids(4, 20), func(id string) bool { return id == "a05" })
	r.expectSent(want...)
}

// A deleted agent leaves the status too.
func TestRolloutFailedForgetsDeletedAgent(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.h.updateResult("a01", proto.UpdateResult{Version: rollTarget, Error: "no space left"})
	if len(r.h.Rollout().Failed) != 1 {
		t.Fatalf("status %+v", r.h.Rollout())
	}
	if err := r.h.Apply(rolloutCfg(t, 20, func(c *Config) { c.Probes = c.Probes[1:] })); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if st := r.h.Rollout(); len(st.Failed) != 0 {
		t.Fatalf("a deleted agent is still listed: %+v", st.Failed)
	}
}

// stage2Halt is a rollout halted because a02 and a03, the 10% stage, are
// both missing.
func stage2Halt(t *testing.T) *rollRig {
	t.Helper()
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02", "a03")
	r.drop("a02")
	r.drop("a03")
	r.advance(updateWait)
	r.tick()
	if ev := r.rec.find(model.EventOpen, rolloutKey); ev == nil || len(ev.Incident.Lines) != 2 {
		t.Fatalf("no halt for a02 and a03: %+v", ev)
	}
	return r
}

// The close says what became of the stragglers; only their return on the
// new version is a recovery.
func TestRolloutCloseSaysWhatHappened(t *testing.T) {
	closed := func(r *rollRig) string {
		t.Helper()
		ev := r.rec.find(model.EventResolve, rolloutKey)
		if ev == nil {
			t.Fatal("the incident did not close")
		}
		return ev.Incident.Note
	}
	deleteProbe := func(r *rollRig, id string) {
		cfg := rolloutCfg(t, 20, func(c *Config) {
			c.Probes = slices.DeleteFunc(c.Probes, func(p ProbeConfig) bool { return p.ID == id })
		})
		if err := r.h.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		r.tick()
	}

	r := stage2Halt(t)
	r.connect("a02", rollTarget, true)
	r.connect("a03", rollTarget, true)
	if n := closed(r); n != "" {
		t.Fatalf("both back on the new version: note %q", n)
	}

	r = stage2Halt(t)
	r.connect("a02", "dev", true)
	r.connect("a03", "0.3.0", true)
	if n := closed(r); n != "update_left" {
		t.Fatalf("both moved to another version: note %q", n)
	}

	r = stage2Halt(t)
	r.h.updateResult("a02", proto.UpdateResult{Version: rollTarget, Error: "x"})
	r.h.updateResult("a03", proto.UpdateResult{Version: rollTarget, Error: "y"})
	if n := closed(r); n != "update_refused" {
		t.Fatalf("both refused: note %q", n)
	}

	r = stage2Halt(t)
	deleteProbe(r, "a02")
	if r.rec.find(model.EventResolve, rolloutKey) != nil {
		t.Fatal("closed while a03 is still missing")
	}
	deleteProbe(r, "a03")
	if n := closed(r); n != "removed" {
		t.Fatalf("both deleted: note %q", n)
	}

	r = stage2Halt(t)
	deleteProbe(r, "a02")
	r.connect("a03", "dev", true)
	if n := closed(r); n != "update_settled" {
		t.Fatalf("one deleted, one moved on: note %q", n)
	}

	r = stage2Halt(t)
	deleteProbe(r, "a02")
	r.connect("a03", rollTarget, true)
	if n := closed(r); n != "update_settled" {
		t.Fatalf("one deleted, one back: note %q", n)
	}
}

// A member that keeps coming back on the new version and dying holds its
// stage; an hour after the update without a clean 10 minutes it halts the
// rollout.
func TestRolloutFlappingMemberHalts(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	for elapsed := time.Duration(0); elapsed < rolloutFlapLimit-5*time.Minute; elapsed += 5 * time.Minute {
		r.restart("a01")
		r.advance(4 * time.Minute)
		r.drop("a01")
		r.advance(time.Minute)
		r.tick()
		if st := r.h.Rollout(); st.Halted || st.Stage != 1 {
			t.Fatalf("after %s: %+v", elapsed, st)
		}
	}
	r.expectSent()
	r.restart("a01")
	r.advance(5 * time.Minute)
	r.tick()
	st := r.h.Rollout()
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if !st.Halted || ev == nil || len(ev.Incident.Lines) != 1 || ev.Incident.Lines[0].Probe != "a01" || ev.Incident.Lines[0].Reason != "update_unstable" ||
		ev.Incident.Lines[0].Error != "no 10 m in a row on 0.2.0 within 1 h of the update" {
		t.Fatalf("a flapping canary an hour on: %+v, incident %+v", st, ev)
	}
	r.expectSent()
	// Between two starts it is still the one that keeps restarting.
	r.drop("a01")
	r.advance(time.Minute)
	r.tick()
	r.restart("a01")
	if n := countEvents(r.rec, model.EventUpdate, rolloutKey); n != 0 {
		t.Fatalf("a restart of the flapping canary changed the incident %d times", n)
	}
	// Ten clean minutes on the new version and it counts as back.
	r.advance(rolloutSoak)
	r.tick()
	if r.rec.find(model.EventResolve, rolloutKey) == nil {
		t.Fatal("the canary ran 10 minutes on the new version, the incident is still open")
	}
}

// An agent that ran its clean 10 minutes on the new version and later
// blips (a reboot two hours after the update, while the rollout is held) is
// back at once: that is no straggler.
func TestRolloutProvenAgentBlipIsNoStraggler(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02", "a03")
	r.restart("a03")
	r.drop("a02") // a02 does not come back: the stage is held, then halted
	r.advance(rolloutSoak)
	r.tick()
	stragglers := func() []string {
		var out []string
		for _, inc := range r.h.Snapshot().Incidents {
			if inc.Key == rolloutKey {
				for _, l := range inc.Lines {
					out = append(out, l.Probe)
				}
			}
		}
		return out
	}
	if got := stragglers(); !slices.Equal(got, []string{"a02"}) {
		t.Fatalf("stragglers %v, want [a02]", got)
	}
	r.advance(2 * time.Hour)
	r.tick()
	r.drop("a03")
	r.advance(30 * time.Second)
	r.connect("a03", rollTarget, true)
	r.tick()
	if got := stragglers(); !slices.Equal(got, []string{"a02"}) {
		t.Fatalf("a proven agent back after a 30 s blip became a straggler: %v", got)
	}
	if n := countEvents(r.rec, model.EventUpdate, rolloutKey); n != 0 {
		t.Fatalf("the blip changed the incident %d times", n)
	}
	// It proved the version: gone for good, it is still no straggler.
	r.drop("a03")
	r.advance(time.Hour)
	r.tick()
	if got := stragglers(); !slices.Equal(got, []string{"a02"}) {
		t.Fatalf("a proven agent gone an hour: stragglers %v", got)
	}
	// Back on an older version, it rolled the update back.
	r.connect("a03", "0.1.0", true)
	if got := stragglers(); !slices.Equal(got, []string{"a02", "a03"}) {
		t.Fatalf("a proven agent back on its old version: stragglers %v", got)
	}
}

// A member that proved the version (ran its 10 minutes) and then went away
// does not hold its stage: the stage goes on once the rest proved it too,
// and the absence is no straggler.
func TestRolloutProvenMemberAwayDoesNotBlock(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 20, nil))
	for _, id := range ids(1, 20) {
		r.connect(id, "0.1.0", true)
	}
	r.start()
	r.expectSent("a01")
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02", "a03")
	r.advance(time.Minute)
	r.restart("a02")
	r.advance(8 * time.Minute)
	r.restart("a03")
	r.advance(2 * time.Minute) // a02 proved the version
	r.tick()
	r.drop("a02")
	r.advance(4 * time.Minute)
	r.drop("a03") // a03 blips: its 10 minutes start again
	r.connect("a03", rollTarget, true)
	r.advance(rolloutSoak - time.Second)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); st.Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatalf("a02, proven and gone 14 minutes, halted the rollout: %+v", st)
	}
	r.advance(time.Second)
	r.tick()
	r.expectSent(ids(4, 20)...)
	r.restart(ids(4, 20)...)
	r.advance(time.Hour)
	r.tick()
	if st := r.h.Rollout(); st.Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatalf("halted: %+v", st)
	}
}

// checkerCfg has checker agents c01..cNN and nothing else.
func checkerCfg(t *testing.T, n int) *Config {
	return rolloutCfg(t, 0, func(c *Config) {
		for i := 1; i <= n; i++ {
			id := fmt.Sprintf("c%02d", i)
			c.Probes = append(c.Probes, ProbeConfig{ID: id, Token: rollToken(id), Role: RoleChecker})
		}
	})
}

// A checker is a volunteer's machine: switched off, it proves nothing about
// the update. An offline checker never halts the rollout; the stage goes on
// without it (or with another agent in its place). Only one that comes back
// on an older release rolled the update back.
func TestRolloutOfflineCheckerIsNoStraggler(t *testing.T) {
	r := newRollRig(t, checkerCfg(t, 20))
	for i := 1; i <= 20; i++ {
		r.connect(fmt.Sprintf("c%02d", i), "0.1.0", true)
	}
	r.start()
	r.expectSent("c01")
	r.drop("c01") // the laptop went to sleep before installing anything
	r.advance(updateWait - time.Second)
	r.tick()
	r.expectSent() // it may be restarting into the update
	r.advance(time.Second)
	r.tick()
	r.expectSent("c02") // gone as long as an update takes: the canary is replaced
	r.restart("c02")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("c03", "c04")
	// One checker of the stage is switched off on the new version: the stage
	// completes with the other.
	r.restart("c03", "c04")
	r.advance(time.Minute)
	r.drop("c04")
	r.advance(rolloutSoak)
	r.tick()
	var want []string
	for i := 5; i <= 20; i++ {
		want = append(want, fmt.Sprintf("c%02d", i))
	}
	r.expectSent(want...)
	r.restart(want...)
	r.advance(2 * time.Hour)
	r.tick()
	if st := r.h.Rollout(); st.Halted || r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatalf("offline checkers halted the rollout: %+v", st)
	}
	// c04 is back on the new version after two hours away: just updated.
	r.connect("c04", rollTarget, true)
	r.advance(rolloutSoak)
	r.tick()
	if st := r.h.Rollout(); st.Halted || slices.Contains(st.InFlight, "c04") {
		t.Fatalf("c04 back on the new version: %+v", st)
	}
	// c01 wakes up on its old version: it gets the time an update takes,
	// then it is a straggler that rolled the update back.
	r.connect("c01", "0.1.0", true)
	r.advance(updateWait - time.Second)
	r.tick()
	if st := r.h.Rollout(); st.Halted {
		t.Fatalf("halted before c01 had the time to update: %+v", st)
	}
	r.advance(time.Second)
	r.tick()
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if ev == nil || len(ev.Incident.Lines) != 1 || ev.Incident.Lines[0].Probe != "c01" || ev.Incident.Lines[0].Reason != "update_rolled_back" {
		t.Fatalf("c01 back on its old version: %+v", ev)
	}
}

// A checker that ran the new version and comes back on an older one rolled
// it back, whatever happened in between.
func TestRolloutCheckerBackOnOlderHalts(t *testing.T) {
	r := newRollRig(t, checkerCfg(t, 1))
	r.connect("c01", "0.1.0", true)
	r.start()
	r.expectSent("c01")
	r.restart("c01")
	r.advance(time.Minute)
	r.drop("c01")
	r.advance(3 * time.Hour)
	r.tick()
	if r.rec.find(model.EventOpen, rolloutKey) != nil {
		t.Fatal("an offline checker raised the incident")
	}
	r.connect("c01", "0.1.0", true)
	ev := r.rec.find(model.EventOpen, rolloutKey)
	if ev == nil || ev.Incident.Lines[0].Probe != "c01" || ev.Incident.Lines[0].Reason != "update_rolled_back" {
		t.Fatalf("c01 back on its old version after running the new one: %+v", ev)
	}
}

// The first two stages go to agents on our own servers; checkers only when
// no server is left to try.
func TestRolloutCanariesAreServersFirst(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 0, func(c *Config) {
		for i := 1; i <= 3; i++ {
			id := fmt.Sprintf("a%02d", i) // sort before the servers
			c.Probes = append(c.Probes, ProbeConfig{ID: id, Token: rollToken(id), Role: RoleChecker})
		}
		for i := 1; i <= 19; i++ {
			id := fmt.Sprintf("s%02d", i)
			c.Probes = append(c.Probes, ProbeConfig{ID: id, Token: rollToken(id)})
		}
	}))
	for _, id := range []string{"a01", "a02", "a03"} {
		r.connect(id, "0.1.0", true)
	}
	for i := 1; i <= 19; i++ {
		r.connect(fmt.Sprintf("s%02d", i), "0.1.0", true)
	}
	r.start()
	r.expectSent("s01")
	r.restart("s01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("s02", "s03", "s04") // 10% of 22
	r.restart("s02", "s03", "s04")
	r.advance(rolloutSoak)
	r.tick()
	want := []string{"a01", "a02", "a03"}
	for i := 5; i <= 19; i++ {
		want = append(want, fmt.Sprintf("s%02d", i))
	}
	r.expectSent(want...)
}

// A hub that cannot hand out a signed release starts no rollout and says
// why; agents of a platform it has no binary for are listed apart, not
// failed, and never told.
func TestRolloutNeedsSignedAgents(t *testing.T) {
	r := newRollRig(t, rolloutCfg(t, 5, nil))
	files := &fakeAgentFiles{}
	r.h.SetAgentFiles(files)
	for _, id := range ids(1, 3) {
		r.connect(id, "0.1.0", true)
	}
	r.connectOn("a04", "0.1.0", true, "windows", "amd64")
	r.connectOn("a05", "0.1.0", true, "linux", "arm")
	r.start()
	r.advance(time.Hour)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); st.Blocked != "no signed agents on this hub" || st.Stage != 0 || len(st.Failed) != 0 || st.Done {
		t.Fatalf("unsigned agents dir: %+v", st)
	}

	files.mu.Lock()
	files.signed = true
	files.names = map[string]bool{"uptimeforge-agent_linux_amd64": true, "uptimeforge-agent_linux_armv7": true}
	files.mu.Unlock()
	r.tick()
	r.expectSent("a01")
	st := r.h.Rollout()
	if st.Blocked != "" || !slices.Equal(st.Unsupported, []string{"a04"}) || len(st.Failed) != 0 || st.Pending != 3 {
		t.Fatalf("signed agents dir: %+v", st)
	}
	r.restart("a01")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a02")
	r.restart("a02")
	r.advance(rolloutSoak)
	r.tick()
	r.expectSent("a03", "a05") // linux/arm runs the armv7 binary
	r.restart("a03", "a05")
	r.advance(time.Hour)
	r.tick()
	r.expectSent()
	if st := r.h.Rollout(); !slices.Equal(st.Unsupported, []string{"a04"}) || len(st.Failed) != 0 || st.Updated != 4 || !st.Done {
		t.Fatalf("final status %+v", st)
	}

	// Without an agents dir at all the hub serves nothing to update from.
	r2 := newRollRig(t, rolloutCfg(t, 2, nil))
	r2.h.SetAgentFiles(nil)
	r2.connect("a01", "0.1.0", true)
	r2.start()
	r2.expectSent()
	if st := r2.h.Rollout(); st.Blocked == "" {
		t.Fatalf("no agents dir: %+v", st)
	}
}

// A hub behind NAT or a proxy that hides the client (a home router's HTTPS
// forwarding) sees every agent come from one private address, so the network
// a checker is labelled by comes from the public address the agent reports.
// An address the hub sees itself wins: an agent cannot claim another network
// where the hub knows better.
func TestAgentPublicAddress(t *testing.T) {
	pub, other := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.9")
	for _, tc := range []struct {
		name     string
		conn     netip.Addr // what ClientIP gives (zero: the test server's loopback)
		reported string
		want     netip.Addr
		claimed  bool
	}{
		{"private connection, public report", netip.Addr{}, pub.String(), pub, true},
		{"public connection wins", other, pub.String(), other, false},
		{"private report ignored", netip.Addr{}, "10.0.0.5", netip.MustParseAddr("127.0.0.1"), false},
		{"garbage report ignored", netip.Addr{}, "not-an-ip", netip.MustParseAddr("127.0.0.1"), false},
		{"no report", netip.Addr{}, "", netip.MustParseAddr("127.0.0.1"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRollRig(t, rolloutCfg(t, 1, nil))
			got := make(chan netip.Addr, 1)
			others := make(chan []proto.PublicIP, 1)
			r.h.OnAgentAddr = func(id string, ip netip.Addr, o []proto.PublicIP) { got <- ip; others <- o }
			var hd http.Handler = r.h.Handler()
			if tc.conn.IsValid() {
				inner := hd
				hd = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					inner.ServeHTTP(w, q.WithContext(WithClientIP(q.Context(), tc.conn)))
				})
			}
			srv := httptest.NewServer(hd)
			defer srv.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/agent/ws",
				&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + rollToken("a01")}}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			reported := []proto.PublicIP{{IP: "192.0.2.80", Group: proto.PublicIPLocal}}
			hello, _ := proto.Encode(proto.TypeHello, proto.Hello{Proto: proto.Version, Version: "0.2.0", PublicIP: tc.reported, PublicIPs: reported})
			if err := c.Write(ctx, websocket.MessageText, hello); err != nil {
				t.Fatal(err)
			}
			select {
			case ip := <-got:
				if ip != tc.want {
					t.Fatalf("looked up %v, want %v", ip, tc.want)
				}
				if o := <-others; !slices.Equal(o, reported) {
					t.Fatalf("every reported answer goes to the lookup: %+v", o)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the hub never looked the agent's address up")
			}
			n := r.h.Snapshot().Probes[0].Network
			if n == nil || n.IP != tc.want.String() || n.Reported != tc.claimed {
				t.Fatalf("network view %+v, want ip %v reported %v", n, tc.want, tc.claimed)
			}
			// the lookup's answer for the chosen address is accepted
			r.h.SetNetwork("a01", geoip.Network{IP: tc.want, Country: "KZ"})
			if n := r.h.Snapshot().Probes[0].Network; n == nil || n.Country != "KZ" || n.Reported != tc.claimed {
				t.Fatalf("after the lookup %+v", n)
			}
		})
	}
}

// remnawave.abuse is checked with the rest of the config: a ban threshold
// below the notify one, or an unknown mode, is refused before it can act.
func TestRemnawaveAbuseValidation(t *testing.T) {
	base := func(r *abuse.Rule) *Config {
		return &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, Remnawave: &Remnawave{URL: "https://panel", Token: "x", Abuse: r}}
	}
	if err := base(nil).normalize(); err != nil {
		t.Fatalf("no abuse section: %v", err)
	}
	if err := base(&abuse.Rule{Mode: abuse.ModeBan, AllowUsers: []int64{30}}).normalize(); err != nil {
		t.Fatalf("ban mode: %v", err)
	}
	for name, r := range map[string]*abuse.Rule{
		"mode":                  {Mode: "kill"},
		"must not be below the": {Notify: &abuse.Threshold{K: 6, N: 10}},
	} {
		if err := base(r).normalize(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// remnawave.trials is checked with the rest of the config: an empty profile
// list takes the default one, a polling interval below the floor is refused.
func TestRemnawaveTrialsValidation(t *testing.T) {
	base := func(r *trials.Rule) *Config {
		return &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, Remnawave: &Remnawave{URL: "https://panel", Token: "x", Trials: r}}
	}
	if err := base(nil).normalize(); err != nil {
		t.Fatalf("no trials section: %v", err)
	}
	if err := base(&trials.Rule{Mode: trials.ModeDisable}).normalize(); err != nil {
		t.Fatalf("omitted profiles take the default one: %v", err)
	}
	if err := base(&trials.Rule{Profiles: []trials.Profile{}}).normalize(); err == nil || !strings.Contains(err.Error(), "remnawave.trials.profiles") {
		t.Fatalf("explicit empty profiles: %v", err)
	}
	err := base(&trials.Rule{Interval: checks.Duration(30 * time.Second)}).normalize()
	if err == nil || !strings.Contains(err.Error(), "remnawave.trials.interval") {
		t.Fatalf("interval 30s: %v", err)
	}
}

// locHub has every kind of probe a location list must tell apart: the hub's
// own, a server of ours, a proxy probe, and three checkers (one trusted and
// connected, one untrusted and connected, one offline).
func locHub(t *testing.T) *Hub {
	t.Helper()
	cfg := &Config{DataDir: t.TempDir(), Baseline: []checks.Spec{},
		Probes: []ProbeConfig{
			{ID: "hub-own", Name: "Hub Itself", Local: true, Labels: map[string]string{"country": "nl", "asn": "as60781", "isp": "leaseweb"}},
			{ID: "srv-secret", Name: "Secret Server", Token: "token-srv-0123456789", Probing: true, Labels: map[string]string{"country": "de"}},
			{ID: "px-proxy", Name: "Proxy Point", Via: "socks5://127.0.0.1:1080", Labels: map[string]string{"country": "fi"}},
			{ID: "chk-vasya", Name: "Vasya Home", Token: "token-chk-0123456789", Role: RoleChecker, Trusted: true,
				Labels: map[string]string{"country": "ru", "asn": "as12389", "isp": "rostelecom", "region": "Москва"}},
			{ID: "chk-petya", Name: "Petya Flat", Token: "token-pet-0123456789", Role: RoleChecker,
				Labels: map[string]string{"country": "ru", "asn": "as8359", "isp": "mts"}},
			{ID: "chk-anna", Name: "Anna Dacha", Token: "token-ann-0123456789", Role: RoleChecker,
				Labels: map[string]string{"country": "kz", "asn": "as9198", "isp": "kazakhtelecom"}},
		}}
	h, err := New(cfg, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// connectFake gives a probe a fake agent connection, of an agent that
// enforces public runs, and returns what the hub sends to it.
func connectFake(h *Hub, id string) chan []byte {
	return connectFakeHello(h, id, proto.Hello{Proto: proto.Version, Caps: []string{proto.CapPublicDial}})
}

func connectFakeHello(h *Hub, id string, hello proto.Hello) chan []byte {
	out := make(chan []byte, 16)
	h.mu.Lock()
	h.probes[id].conn = &agentConn{assign: make(chan []byte, 1), out: out}
	h.probes[id].hello = hello
	h.mu.Unlock()
	return out
}

// answerRun plays the agent: it takes the run request the hub sent and
// answers it with status.
func answerRun(t *testing.T, h *Hub, out chan []byte, status checks.Status) {
	t.Helper()
	var msg []byte
	select {
	case msg = <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("no run request reached the agent")
	}
	var env proto.Envelope
	var run proto.Run
	if err := json.Unmarshal(msg, &env); err != nil || env.Type != proto.TypeRun {
		t.Fatalf("not a run request: %s (%v)", msg, err)
	}
	if err := json.Unmarshal(env.Data, &run); err != nil {
		t.Fatal(err)
	}
	h.runResult(proto.RunResult{ID: run.ID, Result: checks.Result{CheckID: run.Spec.ID, Status: status, At: time.Now()}})
}

// The public API lists check points without telling whose they are: only
// checkers (and the hub when asked), never our servers or proxy probes, and
// no probe id or name in what goes out.
func TestLocationsHideServersAndNames(t *testing.T) {
	h := locHub(t)
	connectFake(h, "chk-vasya")
	connectFake(h, "chk-petya")
	connectFake(h, "srv-secret")
	key := []byte("0123456789abcdef0123456789abcdef")

	locs := h.Locations(key, false)
	type row struct {
		kind, country, asn, isp, region string
		secrets, online                 bool
	}
	var got []row
	for _, l := range locs {
		got = append(got, row{l.Kind, l.Country, l.ASN, l.ISP, l.Region, l.Secrets, l.Online})
		if !strings.HasPrefix(l.ID, "p_") || len(l.ID) != 18 {
			t.Fatalf("location id %q: want p_ and 16 characters", l.ID)
		}
		if l.Via != nil {
			t.Fatalf("no checker here routes abroad: %+v", l.Via)
		}
	}
	want := []row{
		{"checker", "kz", "as9198", "kazakhtelecom", "", false, false},
		{"checker", "ru", "as8359", "mts", "", false, true},
		{"checker", "ru", "as12389", "rostelecom", "Москва", true, true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("checkers only, by country and isp:\n got %+v\nwant %+v", got, want)
	}

	all := h.Locations(key, true)
	if len(all) != 4 {
		t.Fatalf("with the hub: %d locations, want 4: %+v", len(all), all)
	}
	var hub *Location
	for i := range all {
		if all[i].Kind == "hub" {
			hub = &all[i]
		}
	}
	if hub == nil || hub.Country != "nl" || hub.ISP != "leaseweb" || !hub.Secrets {
		t.Fatalf("the hub's own point: %+v", hub)
	}
	if all[0].Country != "kz" || all[1].Country != "nl" {
		t.Fatalf("the hub sorts with the rest by country: %+v", all)
	}

	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hub-own", "Hub Itself", "srv-secret", "Secret Server", "px-proxy", "Proxy Point",
		"chk-vasya", "Vasya", "chk-petya", "Petya", "chk-anna", "Anna", `"probe"`, `"name"`, `"via"`} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("locations JSON gives away %q: %s", secret, b)
		}
	}

	// Ids resolve back to the probe, but only for points that are listed.
	for _, l := range all {
		if p, ok := h.ProbeOfLocation(key, l.ID); !ok || p == "" {
			t.Fatalf("listed location %s does not resolve", l.ID)
		}
	}
	if p, ok := h.ProbeOfLocation(key, locationID(key, "chk-vasya")); !ok || p != "chk-vasya" {
		t.Fatalf("checker resolves to %q %v", p, ok)
	}
	if p, ok := h.ProbeOfLocation(key, locationID(key, "hub-own")); !ok || p != "hub-own" {
		t.Fatalf("hub resolves to %q %v", p, ok)
	}
	for _, id := range []string{locationID(key, "srv-secret"), locationID(key, "px-proxy"), "p_nonexistent0000", "", "chk-vasya"} {
		if p, ok := h.ProbeOfLocation(key, id); ok {
			t.Fatalf("unlisted id %q resolved to %q", id, p)
		}
	}
}

// A location id is the same as long as the key is, and another key gives
// another id: a client can keep ids, and they tell nothing about the probe.
func TestLocationIDsStable(t *testing.T) {
	h := locHub(t)
	keyA := []byte("0123456789abcdef0123456789abcdef")
	keyB := []byte("fedcba9876543210fedcba9876543210")
	ids := func(key []byte) []string {
		var out []string
		for _, l := range h.Locations(key, true) {
			out = append(out, l.ID)
		}
		slices.Sort(out)
		return out
	}
	a1, a2, b := ids(keyA), ids(keyA), ids(keyB)
	if len(a1) != 4 || !slices.Equal(a1, a2) {
		t.Fatalf("same key, different ids: %v / %v", a1, a2)
	}
	for _, id := range b {
		if slices.Contains(a1, id) {
			t.Fatalf("id %s is the same under another key", id)
		}
	}
	if locationID(keyA, "chk-vasya") == locationID(keyA, "chk-petya") {
		t.Fatal("two probes share an id")
	}
}

// A streamed run reports each probe once, as it answers: the offline one at
// once, then the fast agent before the slow one. The callback is never run
// concurrently, and a probe that never answers is reported when the context
// ends.
func TestRunStreamEachOnce(t *testing.T) {
	h := locHub(t)
	vasya := connectFake(h, "chk-vasya")
	petya := connectFake(h, "chk-petya")
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}

	var mu sync.Mutex
	var order []string
	outcomes := map[string]RunOutcome{}
	var inside atomic.Int32
	got := make(chan string, 8)
	each := func(o RunOutcome) {
		if inside.Add(1) != 1 {
			t.Error("each was called concurrently")
		}
		time.Sleep(5 * time.Millisecond) // widen the window for an overlap
		mu.Lock()
		order = append(order, o.Probe)
		outcomes[o.Probe] = o
		mu.Unlock()
		inside.Add(-1)
		got <- o.Probe
	}
	wait := func(want string) {
		t.Helper()
		select {
		case p := <-got:
			if p != want {
				t.Fatalf("answer from %s, want %s first", p, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer from %s", want)
		}
	}

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		h.RunStream(context.Background(), plain, []string{"chk-vasya", "chk-anna", "chk-petya", "no-such"}, RunOptions{Public: true}, each)
	}()
	wait("chk-anna") // offline: reported straight away
	answerRun(t, h, petya, checks.Up)
	wait("chk-petya") // the fast one does not wait for the slow one
	select {
	case <-returned:
		t.Fatal("RunStream returned before every probe answered")
	default:
	}
	answerRun(t, h, vasya, checks.Down)
	wait("chk-vasya")
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("RunStream did not return after the last answer")
	}
	mu.Lock()
	if !slices.Equal(order, []string{"chk-anna", "chk-petya", "chk-vasya"}) {
		t.Fatalf("each called for %v", order)
	}
	if o := outcomes["chk-anna"]; o.Error != "offline" || o.Result != nil {
		t.Fatalf("offline checker: %+v", o)
	}
	if o := outcomes["chk-petya"]; o.Result == nil || o.Result.Status != checks.Up {
		t.Fatalf("petya: %+v", o)
	}
	if o := outcomes["chk-vasya"]; o.Result == nil || o.Result.Status != checks.Down {
		t.Fatalf("vasya: %+v", o)
	}
	mu.Unlock()

	// An agent that never answers is reported once the context ends.
	ctx, cancel := context.WithCancel(context.Background())
	var late []RunOutcome
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.RunStream(ctx, plain, []string{"chk-vasya"}, RunOptions{}, func(o RunOutcome) { late = append(late, o) })
	}()
	<-vasya // the request went out; nobody answers it
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunStream did not return when the context ended")
	}
	if len(late) != 1 || late[0].Probe != "chk-vasya" || late[0].Error == "" || late[0].Result != nil {
		t.Fatalf("unanswered probe: %+v", late)
	}
}

// RunOnce still answers in the order the probes were asked for, whatever
// order they answer in.
func TestRunOnceOrderUnchanged(t *testing.T) {
	h := locHub(t)
	vasya := connectFake(h, "chk-vasya")
	petya := connectFake(h, "chk-petya")
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "10.0.0.1:443"}}

	res := make(chan []RunOutcome, 1)
	go func() {
		res <- h.RunOnce(context.Background(), plain, []string{"chk-petya", "chk-anna", "no-such", "chk-vasya"})
	}()
	answerRun(t, h, vasya, checks.Down) // the last one asked answers first
	answerRun(t, h, petya, checks.Up)
	var got []RunOutcome
	select {
	case got = <-res:
	case <-time.After(5 * time.Second):
		t.Fatal("RunOnce did not return")
	}
	var probes []string
	for _, o := range got {
		probes = append(probes, o.Probe)
	}
	if !slices.Equal(probes, []string{"chk-petya", "chk-anna", "chk-vasya"}) {
		t.Fatalf("outcomes in order %v", probes)
	}
	if got[0].Result == nil || got[0].Result.Status != checks.Up || got[0].Name != "Petya Flat" ||
		got[1].Error != "offline" || got[2].Result == nil || got[2].Result.Status != checks.Down {
		t.Fatalf("outcomes: %+v", got)
	}
}

// public_api: deny takes CIDRs and bare addresses, point_runs 1 or 2
// (default 2); anything else is refused at load. It survives Clone.
func TestPublicAPIConfig(t *testing.T) {
	c, err := LoadConfig(writeConfig(t, "public_api:\n  deny: [\"185.71.64.0/22\", \"95.24.1.2\", \"2a01:4f8::/32\", \" 81.2.69.7/24 \"]\n  point_runs: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("185.71.64.0/22"), netip.MustParsePrefix("95.24.1.2/32"),
		netip.MustParsePrefix("2a01:4f8::/32"), netip.MustParsePrefix("81.2.69.0/24")}
	if !slices.Equal(c.PublicAPI.denyNets(), want) || c.PublicAPI.pointRuns() != 1 {
		t.Fatalf("deny %v, point_runs %d", c.PublicAPI.denyNets(), c.PublicAPI.pointRuns())
	}
	if cl := c.Clone(); cl.PublicAPI == nil || !slices.Equal(cl.PublicAPI.denyNets(), want) || cl.PublicAPI.pointRuns() != 1 {
		t.Fatalf("clone lost public_api: %+v", cl.PublicAPI)
	}
	d, err := LoadConfig(writeConfig(t, "lang: en\n"))
	if err != nil || d.PublicAPI.denyNets() != nil || d.PublicAPI.pointRuns() != DefaultPublicPointRuns {
		t.Fatalf("defaults: %v %+v", err, d.PublicAPI)
	}
	for _, bad := range []string{
		"public_api:\n  deny: [\"185.71.64.0/33\"]\n",
		"public_api:\n  deny: [\"panel.example\"]\n",
		"public_api:\n  deny: [\"fe80::1%eth0\"]\n",
		"public_api:\n  point_runs: 3\n",
		"public_api:\n  point_runs: -1\n",
		"public_api:\n  allow: []\n",
	} {
		if _, err := LoadConfig(writeConfig(t, bad)); err == nil || !strings.Contains(err.Error(), "public_api") && !strings.Contains(err.Error(), "allow") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// withPublicAPI gives a running hub a public_api section.
func withPublicAPI(t *testing.T, h *Hub, pa PublicAPI) {
	t.Helper()
	if err := pa.normalize(); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	c := *h.cfg
	c.PublicAPI = &pa
	h.cfg = &c
	h.mu.Unlock()
}

// A public run tells the point what it must not reach beyond its own
// interfaces. Every point gets its own public addresses (where the hub sees
// it connect from, what its services answered), never another point's. The
// operator's deny list (likely the owner's servers) goes only to trusted
// checkers and the hub's own runner: an untrusted checker relies on the
// API's pre-flight for it. An admin run carries none.
func TestPublicRunSendsPointDeny(t *testing.T) {
	h := locHub(t)
	withPublicAPI(t, h, PublicAPI{Deny: []string{"185.71.64.0/22"}})
	petya := connectFakeHello(h, "chk-petya", proto.Hello{Proto: proto.Version, Caps: []string{proto.CapPublicDial},
		PublicIPs: []proto.PublicIP{{IP: "95.24.1.2", Group: proto.PublicIPLocal}, {IP: "185.1.1.1", Group: proto.PublicIPGlobal}}})
	vasya := connectFake(h, "chk-vasya")
	h.mu.Lock()
	h.probes["chk-petya"].addr = netip.MustParseAddr("95.24.1.2")
	h.probes["chk-vasya"].addr = netip.MustParseAddr("46.4.4.4")
	h.mu.Unlock()
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "1.2.3.4:443"}}
	streamAll(cancelled(), h, plain, []string{"chk-petya", "chk-vasya"}, RunOptions{Public: true})
	run, sent := sentRun(t, petya)
	if !sent {
		t.Fatal("no public run sent to the untrusted checker")
	}
	slices.Sort(run.Deny)
	if want := []string{"185.1.1.1/32", "95.24.1.2/32"}; !slices.Equal(run.Deny, want) {
		t.Fatalf("untrusted checker was sent deny %v, want %v (its own, no deny list)", run.Deny, want)
	}
	run, sent = sentRun(t, vasya)
	if !sent {
		t.Fatal("no public run sent to the trusted checker")
	}
	slices.Sort(run.Deny)
	if want := []string{"185.71.64.0/22", "46.4.4.4/32"}; !slices.Equal(run.Deny, want) {
		t.Fatalf("trusted checker was sent deny %v, want %v", run.Deny, want)
	}
	streamAll(cancelled(), h, plain, []string{"chk-petya"}, RunOptions{})
	if run, _ := sentRun(t, petya); run.Public || len(run.Deny) != 0 {
		t.Fatalf("admin run: public %v, deny %v", run.Public, run.Deny)
	}
}

// What the API checks a target against before a run, whichever points it
// goes to: the deny list, the hub's own addresses, every check point's
// address as the hub sees it (offline or not chosen alike, so a refusal does
// not tie a location to an address) and what trusted checkers reported.
// What an untrusted checker reports (or claims as its address) is only its
// own business at dial time: it could name any address and block runs to it
// for everyone.
func TestPublicDenyPreflight(t *testing.T) {
	h := locHub(t)
	withPublicAPI(t, h, PublicAPI{Deny: []string{"185.71.64.0/22"}})
	connectFakeHello(h, "chk-petya", proto.Hello{Proto: proto.Version, Caps: []string{proto.CapPublicDial},
		PublicIPs: []proto.PublicIP{{IP: "8.8.8.8", Group: proto.PublicIPGlobal}}})
	connectFakeHello(h, "chk-vasya", proto.Hello{Proto: proto.Version, Caps: []string{proto.CapPublicDial},
		PublicIPs: []proto.PublicIP{{IP: "185.1.1.1", Group: proto.PublicIPGlobal}}})
	h.mu.Lock()
	h.probes["chk-petya"].addr = netip.MustParseAddr("95.24.1.2")
	h.probes["chk-vasya"].addr = netip.MustParseAddr("46.4.4.4")
	h.probes["chk-anna"].addr = netip.MustParseAddr("81.2.69.10") // offline now, seen before
	h.probes["srv-secret"].addr = netip.MustParseAddr("5.6.7.8")  // not a check point
	h.mu.Unlock()
	nets := h.PublicDeny()
	for _, a := range []string{"185.71.65.1", "95.24.1.2", "46.4.4.4", "185.1.1.1", "81.2.69.10"} {
		if !checks.InternalFor(netip.MustParseAddr(a), nets) {
			t.Errorf("%s not refused", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "5.6.7.8"} {
		if checks.InternalFor(netip.MustParseAddr(a), nets) {
			t.Errorf("%s is refused for every run", a)
		}
	}
	// An address an untrusted agent claimed (the hub saw a private one) is
	// its report too; a trusted checker's claim counts.
	h.mu.Lock()
	h.probes["chk-petya"].addr, h.probes["chk-petya"].addrClaimed = netip.MustParseAddr("9.9.9.9"), true
	h.probes["chk-vasya"].addr, h.probes["chk-vasya"].addrClaimed = netip.MustParseAddr("1.0.0.1"), true
	h.mu.Unlock()
	nets = h.PublicDeny()
	if checks.InternalFor(netip.MustParseAddr("9.9.9.9"), nets) || !checks.InternalFor(netip.MustParseAddr("1.0.0.1"), nets) {
		t.Errorf("claimed addresses: untrusted refused %v, trusted refused %v",
			checks.InternalFor(netip.MustParseAddr("9.9.9.9"), nets), checks.InternalFor(netip.MustParseAddr("1.0.0.1"), nets))
	}
	for _, p := range checks.InterfaceNets() {
		if !slices.Contains(nets, netip.PrefixFrom(p.Addr(), p.Addr().BitLen())) {
			t.Errorf("the hub's own address %s is missing", p.Addr())
		}
	}
}

// The hub's own probe holds a public run to the deny list as well.
func TestPublicRunOnHubRefusesDenied(t *testing.T) {
	h := runningLocHub(t)
	withPublicAPI(t, h, PublicAPI{Deny: []string{"93.184.215.0/24"}})
	spec := checks.Spec{Type: "tcp", Timeout: checks.Duration(5 * time.Second), TCP: &checks.TCPParams{Address: "93.184.215.14:443"}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{Public: true}), "hub-own")
	if o.Result == nil || o.Result.Status != checks.Down || o.Result.Reason != "refused" {
		t.Fatalf("public run on the hub reached a denied address: %+v (%+v)", o, o.Result)
	}
}

// A point takes point_runs public runs at once: more are answered busy
// without reaching it, while the owner's own runs still go through. A slot
// frees when its run answers.
func TestPublicRunsCappedPerPoint(t *testing.T) {
	h := locHub(t)
	out := connectFake(h, "chk-petya")
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "1.2.3.4:443"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range DefaultPublicPointRuns {
		wg.Go(func() { streamAll(ctx, h, plain, []string{"chk-petya"}, RunOptions{Public: true}) })
	}
	var held []proto.Run
	for range DefaultPublicPointRuns {
		select {
		case msg := <-out:
			var env proto.Envelope
			var run proto.Run
			if json.Unmarshal(msg, &env) != nil || json.Unmarshal(env.Data, &run) != nil || !run.Public {
				t.Fatalf("not a public run: %s", msg)
			}
			held = append(held, run)
		case <-time.After(5 * time.Second):
			t.Fatal("a public run within the cap did not reach the agent")
		}
	}
	for range 3 {
		o := outcomeOf(streamAll(cancelled(), h, plain, []string{"chk-petya"}, RunOptions{Public: true}), "chk-petya")
		if o.Error != errBusy || o.Result != nil {
			t.Fatalf("a public run past the cap: %+v", o)
		}
	}
	if run, sent := sentRun(t, out); sent {
		t.Fatalf("a public run past the cap reached the agent: %+v", run)
	}
	streamAll(cancelled(), h, plain, []string{"chk-petya"}, RunOptions{})
	if run, sent := sentRun(t, out); !sent || run.Public {
		t.Fatalf("the owner's run: sent %v, public %v", sent, run.Public)
	}
	// Another point has slots of its own.
	other := connectFake(h, "chk-vasya")
	streamAll(cancelled(), h, plain, []string{"chk-vasya"}, RunOptions{Public: true})
	if _, sent := sentRun(t, other); !sent {
		t.Fatal("another point's public run was held to this one's cap")
	}
	// One answer frees one slot.
	h.runResult(proto.RunResult{ID: held[0].ID, Result: checks.Result{CheckID: held[0].Spec.ID, Status: checks.Up, At: time.Now()}})
	deadline := time.Now().Add(5 * time.Second)
	for {
		streamAll(cancelled(), h, plain, []string{"chk-petya"}, RunOptions{Public: true})
		if _, sent := sentRun(t, out); sent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("an answered run kept its slot")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	// A run's waiters give their slots back as they end, which may be just
	// after RunStream returned.
	left := 0
	if !eventually(5*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		left = h.publicRuns["chk-petya"]
		return left == 0
	}) {
		t.Fatalf("%d slots still held after every run ended", left)
	}
}

// status_relay is checked with the rest of the config: https (http only to
// this machine), a long secret, an interval of 10s..2m (the heartbeat is 2m) (30s by default),
// slugs for pages. No refusal carries the secret.
func TestStatusRelayConfig(t *testing.T) {
	const secret = "relay-secret-0123456789abcdef-0123456789"
	base := func(r StatusRelay) *Config {
		return &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, StatusRelay: &r}
	}
	c := base(StatusRelay{URL: " https://status.example.com/ ", Secret: secret, Pages: []string{"main", " main", "vpn"}})
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	r := c.StatusRelay
	if r.URL != "https://status.example.com" || r.Interval.D() != 30*time.Second || strings.Join(r.Pages, ",") != "main,vpn" {
		t.Fatalf("normalized: %+v", r)
	}
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:9", "http://[::1]:9/relay", "https://relay.example.com/uf"} {
		if err := base(StatusRelay{URL: u, Secret: secret}).normalize(); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for name, r := range map[string]StatusRelay{
		"http elsewhere":   {URL: "http://status.example.com", Secret: secret},
		"http lookalike":   {URL: "http://localhost.example.com", Secret: secret},
		"no scheme":        {URL: "status.example.com", Secret: secret},
		"other scheme":     {URL: "ftp://status.example.com", Secret: secret},
		"empty":            {URL: "", Secret: secret},
		"login":            {URL: "https://u:p@status.example.com", Secret: secret},
		"query":            {URL: "https://status.example.com/?k=v", Secret: secret},
		"fragment":         {URL: "https://status.example.com/#x", Secret: secret},
		"short secret":     {URL: "https://status.example.com", Secret: secret[:31]},
		"no secret":        {URL: "https://status.example.com"},
		"fast":             {URL: "https://status.example.com", Secret: secret, Interval: checks.Duration(9 * time.Second)},
		"slow":             {URL: "https://status.example.com", Secret: secret, Interval: checks.Duration(2*time.Minute + time.Second)},
		"bad page slug":    {URL: "https://status.example.com", Secret: secret, Pages: []string{"Main"}},
		"empty page slug":  {URL: "https://status.example.com", Secret: secret, Pages: []string{""}},
		"secret as a page": {URL: "https://status.example.com", Secret: secret, Pages: []string{secret + "/"}},
	} {
		err := base(r).normalize()
		if err == nil || !strings.Contains(err.Error(), "status_relay") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), secret[:16]) || strings.Contains(err.Error(), "u:p") {
			t.Errorf("%s: the error carries a credential: %v", name, err)
		}
	}
	// A secret pasted with spaces or a newline is trimmed before it is
	// measured and used: the relay never sees the whitespace.
	c = base(StatusRelay{URL: "https://status.example.com", Secret: " \t" + secret + "\r\n"})
	if err := c.normalize(); err != nil || c.StatusRelay.Secret != secret {
		t.Fatalf("padded secret: %q %v", c.StatusRelay.Secret, err)
	}
	if err := base(StatusRelay{URL: "https://status.example.com", Secret: "   " + secret[:31] + "   "}).normalize(); err == nil ||
		strings.Contains(err.Error(), secret[:16]) {
		t.Fatalf("a short secret padded to length: %v", err)
	}
	// The edges of the interval are allowed.
	for _, d := range []time.Duration{10 * time.Second, 2 * time.Minute} {
		if err := base(StatusRelay{URL: "https://status.example.com", Secret: secret, Interval: checks.Duration(d)}).normalize(); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	// Clone keeps the section, secret included, as its own copy.
	c = base(StatusRelay{URL: "https://status.example.com", Secret: secret, Pages: []string{"main"}})
	cl := c.Clone()
	if cl.StatusRelay == nil || cl.StatusRelay == c.StatusRelay || cl.StatusRelay.Secret != secret || cl.StatusRelay.Pages[0] != "main" {
		t.Fatalf("clone: %+v", cl.StatusRelay)
	}
	cl.StatusRelay.Pages[0] = "x"
	if c.StatusRelay.Pages[0] != "main" {
		t.Fatal("the clone shares pages")
	}
}

// remnawave.bridges: the metrics URL must be http(s) with a host, and alias
// keys are host names compared without case or a trailing dot.
func TestRemnawaveBridgesValidation(t *testing.T) {
	base := func(b *BridgeMap) *Config {
		return &Config{DataDir: t.TempDir(), Probes: []ProbeConfig{{ID: "hub", Local: true}}, Remnawave: &Remnawave{URL: "https://panel", Token: "x", Bridges: b}}
	}
	c := base(&BridgeMap{Enabled: true, Nodes: []string{" a ", "", "a", "b"}, Aliases: map[string]string{"Host.Example.": "n1", " ": "x"},
		MetricsURL: " https://u:p@panel.example:3001/metrics "})
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	b := c.Remnawave.Bridges
	if strings.Join(b.Nodes, ",") != "a,b" || len(b.Aliases) != 1 || b.Aliases["host.example"] != "n1" || b.MetricsURL != "https://u:p@panel.example:3001/metrics" {
		t.Fatalf("normalized %+v", b)
	}
	for _, bad := range []string{"ftp://panel/metrics", "panel:3001/metrics", "https:///metrics"} {
		if err := base(&BridgeMap{MetricsURL: bad}).normalize(); err == nil || !strings.Contains(err.Error(), "remnawave.bridges.metrics_url") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// A heartbeat URL set after the hub started is pinged at once, not after
// the interval the loop was sleeping on when it had none (a minute).
func TestHeartbeatSetLater(t *testing.T) {
	var pings atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { pings.Add(1) }))
	defer srv.Close()
	h, _ := testHub(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	alive := func() { h.mu.Lock(); h.lastTick = time.Now(); h.mu.Unlock() }
	alive()
	go h.heartbeat(ctx)
	time.Sleep(300 * time.Millisecond) // the loop has seen no URL
	h.mu.Lock()
	h.cfg.Heartbeat = Heartbeat{URL: srv.URL, Interval: checks.Duration(time.Hour)}
	h.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for pings.Load() == 0 && time.Now().Before(deadline) {
		alive()
		time.Sleep(50 * time.Millisecond)
	}
	if pings.Load() == 0 {
		t.Fatal("a heartbeat URL set later was not pinged within 5 s")
	}
	// The interval still holds between pings.
	time.Sleep(2500 * time.Millisecond)
	if n := pings.Load(); n != 1 {
		t.Fatalf("%d pings inside an hour's interval", n)
	}
}
