package hub

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// sentRun reads the run request an agent got, if any.
func sentRun(t *testing.T, out chan []byte) (proto.Run, bool) {
	t.Helper()
	select {
	case msg := <-out:
		var env proto.Envelope
		var run proto.Run
		if json.Unmarshal(msg, &env) != nil || env.Type != proto.TypeRun || json.Unmarshal(env.Data, &run) != nil {
			t.Fatalf("not a run request: %s", msg)
		}
		return run, true
	default:
		return proto.Run{}, false
	}
}

// cancelled is a context that has ended: a run returns as soon as its
// requests went out.
func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func outcomeOf(outs []RunOutcome, probe string) RunOutcome {
	for _, o := range outs {
		if o.Probe == probe {
			return o
		}
	}
	return RunOutcome{}
}

func streamAll(ctx context.Context, h *Hub, spec checks.Spec, probes []string, opts RunOptions) []RunOutcome {
	var outs []RunOutcome
	h.RunStream(ctx, spec, probes, opts, func(o RunOutcome) { outs = append(outs, o) })
	return outs
}

// A public run goes only to agents that say they confine it to public
// addresses; an older agent is reported unavailable and never sees the
// spec. The owner's own runs still reach it, without the public mark.
func TestPublicRunSkipsAgentsWithoutPublicDial(t *testing.T) {
	h := locHub(t)
	old := connectFakeHello(h, "chk-vasya", proto.Hello{Proto: proto.Version, Version: "0.9.0"})
	cur := connectFake(h, "chk-petya")
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "1.2.3.4:443"}}

	outs := streamAll(cancelled(), h, plain, []string{"chk-vasya", "chk-petya"}, RunOptions{Public: true})
	if o := outcomeOf(outs, "chk-vasya"); o.Error != "unavailable" || o.Result != nil {
		t.Fatalf("old agent: %+v", o)
	}
	if _, sent := sentRun(t, old); sent {
		t.Fatal("the old agent was sent a public run")
	}
	run, sent := sentRun(t, cur)
	if !sent || !run.Public {
		t.Fatalf("current agent: sent %v, public %v", sent, run.Public)
	}

	streamAll(cancelled(), h, plain, []string{"chk-vasya"}, RunOptions{})
	if run, sent := sentRun(t, old); !sent || run.Public {
		t.Fatalf("admin run to the old agent: sent %v, public %v", sent, run.Public)
	}
}

// Defence in depth: a public HTTP run never follows redirects, whatever runs
// it, and the caller's spec is left as it was. Admin runs keep theirs.
func TestPublicRunForcesNoRedirects(t *testing.T) {
	h := locHub(t)
	out := connectFake(h, "chk-petya")
	spec := checks.Spec{Type: "http", HTTP: &checks.HTTPParams{URL: "https://example.com/"}}
	streamAll(cancelled(), h, spec, []string{"chk-petya"}, RunOptions{Public: true})
	run, sent := sentRun(t, out)
	if !sent || run.Spec.HTTP == nil || run.Spec.HTTP.MaxRedirects == nil || *run.Spec.HTTP.MaxRedirects != 0 {
		t.Fatalf("public http spec sent: %+v", run.Spec.HTTP)
	}
	if spec.HTTP.MaxRedirects != nil {
		t.Fatal("the caller's spec was changed")
	}
	streamAll(cancelled(), h, spec, []string{"chk-petya"}, RunOptions{})
	if run, _ := sentRun(t, out); run.Spec.HTTP == nil || run.Spec.HTTP.MaxRedirects != nil {
		t.Fatalf("admin http spec sent: %+v", run.Spec.HTTP)
	}
}

// A public run is held to the check points at the moment it runs, not when
// its locations were picked: our servers, proxy probes and a checker turned
// server meanwhile are unavailable, and get nothing.
func TestPublicRunOnlyOnCheckPoints(t *testing.T) {
	h := locHub(t)
	srv := connectFake(h, "srv-secret")
	chk := connectFake(h, "chk-vasya")
	h.mu.Lock()
	c := *h.probes["chk-vasya"].cfg
	c.Role = ""
	h.probes["chk-vasya"].cfg = &c
	h.mu.Unlock()
	plain := checks.Spec{Type: "tcp", TCP: &checks.TCPParams{Address: "1.2.3.4:443"}}
	outs := streamAll(cancelled(), h, plain, []string{"srv-secret", "px-proxy", "chk-vasya"}, RunOptions{Public: true})
	if len(outs) != 3 {
		t.Fatalf("outcomes %+v", outs)
	}
	for _, o := range outs {
		if o.Error != "unavailable" || o.Result != nil {
			t.Fatalf("%s: %+v", o.Probe, o)
		}
	}
	if _, sent := sentRun(t, srv); sent {
		t.Fatal("our server got a public run")
	}
	if _, sent := sentRun(t, chk); sent {
		t.Fatal("the former checker got a public run")
	}
}

// runningLocHub is locHub with its virtual probes started: the hub's own
// probe runs checks in process.
func runningLocHub(t *testing.T) *Hub {
	t.Helper()
	h := locHub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		up := h.probes["hub-own"].runner != nil
		h.mu.Unlock()
		if up {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatal("the hub's own probe did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func countingListener(t *testing.T) (addr string, hits *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	hits = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().String(), hits
}

// The hub's own probe enforces public runs as agents do: a name that
// resolves to loopback by the time it is dialed (the API checked it with
// another answer: DNS rebinding) is refused at dial.
func TestPublicRunOnHubRefusesPrivateDial(t *testing.T) {
	h := runningLocHub(t)
	addr, hits := countingListener(t)
	_, port, _ := net.SplitHostPort(addr)
	spec := checks.Spec{Type: "tcp", Timeout: checks.Duration(5 * time.Second), TCP: &checks.TCPParams{Address: "localhost:" + port}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{Public: true}), "hub-own")
	if o.Result == nil || o.Result.Status != checks.Down || o.Result.Reason != "refused" || hits.Load() != 0 {
		t.Fatalf("public run on the hub: %+v (%+v), %d connections", o, o.Result, hits.Load())
	}
	o = outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{}), "hub-own")
	if o.Result == nil || o.Result.Status != checks.Up || hits.Load() == 0 {
		t.Fatalf("admin run on the hub: %+v", o.Result)
	}
}

// On the hub's own probe a public HTTP run does not follow a redirect to
// loopback (forced off), where an admin run does.
func TestPublicRunOnHubNoRedirect(t *testing.T) {
	h := runningLocHub(t)
	inner, hits := countingListener(t)
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+inner+"/", http.StatusFound)
	}))
	defer outer.Close()
	defer checks.TreatAsPublicForTest(netip.MustParseAddrPort(strings.TrimPrefix(outer.URL, "http://")))()
	spec := checks.Spec{Type: "http", Timeout: checks.Duration(5 * time.Second), HTTP: &checks.HTTPParams{URL: outer.URL + "/"}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{Public: true}), "hub-own")
	if o.Result == nil || hits.Load() != 0 {
		t.Fatalf("public run followed the redirect: %+v, %d connections", o.Result, hits.Load())
	}
	streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{})
	if hits.Load() == 0 {
		t.Fatal("the admin run did not follow the redirect")
	}
}
