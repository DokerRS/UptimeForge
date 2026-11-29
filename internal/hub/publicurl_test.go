package hub

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/agent"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// withPublicURL gives a running hub a public_url.
func withPublicURL(h *Hub, u string) {
	h.mu.Lock()
	c := *h.cfg
	c.PublicURL = u
	h.cfg = &c
	h.mu.Unlock()
}

// fakeLookup answers the hub's lookups of its public URL from names and
// counts them; each lookup's deadline is kept.
type fakeLookup struct {
	mu        sync.Mutex
	names     map[string][]netip.Addr
	fail      bool
	calls     int
	deadlines []time.Duration
}

func (f *fakeLookup) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if d, ok := ctx.Deadline(); ok {
		f.deadlines = append(f.deadlines, time.Until(d))
	} else {
		f.deadlines = append(f.deadlines, -1)
	}
	if a, ok := f.names[host]; ok && !f.fail {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func (f *fakeLookup) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// The hub resolves its public URL on its own short budget and keeps the
// answer for ten minutes: public runs do not each wait on DNS. A failed
// lookup keeps the last answer (and is tried again in a minute); a new URL
// is resolved at once; an address in the URL needs no lookup.
func TestPublicURLAddrsCached(t *testing.T) {
	h := locHub(t)
	f := &fakeLookup{names: map[string][]netip.Addr{
		"hub.example":   {netip.MustParseAddr("93.184.215.20"), netip.MustParseAddr("::ffff:93.184.215.21")},
		"other.example": {netip.MustParseAddr("93.184.215.30")},
	}}
	h.SetLookup(f.lookup)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	h.urlAddrs.now = func() time.Time { return now }
	want := []netip.Prefix{netip.MustParsePrefix("93.184.215.20/32"), netip.MustParsePrefix("93.184.215.21/32")}

	if got := h.publicURLAddrs(); got != nil || f.count() != 0 {
		t.Fatalf("no public_url: %v, %d lookups", got, f.count())
	}
	withPublicURL(h, "https://hub.example:8443/status")
	for range 3 {
		if got := h.publicURLAddrs(); !slices.Equal(got, want) {
			t.Fatalf("addrs %v, want %v", got, want)
		}
	}
	if f.count() != 1 {
		t.Fatalf("%d lookups within ten minutes, want 1", f.count())
	}
	if d := f.deadlines[0]; d <= 0 || d > publicURLLookup {
		t.Fatalf("lookup budget %v, want its own, at most %v", d, publicURLLookup)
	}
	now = now.Add(publicURLRefresh + time.Second)
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	if got := h.publicURLAddrs(); !slices.Equal(got, want) || f.count() != 2 {
		t.Fatalf("after a failed refresh: %v (%d lookups), want the last answer", got, f.count())
	}
	h.publicURLAddrs()
	if f.count() != 2 {
		t.Fatal("a failed lookup is tried again at once")
	}
	now = now.Add(publicURLRetry + time.Second)
	h.publicURLAddrs()
	if f.count() != 3 {
		t.Fatal("a failed lookup is not tried again after a minute")
	}
	withPublicURL(h, "https://other.example")
	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	if got := h.publicURLAddrs(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("93.184.215.30/32")}) {
		t.Fatalf("a new public_url: %v", got)
	}
	withPublicURL(h, "http://[2001:db8::7]:8080")
	calls := f.count()
	if got := h.publicURLAddrs(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("2001:db8::7/128")}) || f.count() != calls {
		t.Fatalf("an address in public_url: %v, lookups %d → %d", got, calls, f.count())
	}
}

// The hub's public URL leads to the hub's host, which its interfaces need not
// show (NAT, a container). A public run must not reach it at dial time
// either: a name the API checked can answer it when the point dials (DNS
// rebinding). The hub's own runner refuses it, and every agent, trusted or
// not, is sent it with the run: the hub's address is no secret. The hub
// layer has no pre-flight, so the dialed address stands for that answer.
func TestPublicRunRefusesHubURLAddress(t *testing.T) {
	h := runningLocHub(t)
	f := &fakeLookup{names: map[string][]netip.Addr{"hub.example": {netip.MustParseAddr("93.184.215.20")}}}
	h.SetLookup(f.lookup)
	withPublicURL(h, "https://hub.example")
	spec := checks.Spec{Type: "tcp", Timeout: checks.Duration(5 * time.Second), TCP: &checks.TCPParams{Address: "93.184.215.20:443"}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{Public: true}), "hub-own")
	if o.Result == nil || o.Result.Status != checks.Down || o.Result.Reason != "refused" {
		t.Fatalf("public run on the hub reached its public URL's address: %+v (%+v)", o, o.Result)
	}

	petya := connectFake(h, "chk-petya")
	vasya := connectFake(h, "chk-vasya")
	streamAll(cancelled(), h, spec, []string{"chk-petya", "chk-vasya"}, RunOptions{Public: true})
	for name, out := range map[string]chan []byte{"untrusted": petya, "trusted": vasya} {
		run, sent := sentRun(t, out)
		if !sent || !slices.Contains(run.Deny, "93.184.215.20/32") {
			t.Errorf("%s checker: sent %v, deny %v, want the hub's address", name, sent, run.Deny)
		}
	}
	streamAll(cancelled(), h, spec, []string{"chk-petya"}, RunOptions{})
	if run, _ := sentRun(t, petya); len(run.Deny) != 0 {
		t.Fatalf("admin run deny %v", run.Deny)
	}
	if !checks.InternalFor(netip.MustParseAddr("93.184.215.20"), h.PublicDeny()) {
		t.Fatal("the pre-flight lets the hub's public URL address through")
	}
	if f.count() != 1 {
		t.Fatalf("%d lookups of the public URL, want 1 (cached)", f.count())
	}
}

// The same with a real agent, an untrusted checker: it is sent the hub's
// public URL address with the run and refuses it when it dials.
func TestAgentPublicRunRefusesHubURLAddress(t *testing.T) {
	const token = "chk-token-0123456789abcdef"
	h, err := New(&Config{DataDir: t.TempDir(), Baseline: []checks.Spec{}, PublicURL: "https://hub.example",
		Probes: []ProbeConfig{{ID: "chk", Name: "Checker", Token: token, Role: RoleChecker, Labels: map[string]string{"country": "ru"}}}}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	h.SetLookup((&fakeLookup{names: map[string][]netip.Addr{"hub.example": {netip.MustParseAddr("93.184.215.20")}}}).lookup)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()
	go agent.New(ctx, agent.Config{HubURL: srv.URL, Token: token, MetricsInterval: -1}, quietLog()).Run(ctx)
	if !eventually(10*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		p := h.probes["chk"]
		return p.conn != nil && slices.Contains(p.hello.Caps, proto.CapPublicDial)
	}) {
		t.Fatal("the agent never connected")
	}
	spec := checks.Spec{Type: "tcp", Timeout: checks.Duration(5 * time.Second), TCP: &checks.TCPParams{Address: "93.184.215.20:443"}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"chk"}, RunOptions{Public: true}), "chk")
	if o.Result == nil || o.Result.Status != checks.Down || o.Result.Reason != "refused" {
		t.Fatalf("a public run on the agent reached the hub's public URL address: %+v (%+v)", o, o.Result)
	}
}
