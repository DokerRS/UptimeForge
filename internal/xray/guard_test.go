package xray

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/session"
)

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

// dialThrough opens a stream through inst and pushes a byte, which makes
// the outbound connect to its server.
func dialThrough(inst *Instance) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := inst.DialContext(ctx, "tcp", "example.com:80")
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	c.Read(make([]byte, 1))
}

// A guarded instance asks before its outbound connects and connects to
// nothing refused; the same outbound unguarded connects as before.
func TestGuardedInstanceAsksBeforeDialing(t *testing.T) {
	addr, hits := countingListener(t)
	l, err := ParseLink("vless://" + testUUID + "@localhost:" + addr[len("127.0.0.1:"):] + "?type=tcp&security=none#x")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []netip.AddrPort
	inst, err := StartGuarded(l.Outbound, func(ap netip.AddrPort) bool {
		mu.Lock()
		asked = append(asked, ap)
		mu.Unlock()
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
	dialThrough(inst)
	inst.Close()
	if n := hits.Load(); n != 0 {
		t.Fatalf("the guarded outbound connected %d times", n)
	}
	mu.Lock()
	if len(asked) == 0 || !asked[0].Addr().IsLoopback() || asked[0].Port() == 0 {
		t.Fatalf("asked about %v", asked)
	}
	mu.Unlock()

	plain, err := Start(l.Outbound, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	dialThrough(plain)
	if hits.Load() == 0 {
		t.Fatal("the unguarded outbound did not connect")
	}
}

// Dials are told apart by the outbound tag xray carries: a guarded tag is
// judged (and after Close refuses everything), another tag is not, and a
// dial without any tag is judged by every running guard.
func TestGuardAttribution(t *testing.T) {
	loop := netip.MustParseAddrPort("127.0.0.1:80")
	tagged := func(tag string) context.Context {
		return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Tag: tag}})
	}
	if guardOf(tagged("target")) != nil || guardOf(context.Background()) != nil {
		t.Fatal("judged without a guarded instance")
	}
	const tag = guardTagPrefix + "test"
	guards.Store(tag, &guard{allow: func(ap netip.AddrPort) bool { return ap.Addr().Is4() && !ap.Addr().IsLoopback() }})
	guardCount.Add(1)
	if g := guardOf(tagged(tag)); g == nil || g(loop) || !g(netip.MustParseAddrPort("1.1.1.1:443")) {
		t.Fatal("guarded tag not judged")
	}
	if guardOf(tagged("target")) != nil {
		t.Fatal("another instance's dial was judged")
	}
	if g := guardOf(context.Background()); g == nil || g(loop) {
		t.Fatal("an unattributed dial passed while a guard runs")
	}
	retireGuard(tag)
	if g := guardOf(tagged(tag)); g == nil || g(netip.MustParseAddrPort("1.1.1.1:443")) {
		t.Fatal("a closed guarded instance's tag still dials")
	}
	if guardOf(context.Background()) != nil {
		t.Fatal("a closed guard still judges unattributed dials")
	}
	guards.Delete(tag)
}
