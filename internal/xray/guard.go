package xray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

// Every connection xray-core opens itself (an outbound reaching its server,
// over TCP or UDP, with any transport) goes through internet.DialSystem and
// so through the process-wide system dialer. guardDialer replaces it: dials
// of a guarded instance (StartGuarded) are judged by that instance's allow
// before anything is sent, every other dial is xray's own default dialer,
// unchanged. xray-core's dialer controllers cannot refuse a connection (their
// errors are only logged), hence a dialer of our own.
//
// A dial is attributed by the outbound tags xray carries in its context; a
// guarded instance's outbound has a tag no other one has. A dial that
// carries no outbound at all cannot be attributed: while any guarded
// instance runs, it is held to the guards (fail closed), at the cost of an
// unattributed private dial of an unguarded instance failing meanwhile.

// ErrNotAllowed is a dial a guarded instance refused.
var ErrNotAllowed = errors.New("destination not allowed for this run")

type guard struct {
	allow func(netip.AddrPort) bool
}

var (
	guards     sync.Map     // outbound tag -> *guard (denyAll once closed)
	guardCount atomic.Int32 // guarded instances running
	guardOnce  sync.Once
)

// guardTagPrefix marks the outbound tags of guarded instances.
const guardTagPrefix = "target-guarded-"

func installGuardDialer() {
	guardOnce.Do(func() {
		internet.UseAlternativeSystemDialer(&guardDialer{base: &internet.DefaultSystemDialer{}})
	})
}

func init() { installGuardDialer() }

type guardDialer struct{ base internet.SystemDialer }

func (d *guardDialer) DestIpAddress() net.IP { return d.base.DestIpAddress() }

func (d *guardDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	allow := guardOf(ctx)
	if allow == nil {
		return d.base.Dial(ctx, src, dest, sockopt)
	}
	addrs, err := destAddrs(ctx, dest)
	if err != nil {
		return nil, err
	}
	// Every answer is judged, as PublicTarget does: a name with one private
	// answer is refused whichever answer would be dialed.
	for _, a := range addrs {
		if !allow(netip.AddrPortFrom(a, uint16(dest.Port))) {
			return nil, ErrNotAllowed
		}
	}
	// The dial goes to a literal address, so nothing resolves it again.
	var lastErr error
	for _, a := range addrs {
		d2 := dest
		d2.Address = xnet.IPAddress(a.AsSlice())
		c, err := d.base.Dial(ctx, src, d2, sockopt)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// guardOf returns the judgement a dial is held to, nil for none.
func guardOf(ctx context.Context) func(netip.AddrPort) bool {
	obs := session.OutboundsFromContext(ctx)
	for _, ob := range obs {
		if ob == nil {
			continue
		}
		if g, ok := guards.Load(ob.Tag); ok {
			return g.(*guard).allow
		}
	}
	if len(obs) > 0 || guardCount.Load() == 0 {
		return nil
	}
	return func(ap netip.AddrPort) bool { // unattributed: every running guard must agree
		ok := true
		guards.Range(func(_, g any) bool {
			if g != denyAll {
				ok = g.(*guard).allow(ap)
			}
			return ok
		})
		return ok
	}
}

// destAddrs resolves dest once.
func destAddrs(ctx context.Context, dest xnet.Destination) ([]netip.Addr, error) {
	if dest.Address.Family().IsIP() {
		a, ok := netip.AddrFromSlice(dest.Address.IP())
		if !ok {
			return nil, ErrNotAllowed
		}
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", dest.Address.Domain())
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, ErrNotAllowed
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, nil
}

// StartGuarded is Start for a run whose connections must be judged: target
// runs alone (no upstream proxy), and every connection the instance opens
// is made only to an address allow accepts, judged after resolution and
// dialed as that literal address.
func StartGuarded(target Outbound, allow func(netip.AddrPort) bool) (*Instance, error) {
	if target == nil || allow == nil {
		return nil, errors.New("no outbound")
	}
	installGuardDialer()
	b := make([]byte, 8)
	rand.Read(b)
	tag := guardTagPrefix + hex.EncodeToString(b)
	cfg, err := buildConfig(target, nil, "", tag)
	if err != nil {
		return nil, err
	}
	// Registered before the instance starts, so its very first dial is judged.
	guards.Store(tag, &guard{allow: allow})
	guardCount.Add(1)
	inst, err := startConfig(cfg)
	if err != nil {
		retireGuard(tag)
		return nil, err
	}
	inst.guardTag = tag
	return inst, nil
}

// guardRetireAfter is how long a closed guarded instance's tag keeps
// refusing everything: a transport goroutine that outlives Close must not
// find the tag gone and dial unjudged.
const guardRetireAfter = time.Minute

var denyAll = &guard{allow: func(netip.AddrPort) bool { return false }}

// retireGuard is a guarded instance closing: its tag refuses every dial for
// a while, then goes. Once per tag.
func retireGuard(tag string) {
	g, ok := guards.Load(tag)
	if !ok || g == denyAll || !guards.CompareAndSwap(tag, g, denyAll) {
		return
	}
	guardCount.Add(-1)
	time.AfterFunc(guardRetireAfter, func() { guards.CompareAndDelete(tag, denyAll) })
}
