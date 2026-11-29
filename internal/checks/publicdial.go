package checks

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
)

// A public run (Env.Public) may only connect to public addresses. The
// target was checked when the run was asked for (PublicTarget), but a name
// can resolve elsewhere by the time it is dialed (DNS rebinding) and an
// HTTP redirect names a new host, so every connection of the run is judged
// again on the address the socket is about to connect to: Run gives the
// checker a dialer whose Control hook refuses anything internal for this
// point (InternalFor: not public, or the point's own addresses and networks,
// see pointnets.go), xray's own dials go through the same judgement (see
// xray.StartGuarded), ping checks its address before sending. Any refusal
// turns the result into down/refused, whatever the checker made of the
// failed dial.

// errNotPublicDial is a refused connection of a public run. Like every
// refusal of a public run it says nothing about the target.
var errNotPublicDial = errors.New("refused: a public run may only connect to public addresses")

// publicDialRunnable are the types a public run may take: those
// PublicTarget knows the targets of. The rest (the probe's own machine,
// external processes such as the real browser) cannot be confined to
// public addresses at dial time.
func publicDialRunnable(typ string) bool {
	_, ok := publicHosts[typ]
	return ok
}

// dialGuard judges the connections of one public run and remembers whether
// it refused any. nets are the point's own addresses and networks, and
// whatever else the run must not reach (Env.Deny).
type dialGuard struct {
	refused atomic.Bool
	nets    []netip.Prefix
}

// Allow says whether the run may connect to ap, and remembers a refusal.
func (g *dialGuard) Allow(ap netip.AddrPort) bool {
	if publicDialAllowed(ap, g.nets) {
		return true
	}
	g.refused.Store(true)
	return false
}

// control is the net.Dialer Control hook: address is the resolved ip:port
// of the socket (a unix socket path is never public).
func (g *dialGuard) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !g.Allow(ap) {
		g.refused.Store(true)
		return errNotPublicDial
	}
	return nil
}

func (g *dialGuard) dialer() *net.Dialer { return &net.Dialer{Control: g.control} }

// allowIP is for checks that send without dialing (ping): it says whether
// ip may be sent to. Outside public runs everything may.
func (e *Env) allowIP(ip net.IP) bool {
	if e.guard == nil {
		return true
	}
	a, ok := netip.AddrFromSlice(ip)
	return ok && e.guard.Allow(netip.AddrPortFrom(a.Unmap(), 0))
}

func publicDialAllowed(ap netip.AddrPort, nets []netip.Prefix) bool {
	if !InternalFor(ap.Addr(), nets) {
		return true
	}
	testPublicMu.Lock()
	defer testPublicMu.Unlock()
	return testPublic[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
}

var (
	testPublicMu sync.Mutex
	testPublic   = map[netip.AddrPort]bool{}
)

// treatAsPublic makes public runs accept connections to ap, so tests can
// stand up a "public" server on loopback; the returned func undoes it. Only
// tests reach it: TreatAsPublicForTest exists in this package's test binary
// (export_test.go) and in builds tagged uftest, never in a release build.
func treatAsPublic(ap netip.AddrPort) (undo func()) {
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	testPublicMu.Lock()
	testPublic[ap] = true
	testPublicMu.Unlock()
	return func() {
		testPublicMu.Lock()
		delete(testPublic, ap)
		testPublicMu.Unlock()
	}
}

// publicGate prepares env for a public run: the guarded dialer replaces the
// probe's, or the run is refused (a type that cannot be confined, a probe
// behind an upstream proxy whose dials it cannot see). ok false means r is
// the answer.
func publicGate(s *Spec, env *Env) (r Result, ok bool) {
	if !publicDialRunnable(s.Type) {
		return Result{Status: Down, Reason: "refused", Error: "check type " + s.Type + " is not available for public runs"}, false
	}
	// The shape PublicTarget accepts is enforced here too (xray outbounds
	// on the allowlist, no Hysteria, no subscription): the runner does not
	// take the hub's word for it. Addresses are judged at dial time.
	if _, err := publicHosts[s.Type](s); err != nil {
		return Result{Status: Down, Reason: "refused", Error: "this check is not available for public runs"}, false
	}
	if env.Via != nil || env.ViaErr != nil {
		// Where the proxy connects is beyond this probe's sight.
		return Result{Status: Down, Reason: "unavailable", Error: "a probe behind an upstream proxy takes no public runs"}, false
	}
	// The machine's interfaces are read now: an address it got since the
	// last run counts from this one on.
	env.guard = &dialGuard{nets: append(InterfaceNets(), env.Deny...)}
	env.Dial = env.guard.dialer().DialContext
	return Result{}, true
}
