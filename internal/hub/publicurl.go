package hub

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"
)

// The hub's public URL leads to the hub's host, whose public address its
// interfaces need not show (behind NAT, in a container). No public run may
// reach it: the API refuses a target there before the run (PublicDeny) and
// every point is told it with each public run (pointDeny), so a name that
// answers it only when the point dials (DNS rebinding) is refused too. It is
// resolved here, on a budget of its own, and kept for a while: a public run
// does not wait on DNS each time. Behind a CDN the URL resolves to the CDN,
// not to the hub: the origin's address then belongs in public_api.deny.
const (
	publicURLRefresh = 10 * time.Minute // a good answer is kept this long
	publicURLRetry   = time.Minute      // a failed lookup is tried again after this
	publicURLLookup  = 3 * time.Second  // the lookup's own budget
)

// urlAddrs is the cached answer for the public URL's host.
type urlAddrs struct {
	mu     sync.Mutex
	lookup func(ctx context.Context, host string) ([]netip.Addr, error) // nil: the system resolver
	now    func() time.Time                                             // nil: time.Now
	host   string                                                       // what addrs are for
	addrs  []netip.Prefix
	next   time.Time // when to resolve again
}

// SetLookup replaces how the hub resolves its public URL's host (tests).
func (h *Hub) SetLookup(f func(ctx context.Context, host string) ([]netip.Addr, error)) {
	h.urlAddrs.mu.Lock()
	defer h.urlAddrs.mu.Unlock()
	h.urlAddrs.lookup = f
	h.urlAddrs.next = time.Time{}
}

// publicURLAddrs is where the hub's public URL leads, as host prefixes: the
// address in it, or what its name resolved to within the last
// publicURLRefresh. A failed lookup keeps the last answer for the same host.
// Callers must not hold h.mu.
func (h *Hub) publicURLAddrs() []netip.Prefix {
	host := ""
	if u, err := url.Parse(h.Config().PublicURL); err == nil {
		host = u.Hostname()
	}
	if host == "" {
		return nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return hostPrefixes([]netip.Addr{a})
	}
	c := &h.urlAddrs
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	if host != c.host {
		c.host, c.addrs, c.next = host, nil, time.Time{}
	}
	if now().Before(c.next) {
		return slices.Clone(c.addrs)
	}
	lookup := c.lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	// Held while resolving: runs that come meanwhile wait for this answer,
	// at most publicURLLookup, rather than each asking.
	ctx, cancel := context.WithTimeout(context.Background(), publicURLLookup)
	list, err := lookup(ctx, host)
	cancel()
	if err != nil || len(list) == 0 {
		c.next = now().Add(publicURLRetry)
		return slices.Clone(c.addrs)
	}
	c.addrs, c.next = hostPrefixes(list), now().Add(publicURLRefresh)
	return slices.Clone(c.addrs)
}

// hostPrefixes is each valid address of list as a single-host prefix (IPv4
// in IPv6 as IPv4), once each.
func hostPrefixes(list []netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range list {
		if a = a.Unmap(); a.IsValid() && a.Zone() == "" {
			if p := netip.PrefixFrom(a, a.BitLen()); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}
