package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/mobile"
)

// exitURLs answer with the address a request came from: a Cloudflare trace
// ("ip=…" among other lines) first, a plain-text answer when it is blocked.
var exitURLs = []string{"https://www.cloudflare.com/cdn-cgi/trace", "https://api.ipify.org", "https://ifconfig.me/ip"}

// mobileLookups keeps one lookup per probe in flight.
type mobileLookups struct {
	mu      sync.Mutex
	running map[string]bool
	// lookup is replaced by tests.
	lookup func(ctx context.Context, id string) hub.ExitView
}

// SetExitLookup replaces how a mobile probe's exit is looked up (the demo
// and tests, which have no mobile network to ask).
func (a *App) SetExitLookup(f func(ctx context.Context, id string) hub.ExitView) {
	a.mobile.lookup = f
}

// pollMobile looks up the exit of every mobile proxy probe when it is due.
func (a *App) pollMobile(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		a.runDueExits(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) runDueExits(ctx context.Context, now time.Time) {
	for _, mp := range a.Hub.MobileProbes() {
		if !mp.Last.IsZero() && now.Sub(mp.Last) < mp.Every {
			continue
		}
		a.startExit(ctx, mp.ID)
	}
}

// startExit runs one lookup in the background unless one is running.
func (a *App) startExit(ctx context.Context, id string) bool {
	m := &a.mobile
	m.mu.Lock()
	if m.running == nil {
		m.running = map[string]bool{}
	}
	if m.running[id] {
		m.mu.Unlock()
		return false
	}
	m.running[id] = true
	m.mu.Unlock()
	go func() {
		defer func() { m.mu.Lock(); delete(m.running, id); m.mu.Unlock() }()
		a.Hub.SetExit(id, a.ExitNow(ctx, id))
	}()
	return true
}

// ExitNow looks up where probe id's proxy leaves the internet. It never
// fails: a failure is in the view's Error, worded without the proxy link.
func (a *App) ExitNow(ctx context.Context, id string) hub.ExitView {
	if f := a.mobile.lookup; f != nil {
		return f(ctx, id)
	}
	now := time.Now()
	dial, ok := a.Hub.DialVia(id)
	if !ok {
		return hub.ExitView{Error: "the probe is not running", At: now}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ip, err := exitIP(ctx, dial)
	if err != nil {
		return hub.ExitView{Error: err.Error(), At: now}
	}
	e := hub.ExitView{IP: ip.String(), At: now}
	if n, err := a.geo.Network(ctx, ip); err == nil {
		e.Country, e.ASN, e.Org = n.Country, n.ASN, n.Org
		e.Operator = mobile.Operator(n.ASN, n.Org)
	} else {
		a.wantGeo()
	}
	return e
}

// exitIP asks the services in turn through dial for the caller's address.
func exitIP(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (netip.Addr, error) {
	tr := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 15 * time.Second, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	var last error
	for _, u := range exitURLs {
		ip, err := askIP(ctx, c, u)
		if err == nil {
			return ip, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return netip.Addr{}, last
}

func askIP(ctx context.Context, c *http.Client, url string) (netip.Addr, error) {
	host := strings.SplitN(strings.TrimPrefix(url, "https://"), "/", 2)[0]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("User-Agent", "curl/8.11.1")
	resp, err := c.Do(req)
	if err != nil {
		// Go's error names the URL, which is fine here, but a proxy's
		// own error text may carry its address: keep only the kind.
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) {
			err = ue.Unwrap()
		}
		return netip.Addr{}, fmt.Errorf("%s: %s", host, plainNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("%s answered HTTP %d", host, resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 4<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			line = v
		}
		if ip, err := netip.ParseAddr(line); err == nil {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s gave no address", host)
}

// plainNetErr names a network failure without addresses.
func plainNetErr(err error) string {
	s := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "refused"):
		return "connection refused"
	case strings.Contains(s, "reset"):
		return "connection reset"
	case strings.Contains(s, "EOF"):
		return "connection closed"
	case strings.Contains(s, "tls") || strings.Contains(s, "x509"):
		return "TLS failed"
	case strings.Contains(s, "upstream proxy"):
		return "probe upstream proxy is broken"
	}
	return "connection failed"
}
