package agent

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// DefaultPublicIPURLs are global services that answer with the caller's
// address: Cloudflare's trace ("ip=…" among other lines) or a bare address.
var DefaultPublicIPURLs = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
}

// DefaultLocalIPURLs are domestic (Russian) services, hosted in Russia: a
// home router that sends foreign traffic through a VPN reaches them directly,
// so they see the home network. Yandex answers with a JSON string (and with
// "127.0.0.1" to clients abroad, which is no answer); RU-CENTER with a page
// that has the address alone on a line.
var DefaultLocalIPURLs = []string{
	"https://ipv4-internet.yandex.net/api/v0/ip",
	"https://ip.nic.ru",
}

// LocalIPURLs is the domestic services from UF_PUBLIC_IP_LOCAL (a comma
// list; set empty, none are asked), or DefaultLocalIPURLs when it is unset.
func LocalIPURLs(lookup func(string) (string, bool)) []string {
	v, ok := lookup("UF_PUBLIC_IP_LOCAL")
	if !ok {
		return DefaultLocalIPURLs
	}
	var out []string
	for u := range strings.SplitSeq(v, ",") {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}

const (
	publicIPTTL     = 10 * time.Minute // how long a known address is kept
	publicIPRetry   = time.Minute      // after every service failed
	publicIPTimeout = 3 * time.Second  // one service
	publicIPBody    = 64 << 10         // read of one answer (RU-CENTER's is a page)
)

// publicIP is the agent's public addresses, asked of public services and
// kept for a while: the hello needs them on every reconnect, and a reconnect
// must not wait on them. Only the Run goroutine touches it.
type publicIP struct {
	local, global []string  // distinct answers of each group, in service order
	next          time.Time // ask again from then on
}

// get is the first global answer (the hello's old field) and every distinct
// answer with its group, asked again when due. Every service of both groups
// is asked at once, each bounded by publicIPTimeout. A group that gets no
// answer keeps its last known ones; when neither does, the round is retried
// a minute later.
func (p *publicIP) get(ctx context.Context, c *http.Client, global, local []string) (string, []proto.PublicIP) {
	if (len(global) > 0 || len(local) > 0) && !time.Now().Before(p.next) {
		if c == nil {
			c = http.DefaultClient
		}
		var lg, gl []string
		var wg sync.WaitGroup
		wg.Go(func() { lg = askAll(ctx, c, local) })
		wg.Go(func() { gl = askAll(ctx, c, global) })
		wg.Wait()
		if len(lg) > 0 {
			p.local = lg
		}
		if len(gl) > 0 {
			p.global = gl
		}
		p.next = time.Now().Add(publicIPRetry)
		if len(lg) > 0 || len(gl) > 0 {
			p.next = time.Now().Add(publicIPTTL)
		}
	}
	var all []proto.PublicIP
	for _, ip := range p.local {
		all = append(all, proto.PublicIP{IP: ip, Group: proto.PublicIPLocal})
	}
	for _, ip := range p.global {
		all = append(all, proto.PublicIP{IP: ip, Group: proto.PublicIPGlobal})
	}
	var first string
	if len(p.global) > 0 {
		first = p.global[0]
	}
	return first, all
}

// askAll asks every service at once and returns their distinct answers in
// the order of urls.
func askAll(ctx context.Context, c *http.Client, urls []string) []string {
	got := make([]string, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Go(func() { got[i] = askPublicIP(ctx, c, u) })
	}
	wg.Wait()
	var out []string
	for _, ip := range got {
		if ip != "" && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out
}

// askPublicIP is the public address one service answers with, or "": the
// first line that is an address, alone, after "ip=" (Cloudflare) or in
// quotes (a JSON string).
func askPublicIP(ctx context.Context, c *http.Client, url string) string {
	ctx, cancel := context.WithTimeout(ctx, publicIPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, publicIPBody))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			line = v
		}
		line = strings.Trim(line, `"`)
		if a, err := netip.ParseAddr(line); err == nil {
			if a = a.Unmap(); a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a) {
				return a.String()
			}
			return ""
		}
	}
	return ""
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
