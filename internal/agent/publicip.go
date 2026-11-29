package agent

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// DefaultPublicIPURLs are global services that answer with the caller's
// address: Cloudflare's trace ("ip=…" among other lines) or a bare address.
// All but the last answer over IPv4 only: on a dual-stack line a service that
// answers over either would flip between the two with Happy Eyeballs. The
// last (www.cloudflare.com's trace, dual-stack) is the fallback that keeps
// an IPv6-only agent's address; answers keep the order of the services, so
// an IPv4 answer always comes first.
var DefaultPublicIPURLs = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://www.cloudflare.com/cdn-cgi/trace",
}

// DefaultLocalIPURLs are domestic (Russian) services, hosted in Russia: a
// home router that sends foreign traffic through a VPN reaches them directly,
// so they see the home network. Only checkers ask them (Assign.LocalIP).
// RU-CENTER answers with a web page, read by its own extractor. (Yandex's
// ipv4-internet.yandex.net answers "127.0.0.1" even to Russian servers.)
var DefaultLocalIPURLs = []string{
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
)

// publicIP is the agent's public addresses, asked of public services and
// kept for a while: the hello needs them on every reconnect, and a reconnect
// must not wait on them. The Run goroutine asks them for the hello, and a
// checker's assignment once more (sendPublicAddrs).
type publicIP struct {
	mu            sync.Mutex
	local, global []string  // distinct answers of each group, in service order
	next          time.Time // ask again from then on
}

// get is the first global answer (the hello's old field) and every distinct
// answer with its group, asked again when due. Every service of both groups
// is asked at once, each bounded by publicIPTimeout. A group that gets no
// answer keeps its last known ones (a group not asked has none); when
// neither does, the round is retried a minute later.
func (p *publicIP) get(ctx context.Context, c *http.Client, global, local []string) (string, []proto.PublicIP) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(local) == 0 {
		p.local = nil
	}
	if len(global) == 0 {
		p.global = nil
	}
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

// expire makes the next get ask again.
func (p *publicIP) expire() {
	p.mu.Lock()
	p.next = time.Time{}
	p.mu.Unlock()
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

// ipService is how one service's answer is read: at most limit bytes, and
// extract finds the address in them ("" for none).
type ipService struct {
	limit   int64
	extract func(body []byte) string
}

// plainService reads a short answer: the first line that is an address,
// alone, after "ip=" (Cloudflare's trace) or in quotes (a JSON string).
var plainService = ipService{limit: 4 << 10, extract: firstLineAddr}

// nicService reads RU-CENTER's page.
var nicService = ipService{limit: 64 << 10, extract: nicAddr}

// extractors are the services, by host, that need their own reading.
var (
	extractorsMu sync.RWMutex
	extractors   = map[string]ipService{"ip.nic.ru": nicService}
)

// serviceFor is how the answer of the service at rawURL is read.
func serviceFor(rawURL string) ipService {
	u, err := url.Parse(rawURL)
	if err != nil {
		return plainService
	}
	extractorsMu.RLock()
	defer extractorsMu.RUnlock()
	if s, ok := extractors[strings.ToLower(u.Host)]; ok {
		return s
	}
	return plainService
}

// askPublicIP is the public address one service answers with, or "".
func askPublicIP(ctx context.Context, c *http.Client, rawURL string) string {
	ctx, cancel := context.WithTimeout(ctx, publicIPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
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
	s := serviceFor(rawURL)
	body, err := io.ReadAll(io.LimitReader(resp.Body, s.limit))
	if err != nil {
		return ""
	}
	return s.extract(body)
}

func firstLineAddr(body []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			line = v
		}
		line = strings.Trim(line, `"`)
		if a, err := netip.ParseAddr(line); err == nil {
			if a = a.Unmap(); publicAddr(a) {
				return a.String()
			}
			return ""
		}
	}
	return ""
}

// nicAddr is the address in RU-CENTER's <p class="ip-value"> element. A page
// that names any other public address (beyond the documentation ranges its
// examples use) is ambiguous and no answer: the page changed.
func nicAddr(body []byte) string {
	_, rest, ok := bytes.Cut(body, []byte(`class="ip-value"`))
	if !ok {
		return ""
	}
	_, rest, ok = bytes.Cut(rest, []byte(">"))
	if !ok {
		return ""
	}
	value, _, ok := bytes.Cut(rest, []byte("</p>"))
	if !ok {
		return ""
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(value)))
	if a = a.Unmap(); err != nil || !publicAddr(a) {
		return ""
	}
	for _, b := range pageAddrs(body) {
		if b != a && !documentation(b) {
			return ""
		}
	}
	return a.String()
}

// pageAddrs is every public address written out in page.
func pageAddrs(page []byte) []netip.Addr {
	var out []netip.Addr
	words := bytes.FieldsFunc(page, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':')
	})
	for _, w := range words {
		w = bytes.Trim(w, ".:")
		if !bytes.ContainsAny(w, ".:") {
			continue
		}
		if a, err := netip.ParseAddr(string(w)); err == nil && publicAddr(a.Unmap()) {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// docNets are the documentation ranges (RFC 5737, RFC 3849).
var docNets = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

func documentation(a netip.Addr) bool {
	return slices.ContainsFunc(docNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// publicAddr is an address one machine owns on the internet.
func publicAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// known is every address the services answered last, without asking.
func (p *publicIP) known() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append(slices.Clone(p.local), p.global...)
}
