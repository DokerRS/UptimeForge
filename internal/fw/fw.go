// Package fw builds the central firewall's blocklists: categories of
// addresses fetched from lists (FireHOL, Spamhaus), from the prefixes an
// AS announces (RIPEstat) and typed by hand, cleaned so that no private,
// reserved or own address is ever blocked, merged and checked against the
// previous update before they replace it.
package fw

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Category is one kind of address the firewall blocks.
type Category struct {
	ID      string `json:"id"` // [a-z0-9_], the nft set name
	Name    string `json:"name"`
	Note    string `json:"note,omitempty"`
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"` // drop | log
	// AllPorts: also on the log-only ports (443): for scanners and
	// government networks, whose probes are what 443 must not answer.
	AllPorts bool `json:"all_ports,omitempty"`
	// Sources: list URLs (one address or prefix per line, # or ; comments),
	// AS numbers whose announced prefixes count, and prefixes by hand.
	URLs  []string `json:"urls,omitempty"`
	ASNs  []string `json:"asns,omitempty"`
	CIDRs []string `json:"cidrs,omitempty"`
	// Except: lists whose networks are taken out of the fetched ones (a
	// fetched prefix that overlaps one goes whole); hand-typed CIDRs stay.
	Except []string `json:"except,omitempty"`
	// Dir: in (default: by source, what comes to the server), out (by
	// destination: what the server and its containers send) or both.
	Dir string `json:"dir,omitempty"`
	// Ports narrows the category to these destination ports; with no
	// address source it closes them outright, outgoing only.
	Ports []int `json:"ports,omitempty"`
	// Match: built-in payload signatures instead of addresses
	// ("bittorrent").
	Match string `json:"match,omitempty"`
}

// Matches lists the signature sets a category can use.
var Matches = []string{"bittorrent"}

// AnyAddr: the category has no address source, so it matches every
// address (on its ports, or by its signatures).
func (c *Category) AnyAddr() bool {
	return len(c.URLs) == 0 && len(c.ASNs) == 0 && len(c.CIDRs) == 0 && (len(c.Ports) > 0 || c.Match != "")
}

var idRe = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

// Validate checks a category's own fields.
func (c *Category) Validate() error {
	switch {
	case !idRe.MatchString(c.ID):
		return fmt.Errorf("category id %q: want 1-24 of a-z, 0-9, _", c.ID)
	case c.Action != "drop" && c.Action != "log":
		return fmt.Errorf("category %s: action must be drop or log", c.ID)
	case len(c.URLs) > 20 || len(c.ASNs) > 200 || len(c.CIDRs) > 10000 || len(c.Except) > 20 || len(c.Ports) > 32:
		return fmt.Errorf("category %s: too many sources", c.ID)
	case c.Dir != "" && c.Dir != "in" && c.Dir != "out" && c.Dir != "both":
		return fmt.Errorf("category %s: direction must be in, out or both", c.ID)
	case c.Match != "" && !slices.Contains(Matches, c.Match):
		return fmt.Errorf("category %s: no signatures %q", c.ID, c.Match)
	case c.Match != "" && (len(c.URLs)+len(c.ASNs)+len(c.CIDRs)+len(c.Except)+len(c.Ports) > 0):
		return fmt.Errorf("category %s: signatures take no addresses or ports", c.ID)
	// Every address on a port coming in is a closed port, maybe SSH's.
	case c.Match == "" && c.AnyAddr() && c.Dir != "out":
		return fmt.Errorf("category %s: ports with no address list close them for everyone: outgoing only", c.ID)
	}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("category %s: port %d", c.ID, p)
		}
	}
	for _, u := range append(slices.Clone(c.URLs), c.Except...) {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("category %s: %q is no http(s) URL", c.ID, u)
		}
	}
	for _, a := range c.ASNs {
		if _, err := ParseASN(a); err != nil {
			return fmt.Errorf("category %s: %w", c.ID, err)
		}
	}
	for _, s := range c.CIDRs {
		if _, err := ParsePrefix(s); err != nil {
			return fmt.Errorf("category %s: %q is no address", c.ID, s)
		}
	}
	return nil
}

// trafficGuard is the base of shadow-netlab/traffic-guard-lists.
const trafficGuard = "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/"

// c24be is C24Be/AS_Network_List: networks found in RIPE by Russian
// government netnames, rebuilt daily; its main list also holds VK's.
const c24be = "https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists/"

// openFilters is OpenFilters/internet-scanners, merged lists.
const openFilters = "https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr/"

// Defaults are the categories a new hub offers, all off. Their lists are
// the usual public ones; gov is filled with the ASNs the admin trusts.
func Defaults() []Category {
	return []Category{
		{ID: "abuse", Name: "Abuse / DROP", Action: "drop", Note: "FireHOL level 1 + Spamhaus DROP: hijacked and criminal networks",
			URLs: []string{"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "https://www.spamhaus.org/drop/drop.txt"}},
		{ID: "gov", Name: "Gov / RKN", Action: "drop", AllPorts: true, Note: "Russian government and affiliated networks: traffic-guard-lists and C24Be/AS_Network_List (RIPE by government netnames), without C24Be's VK networks",
			URLs:   []string{trafficGuard + "government_networks.list", c24be + "blacklist.txt"},
			Except: []string{c24be + "blacklist-vk.txt"}},
		{ID: "scanners", Name: "Scanners", Action: "drop", AllPorts: true, Note: "Scanners: traffic-guard antiscanner, CyberOK Skipa (the state-run scanner), Censys by AS",
			URLs: []string{trafficGuard + "antiscanner.list", trafficGuard + "skipa.list"}, ASNs: []string{"AS398324", "AS398705", "AS398722"}},
		{ID: "scanners_world", Name: "World scanners", Action: "drop", AllPorts: true, Note: "OpenFilters/internet-scanners: 70+ internet-wide scanning services (Shodan, BinaryEdge, Censys, Shadowserver…)",
			URLs: []string{openFilters + "scanners_v4.txt", openFilters + "scanners_v6.txt"}},
		{ID: "vk_out", Name: "VK / MAX out", Action: "drop", Dir: "out", Note: "Outgoing to VK networks (C24Be's VK list): MAX and VK apps on clients' phones cannot reach VK through the server",
			URLs: []string{c24be + "blacklist-vk.txt"}},
		{ID: "torrent", Name: "BitTorrent", Action: "drop", Dir: "out", Match: "bittorrent", Note: "BitTorrent by payload: peer handshake (TCP and uTP), DHT, UDP and HTTP trackers. Encrypted peer traffic is not seen, finding peers is"},
		{ID: "smtp", Name: "SMTP out", Action: "drop", Dir: "out", Ports: []int{25}, Note: "Outgoing mail on port 25: spam from clients is the usual abuse ticket"},
		{ID: "ioc", Name: "IOC out", Action: "drop", Dir: "out", Note: "Outgoing to known malware infrastructure: the PacketSDK/IPIDEA proxy SDK pool; add your own",
			CIDRs: []string{"64.62.203.97", "64.62.203.98", "85.17.70.16", "85.17.70.38", "85.17.155.52", "85.17.155.53", "178.162.202.96", "178.162.202.97", "46.165.199.7", "46.165.199.9"}},
		{ID: "custom", Name: "Custom", Action: "drop", Note: "Prefixes by hand"},
	}
}

// ParseASN reads "AS8359", "as8359" or "8359" as 8359.
func ParseASN(s string) (int, error) {
	t := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "as")
	n := 0
	if t == "" || len(t) > 10 {
		return 0, fmt.Errorf("%q is no AS number", s)
	}
	for _, r := range t {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("%q is no AS number", s)
		}
		n = n*10 + int(r-'0')
	}
	if n == 0 || n > 4294967295 {
		return 0, fmt.Errorf("%q is no AS number", s)
	}
	return n, nil
}

// ParsePrefix reads an address or a prefix, masked.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("mapped prefix too wide")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// ParseList reads a blocklist: the first field of each line that is an
// address or prefix; comments (# ;) and anything else are skipped.
func ParseList(r io.Reader) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if p, err := ParsePrefix(f[0]); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// reserved are never blocked: blocking them as a source cuts a host off
// its own LAN, loopback, its provider's CGNAT or multicast.
var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
		"::/8", "fc00::/7", "fe80::/10", "ff00::/8", "64:ff9b::/96", "2001:db8::/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Dropped counts what Clean took out and why.
type Dropped struct {
	Reserved int `json:"reserved,omitempty"`
	Own      int `json:"own,omitempty"`
	Allowed  int `json:"allowed,omitempty"`
	TooWide  int `json:"too_wide,omitempty"`
	Excepted int `json:"excepted,omitempty"` // by the category's exception lists
}

// Total is everything dropped.
func (d Dropped) Total() int { return d.Reserved + d.Own + d.Allowed + d.TooWide + d.Excepted }

// Clean drops every prefix that overlaps a reserved range, covers one of
// own (our servers, the hub) or overlaps allow, and the absurdly wide (an
// IPv4 /0-/7, an IPv6 /0-/15). The whole prefix goes, never a piece of it:
// a list that names our network is wrong about the rest of it too.
func Clean(in []netip.Prefix, own []netip.Addr, allow []netip.Prefix) ([]netip.Prefix, Dropped) {
	var d Dropped
	out := make([]netip.Prefix, 0, len(in))
next:
	for _, p := range in {
		if p.Addr().Is4() && p.Bits() < 8 || !p.Addr().Is4() && p.Bits() < 16 {
			d.TooWide++
			continue
		}
		for _, r := range reserved {
			if r.Overlaps(p) {
				d.Reserved++
				continue next
			}
		}
		for _, ip := range own {
			if p.Contains(ip) {
				d.Own++
				continue next
			}
		}
		for _, a := range allow {
			if a.Overlaps(p) {
				d.Allowed++
				continue next
			}
		}
		out = append(out, p)
	}
	return out, d
}

// Except drops every prefix of in that overlaps one of ex, and says how
// many went.
func Except(in, ex []netip.Prefix) ([]netip.Prefix, int) {
	if len(ex) == 0 {
		return in, 0
	}
	ex = Merge(ex)
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		// ex is sorted: only the neighbours of p's position can overlap it.
		i, _ := slices.BinarySearchFunc(ex, p, func(e, t netip.Prefix) int { return e.Addr().Compare(t.Addr()) })
		hit := false
		for _, j := range []int{i - 1, i} {
			if j >= 0 && j < len(ex) && ex[j].Overlaps(p) {
				hit = true
			}
		}
		// a wide p may cover several ex entries after its start
		for j := i; !hit && j < len(ex) && p.Contains(ex[j].Addr()); j++ {
			hit = true
		}
		if !hit {
			out = append(out, p)
		}
	}
	return out, len(in) - len(out)
}

// Merge sorts prefixes and drops those inside another.
func Merge(in []netip.Prefix) []netip.Prefix {
	ps := slices.Clone(in)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Split returns the IPv4 and IPv6 prefixes as strings.
func Split(in []netip.Prefix) (v4, v6 []string) {
	for _, p := range in {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

// Fetcher gets the sources. Its client and RIPEstat base are replaced by
// tests.
type Fetcher struct {
	Client *http.Client
	RIPE   string // base of the RIPEstat API
	Limit  int64  // bytes per list
}

// DefaultRIPE is the RIPEstat data API.
const DefaultRIPE = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS"

// SourceResult is how one source went.
type SourceResult struct {
	Source string `json:"source"`
	Count  int    `json:"count"`
	Error  string `json:"error,omitempty"`
	// Except is set on an exception list; Dropped is how many fetched
	// prefixes it took out.
	Except  bool `json:"except,omitempty"`
	Dropped int  `json:"dropped,omitempty"`
}

// Fetch gathers a category's prefixes. A failed source fails the whole
// category: half a list in force would drop what the other half covered.
func (f *Fetcher) Fetch(ctx context.Context, c Category) ([]netip.Prefix, []SourceResult, error) {
	var all []netip.Prefix
	var res []SourceResult
	var firstErr error
	note := func(src string, n int, err error) {
		r := SourceResult{Source: src, Count: n}
		if err != nil {
			r.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", src, err)
			}
		}
		res = append(res, r)
	}
	for _, u := range c.URLs {
		ps, err := f.list(ctx, u)
		all = append(all, ps...)
		note(u, len(ps), err)
	}
	for _, a := range c.ASNs {
		n, _ := ParseASN(a)
		ps, err := f.announced(ctx, n)
		all = append(all, ps...)
		note(fmt.Sprintf("AS%d", n), len(ps), err)
	}
	for _, u := range c.Except {
		ex, err := f.list(ctx, u)
		if err != nil {
			note(u, 0, err)
			res[len(res)-1].Except = true
			continue
		}
		var n int
		all, n = Except(all, ex)
		res = append(res, SourceResult{Source: u, Count: len(ex), Except: true, Dropped: n})
	}
	if len(c.CIDRs) > 0 {
		n := 0
		for _, s := range c.CIDRs {
			if p, err := ParsePrefix(s); err == nil {
				all = append(all, p)
				n++
			}
		}
		note("manual", n, nil)
	}
	return all, res, firstErr
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (f *Fetcher) get(ctx context.Context, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "uptimeforge-firewall")
	resp, err := f.client().Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap() // the URL is in the result already
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 32 << 20
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}

// mirror is jsDelivr's copy of a raw.githubusercontent.com file, tried
// when GitHub does not answer (it is throttled or blocked from some hubs).
func mirror(u string) string {
	const raw = "https://raw.githubusercontent.com/"
	if !strings.HasPrefix(u, raw) {
		return ""
	}
	p := strings.SplitN(strings.TrimPrefix(u, raw), "/", 4) // owner, repo, branch or "refs", rest
	if len(p) < 4 {
		return ""
	}
	branch, rest := p[2], p[3]
	if branch == "refs" {
		q := strings.SplitN(rest, "/", 3) // heads|tags, name, path
		if len(q) < 3 {
			return ""
		}
		branch, rest = q[1], q[2]
	}
	return "https://cdn.jsdelivr.net/gh/" + p[0] + "/" + p[1] + "@" + branch + "/" + rest
}

func (f *Fetcher) list(ctx context.Context, u string) ([]netip.Prefix, error) {
	body, err := f.get(ctx, u)
	if err != nil {
		m := mirror(u)
		if m == "" {
			return nil, err
		}
		var merr error
		if body, merr = f.get(ctx, m); merr != nil {
			return nil, fmt.Errorf("%w; mirror: %v", err, merr)
		}
	}
	defer body.Close()
	ps := ParseList(body)
	if len(ps) == 0 {
		return nil, errors.New("no addresses in the list")
	}
	return ps, nil
}

func (f *Fetcher) announced(ctx context.Context, asn int) ([]netip.Prefix, error) {
	base := f.RIPE
	if base == "" {
		base = DefaultRIPE
	}
	body, err := f.get(ctx, fmt.Sprintf("%s%d", base, asn))
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var doc struct {
		Status string `json:"status"`
		Data   struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("RIPEstat: %w", err)
	}
	if doc.Status != "" && doc.Status != "ok" {
		return nil, fmt.Errorf("RIPEstat status %q", doc.Status)
	}
	var out []netip.Prefix
	for _, p := range doc.Data.Prefixes {
		if pp, err := ParsePrefix(p.Prefix); err == nil {
			out = append(out, pp)
		}
	}
	return out, nil // an AS that announces nothing today is no error
}

// Change checks a new list against the one in force: refused when it
// grew or shrank by more than maxChange (0.5 = ±50%) or came back empty,
// unless there was none before. Lists of a handful of entries are let
// through: a jump from 2 to 5 means nothing.
func Change(prev, next int, maxChange float64) error {
	if prev == 0 {
		return nil
	}
	if next == 0 {
		return fmt.Errorf("the new list is empty (was %d)", prev)
	}
	if prev < 20 && next < 20 {
		return nil
	}
	if r := float64(next-prev) / float64(prev); r > maxChange || r < -maxChange {
		return fmt.Errorf("the list changed from %d to %d entries (more than ±%.0f%%)", prev, next, maxChange*100)
	}
	return nil
}
