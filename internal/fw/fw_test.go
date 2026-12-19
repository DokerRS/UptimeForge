package fw

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestParseList(t *testing.T) {
	in := `# FireHOL
; Spamhaus
1.2.3.0/24 ; SBL123
5.6.7.8
::ffff:9.9.9.9
2001:db8:1::/48
garbage line
10.0.0.300/8
`
	got := ParseList(strings.NewReader(in))
	want := []string{"1.2.3.0/24", "5.6.7.8/32", "9.9.9.9/32", "2001:db8:1::/48"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: %s, want %s", i, got[i], want[i])
		}
	}
}

func TestCleanAndMerge(t *testing.T) {
	ps := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	in := ps("10.0.0.0/8", "0.0.0.0/8", "100.64.0.0/10", "192.168.1.0/24", "1.0.0.0/4", // reserved, too wide
		"203.0.113.0/24", "203.0.113.128/25", // merged
		"198.51.100.0/24", // has our server
		"192.0.2.0/24",    // allowed
		"45.0.0.0/16", "fe80::/64", "2a00::/12")
	own := []netip.Addr{netip.MustParseAddr("198.51.100.20")}
	allow := ps("192.0.2.5/32")
	out, d := Clean(in, own, allow)
	out = Merge(out)
	got := fmt.Sprint(out)
	if got != "[45.0.0.0/16 203.0.113.0/24]" {
		t.Fatalf("got %s", got)
	}
	if d.Reserved != 5 || d.Own != 1 || d.Allowed != 1 || d.TooWide != 2 || d.Total() != 9 {
		t.Fatalf("dropped %+v", d)
	}
}

func TestChange(t *testing.T) {
	for _, c := range []struct {
		prev, next int
		ok         bool
	}{
		{0, 1000, true}, {1000, 1400, true}, {1000, 1600, false}, {1000, 400, false}, {1000, 0, false}, {3, 10, true}, {5, 0, false},
	} {
		if err := Change(c.prev, c.next, 0.5); (err == nil) != c.ok {
			t.Errorf("%d -> %d: %v", c.prev, c.next, err)
		}
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/list":
			fmt.Fprintln(w, "# list\n203.0.113.0/24\n198.51.100.0/24")
		case r.URL.Path == "/empty":
			fmt.Fprintln(w, "# nothing")
		case r.URL.Path == "/ripe" && r.URL.Query().Get("resource") == "AS64500":
			fmt.Fprint(w, `{"status":"ok","data":{"prefixes":[{"prefix":"192.0.2.0/24"},{"prefix":"2001:db8::/32"}]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &Fetcher{RIPE: srv.URL + "/ripe?resource=AS"}
	ps, res, err := f.Fetch(context.Background(), Category{ID: "x", Action: "drop", URLs: []string{srv.URL + "/list"}, ASNs: []string{"as64500"}, CIDRs: []string{"45.0.0.1"}})
	if err != nil || len(ps) != 5 || len(res) != 3 || res[0].Count != 2 || res[1].Count != 2 || res[2].Count != 1 {
		t.Fatalf("%v %+v %v", ps, res, err)
	}
	if _, res, err := f.Fetch(context.Background(), Category{ID: "x", Action: "drop", URLs: []string{srv.URL + "/list", srv.URL + "/empty", srv.URL + "/404"}}); err == nil || res[1].Error == "" || !strings.Contains(res[2].Error, "404") {
		t.Fatalf("a failed source must fail the category: %+v %v", res, err)
	}
}

func TestCategoryValidate(t *testing.T) {
	good := Category{ID: "ru_gov", Action: "log", ASNs: []string{"AS1", "2"}, CIDRs: []string{"1.2.3.0/24"}, URLs: []string{"https://x/y"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Category{
		{ID: "Bad-Id", Action: "drop"}, {ID: "a", Action: "reject"}, {ID: "a", Action: "drop", ASNs: []string{"ASX"}},
		{ID: "a", Action: "drop", CIDRs: []string{"1.2.3"}}, {ID: "a", Action: "drop", URLs: []string{"ftp://x"}},
		{ID: "a", Action: "drop", Dir: "up"},
		{ID: "a", Action: "drop", Match: "skype"},
		{ID: "a", Action: "drop", Match: "bittorrent", URLs: []string{"https://x/y"}}, // signatures take no addresses
		{ID: "a", Action: "drop", Ports: []int{22}},                                   // every address on 22 coming in: SSH gone
		{ID: "a", Action: "drop", Dir: "both", Ports: []int{25}},
		{ID: "a", Action: "drop", Dir: "out", Ports: []int{0}},
	} {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	for _, c := range []Category{
		{ID: "smtp", Action: "drop", Dir: "out", Ports: []int{25}},
		{ID: "ssh_gov", Action: "drop", Ports: []int{22}, URLs: []string{"https://x/y"}}, // a list on a port coming in is fine
		{ID: "bt", Action: "log", Dir: "both", Match: "bittorrent"},
	} {
		if err := c.Validate(); err != nil {
			t.Errorf("refused %+v: %v", c, err)
		}
	}
	for _, c := range Defaults() {
		if err := c.Validate(); err != nil || c.Enabled {
			t.Errorf("default %s: %v enabled=%v", c.ID, err, c.Enabled)
		}
	}
}

// Except agrees with the obvious quadratic check on random prefixes.
func TestExcept(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	gen := func(n int) []netip.Prefix {
		var out []netip.Prefix
		for range n {
			a := netip.AddrFrom4([4]byte{10 + byte(r.IntN(3)), byte(r.IntN(256)), byte(r.IntN(256)), 0})
			out = append(out, netip.PrefixFrom(a, 8+r.IntN(17)).Masked())
		}
		return out
	}
	for range 200 {
		in, ex := gen(40), gen(10)
		got, n := Except(in, ex)
		var want []netip.Prefix
		for _, p := range in {
			hit := false
			for _, e := range ex {
				hit = hit || e.Overlaps(p)
			}
			if !hit {
				want = append(want, p)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) || n != len(in)-len(want) {
			t.Fatalf("in %v ex %v: got %v (%d), want %v", in, ex, got, n, want)
		}
	}
}

// Exception lists take whole fetched prefixes out, never hand-typed ones,
// and say how many.
func TestFetchExcept(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gov":
			fmt.Fprintln(w, "203.0.113.0/24\n198.51.100.0/24\n192.0.2.0/24")
		case "/vk":
			fmt.Fprintln(w, "198.51.100.128/25\n192.0.2.7")
		}
	}))
	defer srv.Close()
	f := &Fetcher{}
	ps, res, err := f.Fetch(context.Background(), Category{ID: "gov", Action: "drop", URLs: []string{srv.URL + "/gov"}, Except: []string{srv.URL + "/vk"}, CIDRs: []string{"192.0.2.0/24"}})
	if err != nil || fmt.Sprint(ps) != "[203.0.113.0/24 192.0.2.0/24]" {
		t.Fatalf("%v %v", ps, err)
	}
	if e := res[1]; !e.Except || e.Count != 2 || e.Dropped != 2 {
		t.Fatalf("except result %+v", e)
	}
	// A failed exception list fails the category: without it the VK
	// networks would go in.
	if _, _, err := f.Fetch(context.Background(), Category{ID: "gov", Action: "drop", URLs: []string{srv.URL + "/gov"}, Except: []string{srv.URL + "/nope"}}); err == nil {
		t.Fatal("a failed exception list was ignored")
	}
}

func TestMirror(t *testing.T) {
	for in, want := range map[string]string{
		"https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/skipa.list": "https://cdn.jsdelivr.net/gh/shadow-netlab/traffic-guard-lists@main/public/skipa.list",
		"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset":               "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level1.netset",
		"https://www.spamhaus.org/drop/drop.txt":                                                                "",
		"https://raw.githubusercontent.com/a/b":                                                                 "",
	} {
		if got := mirror(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// A GitHub list that does not answer is fetched from its mirror.
func TestFetchFallsBackToMirror(t *testing.T) {
	var hits []string
	tr := roundTrip(func(r *http.Request) (*http.Response, error) {
		hits = append(hits, r.URL.Host)
		if r.URL.Host == "raw.githubusercontent.com" {
			return nil, fmt.Errorf("connection reset")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("203.0.113.0/24\n")), Header: http.Header{}}, nil
	})
	f := &Fetcher{Client: &http.Client{Transport: tr}}
	ps, res, err := f.Fetch(context.Background(), Category{ID: "gov", Action: "drop", URLs: []string{"https://raw.githubusercontent.com/o/r/refs/heads/main/x.list"}})
	if err != nil || len(ps) != 1 || res[0].Count != 1 || fmt.Sprint(hits) != "[raw.githubusercontent.com cdn.jsdelivr.net]" {
		t.Fatalf("%v %+v %v %v", ps, res, err, hits)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
