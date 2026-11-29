package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// ipHub is a hub that assigns nothing, asks for the domestic answers when
// localIP, and passes on every hello and public_addrs message. It drops the
// first connection once the agent has sent its addresses.
type ipHub struct {
	srv   *httptest.Server
	hello chan proto.Hello
	addrs chan proto.PublicAddrs
}

func newIPHub(t *testing.T, localIP bool) *ipHub {
	h := &ipHub{hello: make(chan proto.Hello, 4), addrs: make(chan proto.PublicAddrs, 4)}
	var conns atomic.Int32
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		first := conns.Add(1) == 1
		msg, _ := proto.Encode(proto.TypeAssign, proto.Assign{Probe: "p", LocalIP: localIP})
		c.Write(r.Context(), websocket.MessageText, msg)
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var env proto.Envelope
			json.Unmarshal(data, &env)
			switch env.Type {
			case proto.TypeHello:
				var hello proto.Hello
				json.Unmarshal(env.Data, &hello)
				h.hello <- hello
			case proto.TypePublicAddrs:
				var pa proto.PublicAddrs
				json.Unmarshal(env.Data, &pa)
				h.addrs <- pa
				if first {
					return // the agent reconnects: its next hello knows them
				}
			}
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func serveBody(t *testing.T, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	t.Cleanup(s.Close)
	return s.URL
}

// nicPage is RU-CENTER's page (captured from https://ip.nic.ru, the caller's
// address replaced) as served to ip.
func nicPage(t *testing.T, ip string) string {
	b, err := os.ReadFile("testdata/ip-nic-ru.html")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "203.0.113.7", ip)
}

// A checker behind a router that sends foreign traffic through a VPN looks
// different to a domestic service than to a global one. Once the hub says it
// is a checker, the agent asks both groups and reports every distinct answer
// with its group; its next hello carries them too. The old field stays the
// first global answer for hubs that know nothing else.
func TestAgentAsksBothGroups(t *testing.T) {
	// RU-CENTER's page, read by its own extractor (served from a test
	// address, so the extractor is picked by hand).
	nicURL := serveBody(t, nicPage(t, "203.0.113.7"))
	nicHost := strings.TrimPrefix(nicURL, "http://")
	extractorsMu.Lock()
	extractors[nicHost] = nicService
	extractorsMu.Unlock()
	t.Cleanup(func() {
		extractorsMu.Lock()
		delete(extractors, nicHost)
		extractorsMu.Unlock()
	})
	quoted := serveBody(t, `"203.0.113.7"`)
	trace := serveBody(t, "fl=1\nip=198.51.100.9\nloc=ES\n")
	bare := serveBody(t, "198.51.100.9\n")
	other := serveBody(t, "192.0.2.44\n")
	localhost := serveBody(t, `"127.0.0.1"`)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 502) }))
	defer down.Close()

	for _, tc := range []struct {
		name          string
		local, global []string
		want          []proto.PublicIP
		wantOld       string
	}{
		{"split", []string{nicURL, quoted}, []string{trace, bare},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "198.51.100.9"},
		{"services disagree within a group", []string{quoted}, []string{down.URL, other, trace},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "192.0.2.44", Group: proto.PublicIPGlobal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "192.0.2.44"},
		{"same address both ways", []string{bare}, []string{trace},
			[]proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "198.51.100.9"},
		{"no global answer", []string{localhost, quoted}, []string{down.URL},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newIPHub(t, true)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			a := New(ctx, Config{HubURL: hub.srv.URL, Token: "t", MetricsInterval: -1, StateDir: t.TempDir(),
				PublicIPURLs: tc.global, LocalIPURLs: tc.local}, slog.New(slog.DiscardHandler))
			go a.Run(ctx)
			first := <-hub.hello
			if slices.ContainsFunc(first.PublicIPs, func(p proto.PublicIP) bool { return p.Group == proto.PublicIPLocal }) {
				t.Fatalf("the first hello asked domestic services before the hub said it is a checker: %+v", first.PublicIPs)
			}
			var pa proto.PublicAddrs
			select {
			case pa = <-hub.addrs:
			case <-ctx.Done():
				t.Fatal("no public_addrs after the hub asked for them")
			}
			if !slices.Equal(pa.IPs, tc.want) {
				t.Errorf("public_addrs %+v, want %+v", pa.IPs, tc.want)
			}
			var next proto.Hello
			select {
			case next = <-hub.hello:
			case <-ctx.Done():
				t.Fatal("the agent did not reconnect")
			}
			if !slices.Equal(next.PublicIPs, tc.want) {
				t.Errorf("next hello public ips %+v, want %+v", next.PublicIPs, tc.want)
			}
			if next.PublicIP != tc.wantOld {
				t.Errorf("old public ip %q, want %q", next.PublicIP, tc.wantOld)
			}
		})
	}
}

// Our servers (the hub does not ask for domestic answers) never ask the
// domestic services: a VPN node has no business with a Russian site.
func TestServerAgentAsksNoDomestic(t *testing.T) {
	var hits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "203.0.113.7") }))
	defer local.Close()
	hub := newIPHub(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := New(ctx, Config{HubURL: hub.srv.URL, Token: "t", MetricsInterval: -1, StateDir: t.TempDir(),
		PublicIPURLs: []string{serveBody(t, "198.51.100.9")}, LocalIPURLs: []string{local.URL}}, slog.New(slog.DiscardHandler))
	go a.Run(ctx)
	hello := <-hub.hello
	select {
	case pa := <-hub.addrs:
		t.Fatalf("a server sent domestic answers: %+v", pa)
	case <-time.After(1500 * time.Millisecond):
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a server asked the domestic service %d times", n)
	}
	if !slices.Equal(hello.PublicIPs, []proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPGlobal}}) || hello.PublicIP != "198.51.100.9" {
		t.Fatalf("hello %+v %q", hello.PublicIPs, hello.PublicIP)
	}
}

// RU-CENTER's answer is a web page: the address is taken from its own
// element, and a page that names another public address anywhere is no
// answer (the layout changed, or it shows something else).
func TestNicPageExtractor(t *testing.T) {
	page := nicPage(t, "203.0.113.7")
	if got := nicService.extract([]byte(page)); got != "203.0.113.7" {
		t.Fatalf("captured page: %q", got)
	}
	extra := strings.Replace(page, "</body>", "<p>DNS: 8.8.8.8</p></body>", 1)
	if got := nicService.extract([]byte(extra)); got != "" {
		t.Fatalf("a page with another public address gave %q", got)
	}
	if got := nicService.extract([]byte(strings.ReplaceAll(page, "ip-value", "ip-other"))); got != "" {
		t.Fatalf("a page without the element gave %q", got)
	}
	if got := nicService.extract([]byte(nicPage(t, "10.1.2.3"))); got != "" {
		t.Fatalf("a private address gave %q", got)
	}
	if s := serviceFor("https://ip.nic.ru"); s.limit != 64<<10 {
		t.Fatalf("ip.nic.ru: limit %d", s.limit)
	}
	if s := serviceFor("https://api.ipify.org"); s.limit != 4<<10 {
		t.Fatalf("a plain service: limit %d", s.limit)
	}
	// A plain service's answer is read up to its own limit.
	long := serveBody(t, strings.Repeat("x\n", 3<<10)+"198.51.100.9\n")
	if got := askPublicIP(context.Background(), http.DefaultClient, long); got != "" {
		t.Fatalf("read past 4 KiB: %q", got)
	}
}

// The groups are asked at once: a slow domestic service does not hold up the
// global answer beyond its own timeout, and every service is bounded by one.
func TestPublicIPsAskedInParallel(t *testing.T) {
	slow := func() *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}))
		t.Cleanup(s.Close)
		return s
	}
	a, b, c := slow(), slow(), slow()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "198.51.100.9") }))
	defer fast.Close()
	var p publicIP
	start := time.Now()
	old, all := p.get(context.Background(), nil, []string{a.URL, fast.URL}, []string{b.URL, c.URL})
	if took := time.Since(start); took > publicIPTimeout+time.Second {
		t.Fatalf("asked one after another: %v", took)
	}
	if old != "198.51.100.9" || len(all) != 1 {
		t.Fatalf("got %q %+v", old, all)
	}
}

// UF_PUBLIC_IP_LOCAL replaces the domestic services; set empty, it turns them
// off; unset, the defaults stay. Yandex is not among them: it answers
// "127.0.0.1" even to Russian servers.
func TestLocalIPURLsFromEnv(t *testing.T) {
	for _, tc := range []struct {
		v    string
		set  bool
		want []string
	}{
		{"", false, []string{"https://ip.nic.ru"}},
		{"", true, nil},
		{"https://a.example/ip, https://b.example/ip,", true, []string{"https://a.example/ip", "https://b.example/ip"}},
	} {
		got := LocalIPURLs(func(string) (string, bool) { return tc.v, tc.set })
		if !slices.Equal(got, tc.want) {
			t.Errorf("env %q set=%v: %v, want %v", tc.v, tc.set, got, tc.want)
		}
	}
	// The first global service answers over IPv4 only: a dual-stack answer
	// would flip with Happy Eyeballs.
	if DefaultPublicIPURLs[0] != "https://1.1.1.1/cdn-cgi/trace" {
		t.Errorf("first global service %s", DefaultPublicIPURLs[0])
	}
}

// A checker remembers it is one across restarts (a marker in its state dir):
// its first hello already carries the domestic answers, so a restart does not
// relabel it by the VPN exit and back. A server's assignment removes it.
func TestCheckerMarkerSurvivesRestart(t *testing.T) {
	state := t.TempDir()
	local, global := serveBody(t, "203.0.113.7"), serveBody(t, "198.51.100.9")
	run := func(localIP bool) *ipHub {
		hub := newIPHub(t, localIP)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t.Cleanup(cancel)
		a := New(ctx, Config{HubURL: hub.srv.URL, Token: "t", MetricsInterval: -1, StateDir: state,
			PublicIPURLs: []string{global}, LocalIPURLs: []string{local}}, slog.New(slog.DiscardHandler))
		go a.Run(ctx)
		t.Cleanup(func() { cancel() })
		return hub
	}
	hub := run(true)
	<-hub.hello
	<-hub.addrs // told it is a checker: the marker is written by now

	hub = run(true) // the process restarts
	want := []proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
	if hello := <-hub.hello; !slices.Equal(hello.PublicIPs, want) {
		t.Fatalf("first hello after a restart: %+v, want %+v", hello.PublicIPs, want)
	}

	hub = run(false) // made a server: the marker goes
	<-hub.hello
	if !eventually(5*time.Second, func() bool { _, err := os.Stat(filepath.Join(state, checkerMarker)); return os.IsNotExist(err) }) {
		t.Fatal("a server kept the checker marker")
	}
}

func eventually(d time.Duration, cond func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

// A checker whose domestic service did not answer in time for the hello (a
// restart while RU-CENTER was down) keeps asking it, a retry interval apart,
// and sends public_addrs as soon as it answers.
func TestCheckerRetriesDomestic(t *testing.T) {
	var calls atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			http.Error(w, "down", 502)
			return
		}
		fmt.Fprint(w, "203.0.113.7")
	}))
	defer local.Close()
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, checkerMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	hub := newIPHub(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a := New(ctx, Config{HubURL: hub.srv.URL, Token: "t", MetricsInterval: -1, StateDir: state,
		PublicIPURLs: []string{serveBody(t, "198.51.100.9")}, LocalIPURLs: []string{local.URL}}, slog.New(slog.DiscardHandler))
	a.localRetry = 200 * time.Millisecond
	go a.Run(ctx)
	if hello := <-hub.hello; len(hello.PublicIPs) != 1 {
		t.Fatalf("the hello had %+v: the domestic service was down", hello.PublicIPs)
	}
	select {
	case pa := <-hub.addrs:
		want := []proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}
		if !slices.Equal(pa.IPs, want) {
			t.Fatalf("public_addrs %+v, want %+v", pa.IPs, want)
		}
	case <-ctx.Done():
		t.Fatal("the agent gave up on the domestic service")
	}
	if n := calls.Load(); n != 3 {
		t.Fatalf("asked the domestic service %d times, want 3", n)
	}
}

// The marker is written only when it changes, not on every connection.
func TestCheckerMarkerWrittenOnce(t *testing.T) {
	state := t.TempDir()
	a := New(context.Background(), Config{StateDir: state, LocalIPURLs: []string{"https://ip.nic.ru"}}, slog.New(slog.DiscardHandler))
	a.rememberChecker(true)
	path := filepath.Join(state, checkerMarker)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	a.rememberChecker(true)
	if fi, err := os.Stat(path); err != nil || !fi.ModTime().Equal(old) {
		t.Fatalf("the marker was written again: %v %v", fi.ModTime(), err)
	}
	a.rememberChecker(false)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("marker still there: %v", err)
	}
}

// An IPv6-only agent keeps a public address: the last global service answers
// over either family. Its answer comes after every IPv4 one, so a dual-stack
// line still leads with its IPv4 address (the hello's old field, and the
// order the hub's split labelling reads them in).
func TestDualStackFallbackLast(t *testing.T) {
	if n := len(DefaultPublicIPURLs); DefaultPublicIPURLs[n-1] != "https://www.cloudflare.com/cdn-cgi/trace" || DefaultPublicIPURLs[0] != "https://1.1.1.1/cdn-cgi/trace" {
		t.Fatalf("global services %v", DefaultPublicIPURLs)
	}
	v4 := serveBody(t, "fl=1\nip=198.51.100.9\n")
	dual := serveBody(t, "fl=1\nip=2a01:4f8::9\n")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 502) }))
	defer down.Close()
	var p publicIP
	first, all := p.get(context.Background(), nil, []string{v4, down.URL, dual}, nil)
	want := []proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPGlobal}, {IP: "2a01:4f8::9", Group: proto.PublicIPGlobal}}
	if first != "198.51.100.9" || !slices.Equal(all, want) {
		t.Fatalf("dual-stack: %q %+v", first, all)
	}
	var only6 publicIP
	if first, _ := only6.get(context.Background(), nil, []string{down.URL, down.URL, dual}, nil); first != "2a01:4f8::9" {
		t.Fatalf("IPv6-only: %q", first)
	}
}
