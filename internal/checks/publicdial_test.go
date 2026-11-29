package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

// countingListener accepts TCP connections on loopback and counts them.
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

func publicRun(t *testing.T, s *Spec) Result {
	t.Helper()
	if s.ID == "" {
		s.ID = "pub"
	}
	if s.Timeout == 0 {
		s.Timeout = Duration(5 * time.Second)
	}
	return Run(context.Background(), s, &Env{Public: true})
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p := hostPort(t, addr)
	return p
}

func asPublic(t *testing.T, addr string) {
	t.Helper()
	t.Cleanup(TreatAsPublicForTest(netip.MustParseAddrPort(addr)))
}

// A public run dials only public addresses, judged on the address the
// socket connects to: a name resolving to loopback (a rebinding answer looks
// the same) is refused and nothing is connected. An admin run dials it.
func TestPublicRunRefusesPrivateDial(t *testing.T) {
	addr, hits := countingListener(t)
	spec := func() *Spec { return &Spec{Type: "tcp", TCP: &TCPParams{Address: "localhost:" + portOf(t, addr)}} }
	r := publicRun(t, spec())
	wantDown(t, r, "refused")
	if strings.Contains(r.Error, "127.0.0.1") || strings.Contains(r.Error, "localhost") {
		t.Errorf("the refusal names the target: %q", r.Error)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a public run connected %d times to loopback", n)
	}
	wantUp(t, runSpec(t, spec()))
	// The check is up once its connect returns; the listener counts the
	// accept on its own goroutine, possibly a moment later.
	for deadline := time.Now().Add(5 * time.Second); hits.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() == 0 {
		t.Fatal("an admin run did not connect")
	}
}

// Each redirect hop is dialed through the guard: a public first hop that
// redirects to loopback is refused at the second dial.
func TestPublicRunRefusesRedirectToPrivate(t *testing.T) {
	inner, hits := countingListener(t)
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+inner+"/secret", http.StatusFound)
	}))
	defer outer.Close()
	asPublic(t, strings.TrimPrefix(outer.URL, "http://"))

	r := publicRun(t, &Spec{Type: "http", HTTP: &HTTPParams{URL: outer.URL + "/"}})
	wantDown(t, r, "refused")
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect reached loopback %d times", n)
	}
	// Without redirects the public first hop is answered.
	zero := 0
	wantUp(t, publicRun(t, &Spec{Type: "http", HTTP: &HTTPParams{URL: outer.URL + "/", MaxRedirects: &zero}}))
}

// Every family that opens connections goes through the guard: websocket,
// DNS servers, MTProxy, plain TLS, SMTP and friends.
func TestPublicRunGuardsEveryDial(t *testing.T) {
	addr, hits := countingListener(t)
	port := portOf(t, addr)
	dnsAddr := startDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		w.WriteMsg(m)
	})
	for _, s := range []*Spec{
		{Type: "tls", TLS: &TLSParams{Address: "localhost:" + port}},
		{Type: "http", HTTP: &HTTPParams{URL: "http://localhost:" + port + "/"}},
		{Type: "websocket-upgrade", Params: map[string]string{"url": "ws://localhost:" + port + "/"}},
		{Type: "mtproto", MTProto: &MTProtoParams{Address: "127.0.0.1:" + port, Secret: "0123456789abcdef0123456789abcdef"}},
		{Type: "smtp", Params: map[string]string{"host": "localhost", "port": port}},
		{Type: "redis", Params: map[string]string{"host": "127.0.0.1", "port": port}},
		{Type: "postgres", Params: map[string]string{"host": "localhost", "port": port, "username": "u"}},
		{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: dnsAddr}},
		{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: dnsAddr, RecordType: "TXT"}},
	} {
		r := publicRun(t, s)
		if r.Status != Down || r.Reason != "refused" {
			t.Errorf("%s %s: %+v", s.Type, s.Target(), r)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("public runs connected %d times to loopback", n)
	}
}

// A DNS check of a public run never asks the probe's own resolver, which
// may sit on its LAN: without a server it asks the default public one.
func TestPublicDNSSkipsSystemResolver(t *testing.T) {
	old := defaultDNSServer
	defer func() { defaultDNSServer = old }()
	addr, hits := countingListener(t)
	defaultDNSServer = addr
	r := publicRun(t, &Spec{Type: "dns", DNS: &DNSParams{Name: "example.com"}})
	wantDown(t, r, "refused")
	if hits.Load() != 0 {
		t.Fatal("connected")
	}
}

// Ping checks the address before it sends anything.
func TestPublicPingRefusesPrivate(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "localhost", "10.1.2.3"} {
		wantDown(t, publicRun(t, &Spec{Type: "ping", Params: map[string]string{"host": h}}), "refused")
	}
}

// Types that act on the probe's own machine or start processes that cannot
// be confined are refused for public runs without running.
func TestPublicRunRefusesUnconfinedTypes(t *testing.T) {
	old := runCmd
	defer func() { runCmd = old }()
	var ran atomic.Int32
	runCmd = func(context.Context, string, ...string) ([]byte, []byte, error) {
		ran.Add(1)
		return nil, nil, fmt.Errorf("ran")
	}
	for _, s := range []*Spec{
		{Type: "real-browser", Params: map[string]string{"url": "https://1.1.1.1/"}},
		{Type: "system-service", Params: map[string]string{"service": "ssh"}},
		{Type: "pm2", Params: map[string]string{"process": "x"}},
		{Type: "tailscale-ping", Params: map[string]string{"host": "1.1.1.1"}},
		{Type: "docker", Params: map[string]string{"container": "c"}},
		{Type: "push"},
	} {
		r := publicRun(t, s)
		if r.Status != Down || r.Reason != "refused" {
			t.Errorf("%s: %+v", s.Type, r)
		}
	}
	if ran.Load() != 0 {
		t.Fatalf("%d tools ran", ran.Load())
	}
}

// A probe behind an upstream proxy cannot tell where the proxy connects,
// so it takes no public runs.
func TestPublicRunRefusedBehindProxy(t *testing.T) {
	addr, hits := countingListener(t)
	via, _ := json.Marshal(map[string]any{"protocol": "socks", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": 1}}}})
	s := &Spec{ID: "p", Type: "tcp", Timeout: Duration(3 * time.Second), TCP: &TCPParams{Address: addr}}
	r := Run(context.Background(), s, &Env{Public: true, Via: via, Dial: (&net.Dialer{}).DialContext})
	wantDown(t, r, "unavailable")
	if hits.Load() != 0 {
		t.Fatal("connected")
	}
}

// xray's own dials (the outbound reaching its server) go through the guard
// as well: a server on loopback is refused, and nothing reaches it.
func TestPublicXrayRefusesPrivateServer(t *testing.T) {
	addr, hits := countingListener(t)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@" + host + ":" + portOf(t, addr) + "?type=tcp&security=none#x"
		r := publicRun(t, &Spec{Type: "xray", Xray: &XrayParams{Link: link, URL: "http://example.com/", HeavyEvery: -1}})
		wantDown(t, r, "refused")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("xray connected %d times to loopback", n)
	}
}

// The guard does not break xray: a server it treats as public is reached.
func TestPublicXrayReachesPublicServer(t *testing.T) {
	link := startVLESS(t)
	l := strings.TrimPrefix(link, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@")
	asPublic(t, l[:strings.Index(l, "?")])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	wantUp(t, publicRun(t, &Spec{Type: "xray", Timeout: Duration(10 * time.Second),
		Xray: &XrayParams{Link: link, URL: srv.URL + "/204", HeavyEvery: -1, Egress: new(bool)}}))
}

// hysteriaSpecs are public xray runs over Hysteria: xray-core keeps one QUIC
// client per server address for the whole process, so such a run could
// ride or set up the owner's own session. They are refused.
func hysteriaSpecs() map[string]*Spec {
	return map[string]*Spec{
		"hy2 link":       {Type: "xray", Xray: &XrayParams{Link: "hy2://pw@1.1.1.1:443?sni=x#h"}},
		"hysteria2 link": {Type: "xray", Xray: &XrayParams{Link: "hysteria2://pw@1.1.1.1:443?sni=x&obfs=salamander&obfs-password=p"}},
		"hysteria outbound": {Type: "xray", Xray: &XrayParams{Outbound: map[string]any{"protocol": "hysteria",
			"settings":       map[string]any{"address": "1.1.1.1", "port": 443, "version": 2},
			"streamSettings": map[string]any{"network": "hysteria", "hysteriaSettings": map[string]any{"version": 2, "auth": "pw"}}}}},
		"vless over hysteria transport": {Type: "xray", Xray: &XrayParams{Outbound: map[string]any{"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443,
				"users": []any{map[string]any{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}}}}},
			"streamSettings": map[string]any{"network": "Hysteria"}}}},
	}
}

func TestPublicTargetRefusesHysteria(t *testing.T) {
	for name, s := range hysteriaSpecs() {
		if err := PublicTarget(context.Background(), s, noResolve); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
}

// The runner refuses them too, before xray starts: the hub's check is not
// the only one.
func TestPublicRunRefusesHysteria(t *testing.T) {
	for name, s := range hysteriaSpecs() {
		r := publicRun(t, s)
		if r.Status != Down || r.Reason != "refused" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// A dial xray makes without naming an outbound (none carries a public run's
// tag) is not the public run's: it is neither judged nor counted against the
// run, so regular instances keep reaching private servers meanwhile.
func TestUnattributedDialNotJudged(t *testing.T) {
	addr, hits := countingListener(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	g := &dialGuard{}
	l, err := xray.ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.1.1.1:9?type=tcp&security=none#x")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xray.StartGuarded(l.Outbound, g.Allow)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	dest, err := xnet.ParseDestination("tcp:" + addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := internet.DialSystem(context.Background(), dest, nil)
	if err != nil {
		t.Fatalf("an unattributed private dial failed: %v", err)
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() == 0 || g.refused.Load() {
		t.Fatalf("connections %d, public run refused %v", hits.Load(), g.refused.Load())
	}
}
