package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
)

// A checker behind a router that sends foreign traffic through a VPN looks
// different to a domestic service than to a global one. The agent asks both
// groups and reports every distinct answer with its group; the old field
// stays the first global answer for hubs that know nothing else. Yandex
// answers with a JSON string, RU-CENTER with an HTML page that has the
// address alone on a line.
func TestAgentAsksBothGroups(t *testing.T) {
	serve := func(body string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		t.Cleanup(s.Close)
		return s
	}
	yandex := serve(`"203.0.113.7"`)
	nic := serve("<html>\n<p class=\"ip-value\">\n    203.0.113.7 \n</p>\n</html>\n")
	trace := serve("fl=1\nip=198.51.100.9\nloc=ES\n")
	bare := serve("198.51.100.9\n")
	other := serve("192.0.2.44\n")
	localhost := serve(`"127.0.0.1"`) // what Yandex tells clients abroad
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 502) }))
	defer down.Close()

	for _, tc := range []struct {
		name          string
		local, global []string
		want          []proto.PublicIP
		wantOld       string
	}{
		{"split", []string{yandex.URL, nic.URL}, []string{trace.URL, bare.URL},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "198.51.100.9"},
		{"services disagree within a group", []string{yandex.URL}, []string{down.URL, other.URL, trace.URL},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}, {IP: "192.0.2.44", Group: proto.PublicIPGlobal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "192.0.2.44"},
		{"same address both ways", []string{bare.URL}, []string{trace.URL},
			[]proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPLocal}, {IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "198.51.100.9"},
		{"domestic services off", nil, []string{trace.URL},
			[]proto.PublicIP{{IP: "198.51.100.9", Group: proto.PublicIPGlobal}}, "198.51.100.9"},
		{"no global answer", []string{localhost.URL, yandex.URL}, []string{down.URL},
			[]proto.PublicIP{{IP: "203.0.113.7", Group: proto.PublicIPLocal}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newUpdateHub(t, nil, "")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			a := New(ctx, Config{HubURL: hub.srv.URL, Token: "t", MetricsInterval: -1, StateDir: t.TempDir(),
				PublicIPURLs: tc.global, LocalIPURLs: tc.local}, slog.New(slog.DiscardHandler))
			go a.Run(ctx)
			hello := <-hub.hello
			if !slices.Equal(hello.PublicIPs, tc.want) {
				t.Errorf("public ips %+v, want %+v", hello.PublicIPs, tc.want)
			}
			if hello.PublicIP != tc.wantOld {
				t.Errorf("old public ip %q, want %q", hello.PublicIP, tc.wantOld)
			}
		})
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
// off; unset, the defaults stay.
func TestLocalIPURLsFromEnv(t *testing.T) {
	for _, tc := range []struct {
		v    string
		set  bool
		want []string
	}{
		{"", false, DefaultLocalIPURLs},
		{"", true, nil},
		{"https://a.example/ip, https://b.example/ip,", true, []string{"https://a.example/ip", "https://b.example/ip"}},
	} {
		got := LocalIPURLs(func(string) (string, bool) { return tc.v, tc.set })
		if !slices.Equal(got, tc.want) {
			t.Errorf("env %q set=%v: %v, want %v", tc.v, tc.set, got, tc.want)
		}
	}
}
