package checks

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func reachSpec(host, port string, p map[string]string) *Spec {
	params := map[string]string{"host": host, "port": port}
	for k, v := range p {
		params[k] = v
	}
	return &Spec{Type: "reach", Params: params, Timeout: Duration(4 * time.Second)}
}

// Full SSH: banner, key exchange, host key and the encrypted "none" auth
// round trip; a pinned host key that differs is its own failure.
func TestReachSSH(t *testing.T) {
	h, p, fp := sftpServer(t, "pw", nil, false)
	r := runSpec(t, reachSpec(h, p, nil))
	if r.Status != Up || r.Info["host_key"] != fp || !strings.HasPrefix(r.Info["banner"], "SSH-2.0-") {
		t.Fatalf("ssh: %+v", r)
	}
	r = runSpec(t, reachSpec(h, p, map[string]string{"host_key": "SHA256:AAAA"}))
	if r.Status != Down || r.Reason != "host_key" {
		t.Fatalf("pinned key: %+v", r)
	}
	r = runSpec(t, reachSpec(h, p, map[string]string{"host_key": fp}))
	if r.Status != Up {
		t.Fatalf("matching pin: %+v", r)
	}
}

// What a DPI ban looks like: the TCP handshake passes, nothing comes back.
// nc -z calls it open; reach calls it a stall at the handshake.
func TestReachBlackholeAfterConnect(t *testing.T) {
	h, p := tcpServer(t, func(c net.Conn) { time.Sleep(3 * time.Second) })
	if r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "connect"})); r.Status != Up {
		t.Fatalf("connect: %+v", r)
	}
	s := reachSpec(h, p, map[string]string{"mode": "ssh"})
	s.Timeout = Duration(1500 * time.Millisecond)
	r := runSpec(t, s)
	if r.Status != Down || r.Info["stage"] != "handshake" || r.Reason != "stalled" {
		t.Fatalf("ssh into a blackhole: %+v", r)
	}
	s = reachSpec(h, p, map[string]string{"mode": "banner", "stall_ms": "800"})
	if r := runSpec(t, s); r.Status != Down || r.Info["stage"] != "handshake" {
		t.Fatalf("banner from a blackhole: %+v", r)
	}
}

// A closed port fails at connect, refused: the server is down, not banned.
func TestReachRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "ssh"}))
	if r.Status != Down || r.Reason != "refused" || r.Info["stage"] != "connect" {
		t.Fatalf("refused: %+v", r)
	}
}

// freezeServer answers a GET with a big body but stops after cut bytes,
// keeping the connection open: the ~16 KB freeze.
func freezeServer(t *testing.T, size, cut int) (string, string) {
	return tcpServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		body := strings.Repeat("x", size)
		resp := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(size) + "\r\n\r\n" + body
		if cut > 0 && cut < len(resp) {
			c.Write([]byte(resp[:cut]))
			time.Sleep(3 * time.Second)
			return
		}
		c.Write([]byte(resp))
	})
}

func TestReachHTTPFreeze(t *testing.T) {
	h, p := freezeServer(t, 64<<10, 0)
	r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "http"}))
	if r.Status != Up || r.Bytes < 32768 || !strings.Contains(r.Info["status"], "200") {
		t.Fatalf("full answer: %+v", r)
	}
	h, p = freezeServer(t, 64<<10, 16<<10)
	r = runSpec(t, reachSpec(h, p, map[string]string{"mode": "http", "stall_ms": "700"}))
	if r.Status != Down || r.Reason != "stalled" || r.Info["stage"] != "data" || r.Bytes != 16<<10 {
		t.Fatalf("frozen at 16 KB: %+v", r)
	}
	// A short page that ends is a whole answer, not a freeze.
	h, p = freezeServer(t, 500, 0)
	if r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "http"})); r.Status != Up {
		t.Fatalf("short page: %+v", r)
	}
}

// TLS with a browser hello, then data past min_bytes; the certificate is
// not judged (Reality nodes show someone else's).
func TestReachTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("y", 40<<10))
	}))
	defer srv.Close()
	h, p, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	for _, hello := range []string{"chrome", "firefox", "go"} {
		r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "tls", "sni": "example.com", "hello": hello}))
		if r.Status != Up || r.Bytes < 32768 || r.Phases["tls"] == 0 {
			t.Fatalf("%s: %+v", hello, r)
		}
	}
}

func TestReachBanner(t *testing.T) {
	h, p := tcpServer(t, func(c net.Conn) {
		c.Write([]byte("220 mail.example ESMTP\r\n"))
		time.Sleep(200 * time.Millisecond)
	})
	r := runSpec(t, reachSpec(h, p, map[string]string{"mode": "banner"}))
	if r.Status != Up || r.Info["banner"] != "220 mail.example ESMTP" {
		t.Fatalf("banner: %+v", r)
	}
}

func TestReachValidation(t *testing.T) {
	for _, p := range []map[string]string{{"mode": "ping"}, {"host_key": "abc"}, {"min_bytes": "-1"}} {
		s := reachSpec("h", "22", p)
		s.ID = "c"
		if err := s.Validate(); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
}
