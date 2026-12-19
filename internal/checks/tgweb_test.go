package checks

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestWebCapabilityVectors(t *testing.T) {
	// From tproxy-server PROTOCOL.md.
	for _, c := range []struct{ secret, want string }{
		{"000102030405060708090a0b0c0d0e0f", "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"},
		{"dd000102030405060708090a0b0c0d0e0f", "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"},
	} {
		b, _ := hex.DecodeString(c.secret)
		if got := webCapability(b, "proxy.example.com", ""); got != c.want {
			t.Errorf("%s: %s, want %s", c.secret, got, c.want)
		}
	}
}

func TestParseWebProxy(t *testing.T) {
	key, _ := hex.DecodeString("dd000102030405060708090a0b0c0d0e0f")
	b64 := base64.RawURLEncoding.EncodeToString(append([]byte{0x70}, key...))
	wp, err := parseWebProxy("tg://webproxy?server=Proxy.Example.com%2Fa_b%2Fc-1&secret=" + b64)
	if err != nil || wp.host != "proxy.example.com" || wp.path != "a_b/c-1" || wp.base() != "/a_b/c-1/" || wp.sec.Type != secretDD || len(wp.sec.Key) != 16 || !bytes.Equal(wp.secret, key) {
		t.Fatalf("%+v %v", wp, err)
	}
	if wp, err := parseWebProxy("https://t.me/webproxy?server=p.example.org&secret=000102030405060708090a0b0c0d0e0f"); err != nil || wp.path != "" || wp.sec.Type != secretPlain {
		t.Fatalf("t.me: %+v %v", wp, err)
	}
	for _, bad := range []string{
		"", "tg://proxy?server=a.b&port=443&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=1.2.3.4&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=a.b:8443&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=localhost&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=a.b%2F..%2Fx&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=a.b&secret=ee000102030405060708090a0b0c0d0e0f676f6f676c652e636f6d",
		"tg://webproxy?server=a.b&secret=0001",
	} {
		if _, err := parseWebProxy(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// fakeRelay is a minimal tproxy-server: decoy site, bridge page, session,
// HTTPS and WebSocket carriers; each stream goes to an MTProxy (fakeProxy).
type fakeRelay struct {
	t       *testing.T
	host    string
	path    string
	secret  []byte
	mtproxy string
	mode    string
	decoyX  string // appended to the decoy for a wrong capability (a leak)
	decoyN  int
	freeze  int // the site page stops after this many bytes

	mu        sync.Mutex
	n         int
	bootstrap map[string]bool
	sessions  map[string]*relaySess
}

type relaySess struct {
	mu     sync.Mutex
	conns  map[uint32]net.Conn
	queue  []byte
	wake   chan struct{}
	cursor int
}

func (f *fakeRelay) base() string {
	if f.path == "" {
		return "/"
	}
	return "/" + f.path + "/"
}

func (f *fakeRelay) token(prefix string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	s := fmt.Sprintf("%s%d", prefix, f.n)
	return s + strings.Repeat("x", 43-len(s))
}

func (f *fakeRelay) site(w http.ResponseWriter, extra string) {
	page := "<html><body>VideoFinder" + strings.Repeat(".", f.decoyN) + extra + "</body></html>"
	if f.freeze > 0 {
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.WriteHeader(200)
		w.Write([]byte(page[:f.freeze]))
		w.(http.Flusher).Flush()
		time.Sleep(3 * time.Second)
		return
	}
	io.WriteString(w, page)
}

func (s *relaySess) push(fr []byte) {
	s.mu.Lock()
	s.queue = append(s.queue, fr...)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *relaySess) take(wait time.Duration) []byte {
	deadline := time.After(wait)
	for {
		s.mu.Lock()
		if len(s.queue) > 0 {
			b := s.queue
			s.queue = nil
			s.mu.Unlock()
			return b
		}
		s.mu.Unlock()
		select {
		case <-s.wake:
		case <-deadline:
			return nil
		}
	}
}

// up applies client frames: OPEN dials the MTProxy, DATA is relayed.
func (f *fakeRelay) up(s *relaySess, batch []byte) error {
	fs, err := parseWebFrames(batch)
	if err != nil {
		return err
	}
	for _, fr := range fs {
		switch fr.typ {
		case wfOpen:
			c, err := net.Dial("tcp", f.mtproxy)
			if err != nil {
				return err
			}
			s.mu.Lock()
			s.conns[fr.stream] = c
			s.mu.Unlock()
			go func(id uint32) {
				buf := make([]byte, 16<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						s.push(webFrame(wfData, id, append([]byte(nil), buf[:n]...)))
					}
					if err != nil {
						s.push(webFrame(wfClose, id, nil))
						return
					}
				}
			}(fr.stream)
		case wfData:
			s.mu.Lock()
			c := s.conns[fr.stream]
			s.mu.Unlock()
			if c == nil {
				return fmt.Errorf("DATA before OPEN on %d", fr.stream)
			}
			c.Write(fr.payload)
		case wfClose:
			s.mu.Lock()
			if c := s.conns[fr.stream]; c != nil {
				c.Close()
			}
			s.mu.Unlock()
		}
	}
	return nil
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	base := f.base()
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	sess := f.sessions[auth]
	f.mu.Unlock()
	switch {
	case r.Method == "GET" && r.URL.Path == base:
		if r.URL.RawQuery == "" {
			f.site(w, "")
			return
		}
		if r.URL.Query().Get("bridge") != webCapability(f.secret, f.host, f.path) {
			f.site(w, f.decoyX)
			return
		}
		b := f.token("b")
		f.mu.Lock()
		f.bootstrap[b] = true
		f.mu.Unlock()
		fmt.Fprintf(w, `<script nonce="x">(()=>{const relayBase="https://%s%s",bootstrap="%s",carrierMode="%s";})()</script>`, f.host, base, b, f.mode)
	case r.Method == "POST" && r.URL.Path == base+"api/v1/session":
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		ok := f.bootstrap[auth] && bytes.Equal(body, webFrame(wfHello, 0, []byte{1})) && r.Header.Get("Content-Type") == "application/octet-stream"
		delete(f.bootstrap, auth)
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		tok := f.token("t")
		f.mu.Lock()
		f.sessions[tok] = &relaySess{conns: map[uint32]net.Conn{}, wake: make(chan struct{}, 1)}
		f.mu.Unlock()
		w.Header().Set("X-Session-Token", tok)
		w.Header().Set("X-Carrier-Mode", f.mode)
		w.Header().Set("X-Down-Cursor", "0")
		w.Write(webFrame(wfWelcome, 0, nil))
	case r.Method == "POST" && r.URL.Path == base+"api/v1/up":
		body, _ := io.ReadAll(r.Body)
		if sess == nil || f.up(sess, body) != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Up-Ack", r.Header.Get("X-Up-Seq"))
		w.WriteHeader(204)
	case r.Method == "POST" && r.URL.Path == base+"api/v1/down":
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		b := sess.take(2 * time.Second)
		sess.mu.Lock()
		sess.cursor++
		w.Header().Set("X-Down-Cursor", strconv.Itoa(sess.cursor))
		sess.mu.Unlock()
		if b == nil {
			w.WriteHeader(204)
			return
		}
		w.Write(b)
	case r.Method == "GET" && r.URL.Path == base+"api/v1/ws":
		tok := strings.TrimPrefix(r.Header.Get("Sec-WebSocket-Protocol"), "tproxy-v1.")
		f.mu.Lock()
		sess = f.sessions[tok]
		f.mu.Unlock()
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"tproxy-v1." + tok}})
		if err != nil {
			return
		}
		ctx := r.Context()
		go func() {
			for ctx.Err() == nil {
				if b := sess.take(time.Second); b != nil {
					c.Write(ctx, websocket.MessageBinary, b)
				}
			}
		}()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			f.up(sess, b)
		}
	case r.Method == "DELETE" && r.URL.Path == base+"api/v1/session":
		w.WriteHeader(204)
	default:
		http.NotFound(w, r)
	}
}

func startRelay(t *testing.T, sec *mtSecret, mode string) (*fakeRelay, *Env) {
	dc := startFakeDC(t, "")
	px := startFakeProxy(t, sec, dc.addr, "")
	key := sec.Key
	if sec.Type == secretDD {
		key = append([]byte{0xdd}, sec.Key...)
	}
	f := &fakeRelay{t: t, host: "storage.example.com", path: "EGl1secret", secret: key, mtproxy: px.addr, mode: mode, decoyN: 40000,
		bootstrap: map[string]bool{}, sessions: map[string]*relaySess{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	old := webRoots
	webRoots = roots
	t.Cleanup(func() { webRoots = old })
	addr := srv.Listener.Addr().String()
	env := &Env{Dial: func(ctx context.Context, network, a string) (net.Conn, error) {
		if a != f.host+":443" {
			return nil, fmt.Errorf("dialled %s", a)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	return f, env
}

func webLink(f *fakeRelay) string {
	return "tg://webproxy?server=" + f.host + "%2F" + f.path + "&secret=" + base64.RawURLEncoding.EncodeToString(append([]byte{0x70}, f.secret...))
}

func runWeb(t *testing.T, env *Env, p map[string]string) Result {
	t.Helper()
	s := &Spec{ID: "w", Type: "tgweb", Params: p, Timeout: Duration(15 * time.Second)}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), s, env)
}

// The whole client path: decoy, bridge, session, carrier, every DC with an
// auth key and a ping.
func TestTGWebEndToEnd(t *testing.T) {
	for _, mode := range []string{"https", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			f, env := startRelay(t, &mtSecret{Type: secretDD, Key: bytes.Repeat([]byte{7}, 16)}, mode)
			link := webLink(f)
			r := runWeb(t, env, map[string]string{"link": link})
			if r.Status != Up || r.Info["carrier"] != mode || r.Info["decoy"] != "same" || strings.Count(r.Info["dc_ms"], ":") != 5 || r.Info["session"] != "new" {
				t.Fatalf("%+v", r)
			}
			if strings.Contains(r.Error+fmt.Sprint(r.Info), f.path) {
				t.Fatalf("base path leaked: %+v", r)
			}
			r = runWeb(t, env, map[string]string{"link": link, "dc": "2", "rounds": "50", "session": "respq"})
			if r.Status != Up || r.Info["dc"] != "2" || r.Bytes < 4000 {
				t.Fatalf("rounds: %+v", r)
			}
		})
	}
}

func TestTGWebFailures(t *testing.T) {
	sec := &mtSecret{Type: secretPlain, Key: bytes.Repeat([]byte{3}, 16)}
	f, env := startRelay(t, sec, "https")
	t.Run("wrong secret gets the site", func(t *testing.T) {
		wrong := strings.Replace(webLink(f), "&secret=", "&secret=0f0e0d0c0b0a09080706050403020100&x=", 1)
		r := runWeb(t, env, map[string]string{"link": wrong})
		if r.Status != Down || r.Reason != "secret" || strings.Contains(r.Error, f.path) {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a decoy that differs", func(t *testing.T) {
		f.decoyX = "<!-- relay -->"
		defer func() { f.decoyX = "" }()
		r := runWeb(t, env, map[string]string{"link": webLink(f), "session": "respq", "dc": "1", "decoy_bytes": "100000"})
		if r.Status != Up || r.Info["decoy"] != "differs" {
			t.Fatalf("report: %+v", r)
		}
		r = runWeb(t, env, map[string]string{"link": webLink(f), "decoy": "strict", "dc": "1", "decoy_bytes": "100000"})
		if r.Status != Down || r.Reason != "decoy" {
			t.Fatalf("strict: %+v", r)
		}
	})
	t.Run("the site page freezes", func(t *testing.T) {
		f.freeze = 16384
		defer func() { f.freeze = 0 }()
		r := runWeb(t, env, map[string]string{"link": webLink(f), "stall_ms": "1000", "dc": "1"})
		if r.Status != Down || r.Reason != "stalled" || r.Bytes != 16384 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("burst", func(t *testing.T) {
		r := runWeb(t, env, map[string]string{"link": webLink(f), "parallel": "4", "decoy": "off", "session": "respq", "dc": "2"})
		if r.Status != Up || r.Info["burst"] != "4/4" {
			t.Fatalf("%+v", r)
		}
	})
}

// The proxy is sent a key derived from the secret: a server whose
// certificate does not verify must not get it.
func TestTGWebRefusesBadCertificate(t *testing.T) {
	var got atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1) }))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	env := &Env{Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	for _, hello := range []string{"chrome", "go"} {
		resp, err := webClient(env, "storage.example.com", hello).Get("https://storage.example.com/")
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: an unverified certificate was accepted", hello)
		}
	}
	if got.Load() != 0 {
		t.Fatal("a request reached a server with a bad certificate")
	}
}
