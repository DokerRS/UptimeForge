package checks

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// The Telegram WEB proxy (tg://webproxy, Telegram Desktop 7.1+): MTProto
// carried over HTTPS to a site on 443 that looks like any other. The client
// opens https://H/<base>/?bridge=<capability> in a hidden WebView, where
// capability = base64url(HMAC-SHA256(secret, "tdesktop-web-proxy-bridge-v1\n"+H))
// (v2 adds "\n"+base for a base path); anything else gets the decoy site. The
// bridge page holds a bootstrap token, traded for a session (POST
// api/v1/session with a HELLO frame); streams then go as frames over HTTPS
// long polls or a WebSocket, and each stream is exactly the obfuscated2 bytes
// a client would send an MTProxy. This check does all of it, as the client
// does, and asks each DC for resPQ, then an auth key and a ping.

func init() {
	registerType(TypeInfo{
		Type: "tgweb", Category: "network",
		Fields: []Field{
			{Name: "link", Kind: "password", Secret: true},
			{Name: "dc", Kind: "number", Default: "0"},
			{Name: "session", Kind: "select", Default: "full", Options: []string{"full", "respq"}},
			{Name: "carrier", Kind: "select", Default: "auto", Options: []string{"auto", "https", "websocket"}, Advanced: true},
			{Name: "hello", Kind: "select", Default: "chrome", Options: []string{"chrome", "firefox", "safari", "go"}, Advanced: true},
			{Name: "decoy", Kind: "select", Default: "report", Options: []string{"report", "strict", "off"}, Advanced: true},
			{Name: "decoy_path", Kind: "text", Advanced: true},
			{Name: "decoy_bytes", Kind: "number", Default: "32768", Advanced: true},
			{Name: "rounds", Kind: "number", Default: "1", Advanced: true},
			{Name: "parallel", Kind: "number", Default: "1", Advanced: true},
			{Name: "stall_ms", Kind: "number", Default: "8000", Advanced: true},
		},
		target: func(p map[string]string) string {
			if wp, err := parseWebProxy(p["link"]); err == nil {
				return wp.host
			}
			return ""
		},
		validate: func(p params) error {
			if _, err := parseWebProxy(p["link"]); err != nil {
				return err
			}
			for _, f := range []struct {
				name     string
				min, max int
			}{{"dc", -10005, 10005}, {"decoy_bytes", 0, 64 << 20}, {"rounds", 1, 1000}, {"parallel", 1, 16}, {"stall_ms", 0, 120000}} {
				if v, ok := p[f.name]; ok && v != "" {
					n, err := strconv.Atoi(v)
					if err != nil || n < f.min || n > f.max {
						return fmt.Errorf("%s must be %d…%d", f.name, f.min, f.max)
					}
				}
			}
			if dp := p["decoy_path"]; dp != "" && (!strings.HasPrefix(dp, "/") || strings.ContainsAny(dp, " \r\n?#")) {
				return errors.New("decoy_path must be a path like /assets/app.js")
			}
			return nil
		},
	}, checkTGWeb)
}

// webProxy is a parsed tg://webproxy link.
type webProxy struct {
	host   string // canonical lowercase host name
	path   string // base path without slashes, "" for none
	secret []byte // 16 bytes or dd+16: the HMAC key
	sec    *mtSecret
}

var (
	webPathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(/[A-Za-z0-9][A-Za-z0-9_-]*)*$`)
	webHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// The bridge page carries its bootstrap token as a JSON string.
	// tproxy-server writes `bootstrap="…"`; other servers may use JSON or
	// object syntax.
	webBootstrapRe = regexp.MustCompile(`bootstrap["']?\s*[:=]\s*["']([A-Za-z0-9_-]{43})["']`)
)

// parseWebProxy reads tg://webproxy?server=H[/P]&secret=S or the same as an
// https://t.me/webproxy link.
func parseWebProxy(link string) (*webProxy, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, errors.New("link is required: tg://webproxy?server=…&secret=…")
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, errors.New("link: not a URL")
	}
	switch {
	case u.Scheme == "tg" && (u.Host == "webproxy" || u.Opaque == "webproxy"):
	case (u.Scheme == "https" || u.Scheme == "http") && (u.Host == "t.me" || u.Host == "telegram.me") && u.Path == "/webproxy":
	default:
		return nil, errors.New("link: want tg://webproxy?… or https://t.me/webproxy?…")
	}
	q := u.Query()
	server := strings.Trim(strings.TrimSpace(q.Get("server")), "/")
	host, path, _ := strings.Cut(server, "/")
	host = strings.ToLower(host)
	if !webHostRe.MatchString(host) || len(host) > 253 || net.ParseIP(host) != nil {
		return nil, errors.New("link: server must be a host name (no port, no IP)")
	}
	if last := host[strings.LastIndexByte(host, '.')+1:]; strings.Trim(last, "0123456789") == "" {
		return nil, errors.New("link: server must be a host name (no port, no IP)")
	}
	if path != "" && (len(path) > 128 || !webPathRe.MatchString(path)) {
		return nil, errors.New("link: bad base path in server")
	}
	secret, err := decodeWebSecret(q.Get("secret"))
	if err != nil {
		return nil, err
	}
	sec := &mtSecret{Type: secretPlain, Key: secret}
	if len(secret) == 17 {
		sec = &mtSecret{Type: secretDD, Key: secret[1:]}
	}
	return &webProxy{host: host, path: path, secret: secret, sec: sec}, nil
}

// decodeWebSecret takes hex or base64url, 16 bytes or dd+16, optionally behind
// a 0x70 marker byte (the base-path link form).
func decodeWebSecret(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	var b []byte
	if h, err := hex.DecodeString(s); err == nil && len(s)%2 == 0 {
		b = h
	} else if d, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		b = d
	} else if d, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		b = d
	} else {
		return nil, errors.New("link: secret is neither hex nor base64")
	}
	if len(b) >= 17 && b[0] == 0x70 {
		b = b[1:]
	}
	switch {
	case len(b) == 16:
	case len(b) == 17 && b[0] == 0xdd:
	case len(b) > 0 && b[0] == 0xee:
		return nil, errors.New("link: ee (fake-TLS) secrets are for tg://proxy, not webproxy")
	default:
		return nil, fmt.Errorf("link: secret must be 16 bytes or dd+16, got %d", len(b))
	}
	return b, nil
}

// base is the site path the proxy lives under: "/" or "/P/".
func (w *webProxy) base() string {
	if w.path == "" {
		return "/"
	}
	return "/" + w.path + "/"
}

func webCapability(secret []byte, host, path string) string {
	ctx := "tdesktop-web-proxy-bridge-v1\n" + host
	if path != "" {
		ctx = "tdesktop-web-proxy-bridge-v2\n" + host + "\n" + path
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ctx))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (w *webProxy) capability() string { return webCapability(w.secret, w.host, w.path) }

// Frames of the relay protocol: type u8 | stream u24 BE | length u32 BE | payload.
const (
	wfOpen    = 0x01
	wfData    = 0x02
	wfClose   = 0x03
	wfWindow  = 0x04
	wfPing    = 0x05
	wfPong    = 0x06
	wfHello   = 0x10
	wfWelcome = 0x11
	wfBye     = 0x1f

	wfMaxData = 64 << 10
)

func webFrame(typ byte, stream uint32, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	b[0] = typ
	b[1], b[2], b[3] = byte(stream>>16), byte(stream>>8), byte(stream)
	binary.BigEndian.PutUint32(b[4:], uint32(len(payload)))
	return append(b, payload...)
}

type webFrameT struct {
	typ     byte
	stream  uint32
	payload []byte
}

func parseWebFrames(b []byte) ([]webFrameT, error) {
	var out []webFrameT
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, errors.New("truncated frame header")
		}
		n := binary.BigEndian.Uint32(b[4:])
		if n > 1<<20 || int(n) > len(b)-8 {
			return nil, fmt.Errorf("bad frame length %d", n)
		}
		out = append(out, webFrameT{b[0], uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), b[8 : 8+n]})
		b = b[8+n:]
	}
	return out, nil
}

// webUA is what the WebView of Telegram Desktop sends.
const webUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

// webRoots verifies WEB proxy certificates (nil: the system's; tests set it).
var webRoots *x509.CertPool

// webClient speaks HTTP/1.1 through the probe's dialer with a browser hello.
func webClient(env *Env, host, hello string) *http.Client {
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			c, err := env.Dial(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			// The proxy gets a key derived from the secret: only a server
			// with a valid certificate for the host may see it.
			tc, err := browserTLS(ctx, c, host, hello, &tlsVerify{Roots: webRoots})
			if err != nil {
				c.Close()
				return nil, fmt.Errorf("TLS: %w", err)
			}
			return tc, nil
		},
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:    true,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 40 * time.Second,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// webErr keeps URLs (which hold the base path and the capability) out of errors.
func webErr(step string, err error) error {
	return fmt.Errorf("%s: %w", step, plainErr(err))
}

// readStalling reads up to max bytes of body; silence longer than stall is a freeze.
func readStalling(body io.ReadCloser, max int64, stall time.Duration) ([]byte, error) {
	if stall <= 0 {
		stall = 8 * time.Second
	}
	var buf bytes.Buffer
	var mu sync.Mutex
	froze := false
	t := time.AfterFunc(stall, func() {
		mu.Lock()
		froze = true
		mu.Unlock()
		body.Close()
	})
	defer t.Stop()
	chunk := make([]byte, 32<<10)
	for int64(buf.Len()) < max {
		n, err := body.Read(chunk[:min(int64(len(chunk)), max-int64(buf.Len()))])
		buf.Write(chunk[:n])
		if n > 0 {
			t.Reset(stall)
		}
		if err == io.EOF {
			return buf.Bytes(), nil
		}
		if err != nil {
			mu.Lock()
			f := froze
			mu.Unlock()
			if f {
				return buf.Bytes(), fmt.Errorf("stalled after %d bytes", buf.Len())
			}
			return buf.Bytes(), err
		}
	}
	return buf.Bytes(), nil
}

type webOpts struct {
	dc       int
	full     bool
	carrier  string
	hello    string
	decoy    string
	decoyP   string
	decoyN   int64
	rounds   int
	parallel int
	stall    time.Duration
}

func checkTGWeb(ctx context.Context, s *Spec, env *Env) Result {
	p := paramsOf(s)
	wp, err := parseWebProxy(p["link"])
	if err != nil {
		return fail("config", err)
	}
	o := webOpts{dc: p.int("dc"), full: p["session"] != "respq", carrier: cmp.Or(p["carrier"], "auto"), hello: cmp.Or(p["hello"], "chrome"),
		decoy: cmp.Or(p["decoy"], "report"), decoyP: p["decoy_path"], decoyN: 32768, rounds: max(1, p.int("rounds")), parallel: max(1, min(16, p.int("parallel"))),
		stall: time.Duration(cmp.Or(p.int("stall_ms"), 8000)) * time.Millisecond}
	if v, ok := p["decoy_bytes"]; ok && v != "" {
		o.decoyN = int64(p.int("decoy_bytes"))
	}
	if o.parallel == 1 {
		return webRun(ctx, wp, env, o, true)
	}
	// A burst: as many sessions at once as a client opening chats does; DPI
	// that counts TLS connections to one address shows here.
	rs := make([]Result, o.parallel)
	var wg sync.WaitGroup
	for i := range rs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs[i] = webRun(ctx, wp, env, o, i == 0)
		}()
	}
	wg.Wait()
	ok, worst := 0, -1
	for i, r := range rs {
		switch {
		case r.Status != Down:
			ok++
			if worst < 0 || rs[worst].Status != Down && r.LatencyMS > rs[worst].LatencyMS {
				worst = i
			}
		case worst < 0 || rs[worst].Status != Down:
			worst = i
		}
	}
	r := rs[worst]
	r.Info["burst"] = fmt.Sprintf("%d/%d", ok, o.parallel)
	return r
}

// webRun is one client: decoy, bridge, session, carrier and the DCs.
func webRun(ctx context.Context, wp *webProxy, env *Env, o webOpts, decoy bool) Result {
	r := Result{Phases: map[string]float64{}, Info: map[string]string{"secret_type": wp.sec.Type}}
	down := func(reason string, err error) Result {
		r.Status, r.Reason, r.Error = Down, reason, err.Error()
		return r
	}
	start := time.Now()
	hc := webClient(env, wp.host, o.hello)
	defer hc.CloseIdleConnections()
	origin := "https://" + wp.host
	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", origin+path, nil)
		req.Header.Set("User-Agent", webUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		return hc.Do(req)
	}

	// The decoy: without the capability, and with a wrong one, the site must
	// answer the same, as any site would.
	if decoy && o.decoy != "off" {
		t := time.Now()
		resp, err := get(cmp.Or(o.decoyP, wp.base()))
		if err != nil {
			return down(reasonOf(ctx, err), webErr("site", err))
		}
		r.Phases["connect"] = ms(time.Since(t))
		body, err := readStalling(resp.Body, o.decoyN, o.stall)
		resp.Body.Close()
		r.Bytes = int64(len(body))
		r.Info["decoy_status"] = strconv.Itoa(resp.StatusCode)
		if err != nil {
			r.Info["stage"] = "data"
			return down("stalled", fmt.Errorf("site page: %w (the ~16 KB freeze?)", err))
		}
		r.Phases["site"] = ms(time.Since(t))
		if o.decoyP == "" {
			wrong := make([]byte, 17)
			rand.Read(wrong)
			resp2, err := get(wp.base() + "?bridge=" + webCapability(wrong, wp.host, wp.path))
			if err != nil {
				return down(reasonOf(ctx, err), webErr("site", err))
			}
			body2, _ := readStalling(resp2.Body, o.decoyN, o.stall)
			resp2.Body.Close()
			same := resp.StatusCode == resp2.StatusCode && sha256.Sum256(body) == sha256.Sum256(body2)
			r.Info["decoy"] = map[bool]string{true: "same", false: "differs"}[same]
			if !same && o.decoy == "strict" {
				return down("decoy", fmt.Errorf("a wrong capability gets %d, the site %d: the proxy can be told from a plain site", resp2.StatusCode, resp.StatusCode))
			}
		}
	}

	// The bridge page.
	t := time.Now()
	resp, err := get(wp.base() + "?bridge=" + wp.capability())
	if err != nil {
		return down(reasonOf(ctx, err), webErr("bridge", err))
	}
	page, _ := readStalling(resp.Body, 1<<20, o.stall)
	resp.Body.Close()
	m := webBootstrapRe.FindSubmatch(page)
	if resp.StatusCode != 200 || m == nil {
		return down("secret", fmt.Errorf("no bridge page (HTTP %d): wrong secret, host or base path, or not a WEB proxy", resp.StatusCode))
	}
	r.Phases["bridge"] = ms(time.Since(t))

	// The session.
	t = time.Now()
	ws := &webSession{ctx: ctx, hc: hc, origin: origin, base: wp.base(), streams: map[uint32]*webStream{}}
	if err := ws.create(string(m[1])); err != nil {
		return down(cmp.Or(webReason(err), "handshake"), err)
	}
	defer ws.close()
	r.Phases["session"] = ms(time.Since(t))
	mode := ws.mode
	switch o.carrier {
	case "https", "websocket":
		mode = o.carrier
	}
	if err := ws.start(mode); err != nil {
		return down(cmp.Or(webReason(err), "handshake"), err)
	}
	r.Info["carrier"] = mode

	// The DCs, each on its own stream, as the client does.
	px := &mtProxy{addr: "web:" + wp.host + "/" + webPathTag(wp.path), sec: wp.sec}
	dcs := mtprotoDCs
	if o.dc != 0 {
		dcs = []int{o.dc}
	}
	rs := make([]Result, len(dcs))
	var wg sync.WaitGroup
	for i, dc := range dcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs[i] = webDC(ctx, ws, px, dc, o)
		}()
	}
	wg.Wait()
	var out Result
	if len(dcs) == 1 {
		out = rs[0]
	} else {
		out = mergeDCs(rs)
	}
	for k, v := range r.Phases {
		out.Phases[k] = v
	}
	for k, v := range r.Info {
		out.Info[k] = v
	}
	out.Bytes += r.Bytes + ws.bytes()
	if out.Status != Down {
		out.LatencyMS = ms(time.Since(start))
	}
	return out
}

// webDC asks one DC through a stream: resPQ, then (full) an auth key and an
// encrypted ping; rounds > 1 repeats req_pq_multi to move more data.
func webDC(ctx context.Context, ws *webSession, px *mtProxy, dc int, o webOpts) Result {
	r := Result{Phases: map[string]float64{}, Info: map[string]string{"dc": strconv.Itoa(dc)}}
	down := func(reason string, err error) Result {
		r.Status, r.Reason, r.Error = Down, reason, err.Error()
		return r
	}
	st := ws.open()
	defer func() { st.Close() }()
	mc := newMTConn(st, px.sec, dc)
	t := time.Now()
	var first []byte
	for i := 0; i < o.rounds; i++ {
		nonce := make([]byte, 16)
		rand.Read(nonce)
		if err := mc.send(reqPQMulti(nonce)); err != nil {
			return down(reasonOf(ctx, err), err)
		}
		resp, err := mc.recv()
		if err != nil {
			reason := "handshake"
			if i > 0 {
				reason = "stalled"
			}
			return down(reason, fmt.Errorf("no resPQ from DC %d (round %d): %w", dc, i+1, cmp.Or(ctx.Err(), err)))
		}
		if err := checkResPQ(resp, nonce); err != nil {
			return down("handshake", err)
		}
		if first == nil {
			first = resp
			r.Phases["rtt"] = ms(time.Since(t))
		}
	}
	if !o.full {
		r.LatencyMS = ms(time.Since(t))
		return r
	}
	key := mtSessionKey(px, dc)
	for again := true; ; again = false {
		kept := loadMTSession(key)
		var sess mtSession
		if kept != nil {
			sess = *kept
			r.Info["session"] = "kept"
		} else {
			// createAuthKey answers the last resPQ, so a fresh one when more
			// than one went before.
			var info *resPQInfo
			var err error
			if first != nil && o.rounds == 1 {
				info, err = parseResPQ(first)
			} else {
				info, err = webResPQ(mc)
			}
			if err != nil {
				return down("handshake", fmt.Errorf("DC %d: %w", dc, cmp.Or(ctx.Err(), err)))
			}
			first = nil
			ta := time.Now()
			made, err := createAuthKey(ctx, mc, &mtMsgIDs{}, info, dc)
			if err != nil {
				return down("handshake", fmt.Errorf("DC %d answered resPQ, but no auth key was made through the proxy: %w", dc, cmp.Or(ctx.Err(), err)))
			}
			r.Phases["auth"] = ms(time.Since(ta))
			sess = *made
			r.Info["session"] = "new"
		}
		tp := time.Now()
		if err := pingSession(mc, &sess); err != nil {
			if errors.Is(err, errAuthKeyUnknown) && kept != nil {
				dropMTSession(key)
				if again {
					// A key the DC forgot: it hangs up, so a new stream and a new key.
					st.Close()
					st = ws.open()
					mc = newMTConn(st, px.sec, dc)
					first = nil
					continue
				}
			}
			return down("handshake", fmt.Errorf("DC %d: no pong to an encrypted ping through the proxy: %w", dc, cmp.Or(ctx.Err(), err)))
		}
		storeMTSession(key, &sess)
		r.Phases["ping"] = ms(time.Since(tp))
		r.LatencyMS = ms(time.Since(t))
		return r
	}
}

// webResPQ asks for one more resPQ on an open stream.
func webResPQ(mc *mtConn) (*resPQInfo, error) {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	if err := mc.send(reqPQMulti(nonce)); err != nil {
		return nil, err
	}
	resp, err := mc.recv()
	if err == nil {
		err = checkResPQ(resp, nonce)
	}
	if err != nil {
		return nil, err
	}
	return parseResPQ(resp)
}

// webPathTag tells base paths apart in the auth key cache without keeping one.
func webPathTag(path string) string {
	h := sha256.Sum256([]byte(path))
	return hex.EncodeToString(h[:4])
}

// errWebBusy is the relay's 503: a full server, not a wrong secret.
var errWebBusy = errors.New("the relay is overloaded (503)")

func webReason(err error) string {
	if errors.Is(err, errWebBusy) {
		return "overloaded"
	}
	return ""
}

// webSession is one relay session and its streams.
type webSession struct {
	ctx    context.Context
	hc     *http.Client
	origin string
	base   string
	token  string
	mode   string

	upMu  sync.Mutex
	upSeq uint64
	wsc   *websocket.Conn

	mu      sync.Mutex
	streams map[uint32]*webStream
	err     error
	n       int64 // payload bytes both ways
	lastID  uint32
	cancel  context.CancelFunc
}

func (s *webSession) bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *webSession) post(path, token string, hdr map[string]string, body []byte) (*http.Response, error) {
	for try := 0; ; try++ {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(s.ctx, "POST", s.origin+s.base+path, rd)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", webUA)
		req.Header.Set("Origin", s.origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := s.hc.Do(req)
		if err != nil {
			return nil, webErr(path, err)
		}
		if resp.StatusCode != http.StatusServiceUnavailable || try >= 3 {
			if resp.StatusCode == http.StatusServiceUnavailable {
				resp.Body.Close()
				return nil, errWebBusy
			}
			return resp, nil
		}
		resp.Body.Close()
		wait := time.Second
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 && n < 10 {
			wait = time.Duration(n) * time.Second
		}
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-time.After(wait):
		}
	}
}

// create trades the bootstrap token for a session.
func (s *webSession) create(bootstrap string) error {
	resp, err := s.post("api/v1/session", bootstrap, nil, webFrame(wfHello, 0, []byte{1}))
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("session: HTTP %d", resp.StatusCode)
	}
	fs, err := parseWebFrames(body)
	if err != nil || len(fs) != 1 || fs[0].typ != wfWelcome {
		return errors.New("session: no WELCOME frame")
	}
	s.token, s.mode = resp.Header.Get("X-Session-Token"), resp.Header.Get("X-Carrier-Mode")
	if len(s.token) != 43 {
		return errors.New("session: no session token")
	}
	return nil
}

// start brings the carrier up: a WebSocket, or the HTTPS down-poll loop.
func (s *webSession) start(mode string) error {
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancel = cancel
	switch mode {
	case "websocket":
		u := "wss://" + strings.TrimPrefix(s.origin, "https://") + s.base + "api/v1/ws"
		c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{
			HTTPClient: s.hc, Subprotocols: []string{"tproxy-v1." + s.token},
			HTTPHeader: http.Header{"Origin": {s.origin}, "User-Agent": {webUA}},
		})
		if err != nil {
			return webErr("websocket", err)
		}
		c.SetReadLimit(8 << 20)
		s.wsc = c
		go func() {
			for {
				_, b, err := c.Read(ctx)
				if err != nil {
					s.fail(fmt.Errorf("websocket: %w", plainErr(err)))
					return
				}
				if err := s.dispatch(b); err != nil {
					s.fail(err)
					return
				}
			}
		}()
	case "https", "":
		go s.downLoop(ctx)
	default:
		return fmt.Errorf("carrier %q is not supported by this check (set carrier to https)", mode)
	}
	return nil
}

func (s *webSession) downLoop(ctx context.Context) {
	cursor := "0"
	for ctx.Err() == nil {
		resp, err := s.post("api/v1/down", s.token, map[string]string{"X-Down-Cursor": cursor}, nil)
		if err != nil {
			s.fail(err)
			return
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		switch {
		case err != nil:
			s.fail(webErr("down", err))
			return
		case resp.StatusCode == 200 || resp.StatusCode == 204:
			if c := resp.Header.Get("X-Down-Cursor"); c != "" {
				cursor = c
			}
			if len(body) > 0 {
				if err := s.dispatch(body); err != nil {
					s.fail(err)
					return
				}
			}
		default:
			s.fail(fmt.Errorf("down: HTTP %d", resp.StatusCode))
			return
		}
	}
}

func (s *webSession) send(frames []byte) error {
	s.mu.Lock()
	err := s.err
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if s.wsc != nil {
		if err := s.wsc.Write(s.ctx, websocket.MessageBinary, frames); err != nil {
			return fmt.Errorf("websocket: %w", plainErr(err))
		}
		return nil
	}
	s.upSeq++
	seq := strconv.FormatUint(s.upSeq, 10)
	resp, err := s.post("api/v1/up", s.token, map[string]string{"X-Up-Seq": seq}, frames)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("X-Up-Ack") != seq {
		return fmt.Errorf("up: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *webSession) dispatch(batch []byte) error {
	fs, err := parseWebFrames(batch)
	if err != nil {
		return err
	}
	for _, f := range fs {
		switch f.typ {
		case wfData, wfClose:
			s.mu.Lock()
			st := s.streams[f.stream]
			s.n += int64(len(f.payload))
			s.mu.Unlock()
			if st != nil {
				st.push(f.payload, f.typ == wfClose)
			}
		case wfPing:
			go s.send(webFrame(wfPong, f.stream, f.payload))
		case wfBye:
			return errors.New("the relay ended the session (BYE)")
		}
	}
	return nil
}

func (s *webSession) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	sts := make([]*webStream, 0, len(s.streams))
	for _, st := range s.streams {
		sts = append(sts, st)
	}
	s.mu.Unlock()
	for _, st := range sts {
		st.push(nil, true)
	}
}

// open makes a stream; ids are never reused within a session.
func (s *webSession) open() *webStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastID++
	st := &webStream{s: s, id: s.lastID, wake: make(chan struct{}, 1)}
	s.streams[st.id] = st
	return st
}

func (s *webSession) close() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.wsc != nil {
		s.wsc.Close(websocket.StatusNormalClosure, "")
	}
	if s.token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "DELETE", s.origin+s.base+"api/v1/session", nil)
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("User-Agent", webUA)
	if resp, err := s.hc.Do(req); err == nil {
		resp.Body.Close()
	}
}

// webStream is one relay stream as a net.Conn; the first Write sends OPEN.
type webStream struct {
	s      *webSession
	id     uint32
	opened bool

	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
	wake   chan struct{}
}

func (st *webStream) push(b []byte, closed bool) {
	st.mu.Lock()
	st.buf.Write(b)
	if closed {
		st.closed = true
	}
	st.mu.Unlock()
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

func (st *webStream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if st.buf.Len() > 0 {
			n, _ := st.buf.Read(p)
			st.mu.Unlock()
			return n, nil
		}
		if st.closed {
			st.mu.Unlock()
			st.s.mu.Lock()
			err := st.s.err
			st.s.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		st.mu.Unlock()
		select {
		case <-st.wake:
		case <-st.s.ctx.Done():
			return 0, st.s.ctx.Err()
		}
	}
}

func (st *webStream) Write(p []byte) (int, error) {
	var batch []byte
	if !st.opened {
		batch = webFrame(wfOpen, st.id, nil)
		st.opened = true
	}
	for off := 0; off < len(p); off += wfMaxData {
		batch = append(batch, webFrame(wfData, st.id, p[off:min(len(p), off+wfMaxData)])...)
	}
	if err := st.s.send(batch); err != nil {
		return 0, err
	}
	st.s.mu.Lock()
	st.s.n += int64(len(p))
	st.s.mu.Unlock()
	return len(p), nil
}

func (st *webStream) Close() error {
	if st.opened {
		st.s.send(webFrame(wfClose, st.id, nil))
	}
	st.push(nil, true)
	return nil
}

func (st *webStream) LocalAddr() net.Addr              { return webAddr{} }
func (st *webStream) RemoteAddr() net.Addr             { return webAddr{} }
func (st *webStream) SetDeadline(time.Time) error      { return nil }
func (st *webStream) SetReadDeadline(time.Time) error  { return nil }
func (st *webStream) SetWriteDeadline(time.Time) error { return nil }

type webAddr struct{}

func (webAddr) Network() string { return "tproxy" }
func (webAddr) String() string  { return "tproxy-stream" }
