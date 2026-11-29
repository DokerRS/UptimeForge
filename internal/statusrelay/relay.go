// Package statusrelay is the public side of the status relay: the hub, at
// home behind NAT, pushes signed status-page snapshots to it, and it serves
// them with the hub's own status page UI. Nothing on the hub listens.
//
// A push is PUT or DELETE /api/relay/status/{slug} with X-UF-Time (unix
// seconds) and X-UF-Signature = hex(HMAC-SHA256(secret, time + "\n" +
// method + "\n" + slug + "\n" + body)). GET /api/public/status/{slug} answers
// the pushed body with a "relay" block telling when it came and whether it is
// stale.
//
// Replays are refused: every push of a slug must carry a later X-UF-Time
// than the last one accepted for it (409 otherwise), and a deleted slug
// keeps its last time for MaxSkew+5s so an old PUT cannot bring it back.
// So the hub must not sign two requests for one slug within the same second,
// and when the hub's clock steps back its pushes are refused for at most the
// size of the step.
//
// Pushes may be limited to known sources with Config.PushFrom (the hub's
// public IP, say): any other source is refused with 403 before its body is
// read, before it takes a read slot and before it counts against the
// failure limit, so nobody outside can use up what the hub needs. With
// TrustProxy the source is taken from X-Forwarded-For, but only on a
// request whose peer is one of Config.TrustedProxies (loopback by default):
// a client reaching the relay directly is judged by its own address.
package statusrelay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// MaxBody is the largest pushed body.
	MaxBody = 1 << 20
	// MaxSkew is how far the push time may be from the relay's clock.
	MaxSkew = 300 * time.Second
	// DefaultStale is how long a page stays fresh without a push.
	DefaultStale = 3 * time.Minute
	// MinSecret is the shortest secret accepted.
	MinSecret = 32
	// MaxPages is how many pages the relay keeps.
	MaxPages = 100
	// FailedPushesText is the error of the 429 a client gets once it used up
	// its failed pushes: the hub reads it as a wrong secret, not as a busy
	// relay. Other 429s never carry it.
	FailedPushesText = "too many failed pushes"

	failLimit     = 10 // failed pushes per IP per failWindow
	failWindow    = time.Minute
	maxFailIPs    = 4096 // IPs the limiter tracks; the rest share one bucket
	overflowKey   = "overflow"
	maxReads      = 8 // pushes reading a body and checking its MAC at once
	perIPInFlight = 2 // of those, from one client
	// limitedInFlight is the per-client share of a client over the failure
	// limit.
	limitedInFlight = 1
	readTimeout     = 10 * time.Second        // to read a pushed body
	limitedTimeout  = 2 * time.Second         // the same for a client over the failure limit
	slotWait        = 1500 * time.Millisecond // how long a push waits for a read slot
	maxTombstones   = 1000
	tombstoneTTL    = MaxSkew + 5*time.Second
	writeEvery      = time.Second // at most one data file write per this
	logEvery        = time.Second // at most one refusal log line per this
)

// slugRe is the hub's slug rule (internal/api).
var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Config configures a Relay.
type Config struct {
	Secret   []byte        // shared with the hub, at least MinSecret bytes
	DataFile string        // where pages are kept across restarts; "" = memory only
	Stale    time.Duration // a page older than this is stale; 0 = DefaultStale
	Default  string        // slug "/" redirects to; "" = 404
	// TrustProxy takes the client IP from X-Forwarded-For (set by the
	// operator's reverse proxy) instead of the connection's peer, when the
	// peer is a trusted proxy: the header is walked from the right past
	// trusted proxies, and the first other hop is the client.
	TrustProxy bool
	// TrustedProxies are the peers whose X-Forwarded-For counts; empty =
	// loopback (127.0.0.0/8, ::1). Needs TrustProxy.
	TrustedProxies []netip.Prefix
	// PushFrom, when not empty, is where pushes may come from (the client
	// IP as above): any other source gets 403 before anything else is
	// done for it. Reads are open to all.
	PushFrom []netip.Prefix
	Logger   *slog.Logger // nil = slog.Default()
}

// Relay keeps the pushed pages and serves them.
type Relay struct {
	cfg   Config
	clock func() time.Time
	log   *slog.Logger
	lim   *limiter
	reads chan struct{} // the body-read semaphore

	// The read limits; tests shorten them before serving.
	readTimeout, limitedReadTimeout, slotWait time.Duration
	testHook                                  func() // runs with the slots taken (tests)

	flightMu sync.Mutex
	flight   map[string]int // client -> pushes holding or waiting for a slot

	mu        sync.Mutex
	pages     map[string]*page
	tombs     map[string]int64 // deleted slug -> X-UF-Time of the last push
	dirty     bool
	timer     *time.Timer
	lastWrite time.Time // wall clock, for the write debounce
	closed    bool

	logMu         sync.Mutex
	logLast       time.Time
	logSuppressed int

	wmu     sync.Mutex // one data file write at a time
	nwrites atomic.Int64
	// writeFile saves the data file (writeAtomic; tests make it fail).
	writeFile  func(name string, b []byte) error
	saveFailed bool // under wmu: the last save failed (log once per spell)
	renders    atomic.Int64
}

// page is immutable once stored, but for its rendered answers.
type page struct {
	body     []byte // compact JSON object as pushed
	received time.Time
	lastPush int64 // X-UF-Time of the push
	rendered [2]atomic.Pointer[[]byte]
}

// dataFile is the on-disk form of the pages.
type dataFile struct {
	Version    int                 `json:"version"`
	Pages      map[string]filePage `json:"pages"`
	Tombstones map[string]int64    `json:"tombstones,omitempty"`
}

type filePage struct {
	Received time.Time       `json:"received"`
	LastPush int64           `json:"last_push"`
	Body     json.RawMessage `json:"body"`
}

// Sign is the signature of a push: hex HMAC-SHA256 over the time in unix
// seconds, the method, the slug and the body, joined by "\n". The hub signs
// with it; the relay checks with it.
func Sign(secret []byte, t time.Time, method, slug string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	io.WriteString(mac, strconv.FormatInt(t.Unix(), 10)+"\n"+method+"\n"+slug+"\n")
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// New makes a Relay and loads the data file when there is one. A page from
// the file is stale by when it was received, as before the restart: a relay
// restarted between two pushes does not call its pages stale.
func New(cfg Config, clock func() time.Time) (*Relay, error) {
	if len(cfg.Secret) < MinSecret {
		return nil, fmt.Errorf("statusrelay: the secret must be at least %d bytes", MinSecret)
	}
	if cfg.Stale < 0 {
		return nil, errors.New("statusrelay: the stale time must not be negative")
	}
	if cfg.Stale == 0 {
		cfg.Stale = DefaultStale
	}
	if cfg.Default != "" && !slugRe.MatchString(cfg.Default) {
		return nil, errors.New("statusrelay: the default page is not a valid slug")
	}
	allow, err := normPrefixes(cfg.PushFrom)
	if err != nil {
		return nil, fmt.Errorf("statusrelay: the push allowlist: %w", err)
	}
	cfg.PushFrom = allow
	if len(cfg.TrustedProxies) > 0 && !cfg.TrustProxy {
		return nil, errors.New("statusrelay: trusted proxies are set but TrustProxy is off")
	}
	proxies, err := normPrefixes(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("statusrelay: the trusted proxies: %w", err)
	}
	if len(proxies) == 0 && cfg.TrustProxy {
		proxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	}
	cfg.TrustedProxies = proxies
	if clock == nil {
		clock = time.Now
	}
	r := &Relay{
		cfg:    cfg,
		clock:  clock,
		log:    cfg.Logger,
		lim:    newLimiter(),
		reads:  make(chan struct{}, maxReads),
		flight: map[string]int{},

		readTimeout:        readTimeout,
		limitedReadTimeout: limitedTimeout,
		slotWait:           slotWait,
		writeFile:          writeAtomic,
		pages:              map[string]*page{},
		tombs:              map[string]int64{},
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if cfg.DataFile != "" {
		if err := checkWritable(filepath.Dir(cfg.DataFile)); err != nil {
			return nil, err
		}
		if err := r.load(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// normPrefixes masks ps and turns IPv4-mapped IPv6 prefixes
// (::ffff:198.51.100.0/120) into their IPv4 form: client addresses are
// unmapped before they are matched, so a mapped prefix would match nothing.
func normPrefixes(ps []netip.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			return nil, errors.New("an invalid address or prefix")
		}
		p = p.Masked()
		// Masked keeps the mapping only for /96 and longer.
		if a := p.Addr(); a.Is4In6() {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		out = append(out, p)
	}
	return out, nil
}

func checkWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return fmt.Errorf("statusrelay: the data directory is not writable: %w", err)
	}
	f.Close()
	os.Remove(f.Name())
	return nil
}

func (r *Relay) load() error {
	b, err := os.ReadFile(r.cfg.DataFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("statusrelay: read the data file: %w", err)
	}
	var f dataFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("statusrelay: the data file %s is damaged: %w", r.cfg.DataFile, err)
	}
	for slug, p := range f.Pages {
		if !slugRe.MatchString(slug) || !isObject(p.Body) || len(r.pages) >= MaxPages {
			continue
		}
		r.pages[slug] = &page{body: []byte(p.Body), received: p.Received, lastPush: p.LastPush}
	}
	now := r.clock()
	for slug, sec := range f.Tombstones {
		if slugRe.MatchString(slug) && r.pages[slug] == nil && !tombExpired(sec, now) && len(r.tombs) < maxTombstones {
			r.tombs[slug] = sec
		}
	}
	return nil
}

func tombExpired(sec int64, now time.Time) bool {
	return now.Sub(time.Unix(sec, 0)) > tombstoneTTL
}

// addTomb remembers the time of a DELETE. Called with r.mu held.
func (r *Relay) addTomb(slug string, sec int64, now time.Time) {
	if old, ok := r.tombs[slug]; ok {
		r.tombs[slug] = max(old, sec)
		return
	}
	for k, v := range r.tombs {
		if tombExpired(v, now) {
			delete(r.tombs, k)
		}
	}
	for len(r.tombs) >= maxTombstones {
		oldest, osec := "", int64(0)
		for k, v := range r.tombs {
			if oldest == "" || v < osec {
				oldest, osec = k, v
			}
		}
		delete(r.tombs, oldest)
	}
	r.tombs[slug] = sec
}

// Close writes pending changes to the data file.
func (r *Relay) Close() error {
	r.mu.Lock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.mu.Unlock()
	return r.flush()
}

// changed notes that the pages differ from the data file and schedules a
// write: right away when the last one was over a second ago, else when the
// second is up. Called with r.mu held.
func (r *Relay) changed() {
	if r.cfg.DataFile == "" {
		return
	}
	r.dirty = true
	r.schedule(max(time.Until(r.lastWrite.Add(writeEvery)), 0))
}

// schedule arranges a flush in d unless one is pending. Called with r.mu
// held.
func (r *Relay) schedule(d time.Duration) {
	if r.timer != nil || r.closed {
		return
	}
	r.timer = time.AfterFunc(d, func() {
		r.mu.Lock()
		r.timer = nil
		r.mu.Unlock()
		r.flush()
	})
}

func (r *Relay) flush() error {
	if r.cfg.DataFile == "" {
		return nil
	}
	r.wmu.Lock()
	defer r.wmu.Unlock()
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return nil
	}
	pages := make(map[string]*page, len(r.pages))
	for slug, p := range r.pages {
		pages[slug] = p
	}
	tombs := make(map[string]int64, len(r.tombs))
	for slug, sec := range r.tombs {
		tombs[slug] = sec
	}
	r.dirty = false
	r.lastWrite = time.Now()
	r.mu.Unlock()

	f := dataFile{Version: 1, Pages: make(map[string]filePage, len(pages)), Tombstones: tombs}
	for slug, p := range pages {
		f.Pages[slug] = filePage{Received: p.received, LastPush: p.lastPush, Body: p.body}
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = r.writeFile(r.cfg.DataFile, b)
	}
	if err != nil {
		// Tried again in a second (a reader may hold the file on
		// Windows, a disk may be full for a while), and on Close.
		r.mu.Lock()
		r.dirty = true
		r.schedule(writeEvery)
		r.mu.Unlock()
		if !r.saveFailed {
			r.saveFailed = true
			r.log.Error("status relay: cannot save the pages, trying again every second", "err", err)
		}
		return err
	}
	if r.saveFailed {
		r.saveFailed = false
		r.log.Info("status relay: pages saved again")
	}
	r.nwrites.Add(1)
	return nil
}

// writes is the number of data file writes so far (tests).
func (r *Relay) writes() int64 { return r.nwrites.Load() }

// writeAtomic replaces name with b: a reader or a crash sees the old file or
// the new one, never half of it.
func writeAtomic(name string, b []byte) error {
	dir := filepath.Dir(name)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(name)+".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	// The rename itself survives a crash only once the directory is synced.
	// Best effort: some filesystems refuse to sync a directory, and Windows
	// cannot open one for it.
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

func isObject(b []byte) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal(b, &m) == nil && m != nil
}

// csp is the hub's own (internal/api): the UI loads only its own scripts and
// talks only to the host it came from.
const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; " +
	"font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Handler serves the push and read API and, from ui (the web build; nil =
// none), the status page UI and nothing else of it.
func (r *Relay) Handler(ui fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/relay/status/{slug}", r.push)
	mux.HandleFunc("DELETE /api/relay/status/{slug}", r.push)
	mux.HandleFunc("GET /api/public/status/{slug}", r.read)
	// Any other API path (the SPA's auth probe, say) is a JSON 404.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) { r.serveUI(w, req, ui) })
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", csp)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		mux.ServeHTTP(w, req)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// warn logs a refusal, at most one line per second over the whole relay;
// the next line carries how many were left out.
func (r *Relay) warn(msg string, args ...any) {
	now := r.clock()
	r.logMu.Lock()
	if !r.logLast.IsZero() && now.Sub(r.logLast) < logEvery && now.Sub(r.logLast) >= 0 {
		r.logSuppressed++
		r.logMu.Unlock()
		return
	}
	n := r.logSuppressed
	r.logSuppressed, r.logLast = 0, now
	r.logMu.Unlock()
	if n > 0 {
		args = append(args, "suppressed", n)
	}
	r.log.Warn(msg, args...)
}

// push takes a PUT (store the page) or DELETE (drop it) from the hub.
//
// A refusal before the MAC checks out counts against the client IP; an IP
// over the limit gets 429 for its failures and is no longer logged, but a
// valid push from it still goes through: the hub may share the IP with an
// attacker (the operator's proxy, or a spoofed X-Forwarded-For).
func (r *Relay) push(w http.ResponseWriter, req *http.Request) {
	slug := req.PathValue("slug")
	addr, ip := r.client(req)
	now := r.clock()
	if !r.pushAllowed(addr) {
		r.warn("status relay: push refused, the source is not allowed", "ip", ip, "method", req.Method)
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusForbidden, "pushes are not accepted from this address")
		return
	}

	fail := func(status int, msg string) {
		// Do not wait for the rest of an unread body: the server would
		// read it before answering, and a slow sender never sends it.
		w.Header().Set("Connection", "close")
		if wait, limited := r.lim.limited(ip, now); limited {
			w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
			writeError(w, http.StatusTooManyRequests, FailedPushesText)
			return
		}
		args := []any{"ip", ip, "method", req.Method, "slug", shorten(slug), "reason", msg}
		if r.lim.record(ip, now) {
			args = append(args, "ip_limited", true)
		}
		r.warn("status relay: push refused", args...)
		writeError(w, status, msg)
	}

	if !slugRe.MatchString(slug) {
		fail(http.StatusBadRequest, "bad slug")
		return
	}
	sec, err := strconv.ParseInt(req.Header.Get("X-UF-Time"), 10, 64)
	if err != nil {
		fail(http.StatusUnauthorized, "missing or bad X-UF-Time")
		return
	}
	if d := now.Sub(time.Unix(sec, 0)); d > MaxSkew || d < -MaxSkew {
		fail(http.StatusUnauthorized, "X-UF-Time is too far from the relay's clock")
		return
	}
	sig, err := hex.DecodeString(req.Header.Get("X-UF-Signature"))
	if err != nil || len(sig) != sha256.Size {
		fail(http.StatusUnauthorized, "missing or bad X-UF-Signature")
		return
	}
	if req.ContentLength > MaxBody {
		fail(http.StatusRequestEntityTooLarge, "body over 1 MiB")
		return
	}
	_, limited := r.lim.limited(ip, now)
	release, status, msg := r.acquire(req.Context(), ip, limited)
	if status != 0 {
		r.warn("status relay: push refused", "ip", ip, "method", req.Method, "slug", slug, "reason", msg)
		w.Header().Set("Connection", "close")
		w.Header().Set("Retry-After", "1")
		writeError(w, status, msg)
		return
	}
	defer release()
	if r.testHook != nil {
		r.testHook()
	}
	timeout := r.readTimeout
	if limited {
		timeout = r.limitedReadTimeout
	}
	body, status, msg := r.readVerified(w, req, sec, slug, sig, timeout)
	if status != 0 {
		// A broken body counts too: else a slow sender that hangs up just
		// before the deadline would never be limited.
		fail(status, msg)
		return
	}

	if req.Method == http.MethodDelete {
		r.mu.Lock()
		if p := r.pages[slug]; p != nil && sec <= p.lastPush {
			r.mu.Unlock()
			r.conflict(w, ip, req.Method, slug)
			return
		}
		delete(r.pages, slug)
		r.addTomb(slug, sec, now)
		r.changed()
		r.mu.Unlock()
		r.log.Debug("status relay: page removed", "slug", slug)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		writeError(w, http.StatusBadRequest, "the body is not a JSON object")
		return
	}
	compact, err := json.Marshal(m)
	if err != nil {
		writeError(w, http.StatusBadRequest, "the body is not a JSON object")
		return
	}
	r.mu.Lock()
	if p := r.pages[slug]; p != nil {
		if sec <= p.lastPush {
			r.mu.Unlock()
			r.conflict(w, ip, req.Method, slug)
			return
		}
	} else {
		if t, ok := r.tombs[slug]; ok && !tombExpired(t, now) && sec <= t {
			r.mu.Unlock()
			r.conflict(w, ip, req.Method, slug)
			return
		}
		if len(r.pages) >= MaxPages {
			r.mu.Unlock()
			r.warn("status relay: page refused, the relay is full", "slug", slug, "pages", MaxPages)
			writeError(w, http.StatusInsufficientStorage, fmt.Sprintf("the relay keeps at most %d pages", MaxPages))
			return
		}
	}
	delete(r.tombs, slug)
	r.pages[slug] = &page{body: compact, received: now, lastPush: sec}
	r.changed()
	r.mu.Unlock()
	r.log.Debug("status relay: page stored", "slug", slug, "bytes", len(body))
	w.WriteHeader(http.StatusNoContent)
}

// acquire takes a read slot for a push from ip: first its client's share
// (perIPInFlight, limitedInFlight when over the failure limit; 429 at once
// when used up), then a global one (waiting up to slotWait; 503 after). So
// one client with slow bodies holds at most its share, and a short burst
// waits instead of failing (not past the request's end). A non-zero status is the refusal; it is not
// counted as a failure.
func (r *Relay) acquire(ctx context.Context, ip string, limited bool) (release func(), status int, msg string) {
	share := perIPInFlight
	if limited {
		share = limitedInFlight
	}
	r.flightMu.Lock()
	if r.flight[ip] >= share {
		r.flightMu.Unlock()
		return nil, http.StatusTooManyRequests, "too many pushes in flight from this client"
	}
	r.flight[ip]++
	r.flightMu.Unlock()
	leave := func() {
		r.flightMu.Lock()
		if r.flight[ip]--; r.flight[ip] <= 0 {
			delete(r.flight, ip)
		}
		r.flightMu.Unlock()
	}
	select {
	case r.reads <- struct{}{}:
	default:
		// On HTTP/1.1 the request context is cancelled only once the
		// server notices the connection closed, which it rarely does while
		// the body is unread: the timer is what usually ends the wait.
		t := time.NewTimer(r.slotWait)
		defer t.Stop()
		select {
		case r.reads <- struct{}{}:
		case <-t.C:
			leave()
			return nil, http.StatusServiceUnavailable, "busy, try again"
		case <-ctx.Done():
			leave()
			return nil, http.StatusServiceUnavailable, "the client went away"
		}
	}
	return func() { <-r.reads; leave() }, 0, ""
}

// inFlight is the number of pushes holding or waiting for a slot (tests).
func (r *Relay) inFlight() int {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	n := 0
	for _, v := range r.flight {
		n += v
	}
	return n
}

// readVerified reads the body (at most MaxBody, within timeout when the
// connection supports deadlines) and checks the MAC. A non-zero status is
// the refusal.
func (r *Relay) readVerified(w http.ResponseWriter, req *http.Request, sec int64, slug string, sig []byte, timeout time.Duration) ([]byte, int, string) {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(timeout)); err == nil {
		defer rc.SetReadDeadline(time.Time{})
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, MaxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		var ne net.Error
		switch {
		case errors.As(err, &mbe):
			return nil, http.StatusRequestEntityTooLarge, "body over 1 MiB"
		case errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
			return nil, http.StatusRequestTimeout, "the body came too slowly"
		}
		return nil, http.StatusBadRequest, "cannot read the body"
	}
	want, _ := hex.DecodeString(Sign(r.cfg.Secret, time.Unix(sec, 0), req.Method, slug, body))
	if !hmac.Equal(sig, want) {
		return nil, http.StatusUnauthorized, "bad signature"
	}
	return body, 0, ""
}

// conflict answers a signed push that is not newer than the last one of
// its slug: a replay, or two pushes signed in the same second.
func (r *Relay) conflict(w http.ResponseWriter, ip, method, slug string) {
	r.warn("status relay: push refused, not newer than the last one", "ip", ip, "method", method, "slug", slug)
	writeError(w, http.StatusConflict, "X-UF-Time is not after the last push of this page")
}

// read answers the stored body plus "relay": {"received", "stale"}.
func (r *Relay) read(w http.ResponseWriter, req *http.Request) {
	slug := req.PathValue("slug")
	var p *page
	if slugRe.MatchString(slug) {
		r.mu.Lock()
		p = r.pages[slug]
		r.mu.Unlock()
	}
	if p == nil {
		writeError(w, http.StatusNotFound, "no such status page")
		return
	}
	stale := r.clock().Sub(p.received) > r.cfg.Stale
	i := 0
	if stale {
		i = 1
	}
	b := p.rendered[i].Load()
	if b == nil {
		out, err := render(p, stale)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the stored page is damaged")
			return
		}
		r.renders.Add(1)
		b = &out
		p.rendered[i].Store(b)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(*b)
}

func render(p *page, stale bool) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(p.body, &m); err != nil {
		return nil, err
	}
	m["relay"], _ = json.Marshal(struct {
		Received string `json:"received"`
		Stale    bool   `json:"stale"`
	}{p.received.UTC().Format(time.RFC3339), stale})
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// serveUI serves /status/<slug> (one segment, by the slug rule) as the
// SPA's index.html, other files of the build at their paths (never
// index.html itself, nothing under a dot name), "/" as a redirect to the
// default page, and 404 for the rest: the relay has no admin UI.
func (r *Relay) serveUI(w http.ResponseWriter, req *http.Request, ui fs.FS) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p := req.URL.Path
	if p == "/" {
		if r.cfg.Default == "" {
			http.NotFound(w, req)
			return
		}
		http.Redirect(w, req, "/status/"+r.cfg.Default, http.StatusFound)
		return
	}
	if ui == nil {
		http.NotFound(w, req)
		return
	}
	if rest, ok := strings.CutPrefix(p, "/status/"); ok {
		if !slugRe.MatchString(rest) {
			http.NotFound(w, req)
			return
		}
		idx, err := fs.ReadFile(ui, "index.html")
		if err != nil {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(idx)
		return
	}
	name := strings.TrimPrefix(p, "/")
	if !fs.ValidPath(name) {
		http.NotFound(w, req)
		return
	}
	elems := strings.Split(name, "/")
	for _, el := range elems {
		if strings.HasPrefix(el, ".") {
			http.NotFound(w, req)
			return
		}
	}
	if elems[len(elems)-1] == "index.html" {
		http.NotFound(w, req)
		return
	}
	st, err := fs.Stat(ui, name)
	if err != nil || st.IsDir() {
		http.NotFound(w, req)
		return
	}
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeFileFS(w, req, ui, name)
}

// pushAllowed tells whether a push from a may go on.
func (r *Relay) pushAllowed(a netip.Addr) bool {
	if len(r.cfg.PushFrom) == 0 {
		return true
	}
	if !a.IsValid() {
		return false
	}
	for _, p := range r.cfg.PushFrom {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// client is the client's address (invalid when it cannot be parsed) and its
// key in the limits. IPv6 clients are grouped by /64 in the key: one host
// usually holds the whole prefix.
func (r *Relay) client(req *http.Request) (netip.Addr, string) {
	host := req.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, host
	}
	a = a.Unmap().WithZone("")
	if r.cfg.TrustProxy && r.trustedProxy(a) {
		// From the right, past the trusted proxies: the first hop no
		// trusted proxy vouches for is the client; what is left of it is
		// whatever the client sent.
		var hops []string
		for _, v := range req.Header.Values("X-Forwarded-For") {
			hops = append(hops, strings.Split(v, ",")...)
		}
		for i := len(hops) - 1; i >= 0; i-- {
			h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			a = h.Unmap().WithZone("")
			if !r.trustedProxy(a) {
				break
			}
		}
	}
	if a.Is6() {
		if pfx, err := a.Prefix(64); err == nil {
			return a, pfx.String()
		}
	}
	return a, a.String()
}

func (r *Relay) trustedProxy(a netip.Addr) bool {
	for _, p := range r.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// limiter counts failed pushes per IP in fixed one-minute windows. It
// tracks at most maxFailIPs IPs; new ones past that share one bucket.
type limiter struct {
	mu        sync.Mutex
	m         map[string]*failCount
	lastPrune time.Time
}

type failCount struct {
	start time.Time
	n     int
}

func newLimiter() *limiter { return &limiter{m: map[string]*failCount{}} }

// key is the bucket of ip. Called with l.mu held.
func (l *limiter) key(ip string) string {
	if _, ok := l.m[ip]; ok || len(l.m) < maxFailIPs {
		return ip
	}
	return overflowKey
}

// limited tells whether ip has used up its failed pushes, and for how long.
func (l *limiter) limited(ip string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[l.key(ip)]
	if f == nil || now.Sub(f.start) >= failWindow || f.n < failLimit {
		return 0, false
	}
	return f.start.Add(failWindow).Sub(now), true
}

// record counts a failed push of ip and tells whether it just used up the
// limit. Expired entries go at most once per window, when the map is full.
func (l *limiter) record(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.m[ip]; !ok && len(l.m) >= maxFailIPs && now.Sub(l.lastPrune) >= failWindow {
		for k, v := range l.m {
			if now.Sub(v.start) >= failWindow {
				delete(l.m, k)
			}
		}
		l.lastPrune = now
	}
	k := l.key(ip)
	f := l.m[k]
	if f == nil || now.Sub(f.start) >= failWindow {
		f = &failCount{start: now}
		l.m[k] = f
	}
	f.n++
	return f.n == failLimit
}

// count is the failures of ip in its current window (tests).
func (l *limiter) count(ip string, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[l.key(ip)]
	if f == nil || now.Sub(f.start) >= failWindow {
		return 0
	}
	return f.n
}

func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// shorten keeps a client-chosen slug short in the log, cut on a rune.
func shorten(s string) string {
	if len(s) <= 64 {
		return s
	}
	i := 64
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}
