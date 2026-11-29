// Package statusrelay is the public side of the status relay: the hub, at
// home behind NAT, pushes signed status-page snapshots to it, and it serves
// them with the hub's own status page UI. Nothing on the hub listens.
//
// A push is PUT or DELETE /api/relay/status/{slug} with X-UF-Time (unix
// seconds) and X-UF-Signature = hex(HMAC-SHA256(secret, time + "\n" +
// method + "\n" + slug + "\n" + body)). GET /api/public/status/{slug} answers
// the pushed body with a "relay" block telling when it came and whether it is
// stale.
package statusrelay

import (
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
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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

	failLimit  = 10 // failed pushes per IP per failWindow
	failWindow = time.Minute
	writeEvery = time.Second // at most one data file write per this
)

// slugRe is the hub's slug rule (internal/api).
var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Config configures a Relay.
type Config struct {
	Secret   []byte        // shared with the hub, at least MinSecret bytes
	DataFile string        // where pages are kept across restarts; "" = memory only
	Stale    time.Duration // a page older than this is stale; 0 = DefaultStale
	Default  string        // slug "/" redirects to; "" = 404
	// TrustProxy takes the client IP of the failure limit from the last
	// X-Forwarded-For hop (set by the operator's reverse proxy) instead of
	// the connection's peer.
	TrustProxy bool
	Logger     *slog.Logger // nil = slog.Default()
}

// Relay keeps the pushed pages and serves them.
type Relay struct {
	cfg   Config
	clock func() time.Time
	log   *slog.Logger

	mu        sync.Mutex
	pages     map[string]*page
	fails     map[string]*failCount
	dirty     bool
	timer     *time.Timer
	lastWrite time.Time // wall clock, for the write debounce
	closed    bool

	wmu     sync.Mutex // one data file write at a time
	nwrites atomic.Int64
}

type page struct {
	body     []byte // compact JSON object as pushed
	received time.Time
	fresh    bool // pushed since this process started
}

type failCount struct {
	start time.Time
	n     int
}

// dataFile is the on-disk form of the pages.
type dataFile struct {
	Version int                 `json:"version"`
	Pages   map[string]filePage `json:"pages"`
}

type filePage struct {
	Received time.Time       `json:"received"`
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

// New makes a Relay and loads the data file when there is one. Pages from
// the file are stale until the hub pushes them again.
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
	if clock == nil {
		clock = time.Now
	}
	r := &Relay{
		cfg:   cfg,
		clock: clock,
		log:   cfg.Logger,
		pages: map[string]*page{},
		fails: map[string]*failCount{},
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if cfg.DataFile != "" {
		if err := r.load(); err != nil {
			return nil, err
		}
	}
	return r, nil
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
		if !slugRe.MatchString(slug) || !isObject(p.Body) {
			continue
		}
		r.pages[slug] = &page{body: []byte(p.Body), received: p.Received}
	}
	return nil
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
	if r.timer != nil || r.closed {
		return
	}
	d := max(time.Until(r.lastWrite.Add(writeEvery)), 0)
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
	f := dataFile{Version: 1, Pages: make(map[string]filePage, len(r.pages))}
	for slug, p := range r.pages {
		f.Pages[slug] = filePage{Received: p.received, Body: p.body}
	}
	b, err := json.Marshal(f)
	r.dirty = false
	r.lastWrite = time.Now()
	r.mu.Unlock()
	if err == nil {
		err = writeAtomic(r.cfg.DataFile, b)
	}
	if err != nil {
		// Tried again on the next change and on Close.
		r.mu.Lock()
		r.dirty = true
		r.mu.Unlock()
		r.log.Error("status relay: cannot save the pages", "err", err)
		return err
	}
	r.nwrites.Add(1)
	return nil
}

// writes is the number of data file writes so far (tests).
func (r *Relay) writes() int64 { return r.nwrites.Load() }

// writeAtomic replaces name with b: a reader or a crash sees the old file or
// the new one, never half of it.
func writeAtomic(name string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".tmp-*")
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
	}
	return err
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

// push takes a PUT (store the page) or DELETE (drop it) from the hub. Every
// refusal before the signature checks out counts against the client IP.
func (r *Relay) push(w http.ResponseWriter, req *http.Request) {
	slug := req.PathValue("slug")
	ip := r.clientIP(req)
	now := r.clock()

	r.mu.Lock()
	wait, limited := r.limited(ip, now)
	r.mu.Unlock()
	if limited {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeError(w, http.StatusTooManyRequests, "too many failed pushes")
		return
	}
	fail := func(status int, msg string) {
		r.mu.Lock()
		blocked := r.recordFail(ip, now)
		r.mu.Unlock()
		r.log.Warn("status relay: push refused", "ip", ip, "method", req.Method, "slug", shorten(slug), "reason", msg)
		if blocked {
			r.log.Warn("status relay: too many failed pushes, refusing the IP for a minute", "ip", ip)
		}
		writeError(w, status, msg)
	}

	if !slugRe.MatchString(slug) {
		fail(http.StatusBadRequest, "bad slug")
		return
	}
	ts := req.Header.Get("X-UF-Time")
	sec, err := strconv.ParseInt(ts, 10, 64)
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
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, MaxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fail(http.StatusRequestEntityTooLarge, "body over 1 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "cannot read the body")
		return
	}
	want, _ := hex.DecodeString(Sign(r.cfg.Secret, time.Unix(sec, 0), req.Method, slug, body))
	if !hmac.Equal(sig, want) {
		fail(http.StatusUnauthorized, "bad signature")
		return
	}

	if req.Method == http.MethodDelete {
		r.mu.Lock()
		if _, ok := r.pages[slug]; ok {
			delete(r.pages, slug)
			r.changed()
		}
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
	r.pages[slug] = &page{body: compact, received: now, fresh: true}
	r.changed()
	r.mu.Unlock()
	r.log.Debug("status relay: page stored", "slug", slug, "bytes", len(body))
	w.WriteHeader(http.StatusNoContent)
}

// read answers the stored body plus "relay": {"received", "stale"}.
func (r *Relay) read(w http.ResponseWriter, req *http.Request) {
	slug := req.PathValue("slug")
	var p page
	ok := false
	if slugRe.MatchString(slug) {
		r.mu.Lock()
		if sp := r.pages[slug]; sp != nil {
			p, ok = *sp, true
		}
		r.mu.Unlock()
	}
	if !ok {
		writeError(w, http.StatusNotFound, "no such status page")
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(p.body, &m); err != nil {
		writeError(w, http.StatusInternalServerError, "the stored page is damaged")
		return
	}
	stale := !p.fresh || r.clock().Sub(p.received) > r.cfg.Stale
	m["relay"], _ = json.Marshal(struct {
		Received string `json:"received"`
		Stale    bool   `json:"stale"`
	}{p.received.UTC().Format(time.RFC3339), stale})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	json.NewEncoder(w).Encode(m)
}

// serveUI serves /status/* as the SPA's index.html, other files of the build
// at their paths (never index.html itself), "/" as a redirect to the default
// page, and 404 for the rest: the relay has no admin UI.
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
	if rest, ok := strings.CutPrefix(p, "/status/"); ok && rest != "" {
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
	if !fs.ValidPath(name) || path.Base(name) == "index.html" {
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

// clientIP is the key of the failure limit. IPv6 clients are grouped by /64:
// one host usually holds the whole prefix.
func (r *Relay) clientIP(req *http.Request) string {
	host := req.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if r.cfg.TrustProxy {
		if xff := req.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			hops := strings.Split(xff[len(xff)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(hops[len(hops)-1])); err == nil {
				host = a.String()
			}
		}
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	a = a.Unmap()
	if a.Is6() {
		if pfx, err := a.Prefix(64); err == nil {
			return pfx.String()
		}
	}
	return a.String()
}

// limited tells whether ip has used up its failed pushes, and for how long.
// Called with r.mu held.
func (r *Relay) limited(ip string, now time.Time) (time.Duration, bool) {
	f := r.fails[ip]
	if f == nil || now.Sub(f.start) >= failWindow || f.n < failLimit {
		return 0, false
	}
	return f.start.Add(failWindow).Sub(now), true
}

// recordFail counts a failed push of ip and tells whether it just used up
// the limit. Called with r.mu held.
func (r *Relay) recordFail(ip string, now time.Time) bool {
	f := r.fails[ip]
	if f == nil || now.Sub(f.start) >= failWindow {
		if len(r.fails) >= 1024 {
			for k, v := range r.fails {
				if now.Sub(v.start) >= failWindow {
					delete(r.fails, k)
				}
			}
		}
		f = &failCount{start: now}
		r.fails[ip] = f
	}
	f.n++
	return f.n == failLimit
}

// shorten keeps a client-chosen slug short in the log.
func shorten(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
