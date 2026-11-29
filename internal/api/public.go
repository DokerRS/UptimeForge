package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

// The public Checks API: one-off checks from the check points, for anyone
// holding an API token (Settings → API). A token opens these routes only, and
// they take nothing but a token: no session, no UF_ADMIN_TOKEN. What a client
// sends is never logged, and no answer repeats its target, which may carry a
// VPN link or a password.

const (
	apiTokenPrefix  = "uf_"
	publicBodyLimit = 16 << 10
	// busyRetry is the Retry-After of a run past the token's concurrent
	// limit: runs take seconds, so a client should look again soon.
	busyRetry = 2 * time.Second
	// publicResolveTimeout bounds the DNS lookups of the target check.
	publicResolveTimeout = 10 * time.Second
	publicDetailLen      = 120
	publicReasonLen      = 40
)

var (
	errNoAPIToken     = errors.New("an API token is required: Authorization: Bearer uf_…")
	errTokenStore     = errors.New("tokens cannot be checked right now, try again later")
	errPublicBody     = errors.New("send a JSON body (at most 16 KiB) with a target")
	errPublicTarget   = errors.New("target not understood: send a share link (vless://, vmess://, trojan://, ss://, hy2://), an http(s) URL, a tg://proxy link, host:port, a host to ping or tls://host")
	errTokenNoSecrets = errors.New("this token may not run checks that carry secrets (VPN links, proxy secrets, logins)")
	errLocationsArg   = errors.New(`locations must be "all" or a list of location ids`)
	errNoLocation     = errors.New("no location can run this check now")
	// errPublicAddr is every refusal of a target's address: a name that
	// does not resolve and one that resolves inside answer the same, so the
	// API tells nothing about names it cannot see from outside.
	errPublicAddr = errors.New("target is not a public address or could not be resolved")
)

type apiTokenCtxKey struct{}

func apiTokenFrom(ctx context.Context) app.APIToken {
	t, _ := ctx.Value(apiTokenCtxKey{}).(app.APIToken)
	return t
}

// apiToken lets through requests that carry a valid API token in
// Authorization: Bearer, and puts the token in the context. A cookie or the
// admin token is no API token. Unknown uf_ tokens count per address
// (apiTokenLimit): past the limit every token from there waits, as wrong
// admin tokens do.
func (s *Server) apiToken(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(raw, apiTokenPrefix) {
			writeError(w, http.StatusUnauthorized, errNoAPIToken)
			return
		}
		key := limitKey(s.clientIP(r))
		if s.apiTokenLimit.blocked(key) {
			w.Header().Set("Retry-After", strconv.Itoa(int(s.apiTokenLimit.window.Seconds())))
			writeError(w, http.StatusTooManyRequests, errThrottled)
			return
		}
		tok, found, err := s.app.AuthAPIToken(r.Context(), raw)
		if err != nil {
			s.log.Error("public api: token lookup", "err", err)
			writeError(w, http.StatusServiceUnavailable, errTokenStore)
			return
		}
		if !found {
			s.apiTokenLimit.hit(key)
			writeError(w, http.StatusUnauthorized, errNoAPIToken)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), apiTokenCtxKey{}, tok)))
	})
}

// defaultResolve is what the target check asks: the system resolver.
func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// decodePublic reads a small JSON body; its error says nothing of what was
// sent.
func decodePublic(w http.ResponseWriter, r *http.Request, v any) error {
	body := http.MaxBytesReader(w, r.Body, publicBodyLimit)
	if err := json.NewDecoder(body).Decode(v); err != nil {
		return errPublicBody
	}
	// The rest of the body (within the limit) is read too: until the body
	// ends, the server does not watch the connection, and a client that
	// goes away mid-run would not be noticed.
	_, _ = io.Copy(io.Discard, body)
	return nil
}

// publicSpec turns a target into the check to run. Its errors never repeat
// the target.
func publicSpec(target string) (checks.Spec, error) {
	if strings.TrimSpace(target) == "" {
		return checks.Spec{}, errPublicBody
	}
	spec, err := SpecFor(target)
	if err != nil {
		return checks.Spec{}, errPublicTarget
	}
	if spec, err = typedSpec(spec); err != nil {
		return checks.Spec{}, errPublicTarget
	}
	switch spec.Type {
	case "ping", "tcp", "tls":
		spec.Timeout = checks.Duration(publicQuickTimeout)
	}
	return spec, nil
}

// publicQuickTimeout bounds a public ping, port or handshake: a filtered
// port should not hold a run up.
const publicQuickTimeout = 5 * time.Second

// publicVerdict is how a public run reads a result. A handshake (tls) asks
// whether TLS gets through, so one that completed is up whatever the
// certificate says, with a fixed note when it did not verify (it may be a
// middlebox's); a cut, a timeout or a server that does not speak TLS stays
// down. A point that may not send ICMP says so in fixed words, not with its
// deployment hint. Other results are as they came.
func publicVerdict(spec *checks.Spec, r checks.Result) checks.Result {
	if r.Status != checks.Down {
		return r
	}
	switch {
	case spec.Type == "tls" && r.Reason == "cert_expiring":
		r.Status, r.Reason, r.Error = checks.Up, "", ""
	case spec.Type == "tls" && r.Reason == "tls" && (strings.Contains(r.Error, "x509:") || strings.Contains(r.Error, "failed to verify certificate")):
		r.Status, r.Reason, r.Error = checks.Up, "", errCertNotVerified
	case spec.Type == "ping" && r.Reason == "unavailable":
		r.Error = "this point cannot send ICMP"
	}
	return r
}

// errCertNotVerified notes a handshake that completed with a certificate
// that did not verify: TLS got through, but the certificate may be a
// middlebox's rather than the server's.
const errCertNotVerified = "handshake completed, certificate not verified"

// publicDisplay names a check without its secrets: the protocol and endpoint
// of a VPN link or an MTProxy, the target of anything else with any login
// and token-like parts taken out.
func publicDisplay(spec *checks.Spec) string {
	switch spec.Type {
	case "xray":
		if spec.Xray != nil {
			if l, err := xray.ParseLink(spec.Xray.Link); err == nil {
				return strings.ToUpper(l.Protocol) + " · " + l.Endpoint()
			}
		}
		return "Xray"
	case "mtproto":
		return "MTProxy · " + spec.Target()
	}
	t := spec.Target()
	if u, err := url.Parse(t); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		return redactLink(u.String())
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	return t
}

// publicPoint is a location a token may use, with its probe.
type publicPoint struct {
	loc   hub.Location
	probe string
}

// publicPoints lists the locations tok sees, each resolved to its probe.
func (s *Server) publicPoints(key []byte, tok app.APIToken) []publicPoint {
	var out []publicPoint
	for _, l := range s.app.Hub.Locations(key, tok.Points == "checkers+hub") {
		if p, ok := s.app.Hub.ProbeOfLocation(key, l.ID); ok {
			out = append(out, publicPoint{loc: l, probe: p})
		}
	}
	return out
}

func (s *Server) publicAPILocations(w http.ResponseWriter, r *http.Request) {
	tok := apiTokenFrom(r.Context())
	key, err := s.app.LocationKey(r.Context())
	if err != nil {
		s.log.Error("public api: location key", "err", err)
		writeError(w, http.StatusServiceUnavailable, errTokenStore)
		return
	}
	locs := s.app.Hub.Locations(key, tok.Points == "checkers+hub")
	if locs == nil {
		locs = []hub.Location{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"locations": locs})
}

func (s *Server) publicAPIDetect(w http.ResponseWriter, r *http.Request) {
	tok := apiTokenFrom(r.Context())
	var req struct {
		Target string `json:"target"`
	}
	if err := decodePublic(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	spec, err := publicSpec(req.Target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	key, err := s.app.LocationKey(r.Context())
	if err != nil {
		s.log.Error("public api: location key", "err", err)
		writeError(w, http.StatusServiceUnavailable, errTokenStore)
		return
	}
	secret := checks.CarriesSecrets(&spec)
	ids := []string{}
	if !secret || tok.Secrets {
		for _, p := range s.publicPoints(key, tok) {
			if p.loc.Online && (!secret || p.loc.Secrets) {
				ids = append(ids, p.loc.ID)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": spec.Type, "display": publicDisplay(&spec), "secret": secret, "locations": ids})
}

// pickLocations resolves what a run asked for: "all" (or nothing) is every
// online point the token sees that can run the check; a list is taken as
// given, once each, and every id in it must be such a point (online or not).
func (s *Server) pickLocations(key []byte, tok app.APIToken, raw json.RawMessage, secret bool) (ids, probes []string, err error) {
	all := false
	var list []string
	var word string
	switch t := bytes.TrimSpace(raw); {
	case len(t) == 0 || string(t) == "null":
		all = true
	case json.Unmarshal(t, &word) == nil:
		if word != "all" {
			return nil, nil, errLocationsArg
		}
		all = true
	case json.Unmarshal(t, &list) != nil:
		return nil, nil, errLocationsArg
	}
	points := s.publicPoints(key, tok)
	if all {
		for _, p := range points {
			if p.loc.Online && (!secret || p.loc.Secrets) {
				ids, probes = append(ids, p.loc.ID), append(probes, p.probe)
			}
		}
	} else {
		byID := make(map[string]publicPoint, len(points))
		for _, p := range points {
			byID[p.loc.ID] = p
		}
		seen := map[string]bool{}
		for _, id := range list {
			if seen[id] {
				continue
			}
			seen[id] = true
			p, ok := byID[id]
			if !ok {
				return nil, nil, fmt.Errorf("unknown location %q", clipRunes(id, 32))
			}
			if secret && !p.loc.Secrets {
				return nil, nil, fmt.Errorf("location %q does not run checks that carry secrets", id)
			}
			ids, probes = append(ids, id), append(probes, p.probe)
		}
	}
	if len(probes) == 0 {
		// No probes would mean every server of ours to the hub: never.
		return nil, nil, errNoLocation
	}
	return ids, probes, nil
}

// publicLine is one point's answer in a run's stream.
type publicLine struct {
	Location string `json:"location"`
	Status   string `json:"status"`
	MS       *int64 `json:"ms,omitempty"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail,omitempty"`
}

// localAddrRe matches the local end of a connection in a Go network error
// ("read tcp 95.24.1.2:51234->1.2.3.4:443: …"): where a checker sits is not
// the client's business.
var localAddrRe = regexp.MustCompile(`(?:\[[0-9A-Za-z:.%_-]*\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}->`)

// resolverRe matches the resolver a Go lookup error names ("lookup x on
// 192.168.1.1:53: …"): the checker's own network, as its address is.
var resolverRe = regexp.MustCompile(`(lookup \S+) on ((?:\[[0-9A-Za-z:.%_-]*\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5})`)

// dropResolver takes the resolver out of text: " on <resolver>" goes, and
// any other mention of it ("read udp …-><resolver>") says "resolver".
func dropResolver(text string) string {
	var seen []string
	text = resolverRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := resolverRe.FindStringSubmatch(m)
		seen = append(seen, sub[2])
		return sub[1]
	})
	for _, r := range seen {
		text = strings.ReplaceAll(text, r, "resolver")
	}
	return text
}

// publicDetail is a short, secret-free account of a failure.
func publicDetail(text string, spec *checks.Spec) string {
	return publicText(text, spec, publicDetailLen)
}

// publicText is text with the check's secrets, the checker's own address and
// its resolver taken out, clipped to n runes.
func publicText(text string, spec *checks.Spec, n int) string {
	if text == "" {
		return ""
	}
	text = checks.ScrubText(text, spec)
	text = localAddrRe.ReplaceAllString(text, "")
	text = dropResolver(text)
	text = strings.Join(strings.Fields(text), " ")
	return clipRunes(text, n)
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func publicLineOf(id string, o hub.RunOutcome, spec *checks.Spec) publicLine {
	l := publicLine{Location: id, Status: string(checks.Down)}
	res := o.Result
	if res == nil {
		// No answer: the probe's own words name it, so only the gist goes out.
		switch o.Error {
		case "offline":
			l.Reason = "offline"
		case "timeout":
			l.Reason = "timeout"
		case "busy":
			l.Reason = "busy"
		default:
			l.Reason = "unavailable"
		}
		return l
	}
	v := publicVerdict(spec, *res)
	res = &v
	if res.Status != "" {
		l.Status = clipRunes(string(res.Status), 16)
	}
	if res.LatencyMS > 0 && !math.IsInf(res.LatencyMS, 0) {
		ms := int64(math.Round(res.LatencyMS))
		l.MS = &ms
	}
	l.Reason = publicText(res.Reason, spec, publicReasonLen)
	l.Detail = publicDetail(res.Error, spec)
	return l
}

func (s *Server) publicAPIChecks(w http.ResponseWriter, r *http.Request) {
	tok := apiTokenFrom(r.Context())
	var req struct {
		Target    string          `json:"target"`
		Locations json.RawMessage `json:"locations"`
	}
	if err := decodePublic(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	spec, err := publicSpec(req.Target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	secret := checks.CarriesSecrets(&spec)
	if secret && !tok.Secrets {
		writeError(w, http.StatusBadRequest, errTokenNoSecrets)
		return
	}
	key, err := s.app.LocationKey(r.Context())
	if err != nil {
		s.log.Error("public api: location key", "err", err)
		writeError(w, http.StatusServiceUnavailable, errTokenStore)
		return
	}
	ids, probes, err := s.pickLocations(key, tok, req.Locations, secret)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	release, retry, ok := s.apiLimits.acquire(tok)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(max(retry, time.Second).Seconds()))))
		writeError(w, http.StatusTooManyRequests, errors.New("too many runs for this token, see Retry-After"))
		return
	}
	defer release()

	// Besides private addresses: the hub's own (its interfaces, its public
	// URL's), the check points' as the hub sees them, what trusted ones
	// reported, and the operator's deny list (see hub.PublicDeny).
	nets := s.app.Hub.PublicDeny()
	rctx, cancel := context.WithTimeout(r.Context(), publicResolveTimeout)
	err = checks.PublicTargetFor(rctx, &spec, s.resolve, nets)
	cancel()
	if err != nil {
		// PublicTarget's refusals carry no part of the target.
		if checks.IsAddrRefusal(err) {
			err = errPublicAddr
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}

	// A run outlives any server-wide deadline (see liveStream).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ctx, stop := context.WithCancel(r.Context())
	defer stop()
	send := newLineStream(ctx, stop, w).send
	send(map[string]any{"check": map[string]string{"type": spec.Type, "display": publicDisplay(&spec)}, "locations": ids})

	locOf := make(map[string]string, len(ids))
	for i, p := range probes {
		locOf[p] = ids[i]
	}
	answered := map[string]bool{}
	var summary []string
	tries := 1
	if spec.Type == "tls" {
		tries = publicHandshakeTries
	}
	pending := probes
	for try := 1; try <= tries && len(pending) > 0 && ctx.Err() == nil; try++ {
		var again []string
		s.app.Hub.RunStream(ctx, spec, pending, hub.RunOptions{Public: true}, func(o hub.RunOutcome) {
			id, ok := locOf[o.Probe]
			if !ok || answered[id] {
				return
			}
			l := publicLineOf(id, o, &spec)
			if try < tries && publicRetryable(o, l) {
				again = append(again, o.Probe)
				return
			}
			answered[id] = true
			summary = append(summary, fmt.Sprintf("%s:%s/%s×%d", id, l.Status, l.Reason, try))
			send(l)
		})
		pending = again
	}
	// Which point said what, never the target: a run that "sometimes fails"
	// can be looked at afterwards.
	s.log.Info("public api: run", "type", spec.Type, "points", len(ids), "answers", strings.Join(summary, " "))
	if ctx.Err() != nil {
		return
	}
	for _, id := range ids { // a probe removed during the run
		if !answered[id] {
			send(publicLine{Location: id, Status: string(checks.Down), Reason: "unavailable"})
		}
	}
	send(map[string]bool{"done": true})
}

// publicHandshakeTries is how many times a public handshake (tls) is tried
// on a point before its failure is the answer: one cut handshake on a
// lossy line is not a block.
const publicHandshakeTries = 3

// publicRetryable says whether a point's answer is worth another try: a
// check that ran and failed, or one that did not answer in time. An
// offline, busy or unavailable point would answer the same again.
func publicRetryable(o hub.RunOutcome, l publicLine) bool {
	if o.Result == nil {
		return o.Error == "timeout"
	}
	return l.Status == string(checks.Down)
}

// publicLineTimeout is how long one line of a run's stream may take to reach
// the client.
var publicLineTimeout = 30 * time.Second

// lineStream writes a run's NDJSON lines. A client that is gone, or reads
// none of a line within publicLineTimeout, ends the run (stop): a reader
// that stalls does not hold the run and its token's slot.
type lineStream struct {
	ctx  context.Context
	stop context.CancelFunc
	enc  *json.Encoder
	rc   *http.ResponseController
}

func newLineStream(ctx context.Context, stop context.CancelFunc, w http.ResponseWriter) *lineStream {
	return &lineStream{ctx: ctx, stop: stop, enc: json.NewEncoder(w), rc: http.NewResponseController(w)}
}

func (l *lineStream) send(v any) {
	if l.ctx.Err() != nil {
		return
	}
	// The deadline covers this line only: none is left on the connection,
	// which may serve the client's next request.
	_ = l.rc.SetWriteDeadline(time.Now().Add(publicLineTimeout))
	if l.enc.Encode(v) != nil || l.rc.Flush() != nil {
		l.stop() // the client is gone or stalled: so is the run
	}
	_ = l.rc.SetWriteDeadline(time.Time{})
}

// tokenLimiter holds each API token to its limits: runs at once
// (concurrent) and runs started in the last hour (per_hour, a sliding
// window). It lives in memory: a hub restart forgets the hour.
type tokenLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	usage map[string]*tokenUsage
}

type tokenUsage struct {
	running int
	starts  []time.Time // oldest first, within the last hour
}

func newTokenLimiter() *tokenLimiter {
	return &tokenLimiter{now: time.Now, usage: map[string]*tokenUsage{}}
}

// acquire starts a run for tok. Past a limit it says when to try again;
// otherwise release ends the run (more calls are harmless).
func (l *tokenLimiter) acquire(tok app.APIToken) (release func(), retryAfter time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cut := now.Add(-time.Hour)
	if len(l.usage) > 1000 {
		for id, u := range l.usage {
			if u.running == 0 && (len(u.starts) == 0 || !u.starts[len(u.starts)-1].After(cut)) {
				delete(l.usage, id)
			}
		}
	}
	u := l.usage[tok.ID]
	if u == nil {
		u = &tokenUsage{}
		l.usage[tok.ID] = u
	}
	drop := 0
	for drop < len(u.starts) && !u.starts[drop].After(cut) {
		drop++
	}
	u.starts = u.starts[drop:]
	if u.running >= max(tok.Concurrent, 1) {
		return nil, busyRetry, false
	}
	if len(u.starts) >= max(tok.PerHour, 1) {
		return nil, u.starts[0].Add(time.Hour).Sub(now), false
	}
	u.running++
	u.starts = append(u.starts, now)
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			u.running--
			l.mu.Unlock()
		})
	}, 0, true
}
