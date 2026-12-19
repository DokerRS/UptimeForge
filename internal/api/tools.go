package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
	"golang.org/x/net/idna"
)

type runRequest struct {
	Target    string   `json:"target"`
	Probes    []string `json:"probes"`
	Mode      string   `json:"mode"` // "auto" or "subscription"
	UserAgent string   `json:"user_agent"`
	// Headers go with the subscription request (a client's device headers).
	Headers map[string]string `json:"headers"`
	// Check is a check typed in the form's own fields (a port, a ping, a DNS
	// name…); it takes the place of Target.
	Check *checks.Spec `json:"check"`
}

type runRow struct {
	Name     string           `json:"name"`
	Target   string           `json:"target"`
	Type     string           `json:"type"`
	Outcomes []hub.RunOutcome `json:"outcomes"`
	Error    string           `json:"error,omitempty"`
}

const maxSubscriptionRows = 100

// subscriptionRowTimeout bounds the check of one config of a subscription
// test; the configs go one at a time.
const subscriptionRowTimeout = 5 * time.Second

// SpecFor turns whatever the user pasted into a check: a share link, an
// http(s) URL, a tg:// MTProxy link or host:port.
func SpecFor(target string) (checks.Spec, error) {
	target = strings.TrimSpace(target)
	spec := checks.Spec{ID: "_run", Timeout: checks.Duration(25 * time.Second)}
	scheme, _, hasScheme := strings.Cut(target, "://")
	scheme = strings.ToLower(scheme)
	switch {
	case hasScheme && (scheme == "http" || scheme == "https"):
		if mt := mtprotoSpec(target); mt != nil {
			return *mt, nil
		}
		spec.Type, spec.HTTP = "http", &checks.HTTPParams{URL: target}
	case hasScheme && scheme == "tls":
		addr, sni, ok := tlsTarget(target[len("tls://"):])
		if !ok {
			return spec, errors.New("tls:// takes host or host:port")
		}
		zero := 0
		spec.Type, spec.TLS = "tls", &checks.TLSParams{Address: addr, ServerName: sni, MinDays: &zero}
	case hasScheme && scheme == "tg":
		if mt := mtprotoSpec(target); mt != nil {
			return *mt, nil
		}
		return spec, errors.New("this tg:// link is not an MTProxy link")
	case hasScheme:
		if _, err := xray.ParseLink(target); err != nil {
			return spec, err
		}
		spec.Type, spec.Xray = "xray", &checks.XrayParams{Link: target}
	default:
		if host, ok := hostOnly(target); ok {
			spec.Type, spec.Params = "ping", map[string]string{"host": host}
			return spec, nil
		}
		if _, _, err := net.SplitHostPort(target); err != nil {
			return spec, errors.New("paste a share link (vless://, vmess://, trojan://, ss://, hy2://), an http(s) URL, a tg://proxy link, host:port or a host to ping")
		}
		spec.Type, spec.TCP = "tcp", &checks.TCPParams{Address: target}
	}
	return spec, nil
}

// hostLabelRe is one label of a domain name.
var hostLabelRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// hostOnly reads s as a bare host: an IP (IPv6 maybe in brackets) or a domain
// of at least two labels. It returns the host without brackets.
func hostOnly(s string) (string, bool) {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.String(), true
	}
	// A Unicode name (пример.рф) goes as its punycode.
	if a, err := idna.Lookup.ToASCII(s); err == nil {
		s = a
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(labels) < 2 || len(s) > 253 {
		return "", false
	}
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return "", false
		}
	}
	return strings.ToLower(strings.TrimSuffix(s, ".")), true
}

// tlsTarget reads the part after tls://: host or host:port (443 when left
// out). The SNI is the host when it is a name, none for an address.
func tlsTarget(s string) (addr, sni string, ok bool) {
	host, port := s, "443"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	host, ok = hostOnly(host)
	if !ok {
		return "", "", false
	}
	if _, err := netip.ParseAddr(host); err != nil {
		sni = host
	}
	return net.JoinHostPort(host, port), sni, true
}

// typedSpec readies a check typed in Tools for one run on the probes. A type
// that only the hub can judge (push, manual) has nothing to run on a probe,
// and a subscription is many checks: Tools has its own mode for that.
func typedSpec(spec checks.Spec) (checks.Spec, error) {
	spec.ID, spec.Interval = "_run", 0
	if info, ok := checks.TypeOf(spec.Type); ok && info.HubOnly {
		return spec, fmt.Errorf("a %s check waits for something to reach the hub: there is nothing to run on a probe", spec.Type)
	}
	if spec.Xray != nil && spec.Xray.Subscription != "" {
		return spec, errors.New("test a subscription in the subscription mode")
	}
	if spec.Timeout == 0 {
		spec.Timeout = checks.Duration(checks.DefaultTimeout)
		if spec.Type == "xray" {
			spec.Timeout = checks.Duration(25 * time.Second)
		}
	}
	return spec, spec.Validate()
}

func (s *Server) runTool(w http.ResponseWriter, r *http.Request) {
	var req runRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Mode == "subscription" {
		s.runSubscription(w, r, req)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()

	if req.Check != nil {
		spec, err := typedSpec(*req.Check)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		row := runRow{Name: spec.Target(), Target: spec.Target(), Type: spec.Type}
		row.Outcomes = s.app.Hub.RunOnce(ctx, spec, req.Probes)
		writeJSON(w, http.StatusOK, map[string]any{"rows": []runRow{row}})
		return
	}
	spec, err := SpecFor(req.Target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	row := runRow{Name: req.Target, Target: spec.Target(), Type: spec.Type}
	if spec.Xray != nil {
		if l, err := xray.ParseLink(req.Target); err == nil {
			row.Name, row.Target = pick(l.Name, l.Endpoint()), strings.ToUpper(l.Protocol)+" · "+l.Endpoint()
		}
	}
	row.Outcomes = s.app.Hub.RunOnce(ctx, spec, req.Probes)
	writeJSON(w, http.StatusOK, map[string]any{"rows": []runRow{row}})
}

// runSubscription checks every config of a subscription, one at a time, each
// on every picked probe at once within subscriptionRowTimeout. One at a time
// keeps an agent to one of them (an agent refuses checks on demand past a
// few), and a dead config costs its 5 s, not a slot others wait for.
//
// The answer is NDJSON, so a long subscription shows as it goes: first
// {"rows": [...]} with every config and no outcomes, then {"row": i,
// "outcomes": [...]} per config in order, then {"done": true}. Closing the
// request stops the run.
func (s *Server) runSubscription(w http.ResponseWriter, r *http.Request, req runRequest) {
	opts := xray.FetchOptions{UserAgent: req.UserAgent, Headers: req.Headers}
	for k, v := range opts.Headers {
		if strings.ContainsAny(k+v, "\r\n") {
			writeError(w, http.StatusBadRequest, fmt.Errorf("header %q: must be one line", k))
			return
		}
	}
	fctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	entries, err := xray.FetchSubscriptionWith(fctx, &http.Client{}, strings.TrimSpace(req.Target), opts)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if len(entries) > maxSubscriptionRows {
		entries = entries[:maxSubscriptionRows]
	}
	rows := make([]runRow, len(entries))
	for i, e := range entries {
		proto, _ := e.Outbound["protocol"].(string)
		rows[i] = runRow{Name: e.Name, Target: strings.ToUpper(proto) + " · " + e.Endpoint, Type: "xray", Outcomes: []hub.RunOutcome{}}
	}

	// A run of 100 configs outlives any server-wide deadline (see liveStream).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	send := func(v any) bool { return enc.Encode(v) == nil && rc.Flush() == nil }

	if !send(map[string]any{"rows": rows}) {
		return
	}
	for i, e := range entries {
		if r.Context().Err() != nil {
			return
		}
		spec := checks.Spec{ID: "_run", Type: "xray", Timeout: checks.Duration(subscriptionRowTimeout), Xray: &checks.XrayParams{Outbound: e.Outbound}}
		if !send(map[string]any{"row": i, "outcomes": s.app.Hub.RunOnce(r.Context(), spec, req.Probes)}) {
			return
		}
	}
	send(map[string]any{"done": true})
}

// previewSubscription shows what a subscription check would monitor: every
// config with its id, name and group, or the reason it is left out.
func (s *Server) previewSubscription(w http.ResponseWriter, r *http.Request) {
	var c hub.CheckConfig
	if err := decode(r, &c); err != nil {
		s.fail(w, err)
		return
	}
	rows, err := s.app.Hub.PreviewSubscription(r.Context(), c)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	kept := 0
	for _, row := range rows {
		if row.Skip == "" {
			kept++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "total": len(rows), "kept": kept})
}
