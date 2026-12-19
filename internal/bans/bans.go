// Package bans watches addresses that DPI (TSPU) may have banned: each one is
// reached the whole way (an SSH key exchange, a TLS handshake and data past
// the ~16 KB freeze) from chosen points on a schedule, and each point's
// answer is classified: open, blackholed at connect, cut by DPI after the
// handshake, frozen after some data, or the server down. Control points
// (abroad) tell a ban from a dead server.
package bans

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

// Point states: what one probe saw.
const (
	Open        = "open"        // the whole exchange went through
	Blackhole   = "blackhole"   // no TCP handshake: SYN dropped (an IP ban) or the host is off
	Refused     = "refused"     // the port answered with RST: the server is up, the service is not
	DPI         = "dpi"         // TCP up, the protocol handshake never finished
	Freeze      = "freeze"      // handshake done, data stopped (the ~16 KB freeze)
	Failed      = "error"       // anything else (bad host key, DNS, proxy error)
	Unsupported = "unsupported" // the agent is too old for reach checks
	Unknown     = "unknown"     // no answer: the probe is offline
)

// Verdicts: what the address is, all points together.
const (
	VerdictOpen    = "open"    // every measuring point gets through
	VerdictBanned  = "banned"  // no measuring point gets through, control points do (or none set)
	VerdictPartial = "partial" // some do, some do not: banned for some operators
	VerdictDown    = "down"    // control points fail too: the server, not a ban
	VerdictUnknown = "unknown" // nothing answered yet
)

// Notify modes: which changes send a message.
const (
	NotifyBoth  = "both"  // ban and unban (default)
	NotifyUnban = "unban" // only when an address opens up again
	NotifyBan   = "ban"   // only when it gets banned
	NotifyNone  = "none"
)

// Target is one watched address and how to reach it.
type Target struct {
	ID      int64    `json:"id"`
	Address string   `json:"address"` // IP or host name
	Port    int      `json:"port"`
	Label   string   `json:"label,omitempty"`
	Note    string   `json:"note,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Enabled bool     `json:"enabled"`

	Mode     string `json:"mode"` // checks.Reach*
	SNI      string `json:"sni,omitempty"`
	Hello    string `json:"hello,omitempty"`
	Path     string `json:"path,omitempty"`
	MinBytes int    `json:"min_bytes,omitempty"`
	StallMS  int    `json:"stall_ms,omitempty"`
	HostKey  string `json:"host_key,omitempty"`
	Send     string `json:"send,omitempty"`
	Timeout  string `json:"timeout,omitempty"` // per attempt; default 20s

	// Probes measure; Control are points abroad whose failure means the
	// server is down. Empty Probes: every online server and checker.
	// Control is optional: with none, a measuring point that cannot get
	// through is a ban. A point in both lists measures.
	Probes  []string `json:"probes,omitempty"`
	Control []string `json:"control,omitempty"`
	// ControlMode is what the control points do: "same" (default, the full
	// check), "ping" (an ICMP echo) or "tcp" (a TCP connect to ControlPort,
	// default Port; an RST counts as alive). A light one needs no firewall
	// opening for them on the measured port: a ban takes the whole address.
	ControlMode string `json:"control_mode,omitempty"`
	ControlPort int    `json:"control_port,omitempty"`

	// Schedule: Every (Go duration, default 24h), or At ("HH:MM", hub time)
	// once a day.
	Every string `json:"every,omitempty"`
	At    string `json:"at,omitempty"`
	// Attempts per point: a point is failing only when every attempt fails
	// (default 2, a lost packet is no ban); Gap between them (default 5s).
	Attempts int    `json:"attempts,omitempty"`
	Gap      string `json:"gap,omitempty"`
	Notify   string `json:"notify,omitempty"`

	CreatedAt time.Time `json:"created_at,omitzero"`
}

// Normalize fills defaults and validates. The address may carry a port
// ("1.2.3.4:443") that then wins over Port.
func (t *Target) Normalize() error {
	t.Address = strings.TrimSpace(t.Address)
	if h, p, err := net.SplitHostPort(t.Address); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil {
			return fmt.Errorf("%s: bad port", t.Address)
		}
		t.Address, t.Port = h, n
	}
	t.Address = strings.Trim(t.Address, "[]")
	if t.Address == "" || strings.ContainsAny(t.Address, " /\t") {
		return fmt.Errorf("address %q: want an IP or a host name", t.Address)
	}
	if t.Mode == "" {
		t.Mode = checks.ReachSSH
	}
	switch t.Mode {
	case checks.ReachSSH, checks.ReachTLS, checks.ReachHTTP, checks.ReachBanner, checks.ReachConnect:
	default:
		return fmt.Errorf("mode %q: want ssh, tls, http, banner or connect", t.Mode)
	}
	if t.Port == 0 {
		t.Port = map[string]int{checks.ReachSSH: 22, checks.ReachTLS: 443, checks.ReachHTTP: 80}[t.Mode]
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("%s: port must be 1…65535", t.Address)
	}
	if t.Attempts == 0 {
		t.Attempts = 2
	}
	if t.Attempts < 1 || t.Attempts > 10 {
		return fmt.Errorf("attempts must be 1…10")
	}
	for name, d := range map[string]string{"every": t.Every, "gap": t.Gap, "timeout": t.Timeout} {
		if d == "" {
			continue
		}
		v, err := time.ParseDuration(d)
		if err != nil || v <= 0 {
			return fmt.Errorf("%s %q: want a duration like 24h", name, d)
		}
		if name == "every" && v < time.Minute {
			return fmt.Errorf("every must be at least 1m")
		}
	}
	if t.At != "" {
		if _, err := time.Parse("15:04", t.At); err != nil {
			return fmt.Errorf("at %q: want HH:MM", t.At)
		}
	}
	if t.Notify == "" {
		t.Notify = NotifyBoth
	}
	switch t.Notify {
	case NotifyBoth, NotifyUnban, NotifyBan, NotifyNone:
	default:
		return fmt.Errorf("notify must be both, unban, ban or none")
	}
	switch t.ControlMode {
	case "", ControlSame, ControlPing, ControlTCP:
	default:
		return fmt.Errorf("control_mode must be same, ping or tcp")
	}
	if t.ControlPort < 0 || t.ControlPort > 65535 {
		return fmt.Errorf("control_port must be 1…65535")
	}
	if t.HostKey != "" && !strings.HasPrefix(t.HostKey, "SHA256:") {
		return fmt.Errorf("host_key must be a SHA256:… fingerprint")
	}
	return nil
}

// Key names the address in messages and lists.
func (t Target) Key() string { return net.JoinHostPort(t.Address, strconv.Itoa(t.Port)) }

// Spec is the reach check for one attempt.
func (t Target) Spec() checks.Spec {
	p := map[string]string{"host": t.Address, "port": strconv.Itoa(t.Port), "mode": t.Mode}
	for k, v := range map[string]string{"sni": t.SNI, "hello": t.Hello, "path": t.Path, "host_key": t.HostKey, "send": t.Send} {
		if v != "" {
			p[k] = v
		}
	}
	if t.MinBytes > 0 {
		p["min_bytes"] = strconv.Itoa(t.MinBytes)
	}
	if t.StallMS > 0 {
		p["stall_ms"] = strconv.Itoa(t.StallMS)
	}
	timeout := 20 * time.Second
	if d, err := time.ParseDuration(t.Timeout); err == nil && d > 0 {
		timeout = d
	}
	return checks.Spec{ID: fmt.Sprintf("_ban%d", t.ID), Type: "reach", Params: p, Timeout: checks.Duration(timeout)}
}

// Control modes.
const (
	ControlSame = "same"
	ControlPing = "ping"
	ControlTCP  = "tcp"
)

// ControlSpec is what a control point runs.
func (t Target) ControlSpec() checks.Spec {
	s := t.Spec()
	switch t.ControlMode {
	case ControlPing:
		s.Type, s.Params = "ping", map[string]string{"host": t.Address, "ping_count": "3"}
	case ControlTCP:
		port := t.ControlPort
		if port == 0 {
			port = t.Port
		}
		s.Params = map[string]string{"host": t.Address, "port": strconv.Itoa(port), "mode": checks.ReachConnect}
	}
	s.ID += "c"
	return s
}

// GapD is the pause between attempts.
func (t Target) GapD() time.Duration {
	if d, err := time.ParseDuration(t.Gap); err == nil && d > 0 {
		return d
	}
	return 5 * time.Second
}

// Next is when the target is due after a run at last (zero: never ran).
func (t Target) Next(last time.Time, loc *time.Location) time.Time {
	if last.IsZero() {
		return time.Time{}
	}
	if t.At != "" {
		hm, _ := time.Parse("15:04", t.At)
		l := last.In(loc)
		day := time.Date(l.Year(), l.Month(), l.Day(), hm.Hour(), hm.Minute(), 0, 0, loc)
		if !day.After(last) {
			day = day.AddDate(0, 0, 1)
		}
		return day
	}
	every := 24 * time.Hour
	if d, err := time.ParseDuration(t.Every); err == nil && d > 0 {
		every = d
	}
	return last.Add(every)
}

// Point is what one probe saw on the last run.
type Point struct {
	Probe   string    `json:"probe"`
	Name    string    `json:"name,omitempty"`
	Control bool      `json:"control,omitempty"`
	State   string    `json:"state"`
	Stage   string    `json:"stage,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Error   string    `json:"error,omitempty"`
	MS      float64   `json:"ms,omitempty"`
	Bytes   int64     `json:"bytes,omitempty"`
	Info    string    `json:"info,omitempty"` // banner, host key, HTTP status
	At      time.Time `json:"at"`
	Since   time.Time `json:"since"` // in this state since
	Attempt int       `json:"attempt,omitempty"`
}

// Classify turns one probe's answer into a point state.
func Classify(r *checks.Result, runErr string) (state, stage string) {
	if r == nil {
		if strings.Contains(runErr, "unknown check type") {
			return Unsupported, ""
		}
		return Unknown, ""
	}
	stage = r.Info["stage"]
	if r.Status == checks.Up {
		return Open, ""
	}
	switch {
	case r.Reason == "config" && strings.Contains(r.Error, "unknown check type"):
		return Unsupported, ""
	case stage == "connect" && r.Reason == "refused":
		return Refused, stage
	case stage == "connect" && (r.Reason == "timeout" || r.Reason == "unreachable" || r.Reason == "network"):
		return Blackhole, stage
	case stage == "data":
		return Freeze, stage
	case (stage == "handshake" || stage == "auth") && (r.Reason == "stalled" || r.Reason == "timeout" || r.Reason == "reset" || r.Reason == "eof" || r.Reason == "closed"):
		return DPI, stage
	case stage == "handshake":
		return DPI, stage
	}
	return Failed, stage
}

// failing is a state that counts against the address.
func failing(s string) bool {
	return s == Blackhole || s == DPI || s == Freeze || s == Refused || s == Failed
}

// Verdict sums the points up.
func Verdict(points []Point) string {
	var measure, control []Point
	for _, p := range points {
		if p.State == Unknown || p.State == Unsupported {
			continue
		}
		if p.Control {
			control = append(control, p)
		} else {
			measure = append(measure, p)
		}
	}
	// A control point that got an RST reached a live host: only the service
	// on that port is off, and a ban drops, it does not answer.
	if len(control) > 0 && !slices.ContainsFunc(control, func(p Point) bool { return p.State == Open || p.State == Refused }) {
		return VerdictDown
	}
	if len(measure) == 0 {
		if len(control) > 0 {
			return VerdictOpen
		}
		return VerdictUnknown
	}
	open := 0
	for _, p := range measure {
		if p.State == Open {
			open++
		}
	}
	// A refused port everywhere is the service down, not a ban: DPI does not
	// answer with RST for a whole address.
	if open == 0 && !slices.ContainsFunc(measure, func(p Point) bool { return p.State != Refused }) {
		return VerdictDown
	}
	switch open {
	case len(measure):
		return VerdictOpen
	case 0:
		return VerdictBanned
	}
	return VerdictPartial
}

// Change is a point that moved between getting through and not.
type Change struct {
	Probe, Name string
	From, To    string
}

// Changes lists the points whose state crossed open ↔ failing since prev.
func Changes(prev, cur []Point) []Change {
	old := map[string]Point{}
	for _, p := range prev {
		old[p.Probe] = p
	}
	var out []Change
	for _, p := range cur {
		o, ok := old[p.Probe]
		if !ok || p.State == Unknown || p.State == Unsupported || o.State == Unknown || o.State == Unsupported {
			continue
		}
		if (o.State == Open) != (p.State == Open) && (failing(o.State) || failing(p.State)) {
			out = append(out, Change{Probe: p.Probe, Name: p.Name, From: o.State, To: p.State})
		}
	}
	return out
}

// Carry keeps each point's Since while its state stays the same.
func Carry(prev, cur []Point) {
	old := map[string]Point{}
	for _, p := range prev {
		old[p.Probe] = p
	}
	for i := range cur {
		if o, ok := old[cur[i].Probe]; ok && o.State == cur[i].State && !o.Since.IsZero() {
			cur[i].Since = o.Since
		} else {
			cur[i].Since = cur[i].At
		}
	}
}

// ShouldNotify says whether a verdict change goes out under mode.
func ShouldNotify(mode, from, to string) bool {
	if from == to || from == VerdictUnknown || to == VerdictUnknown {
		return false
	}
	opened := to == VerdictOpen || (to == VerdictPartial && from == VerdictBanned)
	switch mode {
	case NotifyNone:
		return false
	case NotifyUnban:
		return opened
	case NotifyBan:
		return !opened
	}
	return true
}

// Expand turns an "add" line into addresses: an IP, host, host:port, or a
// CIDR up to /24 (IPv4) or /120 (IPv6), every address of it.
func Expand(line string) ([]string, error) {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		return nil, nil
	}
	if !strings.Contains(line, "/") {
		return []string{line}, nil
	}
	pfx, err := netip.ParsePrefix(line)
	if err != nil {
		return nil, fmt.Errorf("%q: not a subnet", line)
	}
	pfx = pfx.Masked()
	if (pfx.Addr().Is4() && pfx.Bits() < 24) || (pfx.Addr().Is6() && pfx.Bits() < 120) {
		return nil, fmt.Errorf("%s: at most 256 addresses at once (/24)", line)
	}
	var out []string
	for a := pfx.Addr(); pfx.Contains(a); a = a.Next() {
		out = append(out, a.String())
	}
	return out, nil
}
