package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Labels of the cards: what a target is (Describe) and where it points
// (Where), read from the link without ever repeating its credentials.

// share is what the labels need from a share link: never its credentials.
type share struct {
	proto             string // lower-case scheme, socks5 and hysteria2 folded
	host, port        string
	security, network string
	hasHost           bool
}

// parseShare reads the endpoint, security and transport of a share link.
func parseShare(raw string) (share, bool) {
	scheme, body, ok := strings.Cut(raw, "://")
	if !ok {
		return share{}, false
	}
	sh := share{proto: strings.ToLower(scheme)}
	if !shareSchemes[sh.proto] {
		return share{}, false
	}
	switch sh.proto {
	case "socks5":
		sh.proto = "socks"
	case "hysteria2":
		sh.proto = "hy2"
	}
	body, _, _ = strings.Cut(body, "#")
	switch sh.proto {
	case "vmess":
		if v, ok := vmessJSONOf(body); ok {
			sh.host, sh.port = v.str("add"), v.str("port")
			// add is whatever the link's author wrote: only a real host is shown.
			sh.hasHost = validHost(sh.host) && validPort(sh.port)
			sh.security, sh.network = v.str("tls"), v.str("net")
			return sh, true
		}
	case "ss":
		if head, _, _ := strings.Cut(body, "?"); !strings.Contains(head, "@") {
			dec, err := decodeB64(head)
			if err != nil {
				return sh, true
			}
			body = string(dec)
		}
	}
	var query string
	// Every share link but SOCKS carries a uuid or password before an "@":
	// without one, what looks like the host may be the credential.
	sh.host, sh.port, query, sh.hasHost = endpoint(body, sh.proto != "socks")
	if sh.proto != "ss" && sh.proto != "socks" && sh.proto != "hy2" {
		q, _ := url.ParseQuery(query) // the values read so far are kept on error
		sh.security = q.Get("security")
		sh.network = q.Get("type")
		if sh.network == "" {
			sh.network = q.Get("network")
		}
	}
	return sh, true
}

// endpoint finds host:port after the userinfo. Credentials may hold "/", "?"
// or "@" unescaped, so it tries each "@" from the last one and takes the first
// that leaves a well-formed host and port; with an "@" present nothing before
// it is ever read as the host. needAt: the link must have userinfo.
func endpoint(body string, needAt bool) (host, port, query string, ok bool) {
	try := func(s string) bool {
		hp := s
		query = ""
		if i := strings.IndexAny(s, "/?"); i >= 0 {
			hp = s[:i]
			if j := strings.IndexByte(s, '?'); j >= 0 {
				query = s[j+1:]
			}
		}
		host, port, ok = splitEndpoint(hp)
		return ok
	}
	if !strings.Contains(body, "@") {
		if !needAt && try(body) {
			return
		}
		return "", "", "", false
	}
	for i := strings.LastIndexByte(body, '@'); i >= 0; i = strings.LastIndexByte(body[:i], '@') {
		if try(body[i+1:]) {
			return
		}
	}
	return "", "", "", false
}

// splitEndpoint reads "host:port", "[v6]:port" and Hysteria's port hopping
// "host:443,20000-30000" (the first port).
func splitEndpoint(hp string) (string, string, bool) {
	var host, port string
	if strings.HasPrefix(hp, "[") {
		end := strings.IndexByte(hp, ']')
		if end < 0 || !isIPv6(hp[1:end]) || !strings.HasPrefix(hp[end+1:], ":") {
			return "", "", false
		}
		host, port = hp[1:end], hp[end+2:]
	} else {
		i := strings.LastIndexByte(hp, ':')
		if i < 0 {
			return "", "", false
		}
		host, port = hp[:i], hp[i+1:]
		if !validHost(host) {
			return "", "", false
		}
	}
	if i := strings.IndexAny(port, ",-"); i >= 0 {
		port = port[:i]
	}
	if !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

// validHost: an IP or a dotted ASCII hostname. A uuid or password has no
// dots, so it never passes for a host.
func validHost(s string) bool { return isIPv4(s) || isIPv6(s) || isHostname(s) }

func isHostname(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isSchemeByte(l[i]) && l[i] != '-' && l[i] != '_' {
				return false
			}
		}
	}
	return true
}

type vmessFields map[string]any

func (v vmessFields) str(k string) string {
	switch x := v[k].(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

func vmessJSONOf(body string) (vmessFields, bool) {
	data, err := decodeB64(body)
	if err != nil {
		return nil, false
	}
	var v vmessFields
	if json.Unmarshal(data, &v) != nil {
		return nil, false
	}
	return v, true
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	var err error
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		var b []byte
		if b, err = enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, err
}

var (
	protoLabels = map[string]string{
		"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "Shadowsocks",
		"socks": "SOCKS", "hy2": "Hysteria2",
	}
	securityLabels  = map[string]string{"reality": "Reality", "tls": "TLS"}
	transportLabels = map[string]string{
		"tcp": "TCP", "raw": "TCP", "ws": "WS", "grpc": "gRPC", "gun": "gRPC", "xhttp": "XHTTP",
		"splithttp": "XHTTP", "httpupgrade": "HTTPUpgrade", "kcp": "mKCP", "mkcp": "mKCP",
		"quic": "QUIC", "h2": "H2", "http": "H2",
	}
)

// Describe is the "🎯 Что" label: from the API's type, and for a share link
// the protocol, security and transport the link states, e.g.
// "VLESS · Reality · TCP". Only fixed labels come out, never link text.
func Describe(raw, apiType string) string {
	switch apiType {
	case "http":
		return "Сайт"
	case "tcp":
		return "TCP-порт"
	case "mtproto":
		return "MTProxy"
	case "xray":
		if sh, ok := parseShare(strings.TrimSpace(raw)); ok {
			return shareLabel(sh)
		}
		return "VPN-ключ"
	}
	t, ok := Extract(raw, nil)
	if !ok {
		return "—"
	}
	switch t.Kind {
	case KindShare:
		if sh, ok := parseShare(t.Raw); ok {
			return shareLabel(sh)
		}
		return "VPN-ключ"
	case KindTGProxy:
		return "MTProxy"
	case KindTGSocks:
		return "SOCKS"
	case KindURL:
		return "Сайт"
	case KindHostPort:
		return "TCP-порт"
	}
	if strings.HasPrefix(t.APITarget(), "https://") {
		return "Сайт"
	}
	return "TCP-порт"
}

func shareLabel(sh share) string {
	parts := []string{protoLabels[sh.proto]}
	if l := securityLabels[strings.ToLower(sh.security)]; l != "" {
		parts = append(parts, l)
	}
	if l := transportLabels[strings.ToLower(sh.network)]; l != "" {
		parts = append(parts, l)
	}
	return strings.Join(parts, " · ")
}

// Where is the "📍 Куда" line: host:port for keys, proxies and ports; host
// and a short path for sites. It never shows userinfo, a uuid or password,
// a proxy secret, a query, or a path segment that looks like a token. When
// the link cannot be read, the API's display (already without secrets) is
// read the same way.
func Where(raw, display string) string {
	if w := whereOf(raw); w != "" {
		return w
	}
	return whereOf(display)
}

func whereOf(s string) string {
	t, ok := Extract(strings.TrimSpace(s), nil)
	if !ok {
		return ""
	}
	target := t.APITarget()
	switch t.Kind {
	case KindShare:
		if sh, ok := parseShare(target); ok && sh.hasHost {
			return net.JoinHostPort(sh.host, sh.port)
		}
		return ""
	case KindTGProxy, KindTGSocks:
		_, query, _ := strings.Cut(target, "?")
		q, _ := url.ParseQuery(query)
		server, port := q.Get("server"), q.Get("port")
		if !validHost(server) {
			return ""
		}
		if validPort(port) {
			return net.JoinHostPort(server, port)
		}
		return server
	case KindHostPort:
		if host, port, err := net.SplitHostPort(target); err == nil {
			return net.JoinHostPort(host, port)
		}
		return ""
	}
	if host, port, err := net.SplitHostPort(target); err == nil && !strings.Contains(target, "/") {
		return net.JoinHostPort(host, port) // a bare IP, checked on :443
	}
	return whereSite(target)
}

// maxWherePath is how much of a site's path the card shows.
const maxWherePath = 24

func whereSite(target string) string {
	// A password with an unescaped "/" ("https://admin:pa/ss@host/") makes
	// url.Parse take the login for the host: the host is what follows the
	// last "@" of the part before the query, when that is a real host.
	_, rest, _ := strings.Cut(target, "://")
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		if u, err := url.Parse("https://" + rest[i+1:]); err == nil && (validHost(u.Hostname()) || isDomain(u.Hostname())) {
			return siteWhere(u)
		}
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return siteWhere(u)
}

func siteWhere(u *url.URL) string {
	where := u.Hostname()
	if strings.Contains(where, ":") {
		where = "[" + where + "]"
	}
	if p := u.Port(); p != "" {
		where += ":" + p
	}
	path := u.Path
	if path == "/" || strings.Contains(path, "@") {
		return where
	}
	for _, seg := range strings.Split(path, "/") {
		if looksSecret(seg) {
			return where // a subscription token, a uuid: the host only
		}
	}
	if r := []rune(path); len(r) > maxWherePath {
		path = string(r[:maxWherePath]) + "…"
	}
	return where + path
}

// looksSecret: a path segment long or random enough to be a token, uuid or
// key rather than a word (letters mixed with digits from 8 characters on).
func looksSecret(seg string) bool {
	if len(seg) >= 32 {
		return true
	}
	if len(seg) < 8 {
		return false
	}
	var letter, digit bool
	for _, r := range seg {
		letter = letter || unicode.IsLetter(r)
		digit = digit || unicode.IsDigit(r)
	}
	return letter && digit
}
