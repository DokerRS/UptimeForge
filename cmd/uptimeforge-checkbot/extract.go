package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Finding what to check in a free-form message: people mention the bot and
// paste a key, a Telegram proxy, a site or host:port, with Russian text,
// emoji, code blocks and punctuation around it. Extract picks the target,
// APITarget turns it into what the Checks API takes, Describe and Where make
// the labels of the cards. None of them ever repeats a credential.

type TargetKind string

const (
	KindShare    TargetKind = "share"    // vless://, vmess://, trojan://, ss://, socks(5)://, hy2://, hysteria2://
	KindTGProxy  TargetKind = "tgproxy"  // tg://proxy?…, t.me/proxy?… (MTProxy)
	KindTGSocks  TargetKind = "tgsocks"  // tg://socks?…, t.me/socks?… (refused by the bot)
	KindURL      TargetKind = "url"      // http(s)://…, subscriptions included
	KindHostPort TargetKind = "hostport" // 1.2.3.4:443, [2a00::1]:443, example.com:8443
	KindBareHost TargetKind = "bare"     // example.com, 8.8.8.8, 2a00::1
)

type Target struct {
	Raw  string // as found in the message, trimmed of the punctuation around it
	Kind TargetKind
	Note string // set when the message had more than one target of this kind
}

// noteFirst tells the author that only one of several targets is checked.
const noteFirst = "ℹ️ Проверяю первое из сообщения"

// tier is the order of preference: a key wins over a site anywhere in the
// message, a site over host:port, host:port over a bare name.
func (k TargetKind) tier() int {
	switch k {
	case KindShare:
		return 1
	case KindTGProxy, KindTGSocks:
		return 2
	case KindURL:
		return 3
	case KindHostPort:
		return 4
	}
	return 5
}

type candidate struct {
	pos  int // byte offset in the text, for "first by position"
	kind TargetKind
	raw  string
}

// Extract finds the target of a message (text or caption with its entities).
// Of the most preferred kind present it takes the first by position; a
// second, different target of that kind adds the note.
func Extract(text string, entities []Entity) (Target, bool) {
	cands := candidates(text, entities)
	best := -1
	for i, c := range cands {
		if best < 0 || c.kind.tier() < cands[best].kind.tier() ||
			c.kind.tier() == cands[best].kind.tier() && c.pos < cands[best].pos {
			best = i
		}
	}
	if best < 0 {
		return Target{}, false
	}
	t := Target{Raw: cands[best].raw, Kind: cands[best].kind}
	for _, c := range cands {
		// The same key with another remark is the same check.
		if c.kind.tier() == t.Kind.tier() && (Target{Raw: c.raw, Kind: c.kind}).APITarget() != t.APITarget() {
			t.Note = noteFirst
			break
		}
	}
	return t, true
}

// byteSpan converts an entity's UTF-16 offsets into byte offsets of text.
func byteSpan(text string, e Entity) (start, end int, ok bool) {
	if e.Offset < 0 || e.Length <= 0 {
		return 0, 0, false
	}
	start, end = -1, -1
	u := 0
	for i, r := range text {
		if u == e.Offset {
			start = i
		}
		if u == e.Offset+e.Length {
			end = i
			break
		}
		u += utf16.RuneLen(r)
		if u > e.Offset+e.Length {
			return 0, 0, false // ends inside a surrogate pair
		}
	}
	if end < 0 && u == e.Offset+e.Length {
		end = len(text)
	}
	if start < 0 || end < 0 {
		return 0, 0, false
	}
	return start, end, true
}

func candidates(text string, entities []Entity) []candidate {
	var out []candidate
	// cut: offsets where a token ends even without whitespace. A key in a code
	// block glued to words ("ключ:`vless://…`работает?") is taken from the
	// entity. skip: ranges whose visible text is not a target (a text_link
	// shows other words than its URL; a mention is a name).
	cut := map[int]bool{}
	type span struct{ start, end int }
	var skip []span
	for _, e := range entities {
		s, end, ok := byteSpan(text, e)
		if !ok {
			continue
		}
		switch e.Type {
		case "code", "pre":
			cut[s], cut[end] = true, true
		case "text_link":
			cut[s], cut[end] = true, true
			skip = append(skip, span{s, end})
			if kind, raw, ok := classifyLink(strings.TrimSpace(e.URL)); ok {
				out = append(out, candidate{pos: s, kind: kind, raw: raw})
			}
		case "mention", "text_mention", "bot_command":
			// Not "email", "url" or "hashtag": Telegram finds those inside keys
			// too (uuid@host.com), and cutting there would break the key.
			cut[s], cut[end] = true, true
			skip = append(skip, span{s, end})
		}
	}
	skipped := func(pos int) bool {
		for _, s := range skip {
			if pos >= s.start && pos < s.end {
				return true
			}
		}
		return false
	}
	start := -1
	flush := func(end int) {
		if start >= 0 && !skipped(start) {
			out = append(out, scanToken(text[start:end], start)...)
		}
		start = -1
	}
	for i, r := range text {
		if cut[i] {
			flush(i)
		}
		if unicode.IsSpace(r) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(text))
	return out
}

// shareSchemes are the share links the API reads as an Xray check (hy2 is
// refused there with its own message, which the bot shows).
var shareSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true, "socks": true, "socks5": true,
	"hy2": true, "hysteria2": true,
}

func isSchemeByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// scanToken finds targets in one whitespace-free token at byte offset pos.
func scanToken(tok string, pos int) []candidate {
	if i := strings.Index(tok, "://"); i >= 0 {
		// A token with a link is the link: nothing else is read from it (an
		// unknown scheme must not leave its host:port behind).
		j := i
		for j > 0 && isSchemeByte(tok[j-1]) {
			j--
		}
		if kind, raw, ok := classifyLink(trimLinkEnd(tok[j:])); ok {
			return []candidate{{pos: pos + j, kind: kind, raw: raw}}
		}
		return nil
	}
	if i, kind := findTMe(tok); i >= 0 {
		return []candidate{{pos: pos + i, kind: kind, raw: decodeAmp(trimLinkEnd(tok[i:]))}}
	}
	if strings.Contains(tok, "@") {
		return nil // an email, a username
	}
	var out []candidate
	off := 0
	for _, piece := range strings.FieldsFunc(tok, isSeparator) {
		at := off + strings.Index(tok[off:], piece)
		off = at + len(piece)
		lead, p := trimPiece(piece)
		if kind, raw, skipped, ok := hostish(p); ok {
			out = append(out, candidate{pos: pos + at + lead + skipped, kind: kind, raw: raw})
		}
	}
	return out
}

func isSeparator(r rune) bool { return strings.ContainsRune(",;|()<>\"'«»“”„`", r) }

// tmePrefixes are Telegram proxy links pasted without a scheme.
var tmePrefixes = []struct {
	p    string
	kind TargetKind
}{
	{"t.me/proxy?", KindTGProxy}, {"telegram.me/proxy?", KindTGProxy},
	{"t.me/socks?", KindTGSocks}, {"telegram.me/socks?", KindTGSocks},
}

func findTMe(tok string) (int, TargetKind) {
	low := strings.ToLower(tok)
	for _, t := range tmePrefixes {
		i := strings.Index(low, t.p)
		if i < 0 {
			continue
		}
		if i >= 4 && low[i-4:i] == "www." {
			i -= 4
		}
		if i > 0 && (isSchemeByte(low[i-1]) || low[i-1] == '.' || low[i-1] == '-') {
			continue // abct.me/proxy is somebody else's site
		}
		return i, t.kind
	}
	return -1, ""
}

// decodeAmp undoes "&amp;" in a proxy link copied from HTML.
func decodeAmp(s string) string { return strings.ReplaceAll(s, "&amp;", "&") }

// trimLinkEnd drops what follows a link in a sentence: punctuation, closing
// quotes and brackets that were not opened inside the link, and emoji glued
// to it (unless the link has a #remark, where emoji are part of the name).
func trimLinkEnd(s string) string {
	for s != "" {
		r, n := utf8.DecodeLastRuneInString(s)
		switch {
		case strings.ContainsRune(",.;:!?>\"'»”“’`…", r):
		case r == ')' && strings.Count(s, "(") < strings.Count(s, ")"):
		case r == ']' && strings.Count(s, "[") < strings.Count(s, "]"):
		case !strings.Contains(s, "#") && isEmojiPart(r):
		default:
			return s
		}
		s = s[:len(s)-n]
	}
	return s
}

func isEmojiPart(r rune) bool {
	return unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) || r == 0xFE0F || r == 0x200D
}

// trimPiece drops junk around a non-link word ("(1.2.3.4:443)", "example.com.",
// "8.8.8.8?", "1.2.3.4👍") and says how many bytes went from the front.
func trimPiece(s string) (int, string) {
	keepFront := func(r rune) bool { return r == '[' || isWordRune(r) }
	keepBack := func(r rune) bool { return r == ']' || r == '/' || isWordRune(r) }
	n := len(s)
	s = strings.TrimLeftFunc(s, func(r rune) bool { return !keepFront(r) })
	lead := n - len(s)
	return lead, strings.TrimRightFunc(s, func(r rune) bool { return !keepBack(r) })
}

func isWordRune(r rune) bool {
	return r < utf8.RuneSelf && isSchemeByte(byte(r)) || unicode.IsLetter(r)
}

// classifyLink says what a link with a scheme is; raw is the link to keep.
func classifyLink(link string) (TargetKind, string, bool) {
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok || rest == "" {
		return "", "", false
	}
	switch scheme = strings.ToLower(scheme); {
	case shareSchemes[scheme]:
		return KindShare, link, true
	case scheme == "tg":
		low := strings.ToLower(rest)
		switch {
		case strings.HasPrefix(low, "proxy?"):
			return KindTGProxy, decodeAmp(link), true
		case strings.HasPrefix(low, "socks?"):
			return KindTGSocks, decodeAmp(link), true
		}
		return "", "", false // tg://resolve, tg://user and the like
	case scheme == "http" || scheme == "https":
		if i, kind := findTMe(rest); i == 0 {
			return kind, decodeAmp(link), true
		}
		host := rest
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if host == "" {
			return "", "", false
		}
		return KindURL, link, true
	}
	return "", "", false
}

// hostish reads a word without a scheme as host:port or a bare host. A label
// glued in front ("IP:1.2.3.4:443", "server=1.2.3.4") is skipped: skipped
// says how many bytes.
func hostish(s string) (kind TargetKind, raw string, skipped int, ok bool) {
	if kind, raw, ok := hostOrPort(s); ok {
		return kind, raw, 0, true
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ':' || s[i] == '=' {
			if kind, raw, ok := hostOrPort(s[i+1:]); ok {
				return kind, raw, i + 1, true
			}
		}
	}
	return "", "", 0, false
}

func hostOrPort(s string) (TargetKind, string, bool) {
	if s == "" {
		return "", "", false
	}
	if s[0] == '[' {
		end := strings.IndexByte(s, ']')
		if end < 0 || !isIPv6(s[1:end]) {
			return "", "", false
		}
		switch rest := s[end+1:]; {
		case rest == "":
			return KindBareHost, s, true
		case rest[0] == ':' && validPort(rest[1:]):
			return KindHostPort, s, true
		}
		return "", "", false
	}
	if isIPv6(s) {
		return KindBareHost, s, true
	}
	hostport, _, hasPath := strings.Cut(s, "/")
	host, port, hasPort := strings.Cut(hostport, ":")
	if hasPort && !validPort(port) {
		return "", "", false // 1.2.3.4:70000 is not 1.2.3.4
	}
	switch {
	case isIPv4(host):
		if hasPath {
			return "", "", false // 10.0.0.0/8 is a network, not a target
		}
		if hasPort {
			return KindHostPort, s, true
		}
		return KindBareHost, s, true
	case isDomain(host):
		if hasPath || !hasPort {
			return KindBareHost, s, true
		}
		return KindHostPort, s, true
	}
	return "", "", false
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(p)
	return n >= 1 && n <= 65535
}

func isIPv4(s string) bool {
	return strings.Count(s, ".") == 3 && !strings.Contains(s, ":") && net.ParseIP(s) != nil
}

func isIPv6(s string) bool { return strings.Contains(s, ":") && net.ParseIP(s) != nil }

// fileExts are "name.ext" words that look like domains but are files or
// frameworks in chat ("config.json", "Next.js").
var fileExts = map[string]bool{
	"txt": true, "json": true, "yaml": true, "yml": true, "conf": true, "cfg": true, "log": true,
	"exe": true, "rar": true, "zip": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
	"mp4": true, "mov": true, "mp3": true, "pdf": true, "doc": true, "docx": true, "xlsx": true,
	"apk": true, "html": true, "htm": true, "js": true, "ts": true, "css": true, "csv": true,
	"ini": true, "toml": true, "webp": true, "gz": true, "tgz": true, "iso": true, "dmg": true,
	"bin": true, "dat": true, "xml": true, "bat": true, "ps1": true, "dll": true, "jar": true,
	"svg": true, "md": true, "py": true, "php": true,
}

// cyrTLDs are the Cyrillic zones people paste. Others are left out on
// purpose: "г.Москва" is a city, not a site.
var cyrTLDs = map[string]bool{"рф": true, "рус": true, "онлайн": true, "сайт": true, "орг": true, "ком": true, "бел": true, "укр": true, "срб": true}

// isDomain: two labels or more, a TLD of letters (two or more, not a file
// extension) or punycode; Cyrillic names only under a Cyrillic zone.
func isDomain(host string) bool {
	host = strings.ToLower(host)
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	cyr := cyrTLDs[tld]
	switch {
	case cyr:
		if utf8.RuneCountInString(labels[len(labels)-2]) < 2 {
			return false
		}
	case strings.HasPrefix(tld, "xn--"):
	default:
		if len(tld) < 2 || fileExts[tld] {
			return false
		}
		for i := 0; i < len(tld); i++ {
			if tld[i] < 'a' || tld[i] > 'z' {
				return false
			}
		}
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			ascii := r < utf8.RuneSelf && (isSchemeByte(byte(r)) || r == '-' || r == '_')
			if !ascii && !(cyr && unicode.Is(unicode.Cyrillic, r)) {
				return false
			}
		}
	}
	return true
}

// APITarget is what the Checks API is sent: a bare domain becomes a site, a
// bare IP its port 443, a proxy link the t.me form the API knows. A share
// link loses its #remark: the API does not need the name, and a remark with
// a stray "%" would make the link unreadable.
func (t Target) APITarget() string {
	switch t.Kind {
	case KindShare:
		if i := strings.IndexByte(t.Raw, '#'); i >= 0 {
			return t.Raw[:i]
		}
	case KindTGProxy, KindTGSocks:
		if strings.HasPrefix(strings.ToLower(t.Raw), "tg://") {
			return t.Raw
		}
		path := "/proxy"
		if t.Kind == KindTGSocks {
			path = "/socks"
		}
		_, query, _ := strings.Cut(t.Raw, "?")
		return "https://t.me" + path + "?" + query
	case KindBareHost:
		if h := strings.Trim(t.Raw, "[]"); net.ParseIP(h) != nil {
			return net.JoinHostPort(h, "443")
		}
		return "https://" + t.Raw
	}
	return t.Raw
}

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
			sh.hasHost = sh.host != "" && validPort(sh.port)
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
	sh.host, sh.port, query, sh.hasHost = endpoint(body)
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
// it is ever read as the host.
func endpoint(body string) (host, port, query string, ok bool) {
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
		if try(body) {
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
		if !isIPv4(host) && !isHostname(host) {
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

func isHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isSchemeByte(s[i]) && s[i] != '.' && s[i] != '-' && s[i] != '_' {
			return false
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
		if !isIPv4(server) && !isIPv6(server) && !isHostname(server) {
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
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return ""
	}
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

// looksSecret: a path segment long and random enough to be a token, uuid or
// key rather than a word.
func looksSecret(seg string) bool {
	if len(seg) >= 32 {
		return true
	}
	if len(seg) < 16 {
		return false
	}
	var letter, digit bool
	for _, r := range seg {
		letter = letter || unicode.IsLetter(r)
		digit = digit || unicode.IsDigit(r)
	}
	return letter && digit
}
