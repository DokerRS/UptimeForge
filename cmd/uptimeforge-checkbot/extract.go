package main

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/idna"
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

// refused: targets the bot or the API turns down (Hysteria, SOCKS via
// Telegram). They lose to a checkable target of the same tier, so a pasted
// "hy2… vless…" pair checks the vless key; alone they still win and get their
// polite refusal.
func (c candidate) refused() bool {
	if c.kind == KindTGSocks {
		return true
	}
	scheme, _, _ := strings.Cut(c.raw, "://")
	scheme = strings.ToLower(scheme)
	return c.kind == KindShare && (scheme == "hy2" || scheme == "hysteria2")
}

// before ranks candidates by (tier, refused, position).
func (c candidate) before(d candidate) bool {
	if c.kind.tier() != d.kind.tier() {
		return c.kind.tier() < d.kind.tier()
	}
	if c.refused() != d.refused() {
		return !c.refused()
	}
	return c.pos < d.pos
}

// Extract finds the target of a message (text or caption with its entities).
// Of the most preferred kind present it takes the first by position, a
// checkable target before a refused one; a second, different target of the
// same rank adds the note.
func Extract(text string, entities []Entity) (Target, bool) {
	cands := candidates(text, entities)
	best := -1
	for i, c := range cands {
		if best < 0 || c.before(cands[best]) {
			best = i
		}
	}
	if best < 0 {
		return Target{}, false
	}
	b := cands[best]
	t := Target{Raw: b.raw, Kind: b.kind}
	for _, c := range cands {
		// The same key with another remark is the same check.
		if c.kind.tier() == b.kind.tier() && c.refused() == b.refused() &&
			!t.sameCheck(Target{Raw: c.raw, Kind: c.kind}) {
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
		case "code", "pre", "spoiler", "bold", "italic", "underline", "strikethrough",
			"blockquote", "expandable_blockquote":
			// A key in a spoiler or in bold glued to the next word ends with
			// the entity.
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
		if kind, raw, ok := classifyLink(trimLinkEnd(cutShareLink(tok[j:]))); ok {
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

// cutShareLink ends a share link at the first non-ASCII rune before its
// #remark: links are ASCII up to the name, so "…flow=xtls-rprx-visionработает"
// is the key and a glued word.
func cutShareLink(link string) string {
	scheme, _, _ := strings.Cut(link, "://")
	if !shareSchemes[strings.ToLower(scheme)] {
		return link
	}
	for i, r := range link {
		if r == '#' {
			break
		}
		if r >= utf8.RuneSelf {
			return link[:i]
		}
	}
	return link
}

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
		rest := s[end+1:]
		if rest == "" {
			return KindBareHost, s, true
		}
		hostport, _, _ := strings.Cut(rest, "/")
		if hostport != "" && hostport[0] == ':' && validPort(hostport[1:]) {
			return KindHostPort, s[:end+1+len(hostport)], true // a path after the port is dropped
		}
		return "", "", false
	}
	if isIPv6(s) && plausibleIPv6(s) {
		return KindBareHost, s, true
	}
	hostport, _, hasPath := strings.Cut(s, "/")
	host, port, hasPort := strings.Cut(hostport, ":")
	if hasPort && !validPort(port) {
		return "", "", false // 1.2.3.4:70000 is not 1.2.3.4
	}
	switch {
	case !isIPv4(host) && !isDomain(host):
		return "", "", false
	case hasPort:
		// 1.2.3.4:8080/admin: the port is what was asked about; the path
		// cannot be checked without knowing http from https.
		return KindHostPort, hostport, true
	case !hasPath:
		return KindBareHost, s, true
	case isIPv4(host):
		return "", "", false // 10.0.0.0/8 is a network, not a target
	}
	return KindBareHost, s, true // example.com/path, checked as a site
}

// plausibleIPv6: an unbracketed IPv6 in chat has a digit or three groups;
// "beef::dead" and "cafe::babe" are words.
func plausibleIPv6(s string) bool {
	groups := 0
	for _, g := range strings.Split(s, ":") {
		if g != "" {
			groups++
		}
	}
	return groups >= 3 || strings.ContainsAny(s, "0123456789")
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

// tlds: every two-letter country code plus the generic zones people actually
// paste. "Any letters" made "Clash.Meta", "Hiddify.next" and "ok.thanks"
// sites, and such a false target hides the key of the message replied to.
var tlds = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(`
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk
fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir
is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk
ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl
pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc
td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
com net org info biz name pro mobi gov edu mil int xyz online site top club shop store tech space live
cloud host website icu vip win dev app link blog news media network digital world today agency email
group solutions services company center life studio design art fun games moe one run page zone tools
chat social work best ltd global travel academy`) {
		m[t] = true
	}
	return m
}()

// isDomain: two labels or more under a known zone (not a file extension:
// "readme.md", "main.py") or punycode; Cyrillic names only under a Cyrillic
// zone.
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
		if !tlds[tld] || fileExts[tld] {
			return false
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

// Host is the host (and the port, if the message gave one) of a target that
// is checked as a host: an IP or a domain without a scheme. A domain with a
// path ("example.com/page") is a site, not a host. An IPv6 host comes
// without brackets.
func (t Target) Host() (host, port string, ok bool) {
	switch t.Kind {
	case KindHostPort:
		h, p, err := net.SplitHostPort(t.Raw)
		if err != nil || h == "" || !validPort(p) {
			return "", "", false
		}
		n, _ := strconv.Atoi(p)
		return h, strconv.Itoa(n), true // "0443" is 443
	case KindBareHost:
		if strings.Contains(t.Raw, "/") {
			return "", "", false
		}
		return strings.Trim(t.Raw, "[]"), "", true
	}
	return "", "", false
}

// asciiHost is a host as the hub's resolver takes it: a Cyrillic domain in
// punycode. One that cannot be converted goes as it is (the hub refuses it).
func asciiHost(h string) string {
	if a, err := idna.Lookup.ToASCII(h); err == nil && a != "" {
		return a
	}
	return h
}

// HostCheck is one check of a host: the column it fills in the result and
// the target /checks is sent.
type HostCheck struct {
	Name   string // "ICMP", "22", "TLS", "8443"
	Target string
}

// hostPorts are the TCP ports every host is checked on.
var hostPorts = []string{"22", "80", "443"}

// hostChecks is what a host target runs, in the result's column order: the
// ping of the host, TCP 22, 80 and 443, a TLS handshake on 443, and the
// message's own port when it is not one of those. nil: not a host.
func hostChecks(t Target) []HostCheck {
	host, port, ok := t.Host()
	if !ok {
		return nil
	}
	h := asciiHost(host)
	cs := []HostCheck{{Name: "ICMP", Target: h}}
	for _, p := range hostPorts {
		cs = append(cs, HostCheck{Name: p, Target: net.JoinHostPort(h, p)})
	}
	cs = append(cs, HostCheck{Name: "TLS", Target: "tls://" + net.JoinHostPort(h, "443")})
	if port != "" && !slices.Contains(hostPorts, port) {
		cs = append(cs, HostCheck{Name: port, Target: net.JoinHostPort(h, port)})
	}
	return cs
}

// sameCheck: two targets of one rank would run the same check. For a host
// the port matters (it adds a column), for the rest the API target decides.
func (t Target) sameCheck(u Target) bool {
	if _, _, ok := t.Host(); ok {
		return strings.EqualFold(t.Raw, u.Raw)
	}
	return t.APITarget() == u.APITarget()
}

// APITarget is what the Checks API is sent to detect the target: a host
// (hostChecks) is its bare host, a domain with a path becomes a site, a
// proxy link the t.me form the API knows. A share link loses its #remark:
// the API does not need the name, and a remark with a stray "%" would make
// the link unreadable.
func (t Target) APITarget() string {
	if host, _, ok := t.Host(); ok {
		return asciiHost(host)
	}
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
		return "https://" + t.Raw
	}
	return t.Raw
}
