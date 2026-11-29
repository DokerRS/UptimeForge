package main

import (
	"cmp"
	"fmt"
	"html"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	// The bot runs in a scratch container without /usr/share/zoneinfo.
	_ "time/tzdata"
)

// Cards: every message the bot shows, as Telegram rich HTML (Card.Rich) and
// as parse_mode HTML (Card.Plain) for when rich is refused. Pure functions of
// their arguments; anything from a user or the API is escaped here. Button
// texts are plain text for Telegram and are never escaped.

// Picker is one request: what to check, who asked, and the points offered.
// Locs is already filtered and sorted for display (pickerLocations); Picked
// is parallel to it.
type Picker struct {
	ID        string
	Author    User
	Target    Target
	Det       Detected
	Locs      []Location
	Picked    []bool
	Deleted   bool   // the author's message carried a secret and was deleted
	Undeleted bool   // ... and could not be deleted: the key stays visible
	Note      string // e.g. noteFirst
	At        time.Time
}

// ErrKind is a short reply in the topic (ErrorCard).
type ErrKind int

const (
	ErrNotUnderstood  ErrKind = iota + 1 // the API did not understand the target
	ErrHysteria                          // Hysteria links are not checked through the bot
	ErrSocksLink                         // tg://socks, t.me/socks
	ErrRefusedAddr                       // private or otherwise refused address
	ErrRateLimited                       // 429: n is the wait in seconds
	ErrServiceDown                       // 503, network, 401
	ErrNoPoints                          // no point can run the check now
	ErrBusy                              // the author already has a check running
	ErrNoDeleteRights                    // the bot may not delete the message with a key
	ErrNotMember                         // a private chat with someone not in the group
	ErrMemberUnknown                     // ... whose membership could not be asked
)

// Toasts (callback answers) are plain text.
const (
	toastNotYours  = "Это не ваш запрос"
	toastPickFirst = "Сначала выберите точки"
	toastStale     = "Запрос устарел"
	toastBusy      = "⏳ Дождитесь окончания текущей проверки"
)

// Callback data: "p:<picker id>:<action>", ≤ 64 bytes. A toggle carries the
// index into Picker.Locs, never a location id.
const (
	cbHeading = "n"
	cbToggle  = "t"
	cbAll     = "all"
	cbGo      = "go"
	cbCancel  = "x"
	cbAgain   = "again"
	cbMore    = "more"
)

func cbData(id, action string) string { return "p:" + id + ":" + action }

func cbToggleData(id string, i int) string { return cbData(id, cbToggle+":"+strconv.Itoa(i)) }

// reasonNoAnswer marks a point whose line never came (the stream ended
// without it).
const reasonNoAnswer = "no_answer"

const brand = "UptimeForge"

func esc(s string) string { return html.EscapeString(s) }

// ---- names ----

// operatorNames: the API's short isp of the big Russian operators → brand.
var operatorNames = map[string]string{
	"rostelecom":                    "Ростелеком",
	"mts":                           "МТС",
	"mobile-telesystems":            "МТС",
	"beeline":                       "Билайн",
	"vimpelcom":                     "Билайн",
	"megafon":                       "МегаФон",
	"tele2":                         "Т2",
	"t2-mobile":                     "Т2",
	"severen-telecom":               "Северен-Телеком",
	"er-telecom":                    "Дом.ру",
	"dom-ru":                        "Дом.ру",
	"mgts":                          "МГТС",
	"moscow-city-telephone-network": "МГТС",
	"ttk":                           "ТТК",
	"transtelecom":                  "ТТК",
	"yota":                          "Yota",
}

// maxOperator is the longest operator name; it keeps two buttons per row.
const maxOperator = 22

// OperatorName is the operator as people know it: a Russian brand for the
// big ones, else the API's short isp in Title Case. Plain text, not escaped.
func OperatorName(isp string) string {
	isp = strings.ToLower(strings.TrimSpace(isp))
	if isp == "" {
		return "—"
	}
	if n, ok := operatorNames[isp]; ok {
		return n
	}
	words := strings.FieldsFunc(isp, func(r rune) bool { return r == '-' || r == '_' || unicode.IsSpace(r) })
	for i, w := range words {
		r, size := utf8.DecodeRuneInString(w)
		words[i] = string(unicode.ToUpper(r)) + w[size:]
	}
	return truncate(strings.Join(words, " "), maxOperator)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimRight(string(r[:n-1]), " ") + "…"
}

var countryNames = map[string]string{
	"ru": "Россия", "de": "Германия", "nl": "Нидерланды", "fi": "Финляндия", "ee": "Эстония",
	"pl": "Польша", "kz": "Казахстан", "tr": "Турция", "es": "Испания", "us": "США",
	"gb": "Великобритания", "fr": "Франция", "se": "Швеция", "ge": "Грузия", "am": "Армения",
	"ua": "Украина", "by": "Беларусь", "lv": "Латвия", "lt": "Литва", "at": "Австрия", "cz": "Чехия",
}

// countryCode is cc in lower case when it is two ASCII letters, else "".
func countryCode(cc string) string {
	cc = strings.ToLower(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'a' || cc[0] > 'z' || cc[1] < 'a' || cc[1] > 'z' {
		return ""
	}
	return cc
}

// flagOf is the country's flag emoji, 🌐 when the code is not one.
func flagOf(cc string) string {
	cc = countryCode(cc)
	if cc == "" {
		return "🌐"
	}
	return string([]rune{rune(cc[0]-'a') + 0x1F1E6, rune(cc[1]-'a') + 0x1F1E6})
}

// countryName: Russian name, else the upper-case code, else "—".
func countryName(cc string) string {
	cc = countryCode(cc)
	if n, ok := countryNames[cc]; ok {
		return n
	}
	if cc == "" {
		return "—"
	}
	return strings.ToUpper(cc)
}

// CountryLabel is flag + Russian name ("🇷🇺 Россия"); safe HTML as it is.
func CountryLabel(cc string) string { return flagOf(cc) + " " + countryName(cc) }

// reason is one outcome word; warn outcomes say the point gave no verdict,
// so they never count as "unreachable".
type reason struct {
	text string
	warn bool
}

var reasons = map[string]reason{
	"timeout": {"таймаут", false},
	"refused": {"соединение отклонено", false},
	"reset":   {"соединение сброшено", false},
	"tls":     {"ошибка TLS", false},
	"dns":     {"DNS не разрешился", false},
	"http":    {"ошибка HTTP", false},
	// The other codes the hub's checks give (internal/checks reasonOf and
	// browserReason, the xray probe, mtproto, net).
	"unreachable":  {"сеть недоступна", false},
	"eof":          {"соединение закрыто", false},
	"closed":       {"соединение закрыто", false},
	"handshake":    {"обрыв на рукопожатии", false},
	"stalled":      {"обрыв после подключения", false},
	"http_status":  {"ошибка HTTP", false},
	"keyword":      {"нет ключевого слова", false},
	"faketls":      {"неверный секрет MTProxy", false},
	"auth":         {"неверные учётные данные", false},
	"bad_response": {"неожиданный ответ", false},
	"redirects":    {"слишком много редиректов", false},
	"config":       {"ошибка настройки", false},
	"error":        {"ошибка", false},
	"subscription": {"подписка недоступна", false},
	"dns_mismatch": {"подмена DNS", false},
	// The point itself could not check: no verdict on the target.
	"via":          {"сломан прокси точки", true},
	"baseline":     {"у точки нет интернета", true},
	"offline":      {"точка офлайн", true},
	"unavailable":  {"точка не поддерживает", true},
	"busy":         {"точка занята", true},
	"panic":        {"сбой точки", true},
	reasonNoAnswer: {"нет ответа", true},
}

// maxReasonCode caps an unknown reason shown as <code>.
const maxReasonCode = 24

// ReasonText is a reason as the result card says it (HTML): words, with ⚠️
// for a point that gave no verdict; an unknown reason as <code>, cut short.
func ReasonText(r string) string {
	if x, ok := reasons[r]; ok {
		if x.warn {
			return "⚠️ " + x.text
		}
		return x.text
	}
	return "<code>" + esc(truncate(r, maxReasonCode)) + "</code>"
}

// ---- points ----

func isHub(l Location) bool { return l.Kind == "hub" }

// defaultHubLabel names the hub's point unless HUB_LABEL says otherwise.
const defaultHubLabel = "🏠 Хаб"

// hubLabel is the hub's button and heading, set once at start (HUB_LABEL).
var hubLabel = defaultHubLabel

// maxHeading caps a group label: the owner's region label can be long.
const maxHeading = 64

// groupLabel heads a group of points: the hub, the owner's region label
// (with the country's flag) or the country. Plain text, not escaped.
func groupLabel(l Location) string {
	switch {
	case isHub(l):
		return hubLabel
	case strings.TrimSpace(l.Region) != "":
		return truncate(flagOf(l.Country)+" "+strings.TrimSpace(l.Region), maxHeading)
	}
	return CountryLabel(l.Country)
}

// shortLabel is groupLabel cut to the flag, for a result too long to send.
func shortLabel(l Location) string {
	if isHub(l) {
		return strings.Fields(hubLabel)[0]
	}
	return flagOf(l.Country)
}

func groupKey(l Location) string {
	if isHub(l) {
		return "\x00hub"
	}
	return countryCode(l.Country) + "\x00" + strings.TrimSpace(l.Region)
}

// operatorOf names a point's operator, by its ASN when the isp is unknown
// (a button and the sort need a name).
func operatorOf(l Location) string {
	if strings.TrimSpace(l.ISP) == "" && l.ASN != "" {
		return strings.ToUpper(l.ASN)
	}
	return OperatorName(l.ISP)
}

// resultOperator is the operator cell of a result row: "—" for the hub (the
// probe is the hub itself) and for a point without an isp, whose ASN is on
// the line below.
func resultOperator(l Location) string {
	if isHub(l) || strings.TrimSpace(l.ISP) == "" {
		return "—"
	}
	return OperatorName(l.ISP)
}

// pickerLocations is what the picker offers: online points the API said can
// run this check (it already applied the secrets rule). Россия first (the
// group reads Russian), then the other countries by Russian name; in a
// country no region before the regions, then by operator; the hub last.
func pickerLocations(all []Location, det Detected) []Location {
	var out []Location
	for _, l := range all {
		if l.Online && slices.Contains(det.Locations, l.ID) {
			out = append(out, l)
		}
	}
	slices.SortStableFunc(out, func(a, b Location) int {
		if c := cmp.Compare(btoi(isHub(a)), btoi(isHub(b))); c != 0 {
			return c
		}
		return cmp.Or(
			cmp.Compare(btoi(countryCode(a.Country) != "ru"), btoi(countryCode(b.Country) != "ru")),
			cmp.Compare(countryName(a.Country), countryName(b.Country)),
			cmp.Compare(strings.TrimSpace(a.Region), strings.TrimSpace(b.Region)),
			cmp.Compare(operatorOf(a), operatorOf(b)),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// pointMeta is the small line under the operator: the ASN; none for the hub.
// A checker whose router sends some foreign traffic through a VPN (Via) is
// not labelled with that exit: its checks of VPN nodes were seen to leave
// from the home network, while only the IP-lookup services went through the
// tunnel, so "abroad through Spain" misled more than it told.
func pointMeta(l Location) string {
	if isHub(l) || l.ASN == "" {
		return ""
	}
	return esc(strings.ToUpper(l.ASN))
}

// ---- labels of the target ----

func what(p *Picker) string {
	if _, _, ok := p.Target.Host(); ok {
		return "Хост"
	}
	return Describe(p.Target.Raw, p.Det.Type)
}

// where is the "📍 Куда" line; for a host the host alone, as its ports are
// columns of the result.
func where(p *Picker) string {
	if host, _, ok := p.Target.Host(); ok {
		return host
	}
	if w := Where(p.Target.Raw, p.Det.Display); w != "" {
		return w
	}
	return "—"
}

// checksLine lists what a host is checked on: "ICMP · 22 · 80 · 443 · TLS".
func checksLine(p *Picker) string {
	var names []string
	for _, c := range hostChecks(p.Target) {
		names = append(names, c.Name)
	}
	return strings.Join(names, " · ")
}

// maxFirstName cuts a long first name (Telegram allows 64 characters).
const maxFirstName = 32

// author names a person as the topic knows them: @username, else the first
// name (the id means nothing to the people reading).
func author(u User) string {
	switch {
	case u.Username != "":
		return "@" + esc(u.Username)
	case strings.TrimSpace(u.FirstName) != "":
		return esc(truncate(strings.TrimSpace(u.FirstName), maxFirstName))
	}
	return "—"
}

// factsRich / factsPlain: what, where, who.
func factsRich(b *strings.Builder, p *Picker) {
	b.WriteString("<table bordered compact>")
	b.WriteString("<tr><td>🎯 Что</td><td><b>" + esc(what(p)) + "</b></td></tr>")
	b.WriteString("<tr><td>📍 Куда</td><td><code>" + esc(where(p)) + "</code></td></tr>")
	if cl := checksLine(p); cl != "" {
		b.WriteString("<tr><td>🧪 Проверки</td><td>" + esc(cl) + "</td></tr>")
	}
	b.WriteString("<tr><td>👤 Кто</td><td>" + author(p.Author) + "</td></tr>")
	b.WriteString("</table>")
}

func factsPlain(p *Picker) []string {
	out := []string{
		"🎯 <b>Что:</b> " + esc(what(p)),
		"📍 <b>Куда:</b> <code>" + esc(where(p)) + "</code>",
	}
	if cl := checksLine(p); cl != "" {
		out = append(out, "🧪 <b>Проверки:</b> "+esc(cl))
	}
	return append(out, "👤 <b>Кто:</b> "+author(p.Author))
}

// ---- picker ----

const (
	pickerTitle   = "🔎 Проверка доступности"
	pickerDeleted = "🔒 Сообщение с ключом удалено, чтобы его не видели остальные."
	// pickerUndeleted: the delete failed (no rights, too old, Telegram down).
	pickerUndeleted = "⚠️ Не удалось удалить сообщение с ключом — если ключ важен, смените его"
	pickerHint      = "Выберите точки ниже и нажмите «Проверить» 👇"
)

// PickerCard is the request card with the point buttons.
func PickerCard(p *Picker) (Card, *Keyboard) {
	var b strings.Builder
	b.WriteString("<h3>" + pickerTitle + "</h3>")
	factsRich(&b, p)
	if p.Deleted {
		b.WriteString("<blockquote>" + pickerDeleted + "</blockquote>")
	}
	if p.Undeleted {
		b.WriteString("<blockquote>" + pickerUndeleted + "</blockquote>")
	}
	if p.Note != "" {
		b.WriteString("<p><i>" + esc(p.Note) + "</i></p>")
	}
	b.WriteString("<p>" + pickerHint + "</p>")
	b.WriteString("<footer>" + brand + "</footer>")

	plain := []string{"<b>" + pickerTitle + "</b>", ""}
	plain = append(plain, factsPlain(p)...)
	plain = append(plain, "")
	if p.Deleted {
		plain = append(plain, "<blockquote>"+pickerDeleted+"</blockquote>")
	}
	if p.Undeleted {
		plain = append(plain, pickerUndeleted)
	}
	if p.Note != "" {
		plain = append(plain, "<i>"+esc(p.Note)+"</i>")
	}
	plain = append(plain, pickerHint, "", "<i>"+brand+"</i>")
	return Card{Rich: b.String(), Plain: strings.Join(plain, "\n")}, pickerKeyboard(p)
}

func (p *Picker) picked(i int) bool { return i < len(p.Picked) && p.Picked[i] }

func (p *Picker) count() int {
	n := 0
	for i := range p.Locs {
		if p.picked(i) {
			n++
		}
	}
	return n
}

// groups splits Locs (sorted) into runs of one heading: index ranges.
func groups(locs []Location) [][2]int {
	var out [][2]int
	for i := range locs {
		if i == 0 || groupKey(locs[i]) != groupKey(locs[i-1]) {
			out = append(out, [2]int{i, i})
		}
		out[len(out)-1][1] = i + 1
	}
	return out
}

// maxButton caps a point button's text; Telegram cuts longer ones anyway.
const maxButton = 30

// maxPlace caps the place in a point's button ("🇷🇺 Иркутск"): with the
// operator a button stays under maxPlace+3+maxButton characters.
const maxPlace = 24

// buttonLabels names the points of one group; two points of one operator
// are told apart by ASN, and by a number when that is the same too. The
// name is shortened so the tag always fits in maxButton.
func buttonLabels(locs []Location) []string {
	names := make([]string, len(locs))
	tags := make([]string, len(locs))
	count := map[string]int{}
	for i, l := range locs {
		names[i] = operatorOf(l)
		count[names[i]]++
	}
	for i, l := range locs {
		if count[names[i]] > 1 && l.ASN != "" && !strings.EqualFold(names[i], l.ASN) {
			tags[i] = " · " + strings.ToUpper(l.ASN)
		}
	}
	seen := map[string]int{}
	labels := make([]string, len(locs))
	for i := range locs {
		key := names[i] + tags[i]
		seen[key]++
		if n := seen[key]; n > 1 {
			tags[i] += " #" + strconv.Itoa(n)
		}
		labels[i] = truncate(names[i], maxButton-utf8.RuneCountInString(tags[i])) + tags[i]
	}
	return labels
}

func pickerKeyboard(p *Picker) *Keyboard {
	var rows [][]Button
	toggle := func(i int, label string) Button {
		if p.picked(i) {
			label = "✅ " + label
		}
		return Button{Text: label, Data: cbToggleData(p.ID, i)}
	}
	for _, g := range groups(p.Locs) {
		locs := p.Locs[g[0]:g[1]]
		if isHub(locs[0]) {
			// The hub is one point: its own full-width button, no heading.
			for i := g[0]; i < g[1]; i++ {
				rows = append(rows, []Button{toggle(i, groupLabel(p.Locs[i]))})
			}
			continue
		}
		// One full-width button per point, "🇷🇺 Иркутск · Ростелеком": the
		// place and the operator read as one line, no heading rows.
		place := truncate(groupLabel(locs[0]), maxPlace)
		for j, label := range buttonLabels(locs) {
			rows = append(rows, []Button{toggle(g[0]+j, place+" · "+label)})
		}
	}
	goLabel := "▶️ Выберите точки"
	if n := p.count(); n > 0 {
		goLabel = "▶️ Проверить · " + strconv.Itoa(n)
	}
	rows = append(rows,
		[]Button{{Text: "☑️ Все", Data: cbData(p.ID, cbAll)}, {Text: goLabel, Data: cbData(p.ID, cbGo)}},
		[]Button{{Text: "✖️ Отмена", Data: cbData(p.ID, cbCancel)}},
	)
	return &Keyboard{Rows: rows}
}

// ---- result ----

// outcome of one point as the result shows it. text is HTML.
type outcome struct {
	icon, text string
	up, down   bool // down: a real "unreachable"
	silent     bool // the point gave no verdict (⚠️); a pending one is neither
	unknown    bool // text is an unknown reason's <code>
}

func outcomeOf(l Line, ok, done bool) outcome {
	switch {
	case !ok && !done:
		return outcome{icon: "⏳"}
	case !ok:
		l = Line{Status: "down", Reason: reasonNoAnswer}
	}
	if l.Status == "up" {
		o := outcome{icon: "✅", up: true}
		if l.MS > 0 {
			o.text = strconv.Itoa(l.MS) + " мс"
		}
		return o
	}
	if l.Reason == "" {
		return outcome{icon: "❌", text: "недоступно", down: true}
	}
	if r, known := reasons[l.Reason]; known {
		if r.warn {
			return outcome{icon: "⚠️", text: r.text, silent: true}
		}
		return outcome{icon: "❌", text: r.text, down: true}
	}
	return outcome{icon: "❌", text: ReasonText(l.Reason), down: true, unknown: true}
}

// short drops an unknown reason's code, for a result too long to send.
func (o outcome) short() outcome {
	if o.unknown {
		o.text = "ошибка"
	}
	return o
}

func (o outcome) cell() string {
	if o.text == "" {
		return o.icon
	}
	return o.icon + " " + o.text
}

// pointsGen is "N точки/точек" after "с", "из", "со всех": 1, 21, 31… take
// "точки", the rest (11 included) "точек".
func pointsGen(n int) string {
	if n%10 == 1 && n%100 != 11 {
		return strconv.Itoa(n) + " точки"
	}
	return strconv.Itoa(n) + " точек"
}

// resultTitle counts verdicts: up against a real "unreachable". Points that
// gave none (⚠️) stay out of those numbers and are counted after them, so
// the header never hides them.
func resultTitle(total, up, down, silent int, done bool) string {
	var t string
	switch {
	case !done:
		return "⏳ Проверяю с " + pointsGen(total) + "…"
	case up+down == 0:
		return "⚠️ Точки не ответили"
	case up == 0:
		t = "❌ Недоступно ни с одной точки"
	case down > 0:
		t = fmt.Sprintf("⚠️ Доступно с %d из %s", up, pointsGen(up+down))
	case up == 1:
		t = "✅ Доступно с 1 точки"
	default:
		t = "✅ Доступно со всех " + pointsGen(up)
	}
	if silent > 0 {
		t += " · без ответа: " + strconv.Itoa(silent)
	}
	return t
}

// maxCardText is Telegram's limit for a message text. A result is counted
// with its tags, so it stays under the limit however the server counts.
const maxCardText = 4096

// resultRow is one picked point and how it did.
type resultRow struct {
	loc Location
	out outcome
}

// Result layouts, fullest first; a card too long for Telegram (many points
// with long names) takes the next one.
const (
	layoutFull    = iota // ASN and VPN line under the operator
	layoutNoMeta         // without that line
	layoutCompact        // the point as a flag only, unknown reasons as "ошибка"
	layoutCount
)

// ResultCard is the picker's message during and after a run: one row per
// picked point, in the picker's order. done: the run is over, and a point
// without a line got no answer. now is shown in the footer (cardZone).
func ResultCard(p *Picker, lines map[string]Line, done bool, now time.Time) (Card, *Keyboard) {
	var rows []resultRow
	var up, down, silent int
	for i, l := range p.Locs {
		if !p.picked(i) {
			continue
		}
		line, ok := lines[l.ID]
		o := outcomeOf(line, ok, done)
		rows = append(rows, resultRow{l, o})
		up, down, silent = up+btoi(o.up), down+btoi(o.down), silent+btoi(o.silent)
	}
	title := resultTitle(len(rows), up, down, silent, done)
	target := "🎯 " + esc(what(p)) + " · <code>" + esc(where(p)) + "</code>"
	at := now.In(cardZone)
	stamp := at.Format("02.01 15:04") + " " + zoneLabel(at)

	var card Card
	for layout := range layoutCount {
		card.Rich = resultRich(rows, layout, title, target, stamp)
		if utf8.RuneCountInString(card.Rich) <= maxCardText {
			break
		}
	}
	for layout := range layoutCount {
		card.Plain = resultPlain(rows, layout, title, target, stamp)
		if utf8.RuneCountInString(card.Plain) <= maxCardText {
			break
		}
	}
	return card, resultKeyboard(p, done)
}

// resultKeyboard: «Ещё раз» and «Другие точки» once the run is over.
func resultKeyboard(p *Picker, done bool) *Keyboard {
	if !done {
		return nil
	}
	return &Keyboard{Rows: [][]Button{{
		{Text: "🔁 Ещё раз", Data: cbData(p.ID, cbAgain)},
		{Text: "📍 Другие точки", Data: cbData(p.ID, cbMore)},
	}}}
}

func resultRich(rows []resultRow, layout int, title, target, stamp string) string {
	var b strings.Builder
	b.WriteString("<h3>" + title + "</h3>")
	b.WriteString("<table bordered striped compact><tr><th>Точка</th><th>Оператор</th><th>Результат</th></tr>")
	for _, r := range rows {
		label, out := esc(groupLabel(r.loc)), r.out
		if layout >= layoutCompact {
			label, out = esc(shortLabel(r.loc)), out.short()
		}
		op := esc(resultOperator(r.loc))
		if m := pointMeta(r.loc); m != "" && layout == layoutFull {
			op += "<br><i>" + m + "</i>"
		}
		b.WriteString("<tr><td>" + label + "</td><td>" + op + "</td><td>" + out.cell() + "</td></tr>")
	}
	b.WriteString("</table>")
	b.WriteString("<footer>" + target + " · " + stamp + "</footer>")
	return b.String()
}

// resultPlain lists the points under their headings, one line each, verdict
// first: "✅ Ростелеком — 184 мс · AS12389".
func resultPlain(rows []resultRow, layout int, title, target, stamp string) string {
	plain := []string{"<b>" + title + "</b>"}
	for i, r := range rows {
		if i == 0 || groupKey(r.loc) != groupKey(rows[i-1].loc) {
			label := groupLabel(r.loc)
			if layout >= layoutCompact {
				label = truncate(label, maxOperator)
			}
			plain = append(plain, "", "<b>"+esc(label)+"</b>")
		}
		out := r.out
		if layout >= layoutCompact {
			out = out.short()
		}
		line := out.icon
		if op := resultOperator(r.loc); op != "—" {
			line += " " + esc(op)
			if out.text != "" {
				line += " — " + out.text
			}
		} else if out.text != "" {
			line += " " + out.text
		}
		if m := pointMeta(r.loc); m != "" && layout == layoutFull {
			line += " · <i>" + m + "</i>"
		}
		plain = append(plain, line)
	}
	plain = append(plain, "", target, "<i>"+stamp+"</i>")
	return strings.Join(plain, "\n")
}

// ---- host result ----

// HostResult is a host's run so far: one column per check (hostChecks),
// each with the answers by point id. Skipped: the hub refused that check, so
// it was not run; Note (HTML) says why. Started: the check was sent;
// Finished: its stream is over, so a point without an answer will not get
// one.
type HostResult struct {
	Checks   []HostCheck
	Lines    []map[string]Line
	Skipped  []bool
	Started  []bool
	Finished []bool
	Note     string
}

func isSet(fs []bool, i int) bool { return i < len(fs) && fs[i] }

// hostCell is one check of one point: ✅ up, ❌ down, ⏳ not answered yet,
// ⚠️ when the point could not check or its check ended without its answer,
// "—" when the check was not run (refused, or the run stopped before it).
func hostCell(r HostResult, i int, id string, done bool) string {
	if isSet(r.Skipped, i) {
		return "—"
	}
	var l Line
	ok := false
	if i < len(r.Lines) {
		l, ok = r.Lines[i][id]
	}
	switch {
	case !ok && isSet(r.Finished, i):
		return "⚠️"
	case !ok && !done:
		return "⏳"
	case !ok && !isSet(r.Started, i):
		return "—"
	case !ok:
		return "⚠️"
	case l.Status == "up":
		return "✅"
	}
	if x, known := reasons[l.Reason]; known && x.warn {
		return "⚠️"
	}
	return "❌"
}

// maxHostTitle caps the host in a result's title.
const maxHostTitle = 64

// Host layouts, fullest first, as for ResultCard, and one more: the
// operator cut short too.
const (
	hostLayoutTiny   = layoutCount // flag, operator cut to maxTinyOperator
	hostLayoutCount  = layoutCount + 1
	maxTinyOperator  = 10
	hostSkippedTitle = "⚠️ Не проверено: "
)

// HostResultCard is the result of a host: a row per picked point with a
// column per check. now is shown in the footer.
func HostResultCard(p *Picker, r HostResult, done bool, now time.Time) (Card, *Keyboard) {
	var locs []Location
	for i, l := range p.Locs {
		if p.picked(i) {
			locs = append(locs, l)
		}
	}
	host := esc(truncate(where(p), maxHostTitle))
	title := "🖥 Хост " + host
	if !done {
		title = "⏳ Хост " + host + " · проверяю с " + pointsGen(len(locs)) + "…"
	}
	at := now.In(cardZone)
	stamp := at.Format("02.01 15:04") + " " + zoneLabel(at)

	var card Card
	for layout := range hostLayoutCount {
		card.Rich = hostRich(r, locs, layout, done, title, stamp)
		if utf8.RuneCountInString(card.Rich) <= maxCardText {
			break
		}
	}
	for layout := range hostLayoutCount {
		card.Plain = hostPlain(r, locs, layout, done, title, stamp)
		if utf8.RuneCountInString(card.Plain) <= maxCardText {
			break
		}
	}
	return card, resultKeyboard(p, done)
}

// hostPlace and hostOperator name a point's row in a layout (plain text).
func hostPlace(l Location, layout int) string {
	if layout >= layoutCompact {
		return shortLabel(l)
	}
	return groupLabel(l)
}

func hostOperator(l Location, layout int) string {
	op := resultOperator(l)
	if layout >= hostLayoutTiny && op != "—" {
		op = truncate(op, maxTinyOperator)
	}
	return op
}

func hostRich(r HostResult, locs []Location, layout int, done bool, title, stamp string) string {
	var b strings.Builder
	b.WriteString("<h3>" + title + "</h3>")
	// The point and its operator share one cell: with five checks a
	// separate operator column pushed 443 and TLS past a phone's width.
	b.WriteString("<table bordered striped compact><tr><th>Точка</th>")
	for _, c := range r.Checks {
		b.WriteString("<th>" + esc(c.Name) + "</th>")
	}
	b.WriteString("</tr>")
	for _, l := range locs {
		place := esc(hostPlace(l, layout))
		if op := hostOperator(l, layout); op != "—" {
			place += "<br>" + esc(op)
		}
		if m := pointMeta(l); m != "" && layout == layoutFull {
			place += "<br><i>" + m + "</i>"
		}
		b.WriteString("<tr><td>" + place + "</td>")
		for i := range r.Checks {
			b.WriteString("<td>" + hostCell(r, i, l.ID, done) + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</table>")
	if r.Note != "" {
		b.WriteString("<blockquote>" + r.Note + "</blockquote>")
	}
	b.WriteString("<footer>" + stamp + "</footer>")
	return b.String()
}

// hostPlain: one line per point,
// "🇷🇺 Иркутск · Ростелеком — ICMP ✅ · 22 ❌ · 80 ✅ · 443 ✅ · TLS ✅".
func hostPlain(r HostResult, locs []Location, layout int, done bool, title, stamp string) string {
	plain := []string{"<b>" + title + "</b>", ""}
	for _, l := range locs {
		name := hostPlace(l, layout)
		op := hostOperator(l, layout)
		if op == "—" && !isHub(l) && l.ASN != "" {
			op = strings.ToUpper(l.ASN)
		}
		if op != "—" {
			name += " · " + op
		}
		cells := make([]string, len(r.Checks))
		for i, c := range r.Checks {
			cells[i] = c.Name + " " + hostCell(r, i, l.ID, done)
		}
		plain = append(plain, esc(name)+" — "+esc(strings.Join(cells, " · ")))
	}
	if r.Note != "" {
		plain = append(plain, "", r.Note)
	}
	plain = append(plain, "", "<i>"+stamp+"</i>")
	return strings.Join(plain, "\n")
}

// hostSkippedNote says which checks were not run and why (HTML); kind and
// n are what errKind made of the hub's refusal.
func hostSkippedNote(r HostResult, kind ErrKind, n int) string {
	var names []string
	for i, c := range r.Checks {
		if isSet(r.Skipped, i) {
			names = append(names, esc(c.Name))
		}
	}
	if len(names) == 0 {
		return ""
	}
	why := "проверка не запустилась"
	switch kind {
	case ErrRateLimited:
		why = "слишком часто, попробуйте через " + waitText(n)
	case ErrServiceDown:
		why = "сервис проверок недоступен"
	case ErrNoPoints:
		why = "нет доступных точек"
	case ErrRefusedAddr:
		why = "этот адрес проверить нельзя"
	}
	return hostSkippedTitle + strings.Join(names, ", ") + " — " + why
}

// ---- expired, help, errors ----

const expiredTitle = "⌛ Запрос истёк"

// ExpiredCard replaces a picker nobody used in time; it keeps what was
// asked, without buttons.
func ExpiredCard(p *Picker) Card {
	var b strings.Builder
	b.WriteString("<h3>" + expiredTitle + "</h3>")
	factsRich(&b, p)
	b.WriteString("<footer>" + brand + "</footer>")
	plain := append([]string{"<b>" + expiredTitle + "</b>", ""}, factsPlain(p)...)
	plain = append(plain, "", "<i>"+brand+"</i>")
	return Card{Rich: b.String(), Plain: strings.Join(plain, "\n")}
}

const (
	helpTitle   = "🤖 Что я умею"
	helpLead    = "Упомяните меня и пришлите, что проверить:"
	helpReply   = "Можно ответить на сообщение с ключом и упомянуть меня, или прислать ключ ответом на любое моё сообщение."
	helpLeadDM  = "Пришлите, что проверить:"
	helpReplyDM = "Можно переслать сюда сообщение с ключом. Здесь ничего не удаляется."
)

var helpRows = [][2]string{
	{"🔑", "Ключ VLESS / VMess / Trojan / Shadowsocks"},
	{"✈️", "Прокси Telegram: tg://proxy… или t.me/proxy…"},
	{"🌐", "Сайт: https://…"},
	{"🖥", "Хост или IP: 1.2.3.4, example.com — ICMP, порты 22, 80, 443 и TLS"},
	{"🔌", "С портом: 1.2.3.4:8443 — и этот порт"},
}

func helpWith(title string, dm bool) Card {
	lead, foot := helpLead, helpReply
	if dm {
		lead, foot = helpLeadDM, helpReplyDM
	}
	var b strings.Builder
	b.WriteString("<h3>" + title + "</h3><p>" + lead + "</p><table bordered compact>")
	plain := []string{"<b>" + title + "</b>", "", lead}
	for _, r := range helpRows {
		b.WriteString("<tr><td>" + r[0] + "</td><td>" + r[1] + "</td></tr>")
		plain = append(plain, r[0]+" "+r[1])
	}
	b.WriteString("</table><blockquote>" + foot + "</blockquote>")
	plain = append(plain, "", "<blockquote>"+foot+"</blockquote>")
	return Card{Rich: b.String(), Plain: strings.Join(plain, "\n")}
}

// HelpCard answers a mention without anything to check.
func HelpCard() Card { return helpWith(helpTitle, false) }

// HelpCardDM answers /start and a private message without anything to check.
func HelpCardDM() Card { return helpWith(helpTitle, true) }

var errTexts = map[ErrKind]string{
	ErrHysteria:       "🚫 Hysteria через бота пока не проверяем",
	ErrSocksLink:      "🚫 SOCKS-прокси Telegram не проверяю, пришлите MTProxy (tg://proxy…)",
	ErrRefusedAddr:    "🚫 Этот адрес проверить нельзя",
	ErrServiceDown:    "⚠️ Сервис проверок недоступен, попробуйте позже",
	ErrNoPoints:       "😴 Сейчас нет доступных точек проверки",
	ErrBusy:           toastBusy,
	ErrNoDeleteRights: "🔐 Дайте боту право удалять сообщения",
	ErrNotMember:      "🔒 Бот доступен только участникам чата",
	ErrMemberUnknown:  "⚠️ Не удалось проверить, что вы в чате, попробуйте позже",
}

// ErrorCard is a short reply in the group; n is the wait in seconds for
// ErrRateLimited. An unknown kind reads as the service being unavailable.
// who is the author it answers (nil: no one, as for the rights notice):
// their message may be gone, so the card names them. undeleted adds the
// warning that their key could not be deleted.
func ErrorCard(kind ErrKind, n int, who *User, undeleted bool) Card {
	return errorCard(kind, n, who, undeleted, false)
}

// DMErrorCard is a short reply in a private chat: nobody to name, nothing
// deleted, no mention to ask for.
func DMErrorCard(kind ErrKind, n int) Card { return errorCard(kind, n, nil, false, true) }

func errorCard(kind ErrKind, n int, who *User, undeleted, dm bool) Card {
	var c Card
	if kind == ErrNotUnderstood {
		c = helpWith("🤔 Не понял, что проверить", dm)
	} else {
		text, ok := errTexts[kind]
		if kind == ErrRateLimited {
			text, ok = "⏳ Слишком часто. Попробуйте через "+waitText(n), true
		}
		if !ok {
			text = errTexts[ErrServiceDown]
		}
		c = Card{Rich: "<p><b>" + text + "</b></p>", Plain: "<b>" + text + "</b>"}
	}
	if undeleted {
		c.Rich += "<blockquote>" + pickerUndeleted + "</blockquote>"
		c.Plain += "\n" + pickerUndeleted
	}
	if who != nil {
		c.Rich += "<p>👤 " + author(*who) + "</p>"
		c.Plain += "\n👤 " + author(*who)
	}
	return c
}

// waitText: "42 с" under two minutes, whole minutes (rounded up) above.
func waitText(sec int) string {
	if sec < 120 {
		return strconv.Itoa(max(sec, 1)) + " с"
	}
	return strconv.Itoa((sec+59)/60) + " мин"
}

// ---- time ----

const defaultZone = "Europe/Moscow"

// cardZone is the zone of the result footer's time; main sets it from
// TZ_NAME.
var cardZone = loadZone(defaultZone)

// loadZone loads a zone by name; an unknown name falls back to Moscow time
// as a fixed +3 (Russia keeps no daylight saving).
func loadZone(name string) *time.Location {
	if z, err := time.LoadLocation(name); err == nil {
		return z
	}
	return time.FixedZone("MSK", 3*60*60)
}

// zoneLabel names t's zone in the footer: МСК for Moscow, "UTC+04" for a
// zone that has only an offset, else its abbreviation.
func zoneLabel(t time.Time) string {
	abbr, _ := t.Zone()
	switch {
	case t.Location().String() == defaultZone || abbr == "MSK":
		return "МСК"
	case strings.HasPrefix(abbr, "+") || strings.HasPrefix(abbr, "-"):
		return "UTC" + abbr
	}
	return abbr
}
