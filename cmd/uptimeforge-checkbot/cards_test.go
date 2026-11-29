package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/")

// cardNow is 12:41 in Moscow.
var cardNow = time.Date(2026, 11, 29, 9, 41, 0, 0, time.UTC)

const (
	cardKey    = "vless://3f1c2a9e-7b4d-4e1a-9c2b-5d6e7f8a9b0c@1.2.3.4:443?security=reality&type=tcp&sni=www.example.com&fp=chrome#my%20key"
	cardKeyID  = "3f1c2a9e-7b4d-4e1a-9c2b-5d6e7f8a9b0c"
	cardPicker = "k7Qm2xV9"
)

func point(id, cc, asn, isp string) Location {
	return Location{ID: id, Kind: "checker", Country: cc, ASN: asn, ISP: isp, Secrets: true, Online: true}
}

var (
	ptRT  = point("p_rt", "ru", "as12389", "rostelecom")
	ptMTS = point("p_mts", "ru", "as8359", "mts")
	ptSev = point("p_sev", "ru", "as35000", "severen-telecom")
	ptDom = func() Location {
		l := point("p_dom", "ru", "as9049", "er-telecom")
		l.Via = &Net{Country: "es", ASN: "as57169", Org: "H2NEXUS LTD", ISP: "h2nexus"}
		return l
	}()
	ptSPB = func() Location {
		l := point("p_spb", "ru", "as31213", "megafon")
		l.Region = "Санкт-Петербург"
		return l
	}()
	ptDE  = point("p_de", "de", "as24940", "hetzner-online")
	ptHub = func() Location {
		l := point("p_hub", "de", "as24940", "hetzner-online")
		l.Kind = "hub"
		return l
	}()
)

func keyPicker(locs []Location, picked ...string) *Picker {
	p := &Picker{
		ID:     cardPicker,
		Author: User{ID: 4242, Username: "alice"},
		Target: Target{Raw: cardKey, Kind: KindShare},
		Det:    Detected{Type: "xray", Display: "vless://…@1.2.3.4:443", Secret: true},
		Locs:   locs,
		Picked: make([]bool, len(locs)),
		At:     cardNow,
	}
	for _, l := range locs {
		p.Det.Locations = append(p.Det.Locations, l.ID)
	}
	for i, l := range locs {
		p.Picked[i] = slices.Contains(picked, l.ID)
	}
	return p
}

func sitePicker(locs []Location, picked ...string) *Picker {
	p := keyPicker(locs, picked...)
	p.Author = User{ID: 777}
	p.Target = Target{Raw: "https://example.com/status", Kind: KindURL}
	p.Det = Detected{Type: "http", Display: "https://example.com/status", Locations: p.Det.Locations}
	return p
}

func up(id string, ms int) Line { return Line{Location: id, Status: "up", MS: ms} }
func down(id, reason string) Line {
	return Line{Location: id, Status: "down", Reason: reason, Detail: "secret detail must not show"}
}

func lines(ls ...Line) map[string]Line {
	m := map[string]Line{}
	for _, l := range ls {
		m[l.Location] = l
	}
	return m
}

type cardCase struct {
	name string
	card Card
	kb   *Keyboard
}

func cardCases() []cardCase {
	var cs []cardCase
	add := func(name string, c Card, kb *Keyboard) { cs = append(cs, cardCase{name, c, kb}) }
	pick := func(name string, p *Picker) {
		c, kb := PickerCard(p)
		add(name, c, kb)
	}
	result := func(name string, p *Picker, ls map[string]Line, done bool) {
		c, kb := ResultCard(p, ls, done, cardNow)
		add(name, c, kb)
	}

	ru3 := []Location{ptRT, ptMTS, ptSev}
	pick("picker_one_group", keyPicker(ru3))
	two := keyPicker([]Location{ptDE, ptRT, ptMTS, ptSev, ptHub}, "p_rt", "p_de")
	two.Note = noteFirst
	pick("picker_two_groups", two)
	pick("picker_region", sitePicker([]Location{ptMTS, ptRT, ptSPB}, "p_spb"))
	del := keyPicker([]Location{ptRT, ptMTS, ptSev, ptDom}, "p_rt", "p_mts", "p_sev", "p_dom")
	del.Deleted = true
	pick("picker_deleted_all_picked", del)

	res4 := keyPicker([]Location{ptRT, ptMTS, ptSev, ptDom}, "p_rt", "p_mts", "p_sev", "p_dom")
	result("result_running", res4, lines(up("p_rt", 184), down("p_dom", "timeout")), false)
	result("result_all_up", keyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		lines(up("p_rt", 184), up("p_mts", 92), up("p_sev", 1203)), true)
	result("result_mixed", keyPicker([]Location{ptDE, ptRT, ptMTS, ptSev, ptDom, ptHub}, "p_de", "p_rt", "p_mts", "p_sev", "p_dom", "p_hub"),
		lines(up("p_de", 31), up("p_rt", 184), down("p_mts", "refused"), down("p_sev", "busy"),
			down("p_dom", "timeout"), down("p_hub", "weird_thing")), true)
	result("result_all_down", keyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		lines(down("p_rt", "timeout"), down("p_mts", "reset"), down("p_sev", "tls")), true)
	result("result_all_warn", keyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		lines(down("p_rt", "offline"), down("p_mts", "unavailable"), down("p_sev", "busy")), true)
	result("result_stream_cut", keyPicker(ru3, "p_rt", "p_mts", "p_sev"), lines(up("p_rt", 184)), true)
	result("result_site_one_point", sitePicker([]Location{ptSPB}, "p_spb"), lines(up("p_spb", 57)), true)

	add("expired", ExpiredCard(keyPicker(ru3)), nil)
	add("help", HelpCard(), nil)
	for _, k := range allErrKinds {
		n := 0
		if k == ErrRateLimited {
			n = 42
		}
		add("error_"+errKindName(k), ErrorCard(k, n), nil)
	}
	return cs
}

var allErrKinds = []ErrKind{ErrNotUnderstood, ErrHysteria, ErrSocksLink, ErrRefusedAddr, ErrRateLimited,
	ErrServiceDown, ErrNoPoints, ErrBusy, ErrNoDeleteRights}

func errKindName(k ErrKind) string {
	return map[ErrKind]string{
		ErrNotUnderstood: "not_understood", ErrHysteria: "hysteria", ErrSocksLink: "socks_link",
		ErrRefusedAddr: "refused_addr", ErrRateLimited: "rate_limited", ErrServiceDown: "service_down",
		ErrNoPoints: "no_points", ErrBusy: "busy", ErrNoDeleteRights: "no_delete_rights",
	}[k]
}

// prettyRich breaks the one-line rich HTML at block ends, for reading.
func prettyRich(s string) string {
	for _, tag := range []string{"</h3>", "</tr>", "</table>", "</blockquote>", "</p>"} {
		s = strings.ReplaceAll(s, tag, tag+"\n")
	}
	s = regexp.MustCompile(`(<table[^>]*>)`).ReplaceAllString(s, "$1\n")
	return strings.TrimRight(s, "\n")
}

func renderKeyboard(kb *Keyboard) string {
	if kb == nil {
		return "(none)"
	}
	var rows []string
	for _, r := range kb.Rows {
		var bs []string
		for _, b := range r {
			bs = append(bs, "["+b.Text+" | "+b.Data+"]")
		}
		rows = append(rows, strings.Join(bs, " "))
	}
	return strings.Join(rows, "\n")
}

func renderCase(c cardCase) string {
	return "== rich ==\n" + prettyRich(c.card.Rich) + "\n\n== plain ==\n" + c.card.Plain +
		"\n\n== keyboard ==\n" + renderKeyboard(c.kb) + "\n"
}

func TestCardsGolden(t *testing.T) {
	for _, c := range cardCases() {
		t.Run(c.name, func(t *testing.T) {
			got := renderCase(c)
			path := filepath.Join("testdata", c.name+".golden")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if got != string(want) {
				t.Errorf("%s differs from the golden file (run with -update to accept):\n--- got\n%s\n--- want\n%s", c.name, got, want)
			}
		})
	}
}

var (
	richTags  = map[string]bool{"h3": true, "b": true, "i": true, "code": true, "table": true, "tr": true, "th": true, "td": true, "blockquote": true, "footer": true, "p": true, "br": true}
	plainTags = map[string]bool{"b": true, "i": true, "code": true, "blockquote": true}
	tagRe     = regexp.MustCompile(`<(/?)([a-z0-9]+)((?: [a-z]+)*)>`)
	entityRe  = regexp.MustCompile(`&(amp|lt|gt|quot|#\d+);`)
)

// checkHTML: only the allowed tags, every opened tag closed in order, table
// attributes from the rich set only, no stray "<", ">" or "&" in the text.
func checkHTML(s string, allowed map[string]bool) error {
	var stack []string
	last := 0
	text := func(t string) error {
		if strings.ContainsAny(t, "<>") {
			return fmt.Errorf("stray < or > in %q", t)
		}
		if strings.Count(t, "&") != len(entityRe.FindAllString(t, -1)) {
			return fmt.Errorf("bare & in %q", t)
		}
		return nil
	}
	for _, m := range tagRe.FindAllStringSubmatchIndex(s, -1) {
		if err := text(s[last:m[0]]); err != nil {
			return err
		}
		last = m[1]
		closing, name, attrs := s[m[2]:m[3]] == "/", s[m[4]:m[5]], strings.Fields(s[m[6]:m[7]])
		if !allowed[name] {
			return fmt.Errorf("tag <%s> not allowed", name)
		}
		for _, a := range attrs {
			if name != "table" || (a != "bordered" && a != "striped" && a != "compact") {
				return fmt.Errorf("attribute %q on <%s>", a, name)
			}
		}
		switch {
		case name == "br":
			if closing {
				return fmt.Errorf("</br>")
			}
		case closing:
			if len(stack) == 0 || stack[len(stack)-1] != name {
				return fmt.Errorf("</%s> closes %v", name, stack)
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, name)
		}
	}
	if err := text(s[last:]); err != nil {
		return err
	}
	if len(stack) > 0 {
		return fmt.Errorf("unclosed %v", stack)
	}
	return nil
}

func TestCheckHTMLCatchesMistakes(t *testing.T) {
	for _, bad := range []string{"<b>x", "<b><i>x</b></i>", "</b>", "<u>x</u>", "a < b", "a & b", `<table border="1"></table>`, "<td bold>x</td>"} {
		if checkHTML(bad, richTags) == nil {
			t.Errorf("checkHTML(%q) passed", bad)
		}
	}
	if err := checkHTML(`<h3>a &amp; b</h3><table bordered striped compact><tr><td>x<br>y</td></tr></table>`, richTags); err != nil {
		t.Error(err)
	}
}

func TestCardsWellFormed(t *testing.T) {
	for _, c := range cardCases() {
		if c.card.Rich == "" || c.card.Plain == "" {
			t.Errorf("%s: empty rendering", c.name)
		}
		if strings.Contains(c.card.Rich, "\n") {
			t.Errorf("%s: rich HTML has a line break", c.name)
		}
		if err := checkHTML(c.card.Rich, richTags); err != nil {
			t.Errorf("%s rich: %v", c.name, err)
		}
		if err := checkHTML(c.card.Plain, plainTags); err != nil {
			t.Errorf("%s plain: %v", c.name, err)
		}
		for _, s := range []string{c.card.Rich, c.card.Plain} {
			if strings.Contains(s, cardKeyID) || strings.Contains(s, "secret detail") || strings.Contains(s, "sni=") {
				t.Errorf("%s: a secret or the detail leaked: %s", c.name, s)
			}
		}
		if c.kb != nil {
			for _, r := range c.kb.Rows {
				for _, b := range r {
					if b.Text == "" || len(b.Data) > 64 || !strings.HasPrefix(b.Data, "p:"+cardPicker+":") {
						t.Errorf("%s: bad button %+v", c.name, b)
					}
				}
			}
		}
	}
}

func TestCardsEscape(t *testing.T) {
	evil := Location{ID: "p_x", Kind: "checker", Country: "ru", ASN: "as1<2>", ISP: "a<b>&c", Region: "<r>&", Online: true, Secrets: true}
	p := keyPicker([]Location{evil}, "p_x")
	p.Author = User{ID: 1, Username: "<b>&x"}
	p.Target = Target{Raw: "<script>:443", Kind: KindHostPort}
	p.Det = Detected{Type: "tcp", Display: "<i>&:443", Locations: []string{"p_x"}}
	pc, kb := PickerCard(p)
	rc, _ := ResultCard(p, lines(down("p_x", "<bad>&")), true, cardNow)
	ec := ExpiredCard(p)
	for name, c := range map[string]Card{"picker": pc, "result": rc, "expired": ec} {
		for kind, s := range map[string]string{"rich": c.Rich, "plain": c.Plain} {
			for _, raw := range []string{"<b>&x", "a<b>&c", "<r>", "<bad>", "<script>", "<i>&", "1<2>"} {
				if strings.Contains(s, raw) {
					t.Errorf("%s %s: %q not escaped: %s", name, kind, raw, s)
				}
			}
			allowed := richTags
			if kind == "plain" {
				allowed = plainTags
			}
			if err := checkHTML(s, allowed); err != nil {
				t.Errorf("%s %s: %v", name, kind, err)
			}
		}
	}
	if !strings.Contains(pc.Rich, "@&lt;b&gt;&amp;x") {
		t.Errorf("author not shown escaped: %s", pc.Rich)
	}
	if !strings.Contains(rc.Rich, "&lt;bad&gt;&amp;") {
		t.Errorf("unknown reason not shown escaped: %s", rc.Rich)
	}
	// Button texts are plain text for Telegram: shown as they are, not escaped.
	var texts []string
	for _, r := range kb.Rows {
		for _, b := range r {
			texts = append(texts, b.Text)
		}
	}
	if !slices.Contains(texts, "✅ A<b>&c") || !slices.Contains(texts, "🇷🇺 <r>&") {
		t.Errorf("button texts: %q", texts)
	}
}

func TestCallbackDataFits(t *testing.T) {
	var locs []Location
	for i := range 30 {
		l := point(fmt.Sprintf("p_%016d", i), "ru", fmt.Sprintf("as%d", 100000+i), fmt.Sprintf("very-long-operator-name-number-%d", i))
		if i%3 == 0 {
			l.Country = "de"
		}
		locs = append(locs, l)
	}
	p := keyPicker(pickerLocations(locs, Detected{Locations: ids(locs)}))
	p.ID = strings.Repeat("Z", 24) // longer than any picker id the bot makes
	_, kb := PickerCard(p)
	toggles := map[string]bool{}
	for _, r := range kb.Rows {
		if len(r) > 2 {
			t.Errorf("row of %d buttons", len(r))
		}
		for _, b := range r {
			if len(b.Data) > 64 {
				t.Errorf("callback data %d bytes: %q", len(b.Data), b.Data)
			}
			if utf8.RuneCountInString(b.Text) > 30 {
				t.Errorf("button text too long: %q", b.Text)
			}
			if strings.Contains(b.Data, ":t:") {
				if toggles[b.Data] {
					t.Errorf("duplicate data %q", b.Data)
				}
				toggles[b.Data] = true
			}
		}
	}
	if len(toggles) != 30 {
		t.Errorf("%d toggles, want 30", len(toggles))
	}
	_, rkb := ResultCard(p, nil, true, cardNow)
	for _, r := range rkb.Rows {
		for _, b := range r {
			if len(b.Data) > 64 {
				t.Errorf("callback data %d bytes: %q", len(b.Data), b.Data)
			}
		}
	}
}

func ids(locs []Location) []string {
	var out []string
	for _, l := range locs {
		out = append(out, l.ID)
	}
	return out
}

func TestPickerLocations(t *testing.T) {
	off := point("p_off", "ru", "as1", "beeline")
	off.Online = false
	notAllowed := point("p_na", "ru", "as2", "yota")
	all := []Location{ptHub, ptSPB, notAllowed, ptMTS, off, ptDE, ptRT, ptSev, ptDom}
	det := Detected{Locations: []string{"p_hub", "p_spb", "p_mts", "p_off", "p_de", "p_rt", "p_sev", "p_dom"}}
	got := ids(pickerLocations(all, det))
	// Германия < Россия; Россия without a region before its regions; then by
	// operator: Дом.ру < МТС < Ростелеком < Северен-Телеком; the hub last.
	want := []string{"p_de", "p_dom", "p_mts", "p_rt", "p_sev", "p_spb", "p_hub"}
	if !slices.Equal(got, want) {
		t.Errorf("pickerLocations = %v, want %v", got, want)
	}
	if got := pickerLocations(all, Detected{}); len(got) != 0 {
		t.Errorf("no detected locations: got %v", ids(got))
	}
}

func TestOperatorName(t *testing.T) {
	for in, want := range map[string]string{
		"rostelecom": "Ростелеком", "mts": "МТС", "mobile-telesystems": "МТС", "beeline": "Билайн",
		"vimpelcom": "Билайн", "megafon": "МегаФон", "tele2": "Т2", "t2-mobile": "Т2",
		"severen-telecom": "Северен-Телеком", "er-telecom": "Дом.ру", "dom-ru": "Дом.ру", "mgts": "МГТС",
		"moscow-city-telephone-network": "МГТС", "ttk": "ТТК", "transtelecom": "ТТК", "yota": "Yota",
		"hetzner-online": "Hetzner Online", "h2nexus": "H2nexus", "Rostelecom": "Ростелеком",
		"the-very-long-operator-name-of-somewhere": "The Very Long Operato…", "": "—",
	} {
		got := OperatorName(in)
		if got != want {
			t.Errorf("OperatorName(%q) = %q, want %q", in, got, want)
		}
		if n := utf8.RuneCountInString(got); n > 22 {
			t.Errorf("OperatorName(%q) is %d characters", in, n)
		}
	}
}

func TestCountryLabel(t *testing.T) {
	for in, want := range map[string]string{
		"ru": "🇷🇺 Россия", "de": "🇩🇪 Германия", "nl": "🇳🇱 Нидерланды", "fi": "🇫🇮 Финляндия", "ee": "🇪🇪 Эстония",
		"pl": "🇵🇱 Польша", "kz": "🇰🇿 Казахстан", "tr": "🇹🇷 Турция", "es": "🇪🇸 Испания", "us": "🇺🇸 США",
		"gb": "🇬🇧 Великобритания", "fr": "🇫🇷 Франция", "se": "🇸🇪 Швеция", "ge": "🇬🇪 Грузия", "am": "🇦🇲 Армения",
		"ua": "🇺🇦 Украина", "by": "🇧🇾 Беларусь", "lv": "🇱🇻 Латвия", "lt": "🇱🇹 Литва", "at": "🇦🇹 Австрия",
		"cz": "🇨🇿 Чехия", "RU": "🇷🇺 Россия", "jp": "🇯🇵 JP", "": "🌐 —", "x<": "🌐 —",
	} {
		if got := CountryLabel(in); got != want {
			t.Errorf("CountryLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReasonText(t *testing.T) {
	for in, want := range map[string]string{
		"timeout": "таймаут", "refused": "соединение отклонено", "reset": "соединение сброшено",
		"tls": "ошибка TLS", "dns": "DNS не разрешился", "http": "ошибка HTTP",
		"offline": "⚠️ точка офлайн", "unavailable": "⚠️ точка не поддерживает", "busy": "⚠️ точка занята",
		reasonNoAnswer: "⚠️ нет ответа", "http_status": "<code>http_status</code>", "<x>": "<code>&lt;x&gt;</code>",
	} {
		if got := ReasonText(in); got != want {
			t.Errorf("ReasonText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResultHeaders(t *testing.T) {
	var locs []Location
	var picked []string
	for i := range 21 {
		id := fmt.Sprintf("p_%02d", i)
		locs = append(locs, point(id, "ru", "as1", fmt.Sprintf("op-%02d", i)))
		picked = append(picked, id)
	}
	head := func(n int, ls map[string]Line, done bool) string {
		c, _ := ResultCard(keyPicker(locs[:n], picked[:n]...), ls, done, cardNow)
		h, _, _ := strings.Cut(strings.TrimPrefix(c.Rich, "<h3>"), "</h3>")
		p, _, _ := strings.Cut(strings.TrimPrefix(c.Plain, "<b>"), "</b>")
		if h != p {
			t.Errorf("rich header %q, plain %q", h, p)
		}
		return h
	}
	allUp := func(n int) map[string]Line {
		m := map[string]Line{}
		for _, id := range picked[:n] {
			m[id] = up(id, 10)
		}
		return m
	}
	for _, c := range []struct {
		got, want string
	}{
		{head(1, nil, false), "⏳ Проверяю с 1 точки…"},
		{head(2, nil, false), "⏳ Проверяю с 2 точек…"},
		{head(5, nil, false), "⏳ Проверяю с 5 точек…"},
		{head(11, nil, false), "⏳ Проверяю с 11 точек…"},
		{head(21, nil, false), "⏳ Проверяю с 21 точки…"},
		{head(1, allUp(1), true), "✅ Доступно с 1 точки"},
		{head(21, allUp(21), true), "✅ Доступно со всех 21 точки"},
		{head(3, allUp(3), true), "✅ Доступно со всех 3 точек"},
		{head(1, lines(down("p_00", "timeout")), true), "❌ Недоступно ни с одной точки"},
		{head(3, lines(up("p_00", 1), down("p_01", "timeout"), down("p_02", "offline")), true), "⚠️ Доступно с 1 из 2 точек"},
		{head(3, lines(up("p_00", 1), up("p_01", 1), down("p_02", "busy")), true), "✅ Доступно со всех 2 точек"},
		{head(3, lines(down("p_00", "dns"), down("p_01", "busy")), true), "❌ Недоступно ни с одной точки"},
		{head(2, nil, true), "⚠️ Точки не ответили"},
	} {
		if c.got != c.want {
			t.Errorf("header %q, want %q", c.got, c.want)
		}
	}
}

func TestResultKeyboard(t *testing.T) {
	p := keyPicker([]Location{ptRT}, "p_rt")
	if _, kb := ResultCard(p, nil, false, cardNow); kb != nil {
		t.Errorf("running card has buttons: %v", renderKeyboard(kb))
	}
	_, kb := ResultCard(p, lines(up("p_rt", 5)), true, cardNow)
	if got := renderKeyboard(kb); got != "[🔁 Ещё раз | p:k7Qm2xV9:again] [📍 Другие точки | p:k7Qm2xV9:more]" {
		t.Errorf("final keyboard %q", got)
	}
}

func TestPickerGoButton(t *testing.T) {
	last := func(p *Picker) string {
		_, kb := PickerCard(p)
		return renderKeyboard(&Keyboard{Rows: kb.Rows[len(kb.Rows)-2:]})
	}
	if got, want := last(keyPicker([]Location{ptRT, ptMTS})),
		"[☑️ Все | p:k7Qm2xV9:all] [▶️ Выберите точки | p:k7Qm2xV9:go]\n[✖️ Отмена | p:k7Qm2xV9:x]"; got != want {
		t.Errorf("0 picked:\n%s\nwant\n%s", got, want)
	}
	if got, want := last(keyPicker([]Location{ptRT, ptMTS}, "p_mts")),
		"[☑️ Все | p:k7Qm2xV9:all] [▶️ Проверить · 1 | p:k7Qm2xV9:go]\n[✖️ Отмена | p:k7Qm2xV9:x]"; got != want {
		t.Errorf("1 picked:\n%s\nwant\n%s", got, want)
	}
}

func TestPickerSameOperatorTwice(t *testing.T) {
	a, b, c := point("p_a", "ru", "as12389", "rostelecom"), point("p_b", "ru", "as42610", "rostelecom"), point("p_c", "ru", "as12389", "rostelecom")
	_, kb := PickerCard(keyPicker([]Location{a, b, c}))
	got := renderKeyboard(&Keyboard{Rows: kb.Rows[1:3]})
	want := "[Ростелеком · AS12389 | p:k7Qm2xV9:t:0] [Ростелеком · AS42610 | p:k7Qm2xV9:t:1]\n[Ростелеком · AS12389 #2 | p:k7Qm2xV9:t:2]"
	if got != want {
		t.Errorf("labels:\n%s\nwant\n%s", got, want)
	}
}

func TestCardZone(t *testing.T) {
	if got := cardNow.In(loadZone("Europe/Moscow")).Format("15:04"); got != "12:41" {
		t.Errorf("Moscow time %s", got)
	}
	z := loadZone("No/Such_Zone")
	if _, off := cardNow.In(z).Zone(); off != 3*3600 {
		t.Errorf("fallback offset %d", off)
	}
	if got := zoneLabel(cardNow.In(z)); got != "МСК" {
		t.Errorf("fallback label %q", got)
	}
	if got := zoneLabel(cardNow.In(loadZone("Asia/Tbilisi"))); got != "UTC+04" {
		t.Errorf("Tbilisi label %q", got)
	}
	if got := zoneLabel(cardNow.In(loadZone("Europe/Berlin"))); got != "CET" {
		t.Errorf("Berlin label %q", got)
	}
}

func TestRateLimitedWait(t *testing.T) {
	for n, want := range map[int]string{0: "1 с", 1: "1 с", 42: "42 с", 119: "119 с", 120: "2 мин", 121: "3 мин", 3600: "60 мин"} {
		if got := ErrorCard(ErrRateLimited, n).Plain; got != "<b>⏳ Слишком часто. Попробуйте через "+want+"</b>" {
			t.Errorf("wait %d: %s", n, got)
		}
	}
}
