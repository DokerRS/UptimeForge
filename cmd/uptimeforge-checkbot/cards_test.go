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

var cardUpdate = flag.Bool("update", false, "rewrite the golden files under testdata/")

// cardNow is 12:41 in Moscow.
var cardNow = time.Date(2026, 11, 29, 9, 41, 0, 0, time.UTC)

const (
	cardKey    = "vless://3f1c2a9e-7b4d-4e1a-9c2b-5d6e7f8a9b0c@1.2.3.4:443?security=reality&type=tcp&sni=www.example.com&fp=chrome#my%20key"
	cardKeyID  = "3f1c2a9e-7b4d-4e1a-9c2b-5d6e7f8a9b0c"
	cardPicker = "k7Qm2xV9"
)

func cardPoint(id, cc, asn, isp string) Location {
	return Location{ID: id, Kind: "checker", Country: cc, ASN: asn, ISP: isp, Secrets: true, Online: true}
}

var (
	cardRT  = cardPoint("p_rt", "ru", "as12389", "rostelecom")
	cardMTS = cardPoint("p_mts", "ru", "as8359", "mts")
	cardSev = cardPoint("p_sev", "ru", "as35000", "severen-telecom")
	cardDom = func() Location {
		l := cardPoint("p_dom", "ru", "as9049", "er-telecom")
		l.Via = &Net{Country: "es", ASN: "as57169", Org: "H2NEXUS LTD", ISP: "h2nexus"}
		return l
	}()
	cardSPB = func() Location {
		l := cardPoint("p_spb", "ru", "as31213", "megafon")
		l.Region = "Санкт-Петербург"
		return l
	}()
	cardDE  = cardPoint("p_de", "de", "as24940", "hetzner-online")
	cardHub = func() Location {
		l := cardPoint("p_hub", "de", "as24940", "hetzner-online")
		l.Kind = "hub"
		return l
	}()
)

// cardKeyPicker offers locs (all online) in the order the bot shows them.
func cardKeyPicker(locs []Location, picked ...string) *Picker {
	p := &Picker{
		ID:     cardPicker,
		Author: User{ID: 4242, Username: "alice"},
		Target: Target{Raw: cardKey, Kind: KindShare},
		Det:    Detected{Type: "xray", Display: "vless://…@1.2.3.4:443", Secret: true, Locations: cardIDs(locs)},
		At:     cardNow,
	}
	locs = pickerLocations(locs, p.Det)
	p.Locs, p.Picked = locs, make([]bool, len(locs))
	for i, l := range locs {
		p.Picked[i] = slices.Contains(picked, l.ID)
	}
	return p
}

func cardSitePicker(locs []Location, picked ...string) *Picker {
	p := cardKeyPicker(locs, picked...)
	p.Author = User{ID: 777, FirstName: "Анна"} // no username: the first name shows
	p.Target = Target{Raw: "https://example.com/status", Kind: KindURL}
	p.Det = Detected{Type: "http", Display: "https://example.com/status", Locations: p.Det.Locations}
	return p
}

func cardUp(id string, ms int) Line { return Line{Location: id, Status: "up", MS: ms} }
func cardDown(id, reason string) Line {
	return Line{Location: id, Status: "down", Reason: reason, Detail: "secret detail must not show"}
}

func cardLines(ls ...Line) map[string]Line {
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

	ru3 := []Location{cardRT, cardMTS, cardSev}
	pick("picker_one_group", cardKeyPicker(ru3))
	two := cardKeyPicker([]Location{cardDE, cardRT, cardMTS, cardSev, cardHub}, "p_rt", "p_de")
	two.Note = noteFirst
	pick("picker_two_groups", two)
	pick("picker_region", cardSitePicker([]Location{cardMTS, cardRT, cardSPB}, "p_spb"))
	del := cardKeyPicker([]Location{cardRT, cardMTS, cardSev, cardDom}, "p_rt", "p_mts", "p_sev", "p_dom")
	del.Deleted = true
	pick("picker_deleted_all_picked", del)
	kept := cardKeyPicker([]Location{cardRT, cardMTS})
	kept.Undeleted = true
	pick("picker_not_deleted", kept)

	res4 := cardKeyPicker([]Location{cardRT, cardMTS, cardSev, cardDom}, "p_rt", "p_mts", "p_sev", "p_dom")
	result("result_running", res4, cardLines(cardUp("p_rt", 184), cardDown("p_dom", "timeout")), false)
	result("result_all_up", cardKeyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		cardLines(cardUp("p_rt", 184), cardUp("p_mts", 92), cardUp("p_sev", 1203)), true)
	result("result_mixed", cardKeyPicker([]Location{cardDE, cardRT, cardMTS, cardSev, cardDom, cardHub}, "p_de", "p_rt", "p_mts", "p_sev", "p_dom", "p_hub"),
		cardLines(cardUp("p_de", 31), cardUp("p_rt", 184), cardDown("p_mts", "refused"), cardDown("p_sev", "busy"),
			cardDown("p_dom", "timeout"), cardDown("p_hub", "weird_thing")), true)
	result("result_all_down", cardKeyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		cardLines(cardDown("p_rt", "timeout"), cardDown("p_mts", "reset"), cardDown("p_sev", "tls")), true)
	result("result_all_warn", cardKeyPicker(ru3, "p_rt", "p_mts", "p_sev"),
		cardLines(cardDown("p_rt", "offline"), cardDown("p_mts", "unavailable"), cardDown("p_sev", "busy")), true)
	result("result_stream_cut", cardKeyPicker(ru3, "p_rt", "p_mts", "p_sev"), cardLines(cardUp("p_rt", 184)), true)
	result("result_site_one_point", cardSitePicker([]Location{cardSPB}, "p_spb"), cardLines(cardUp("p_spb", 57)), true)

	pick("picker_host", cardHostPicker([]Location{cardRT, cardMTS, cardHub}, "194.26.229.27:8443", KindHostPort, "p_rt"))
	host4 := cardHostPicker([]Location{cardRT, cardMTS, cardDom, cardHub}, "194.26.229.27:8443", KindHostPort, "p_rt", "p_mts", "p_dom", "p_hub")
	hostRes := func(name string, p *Picker, r HostResult, done bool) {
		c, kb := HostResultCard(p, r, done, cardNow)
		add(name, c, kb)
	}
	run := cardHostResult(host4)
	run.Lines[0] = cardLines(cardUp("p_rt", 12), cardDown("p_mts", "unavailable"))
	run.Lines[1] = cardLines(cardUp("p_rt", 30))
	run.Started[0], run.Started[1] = true, true
	hostRes("host_running", host4, run, false)
	mixed := cardHostResult(host4)
	mixed.Lines[0] = cardLines(cardUp("p_rt", 12), cardDown("p_mts", "unavailable"), cardUp("p_hub", 3))
	mixed.Lines[1] = cardLines(cardUp("p_rt", 30), cardDown("p_mts", "refused"), cardDown("p_hub", "busy"))
	mixed.Lines[2] = cardLines(cardUp("p_rt", 30), cardDown("p_mts", "timeout"), cardUp("p_hub", 2))
	mixed.Lines[3] = cardLines(cardUp("p_rt", 31), cardUp("p_mts", 40), cardUp("p_hub", 2))
	mixed.Lines[4] = cardLines(cardUp("p_rt", 60), cardDown("p_mts", "reset"), cardUp("p_hub", 5))
	mixed.Lines[5] = cardLines(cardDown("p_rt", "refused"), cardUp("p_mts", 41), cardDown("p_hub", "weird_thing"))
	for i := range mixed.Started {
		mixed.Started[i], mixed.Finished[i] = true, true
	}
	hostRes("host_result", host4, mixed, true) // p_dom never answered
	part := cardHostResult(cardHostPicker([]Location{cardRT}, "example.com", KindBareHost, "p_rt"))
	part.Lines[0] = cardLines(cardUp("p_rt", 12))
	part.Lines[1] = cardLines(cardUp("p_rt", 30))
	part.Lines[3] = cardLines(cardUp("p_rt", 31))
	part.Skipped[2], part.Skipped[4] = true, true
	part.Started = []bool{true, true, true, true, false}
	part.Finished = []bool{true, true, false, true, false}
	part.Note = hostSkippedNote(part, ErrRateLimited, 7)
	hostRes("host_partial", cardHostPicker([]Location{cardRT}, "example.com", KindBareHost, "p_rt"), part, true)

	add("expired", ExpiredCard(cardKeyPicker(ru3)), nil)
	add("help", HelpCard(), nil)
	add("help_dm", HelpCardDM(), nil)
	add("error_not_understood_dm", DMErrorCard(ErrNotUnderstood, 0), nil)
	add("error_rate_limited_dm", DMErrorCard(ErrRateLimited, 42), nil)
	alice := &User{ID: 4242, Username: "alice"}
	for _, k := range cardErrKinds {
		n := 0
		if k == ErrRateLimited {
			n = 42
		}
		who := alice
		if k == ErrNoDeleteRights {
			who = nil // for the admins, not an answer to someone
		}
		if k == ErrNotMember || k == ErrMemberUnknown { // private chats only
			add("error_"+cardErrKindName(k), DMErrorCard(k, n), nil)
			continue
		}
		add("error_"+cardErrKindName(k), ErrorCard(k, n, who, false), nil)
	}
	add("error_service_down_not_deleted", ErrorCard(ErrServiceDown, 0, &User{ID: 777, FirstName: "Анна"}, true), nil)
	return cs
}

var cardErrKinds = []ErrKind{ErrNotUnderstood, ErrHysteria, ErrSocksLink, ErrRefusedAddr, ErrRateLimited,
	ErrServiceDown, ErrNoPoints, ErrBusy, ErrNoDeleteRights, ErrNotMember, ErrMemberUnknown}

func cardErrKindName(k ErrKind) string {
	return map[ErrKind]string{
		ErrNotUnderstood: "not_understood", ErrHysteria: "hysteria", ErrSocksLink: "socks_link",
		ErrRefusedAddr: "refused_addr", ErrRateLimited: "rate_limited", ErrServiceDown: "service_down",
		ErrNoPoints: "no_points", ErrBusy: "busy", ErrNoDeleteRights: "no_delete_rights",
		ErrNotMember: "not_member", ErrMemberUnknown: "member_unknown",
	}[k]
}

// cardHostPicker: a host target (raw without a scheme) with the points.
func cardHostPicker(locs []Location, raw string, kind TargetKind, picked ...string) *Picker {
	p := cardKeyPicker(locs, picked...)
	p.Target = Target{Raw: raw, Kind: kind}
	host, _, _ := p.Target.Host()
	p.Det = Detected{Type: "ping", Display: host, Locations: p.Det.Locations}
	return p
}

// cardHostResult: no answer yet for any of the host's checks.
func cardHostResult(p *Picker) HostResult {
	cs := hostChecks(p.Target)
	r := HostResult{Checks: cs, Lines: make([]map[string]Line, len(cs)), Skipped: make([]bool, len(cs)),
		Started: make([]bool, len(cs)), Finished: make([]bool, len(cs))}
	for i := range r.Lines {
		r.Lines[i] = map[string]Line{}
	}
	return r
}

// TestHostCells: one mark per check, no ms; a point that could not check
// is ⚠️, a check the hub did not run is "—".
func TestHostCells(t *testing.T) {
	p := cardHostPicker([]Location{cardRT}, "1.2.3.4", KindBareHost, "p_rt")
	r := cardHostResult(p)
	r.Lines[0] = cardLines(cardUp("p_rt", 12))
	r.Lines[1] = cardLines(cardDown("p_rt", "refused"))
	r.Lines[2] = cardLines(cardDown("p_rt", "unavailable"))
	r.Started[0], r.Started[1], r.Started[2], r.Started[3] = true, true, true, true
	r.Skipped[4] = true
	for _, c := range []struct {
		done bool
		want string
	}{
		{false, "<td>✅</td><td>❌</td><td>⚠️</td><td>⏳</td><td>—</td></tr>"},
		{true, "<td>✅</td><td>❌</td><td>⚠️</td><td>⚠️</td><td>—</td></tr>"},
	} {
		card, kb := HostResultCard(p, r, c.done, cardNow)
		if !strings.Contains(card.Rich, c.want) {
			t.Errorf("done=%v: rich lacks %q:\n%s", c.done, c.want, card.Rich)
		}
		if strings.Contains(card.Rich, "мс") || strings.Contains(card.Plain, "мс") {
			t.Errorf("done=%v: ms in a host card:\n%s", c.done, card.Rich)
		}
		if (kb != nil) != c.done {
			t.Errorf("done=%v: keyboard %v", c.done, cardKeyboardText(kb))
		}
	}
	card, _ := HostResultCard(p, r, true, cardNow)
	if want := "🇷🇺 Россия · Ростелеком — ICMP ✅ · 22 ❌ · 80 ⚠️ · 443 ⚠️ · TLS —"; !strings.Contains(card.Plain, want) {
		t.Errorf("plain lacks %q:\n%s", want, card.Plain)
	}
	if !strings.Contains(card.Rich, "<h3>🖥 Хост 1.2.3.4</h3>") {
		t.Errorf("title:\n%s", card.Rich)
	}
}

// TestHostResultFits: 30 points with the longest names, an extra port, a
// long domain and a note fit Telegram's 4096 characters in both renderings.
func TestHostResultFits(t *testing.T) {
	var locs []Location
	for i := range 30 {
		l := cardPoint(fmt.Sprintf("p_%016d", i), "ru", "as4294967295", fmt.Sprintf("%02d-", i)+strings.Repeat("x", 60))
		l.Region = strings.Repeat("Р", 100)
		locs = append(locs, l)
	}
	domain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example.com"
	p := cardHostPicker(locs, domain+":65535", KindHostPort, cardIDs(locs)...)
	r := cardHostResult(p)
	for i := range r.Lines {
		for _, l := range locs {
			r.Lines[i][l.ID] = cardDown(l.ID, "unavailable")
		}
	}
	r.Note = hostSkippedNote(r, ErrRateLimited, 3600)
	for _, done := range []bool{false, true} {
		c, _ := HostResultCard(p, r, done, cardNow)
		for kind, s := range map[string]string{"rich": c.Rich, "plain": c.Plain} {
			if n := utf8.RuneCountInString(s); n > 4096 {
				t.Errorf("done=%v %s: %d characters", done, kind, n)
			}
		}
		if err := cardCheckHTML(c.Rich, cardRichTags); err != nil {
			t.Error(err)
		}
		if err := cardCheckHTML(c.Plain, cardPlainTags); err != nil {
			t.Error(err)
		}
		if strings.Count(c.Rich, "<tr>") != 31 {
			t.Errorf("done=%v: %d rows", done, strings.Count(c.Rich, "<tr>")-1)
		}
		if strings.Count(c.Rich, "<th>") != 7 { // the point with its operator, five checks, TLS
			t.Errorf("done=%v: %d columns", done, strings.Count(c.Rich, "<th>"))
		}
	}
	// 30 ordinary points keep the full layout.
	var plain []Location
	for i := range 30 {
		plain = append(plain, cardPoint(fmt.Sprintf("p_%02d", i), "ru", "as12389", "rostelecom"))
	}
	hp := cardHostPicker(plain, "194.26.229.27:8443", KindHostPort, cardIDs(plain)...)
	c, _ := HostResultCard(hp, cardHostResult(hp), false, cardNow)
	if strings.Count(c.Rich, "<i>AS12389</i>") != 30 {
		t.Errorf("ordinary 30-point card lost its ASN lines:\n%s", c.Rich)
	}
}

// TestHostCardsEscape: the host and the points' names are escaped.
func TestHostCardsEscape(t *testing.T) {
	evil := Location{ID: "p_x", Kind: "checker", Country: "ru", ASN: "as1<2>", ISP: "a<b>&c", Region: "<r>&", Online: true, Secrets: true}
	p := cardHostPicker([]Location{evil}, "example.com", KindBareHost, "p_x")
	p.Target.Raw = "<script>&.com" // not a real host: the card must still escape it
	p.Det.Display = "<i>&"
	r := cardHostResult(cardHostPicker([]Location{evil}, "example.com", KindBareHost, "p_x"))
	r.Lines[0] = cardLines(cardDown("p_x", "<bad>&"))
	pc, _ := PickerCard(p)
	rc, _ := HostResultCard(p, r, true, cardNow)
	for name, c := range map[string]Card{"picker": pc, "result": rc} {
		for kind, s := range map[string]string{"rich": c.Rich, "plain": c.Plain} {
			for _, raw := range []string{"a<b>&c", "<r>", "<bad>", "<script>", "<i>&", "1<2>"} {
				if strings.Contains(s, raw) {
					t.Errorf("%s %s: %q not escaped: %s", name, kind, raw, s)
				}
			}
			allowed := cardRichTags
			if kind == "plain" {
				allowed = cardPlainTags
			}
			if err := cardCheckHTML(s, allowed); err != nil {
				t.Errorf("%s %s: %v", name, kind, err)
			}
		}
	}
}

// TestHelpDM: in a private chat nobody needs to mention the bot.
func TestHelpDM(t *testing.T) {
	for _, c := range []Card{HelpCardDM(), DMErrorCard(ErrNotUnderstood, 0)} {
		if strings.Contains(c.Rich, "Упомяните") || strings.Contains(c.Plain, "упомян") || strings.Contains(c.Rich, "упомян") {
			t.Errorf("DM help asks for a mention:\n%s", c.Rich)
		}
	}
	if strings.Contains(DMErrorCard(ErrServiceDown, 0).Rich, "👤") {
		t.Error("a DM error names the author")
	}
}

// prettyRich breaks the one-line rich HTML at block ends, for reading.
func cardPrettyRich(s string) string {
	for _, tag := range []string{"</h3>", "</tr>", "</table>", "</blockquote>", "</p>"} {
		s = strings.ReplaceAll(s, tag, tag+"\n")
	}
	s = regexp.MustCompile(`(<table[^>]*>)`).ReplaceAllString(s, "$1\n")
	return strings.TrimRight(s, "\n")
}

func cardKeyboardText(kb *Keyboard) string {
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

func cardRender(c cardCase) string {
	return "== rich ==\n" + cardPrettyRich(c.card.Rich) + "\n\n== plain ==\n" + c.card.Plain +
		"\n\n== keyboard ==\n" + cardKeyboardText(c.kb) + "\n"
}

func TestCardsGolden(t *testing.T) {
	for _, c := range cardCases() {
		t.Run(c.name, func(t *testing.T) {
			got := cardRender(c)
			path := filepath.Join("testdata", c.name+".golden")
			if *cardUpdate {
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
	cardRichTags  = map[string]bool{"h3": true, "b": true, "i": true, "code": true, "table": true, "tr": true, "th": true, "td": true, "blockquote": true, "footer": true, "p": true, "br": true}
	cardPlainTags = map[string]bool{"b": true, "i": true, "code": true, "blockquote": true}
	cardTagRe     = regexp.MustCompile(`<(/?)([a-z0-9]+)((?: [a-z]+)*)>`)
	cardEntityRe  = regexp.MustCompile(`&(amp|lt|gt|quot|#\d+);`)
)

// checkHTML: only the allowed tags, every opened tag closed in order, table
// attributes from the rich set only, no stray "<", ">" or "&" in the text.
func cardCheckHTML(s string, allowed map[string]bool) error {
	var stack []string
	last := 0
	text := func(t string) error {
		if strings.ContainsAny(t, "<>") {
			return fmt.Errorf("stray < or > in %q", t)
		}
		if strings.Count(t, "&") != len(cardEntityRe.FindAllString(t, -1)) {
			return fmt.Errorf("bare & in %q", t)
		}
		return nil
	}
	for _, m := range cardTagRe.FindAllStringSubmatchIndex(s, -1) {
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
		if cardCheckHTML(bad, cardRichTags) == nil {
			t.Errorf("cardCheckHTML(%q) passed", bad)
		}
	}
	if err := cardCheckHTML(`<h3>a &amp; b</h3><table bordered striped compact><tr><td>x<br>y</td></tr></table>`, cardRichTags); err != nil {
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
		if err := cardCheckHTML(c.card.Rich, cardRichTags); err != nil {
			t.Errorf("%s rich: %v", c.name, err)
		}
		if err := cardCheckHTML(c.card.Plain, cardPlainTags); err != nil {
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
	p := cardKeyPicker([]Location{evil}, "p_x")
	p.Author = User{ID: 1, Username: "<b>&x"}
	p.Target = Target{Raw: "<script>:443", Kind: KindHostPort}
	p.Det = Detected{Type: "tcp", Display: "<i>&:443", Locations: []string{"p_x"}}
	pc, kb := PickerCard(p)
	rc, _ := ResultCard(p, cardLines(cardDown("p_x", "<bad>&")), true, cardNow)
	ec := ExpiredCard(p)
	nameless := *p
	nameless.Author = User{ID: 2, FirstName: "<b>&x"}
	nc, _ := PickerCard(&nameless)
	er := ErrorCard(ErrServiceDown, 0, &nameless.Author, true)
	for name, c := range map[string]Card{"picker": pc, "result": rc, "expired": ec, "first name": nc, "error": er} {
		for kind, s := range map[string]string{"rich": c.Rich, "plain": c.Plain} {
			for _, raw := range []string{"<b>&x", "a<b>&c", "<r>", "<bad>", "<script>", "<i>&", "1<2>"} {
				if strings.Contains(s, raw) {
					t.Errorf("%s %s: %q not escaped: %s", name, kind, raw, s)
				}
			}
			allowed := cardRichTags
			if kind == "plain" {
				allowed = cardPlainTags
			}
			if err := cardCheckHTML(s, allowed); err != nil {
				t.Errorf("%s %s: %v", name, kind, err)
			}
		}
	}
	if !strings.Contains(pc.Rich, "@&lt;b&gt;&amp;x") {
		t.Errorf("author not shown escaped: %s", pc.Rich)
	}
	for _, c := range []Card{nc, er} {
		if !strings.Contains(c.Rich, "&lt;b&gt;&amp;x") || !strings.Contains(c.Plain, "&lt;b&gt;&amp;x") {
			t.Errorf("first name not shown escaped: %s", c.Rich)
		}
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
	if !slices.Contains(texts, "✅ 🇷🇺 <r>& · A<b>&c") {
		t.Errorf("button texts: %q", texts)
	}
}

func TestCallbackDataFits(t *testing.T) {
	var locs []Location
	for i := range 30 {
		l := cardPoint(fmt.Sprintf("p_%016d", i), "ru", fmt.Sprintf("as%d", 100000+i), fmt.Sprintf("very-long-operator-name-number-%d", i))
		if i%3 == 0 {
			l.Country = "de"
		}
		locs = append(locs, l)
	}
	p := cardKeyPicker(pickerLocations(locs, Detected{Locations: cardIDs(locs)}))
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
			// "✅ " + place + " · " + operator.
			if utf8.RuneCountInString(b.Text) > 2+maxPlace+3+maxButton {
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

func cardIDs(locs []Location) []string {
	var out []string
	for _, l := range locs {
		out = append(out, l.ID)
	}
	return out
}

func TestPickerLocations(t *testing.T) {
	off := cardPoint("p_off", "ru", "as1", "beeline")
	off.Online = false
	notAllowed := cardPoint("p_na", "ru", "as2", "yota")
	nl, am := cardPoint("p_nl", "nl", "as3", "ams-ix"), cardPoint("p_am", "am", "as4", "ucom")
	all := []Location{cardHub, nl, cardSPB, notAllowed, cardMTS, off, cardDE, am, cardRT, cardSev, cardDom}
	det := Detected{Locations: []string{"p_hub", "p_nl", "p_spb", "p_mts", "p_off", "p_de", "p_am", "p_rt", "p_sev", "p_dom"}}
	got := cardIDs(pickerLocations(all, det))
	// Россия first: without a region before its regions, then by operator
	// (Дом.ру < МТС < Ростелеком < Северен-Телеком); then the other countries
	// by Russian name (Армения < Германия < Нидерланды); the hub last.
	want := []string{"p_dom", "p_mts", "p_rt", "p_sev", "p_spb", "p_am", "p_de", "p_nl", "p_hub"}
	if !slices.Equal(got, want) {
		t.Errorf("pickerLocations = %v, want %v", got, want)
	}
	if got := pickerLocations(all, Detected{}); len(got) != 0 {
		t.Errorf("no detected locations: got %v", cardIDs(got))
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
		reasonNoAnswer: "⚠️ нет ответа", "weird_code": "<code>weird_code</code>", "<x>": "<code>&lt;x&gt;</code>",
		strings.Repeat("z", 40): "<code>" + strings.Repeat("z", 23) + "…</code>",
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
		locs = append(locs, cardPoint(id, "ru", "as1", fmt.Sprintf("op-%02d", i)))
		picked = append(picked, id)
	}
	head := func(n int, ls map[string]Line, done bool) string {
		c, _ := ResultCard(cardKeyPicker(locs[:n], picked[:n]...), ls, done, cardNow)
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
			m[id] = cardUp(id, 10)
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
		{head(1, cardLines(cardDown("p_00", "timeout")), true), "❌ Недоступно ни с одной точки"},
		{head(3, cardLines(cardUp("p_00", 1), cardDown("p_01", "timeout"), cardDown("p_02", "offline")), true), "⚠️ Доступно с 1 из 2 точек · без ответа: 1"},
		{head(3, cardLines(cardUp("p_00", 1), cardUp("p_01", 1), cardDown("p_02", "busy")), true), "✅ Доступно со всех 2 точек · без ответа: 1"},
		{head(3, cardLines(cardDown("p_00", "dns"), cardDown("p_01", "busy")), true), "❌ Недоступно ни с одной точки · без ответа: 2"},
		{head(4, cardLines(cardUp("p_00", 1), cardUp("p_01", 1), cardDown("p_02", "tls")), true), "⚠️ Доступно с 2 из 3 точек · без ответа: 1"},
		{head(3, cardLines(cardUp("p_00", 1), cardDown("p_01", "busy")), false), "⏳ Проверяю с 3 точек…"},
		{head(2, nil, true), "⚠️ Точки не ответили"},
	} {
		if c.got != c.want {
			t.Errorf("header %q, want %q", c.got, c.want)
		}
	}
}

func TestResultKeyboard(t *testing.T) {
	p := cardKeyPicker([]Location{cardRT}, "p_rt")
	if _, kb := ResultCard(p, nil, false, cardNow); kb != nil {
		t.Errorf("running card has buttons: %v", cardKeyboardText(kb))
	}
	_, kb := ResultCard(p, cardLines(cardUp("p_rt", 5)), true, cardNow)
	if got := cardKeyboardText(kb); got != "[🔁 Ещё раз | p:k7Qm2xV9:again] [📍 Другие точки | p:k7Qm2xV9:more]" {
		t.Errorf("final keyboard %q", got)
	}
}

func TestPickerGoButton(t *testing.T) {
	last := func(p *Picker) string {
		_, kb := PickerCard(p)
		return cardKeyboardText(&Keyboard{Rows: kb.Rows[len(kb.Rows)-2:]})
	}
	if got, want := last(cardKeyPicker([]Location{cardRT, cardMTS})),
		"[☑️ Все | p:k7Qm2xV9:all] [▶️ Выберите точки | p:k7Qm2xV9:go]\n[✖️ Отмена | p:k7Qm2xV9:x]"; got != want {
		t.Errorf("0 picked:\n%s\nwant\n%s", got, want)
	}
	if got, want := last(cardKeyPicker([]Location{cardRT, cardMTS}, "p_mts")),
		"[☑️ Все | p:k7Qm2xV9:all] [▶️ Проверить · 1 | p:k7Qm2xV9:go]\n[✖️ Отмена | p:k7Qm2xV9:x]"; got != want {
		t.Errorf("1 picked:\n%s\nwant\n%s", got, want)
	}
}

func TestPickerSameOperatorTwice(t *testing.T) {
	a, b, c := cardPoint("p_a", "ru", "as12389", "rostelecom"), cardPoint("p_b", "ru", "as42610", "rostelecom"), cardPoint("p_c", "ru", "as12389", "rostelecom")
	_, kb := PickerCard(cardKeyPicker([]Location{a, b, c}))
	got := cardKeyboardText(&Keyboard{Rows: kb.Rows[0:3]})
	want := "[🇷🇺 Россия · Ростелеком · AS12389 | p:k7Qm2xV9:t:0]\n[🇷🇺 Россия · Ростелеком · AS42610 | p:k7Qm2xV9:t:1]\n[🇷🇺 Россия · Ростелеком · AS12389 #2 | p:k7Qm2xV9:t:2]"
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
		if got := ErrorCard(ErrRateLimited, n, nil, false).Plain; got != "<b>⏳ Слишком часто. Попробуйте через "+want+"</b>" {
			t.Errorf("wait %d: %s", n, got)
		}
	}
}

// (c) a point without an operator: "—" and no empty ASN line; the hub is
// "🏠 Хаб" whatever its country.
func TestResultPointWithoutOperator(t *testing.T) {
	hub := Location{ID: "p_hub", Kind: "hub", Online: true}
	noISP := cardPoint("p_n", "ru", "as64500", "")
	bare := cardPoint("p_b", "ru", "", "")
	p := cardKeyPicker([]Location{noISP, bare, hub}, "p_n", "p_b", "p_hub")
	c, _ := ResultCard(p, cardLines(cardUp("p_n", 5), cardUp("p_b", 6), cardUp("p_hub", 7)), true, cardNow)
	for _, want := range []string{
		"<td>🇷🇺 Россия</td><td>—<br><i>AS64500</i></td><td>✅ 5 мс</td>",
		"<td>🇷🇺 Россия</td><td>—</td><td>✅ 6 мс</td>",
		"<td>🏠 Хаб</td><td>—</td><td>✅ 7 мс</td>",
	} {
		if !strings.Contains(c.Rich, want) {
			t.Errorf("rich lacks %q:\n%s", want, c.Rich)
		}
	}
	for _, want := range []string{"\n✅ 5 мс · <i>AS64500</i>\n", "\n✅ 6 мс\n", "<b>🏠 Хаб</b>\n✅ 7 мс\n"} {
		if !strings.Contains(c.Plain, want) {
			t.Errorf("plain lacks %q:\n%s", want, c.Plain)
		}
	}
	for _, bad := range []string{"<i></i>", "<br><i></i>", "— —", "🌐"} {
		if strings.Contains(c.Rich, bad) || strings.Contains(c.Plain, bad) {
			t.Errorf("%q in the card:\n%s\n%s", bad, c.Rich, c.Plain)
		}
	}
}

// (d) 30 points with the longest names fit Telegram's 4096 characters in
// both renderings; a usual card keeps its ASN lines.
func TestResultFitsTelegram(t *testing.T) {
	var locs []Location
	ls := map[string]Line{}
	for i := range 30 {
		l := cardPoint(fmt.Sprintf("p_%016d", i), "ru", "as4294967295", fmt.Sprintf("%02d-", i)+strings.Repeat("x", 60))
		l.Region = strings.Repeat("Р", 100)
		l.Via = &Net{Country: "es"}
		locs = append(locs, l)
		ls[l.ID] = cardDown(l.ID, strings.Repeat("&", 80))
	}
	p := cardKeyPicker(locs, cardIDs(locs)...)
	p.Target = Target{Raw: "https://" + strings.Repeat("a", 60) + ".example.com/" + strings.Repeat("p", 60), Kind: KindURL}
	p.Det = Detected{Type: "http", Locations: cardIDs(locs)}
	for _, done := range []bool{false, true} {
		c, _ := ResultCard(p, ls, done, cardNow)
		for kind, s := range map[string]string{"rich": c.Rich, "plain": c.Plain} {
			if n := utf8.RuneCountInString(s); n > 4096 {
				t.Errorf("done=%v %s: %d characters", done, kind, n)
			}
		}
		if err := cardCheckHTML(c.Rich, cardRichTags); err != nil {
			t.Error(err)
		}
		if err := cardCheckHTML(c.Plain, cardPlainTags); err != nil {
			t.Error(err)
		}
		if strings.Count(c.Rich, "<tr>") != 31 {
			t.Errorf("done=%v: %d rows", done, strings.Count(c.Rich, "<tr>")-1)
		}
	}
	// 30 ordinary points keep the full layout.
	var plain []Location
	for i := range 30 {
		plain = append(plain, cardPoint(fmt.Sprintf("p_%02d", i), "ru", "as12389", "rostelecom"))
	}
	c, _ := ResultCard(cardKeyPicker(plain, cardIDs(plain)...), nil, false, cardNow)
	if strings.Count(c.Rich, "<i>AS12389</i>") != 30 {
		t.Errorf("ordinary 30-point card lost its ASN lines:\n%s", c.Rich)
	}
}

// (e) a long region label is cut in the point's button, the operator kept.
func TestHeadingButtonCut(t *testing.T) {
	l := cardPoint("p_r", "ru", "as1", "mts")
	l.Region = strings.Repeat("Я", 100)
	_, kb := PickerCard(cardKeyPicker([]Location{l}))
	h := kb.Rows[0][0]
	if h.Data != cbToggleData(cardPicker, 0) || utf8.RuneCountInString(h.Text) > 2+maxPlace+3+maxButton || !strings.HasSuffix(h.Text, "… · МТС") {
		t.Errorf("button %q (%d characters)", h.Text, utf8.RuneCountInString(h.Text))
	}
}

// TestReasonWords: the reason codes the hub's checks give (internal/checks
// reasonOf, browserReason, the xray probe, mtproto, net) read as words; the
// ones that say the point itself could not check carry ⚠️ and do not count
// as "unreachable".
func TestReasonWords(t *testing.T) {
	for in, want := range map[string]string{
		"unreachable": "сеть недоступна", "eof": "соединение закрыто", "closed": "соединение закрыто",
		"handshake": "обрыв на рукопожатии", "stalled": "обрыв после подключения", "http_status": "ошибка HTTP",
		"keyword": "нет ключевого слова", "faketls": "неверный секрет MTProxy", "auth": "неверные учётные данные",
		"bad_response": "неожиданный ответ", "redirects": "слишком много редиректов", "config": "ошибка настройки",
		"error": "ошибка", "subscription": "подписка недоступна", "dns_mismatch": "подмена DNS",
		"via": "⚠️ сломан прокси точки", "baseline": "⚠️ у точки нет интернета",
		"panic": "⚠️ сбой точки",
	} {
		if got := ReasonText(in); got != want {
			t.Errorf("ReasonText(%q) = %q, want %q", in, got, want)
		}
	}
	p := cardKeyPicker([]Location{cardRT, cardMTS})
	p.Picked = []bool{true, true}
	card, _ := ResultCard(p, cardLines(cardDown("p_rt", "via"), cardDown("p_mts", "unreachable")), true, cardNow)
	if !strings.Contains(card.Rich, "<h3>❌ Недоступно ни с одной точки · без ответа: 1</h3>") {
		t.Errorf("a point with a broken proxy counts as a verdict:\n%s", card.Rich)
	}
}

// TestAuthorName: @username, else the first name (cut short), never the id.
func TestAuthorName(t *testing.T) {
	for _, c := range []struct {
		u    User
		want string
	}{
		{User{ID: 1, Username: "alice", FirstName: "Алиса"}, "@alice"},
		{User{ID: 2, FirstName: "Карина"}, "Карина"},
		{User{ID: 3, FirstName: strings.Repeat("Я", 60)}, strings.Repeat("Я", 31) + "…"},
		{User{ID: 4}, "—"},
	} {
		if got := author(c.u); got != c.want {
			t.Errorf("author(%+v) = %q, want %q", c.u, got, c.want)
		}
	}
}

// A checker with a VPN'd foreign exit is labelled by its home network only:
// no "abroad through" line, whatever Via says.
func TestPointMetaIgnoresVia(t *testing.T) {
	l := cardPoint("p1", "ru", "as12389", "Ростелеком")
	l.Via = &Net{Country: "es", ASN: "as215730"}
	if got := pointMeta(l); got != "AS12389" {
		t.Errorf("pointMeta = %q, want AS12389", got)
	}
}

// HUB_LABEL renames the hub's point in the picker and the result, escaped;
// the compact layout keeps its first word (the flag).
func TestHubLabelSetting(t *testing.T) {
	old := hubLabel
	t.Cleanup(func() { hubLabel = old })
	hubLabel = "🇷🇺 Подмосковье"
	hub := Location{ID: "p_hub", Kind: "hub", Online: true}
	if got := groupLabel(hub); got != "🇷🇺 Подмосковье" {
		t.Errorf("groupLabel = %q", got)
	}
	if got := shortLabel(hub); got != "🇷🇺" {
		t.Errorf("shortLabel = %q", got)
	}
	p := cardKeyPicker([]Location{hub}, "p_hub")
	c, _ := ResultCard(p, cardLines(cardUp("p_hub", 7)), true, cardNow)
	if !strings.Contains(c.Rich, "<td>🇷🇺 Подмосковье</td>") || !strings.Contains(c.Plain, "<b>🇷🇺 Подмосковье</b>") {
		t.Errorf("result lacks the label:\n%s\n%s", c.Rich, c.Plain)
	}
	hubLabel = "<b>x"
	c, _ = ResultCard(p, cardLines(cardUp("p_hub", 7)), true, cardNow)
	if strings.Contains(c.Rich, "<b>x") || strings.Contains(c.Plain, "<b>x") {
		t.Errorf("the label is not escaped:\n%s\n%s", c.Rich, c.Plain)
	}
}

// TestHostCellStates: a check that is over shows its final cells while
// later ones run; a check never sent is "—" once the run ends.
func TestHostCellStates(t *testing.T) {
	p := cardHostPicker([]Location{cardRT, cardMTS}, "1.2.3.4", KindBareHost, "p_rt", "p_mts")
	r := cardHostResult(p)
	r.Lines[0] = cardLines(cardUp("p_rt", 1), cardUp("p_mts", 1))
	r.Lines[1] = cardLines(cardUp("p_rt", 1)) // p_mts never answered 22
	r.Started[0], r.Started[1], r.Finished[0], r.Finished[1] = true, true, true, true
	r.Started[2], r.Started[3] = true, true // 80 and 443 going
	running, _ := HostResultCard(p, r, false, cardNow)
	// Rows: МТС, then Ростелеком.
	if want := "<br>МТС<br><i>AS8359</i></td><td>✅</td><td>⚠️</td><td>⏳</td><td>⏳</td><td>⏳</td>"; !strings.Contains(running.Rich, want) {
		t.Errorf("running card lacks %q:\n%s", want, running.Rich)
	}
	// The run stops here: 80 and 443 were sent, TLS never was.
	stopped, _ := HostResultCard(p, r, true, cardNow)
	if want := "<br>МТС<br><i>AS8359</i></td><td>✅</td><td>⚠️</td><td>⚠️</td><td>⚠️</td><td>—</td>"; !strings.Contains(stopped.Rich, want) {
		t.Errorf("stopped card lacks %q:\n%s", want, stopped.Rich)
	}
}
