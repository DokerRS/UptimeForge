package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EventBans is a watched address (the TSPU tab) getting banned or opening up,
// and the daily digest of them. Like the antifraud card it is no incident.
const EventBans = "bans"

type BanTarget struct {
	Key   string // host:port
	Label string
	Mode  string
}

type BanChange struct {
	Point    string
	From, To string
}

type BanPoint struct {
	Name    string
	State   string
	Control bool
	Bytes   int64
}

type BanDigestRow struct {
	Target  BanTarget
	Verdict string
	Since   time.Time
	Points  []BanPoint
}

// BanNotice is a verdict change (Kind "change") or the daily digest.
type BanNotice struct {
	Kind     string
	Target   BanTarget
	From, To string
	Changes  []BanChange
	Points   []BanPoint
	At       time.Time
	Digest   []BanDigestRow
}

var banTexts = map[string]map[string]string{
	"ru": {
		"h_open": "🟢 Разбанен", "h_banned": "⛔ Забанен", "h_partial": "🟡 Частично доступен", "h_down": "⚫ Сервер не отвечает", "h_digest": "🛰 Баны ТСПУ: сводка",
		"v_open": "доступен", "v_banned": "забанен", "v_partial": "частично", "v_down": "сервер лежит", "v_unknown": "нет данных",
		"s_open": "проходит", "s_blackhole": "нет TCP (бан IP)", "s_refused": "порт закрыт", "s_dpi": "режет DPI после TCP", "s_freeze": "заморозка данных",
		"s_error": "ошибка", "s_unsupported": "агент устарел", "s_unknown": "нет ответа",
		"was": "Было", "now": "Сейчас", "changed": "Изменилось", "points": "Точки", "control": "контроль", "since": "с", "mode": "Проверка",
		"bytes": "%d Б", "total": "Всего: %d · забанено %d · частично %d · доступно %d · лежит %d",
	},
	"en": {
		"h_open": "🟢 Unbanned", "h_banned": "⛔ Banned", "h_partial": "🟡 Partly reachable", "h_down": "⚫ Server not answering", "h_digest": "🛰 TSPU bans: digest",
		"v_open": "reachable", "v_banned": "banned", "v_partial": "partly", "v_down": "server down", "v_unknown": "no data",
		"s_open": "gets through", "s_blackhole": "no TCP (IP ban)", "s_refused": "port closed", "s_dpi": "cut by DPI after TCP", "s_freeze": "data frozen",
		"s_error": "error", "s_unsupported": "agent too old", "s_unknown": "no answer",
		"was": "Was", "now": "Now", "changed": "Changed", "points": "Points", "control": "control", "since": "since", "mode": "Check",
		"bytes": "%d B", "total": "Total: %d · banned %d · partly %d · reachable %d · down %d",
	},
}

func (f *Formatter) banDict() map[string]string {
	if d, ok := banTexts[f.Lang]; ok {
		return d
	}
	return banTexts["en"]
}

func (f *Formatter) banAt(t time.Time) string {
	if f.Loc != nil {
		t = t.In(f.Loc)
	}
	return t.Format("02.01 15:04")
}

func banName(t BanTarget) string {
	if t.Label != "" {
		return "<b>" + esc(t.Label) + "</b> <code>" + esc(t.Key) + "</code>"
	}
	return "<code>" + esc(t.Key) + "</code>"
}

func (f *Formatter) banPoint(p BanPoint, d map[string]string) string {
	return esc(p.Name) + ": " + banState(p, d)
}

// banState is a point's state in words, with the bytes of a freeze.
func banState(p BanPoint, d map[string]string) string {
	s := d["s_"+p.State]
	if p.State == "freeze" && p.Bytes > 0 {
		s += " (" + fmt.Sprintf(d["bytes"], p.Bytes) + ")"
	}
	if p.Control {
		s += " · " + d["control"]
	}
	return s
}

// Ban renders a ban notice as Telegram HTML.
func (f *Formatter) Ban(n BanNotice) string {
	d := f.banDict()
	if n.Kind == "digest" {
		return f.banDigest(n, d)
	}
	lines := []string{"<b>" + d["h_"+n.To] + "</b>", banName(n.Target) + " · " + esc(strings.ToUpper(n.Target.Mode)), ""}
	lines = append(lines, d["was"]+": "+d["v_"+n.From]+" → "+d["now"]+": <b>"+d["v_"+n.To]+"</b>")
	if len(n.Changes) > 0 {
		lines = append(lines, "", d["changed"]+":")
		for _, c := range n.Changes {
			lines = append(lines, "• "+esc(c.Point)+": "+d["s_"+c.From]+" → <b>"+d["s_"+c.To]+"</b>")
		}
	}
	if len(n.Points) > 0 {
		lines = append(lines, "", d["points"]+":")
		for _, p := range n.Points {
			lines = append(lines, "• "+f.banPoint(p, d))
		}
	}
	lines = append(lines, "", "🕓 "+f.banAt(n.At))
	return strings.Join(lines, "\n")
}

func (f *Formatter) banDigest(n BanNotice, d map[string]string) string {
	count := map[string]int{}
	for _, r := range n.Digest {
		count[r.Verdict]++
	}
	lines := []string{"<b>" + d["h_digest"] + "</b>", fmt.Sprintf(d["total"], len(n.Digest), count["banned"], count["partial"], count["open"], count["down"]), ""}
	icon := map[string]string{"open": "🟢", "banned": "⛔", "partial": "🟡", "down": "⚫", "unknown": "⚪"}
	for _, r := range n.Digest {
		line := icon[r.Verdict] + " " + banName(r.Target) + " — " + d["v_"+r.Verdict]
		if !r.Since.IsZero() {
			line += " " + d["since"] + " " + f.banAt(r.Since)
		}
		if r.Verdict == "partial" {
			var open []string
			for _, p := range r.Points {
				if p.State == "open" && !p.Control {
					open = append(open, esc(p.Name))
				}
			}
			if len(open) > 0 {
				line += " (" + d["s_open"] + ": " + strings.Join(open, ", ") + ")"
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// RichBan is the same as a rich message: the points as a table.
func (f *Formatter) RichBan(n BanNotice) string {
	d := f.banDict()
	if n.Kind == "digest" {
		var b strings.Builder
		b.WriteString("<h3>" + d["h_digest"] + "</h3><table bordered striped compact>")
		for _, r := range n.Digest {
			b.WriteString("<tr><td>" + banName(r.Target) + "</td><td>" + d["v_"+r.Verdict] + "</td></tr>")
		}
		b.WriteString("</table>")
		return b.String()
	}
	var b strings.Builder
	b.WriteString("<h3>" + d["h_"+n.To] + "</h3><p>" + banName(n.Target) + " · " + esc(strings.ToUpper(n.Target.Mode)) + "</p>")
	b.WriteString("<p>" + d["was"] + ": " + d["v_"+n.From] + " → " + d["now"] + ": <b>" + d["v_"+n.To] + "</b></p>")
	b.WriteString("<table bordered striped compact>")
	for _, p := range n.Points {
		b.WriteString("<tr><td>" + esc(p.Name) + "</td><td>" + banState(p, d) + "</td></tr>")
	}
	b.WriteString("</table><p>🕓 " + f.banAt(n.At) + "</p>")
	return b.String()
}

func (t *Telegram) NotifyBan(ctx context.Context, n BanNotice) error {
	to := t.route(EventBans, nil)
	if to.off {
		return nil
	}
	_, err := t.sendCard(ctx, to, t.f.RichBan(n), t.f.Ban(n), to.silent, nil)
	return err
}

// SampleBan is a made-up unban for the Test button.
func SampleBan() BanNotice {
	return BanNotice{Kind: "change", Target: BanTarget{Key: "203.0.113.7:22", Label: "de-3", Mode: "ssh"}, From: "banned", To: "partial",
		Changes: []BanChange{{Point: "МТС · Москва", From: "blackhole", To: "open"}},
		Points:  []BanPoint{{Name: "МТС · Москва", State: "open"}, {Name: "Билайн", State: "dpi"}, {Name: "Hetzner · DE", State: "open", Control: true}},
		At:      time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
}
