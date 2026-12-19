package notify

import (
	"context"
	"strings"
	"time"
)

// EventFirewall: the central firewall needs a look (a list not taken, a
// server whose table failed or removed itself).
const EventFirewall = "firewall"

// FirewallNotice is one firewall problem.
type FirewallNotice struct {
	Kind   string // list | error | reverted
	Name   string // category or server
	Detail string
	At     time.Time
}

var fwTexts = map[string]map[string]string{
	"ru": {
		"h_list": "🧱 Блоклист не обновлён", "h_error": "🧱 Фаервол не применился", "h_reverted": "🧱 Фаервол откатился",
		"d_list": "В силе остаётся прежний список.", "d_error": "На сервере остаются прежние правила.",
		"d_reverted": "После применения агент не достучался до хаба и сам удалил свою таблицу. Проверьте списки и allow.",
	},
	"en": {
		"h_list": "🧱 Blocklist not updated", "h_error": "🧱 Firewall not applied", "h_reverted": "🧱 Firewall rolled back",
		"d_list": "The previous list stays in force.", "d_error": "The server keeps its previous rules.",
		"d_reverted": "After applying, the agent could not reach the hub and removed its own table. Check the lists and the allow list.",
	},
}

func (f *Formatter) fwDict() map[string]string {
	if d, ok := fwTexts[f.Lang]; ok {
		return d
	}
	return fwTexts["en"]
}

// Firewall renders a notice as HTML.
func (f *Formatter) Firewall(n FirewallNotice) string {
	d := f.fwDict()
	return strings.Join([]string{"<b>" + d["h_"+n.Kind] + "</b>", "<b>" + esc(n.Name) + "</b>", "<code>" + esc(short(n.Detail, 300)) + "</code>", d["d_"+n.Kind], "", "🕓 " + f.banAt(n.At)}, "\n")
}

// RichFirewall renders a notice as a rich card.
func (f *Formatter) RichFirewall(n FirewallNotice) string {
	d := f.fwDict()
	return "<h3>" + d["h_"+n.Kind] + "</h3><p><b>" + esc(n.Name) + "</b></p><pre>" + esc(short(n.Detail, 300)) + "</pre><p>" + d["d_"+n.Kind] + "</p><p>🕓 " + f.banAt(n.At) + "</p>"
}

// NotifyFirewall sends a firewall notice where EventFirewall goes.
func (t *Telegram) NotifyFirewall(ctx context.Context, n FirewallNotice) error {
	to := t.route(EventFirewall, nil)
	if to.off {
		return nil
	}
	_, err := t.sendCard(ctx, to, t.f.RichFirewall(n), t.f.Firewall(n), to.silent, nil)
	return err
}

// SampleFirewall is a made-up rollback for the Test button.
func SampleFirewall() FirewallNotice {
	return FirewallNotice{Kind: "reverted", Name: "de-frankfurt-1", Detail: "the hub was not reachable after applying: timeout", At: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}
}
