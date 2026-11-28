package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EventTrial is the message about a trial account that showed up on a device
// another account already had. Like the antifraud card it is no incident.
const EventTrial = "trial"

// TrialUser is one panel account named on the card.
type TrialUser struct {
	ID         int64
	Username   string
	TelegramID int64
	Status     string
	Paid       bool
	CreatedAt  time.Time // zero: unknown, the row is left out
}

// TrialNotice is one repeat-trial message. It carries no IP and no HWID, by
// design: the card goes to a chat.
type TrialNotice struct {
	Action          string // notify, spared, already_disabled, disable, disable_failed
	Trial, Previous TrialUser
	Others          int // further accounts seen on the device
	Platform, Model string
	OS              string
	AddedAt         time.Time // when the device was added to the trial account
	Error           string
}

var trialTexts = map[string]map[string]string{
	"ru": {
		"h_notify": "🆓 Повторный триал", "h_spared": "🆓 Повторный триал", "h_disable": "🔒 Повторный триал отключён", "h_disable_failed": "⚠️ Не удалось отключить триал", "h_already_disabled": "🆓 Повторный триал",
		"trial": "👤 Новый триал", "tg": "✈️ Telegram", "created": "📅 Создан", "device": "📱 Устройство", "added": "🕓 Добавлено",
		"previous": "👥 Прежний аккаунт", "others": "➕ Ещё аккаунтов на устройстве", "action": "⚖️ Действие",
		"a_notify": "🔔 только уведомление", "a_disable": "🔒 триал отключён, подключения оборваны", "a_disable_failed": "⚠️ панель не дала отключить",
		"a_spared":           "🔔 не отключён: на устройстве есть активный оплаченный аккаунт",
		"a_already_disabled": "🔒 уже отключён в панели", "a_disable_nodrop": "🔒 отключён, но подключения не оборваны",
		"paid": "оплачен", "trialword": "триал", "error": "Ошибка панели",
		"hint": "💡 Чтобы такие триалы отключались сами: Настройки → Remnawave → Повторные триалы → «Уведомлять и отключать».",
	},
	"en": {
		"h_notify": "🆓 Repeat trial", "h_spared": "🆓 Repeat trial", "h_disable": "🔒 Repeat trial disabled", "h_disable_failed": "⚠️ Could not disable the trial", "h_already_disabled": "🆓 Repeat trial",
		"trial": "👤 New trial", "tg": "✈️ Telegram", "created": "📅 Created", "device": "📱 Device", "added": "🕓 Added",
		"previous": "👥 Previous account", "others": "➕ More accounts on the device", "action": "⚖️ Action",
		"a_notify": "🔔 notice only", "a_disable": "🔒 trial disabled, connections closed", "a_disable_failed": "⚠️ the panel refused",
		"a_spared":           "🔔 not disabled: an active paid account is on the device",
		"a_already_disabled": "🔒 already disabled in the panel", "a_disable_nodrop": "🔒 disabled, connections not closed",
		"paid": "paid", "trialword": "trial", "error": "Panel error",
		"hint": "💡 To have such trials disabled automatically: Settings → Remnawave → Repeat trials → \"Notify and disable\".",
	},
}

func (f *Formatter) trialDict() map[string]string {
	if d, ok := trialTexts[f.Lang]; ok {
		return d
	}
	return trialTexts["en"]
}

func trialKind(n TrialNotice) string {
	switch n.Action {
	case "disable", "disable_failed", "spared", "already_disabled":
		return n.Action
	}
	return "notify"
}

// trialAction is the action row: a disable whose connections could not be
// closed (Error set) must not say they were.
func trialAction(n TrialNotice, d map[string]string) string {
	kind := trialKind(n)
	if kind == "disable" && n.Error != "" {
		return d["a_disable_nodrop"]
	}
	return d["a_"+kind]
}

func (f *Formatter) trialAt(t time.Time) string {
	if f.Loc != nil {
		t = t.In(f.Loc)
	}
	return t.Format("02.01 15:04")
}

func trialDevice(n TrialNotice) string {
	var p []string
	for _, s := range []string{n.Platform, n.Model, n.OS} {
		if s != "" {
			p = append(p, esc(s))
		}
	}
	return strings.Join(p, " · ")
}

func (f *Formatter) trialUser(u TrialUser, d map[string]string) string {
	s := fmt.Sprintf("<code>%d</code>", u.ID)
	if u.Username != "" {
		s += " · " + esc(u.Username)
	}
	kind := d["trialword"]
	if u.Paid {
		kind = d["paid"]
	}
	if u.Status != "" {
		s += " · " + esc(strings.ToLower(u.Status)) + ", " + kind
	} else {
		s += " · " + kind
	}
	return s
}

// Trial renders a repeat-trial message as Telegram HTML.
func (f *Formatter) Trial(n TrialNotice) string {
	d := f.trialDict()
	kind := trialKind(n)
	lines := []string{"<b>" + d["h_"+kind] + "</b>", "", d["trial"] + ": " + f.trialUser(n.Trial, d)}
	if n.Trial.TelegramID != 0 {
		lines = append(lines, d["tg"]+": <code>"+fmt.Sprint(n.Trial.TelegramID)+"</code>")
	}
	if dev := trialDevice(n); dev != "" {
		lines = append(lines, d["device"]+": "+dev)
	}
	lines = append(lines, d["previous"]+": "+f.trialUser(n.Previous, d))
	if n.Others > 0 {
		lines = append(lines, fmt.Sprintf("%s: %d", d["others"], n.Others))
	}
	lines = append(lines, d["action"]+": "+trialAction(n, d))
	if n.Error != "" {
		lines = append(lines, d["error"]+": <code>"+esc(n.Error)+"</code>")
	}
	if kind == "notify" {
		lines = append(lines, "", "<i>"+d["hint"]+"</i>")
	}
	return strings.Join(lines, "\n")
}

// RichTrial renders a repeat-trial message as a rich card.
func (f *Formatter) RichTrial(n TrialNotice) string {
	d := f.trialDict()
	kind := trialKind(n)
	var b strings.Builder
	b.WriteString("<h3>" + d["h_"+kind] + "</h3><table bordered striped compact>")
	row := func(k, v string) { b.WriteString("<tr><td>" + k + "</td><td>" + v + "</td></tr>") }
	row(d["trial"], f.trialUser(n.Trial, d))
	if n.Trial.TelegramID != 0 {
		row(d["tg"], fmt.Sprintf("<code>%d</code>", n.Trial.TelegramID))
	}
	if !n.Trial.CreatedAt.IsZero() {
		row(d["created"], f.trialAt(n.Trial.CreatedAt))
	}
	if dev := trialDevice(n); dev != "" {
		row(d["device"], dev)
	}
	if !n.AddedAt.IsZero() {
		row(d["added"], f.trialAt(n.AddedAt))
	}
	row(d["previous"], f.trialUser(n.Previous, d))
	if n.Others > 0 {
		row(d["others"], fmt.Sprint(n.Others))
	}
	row(d["action"], trialAction(n, d))
	b.WriteString("</table>")
	if n.Error != "" {
		b.WriteString("<blockquote>⚠️ " + d["error"] + ": <code>" + esc(n.Error) + "</code></blockquote>")
	}
	if kind == "notify" {
		b.WriteString("<blockquote>" + d["hint"] + "</blockquote>")
	}
	at := time.Now()
	if f.Now != nil {
		at = f.Now()
	}
	b.WriteString("<footer>🛡 UptimeForge · " + f.trialAt(at) + "</footer>")
	return b.String()
}

// NotifyTrial sends a repeat-trial card to the trial route (off: nothing).
func (t *Telegram) NotifyTrial(ctx context.Context, n TrialNotice) error {
	to := t.route(EventTrial, nil)
	if to.off {
		return nil
	}
	_, err := t.sendCard(ctx, to, t.f.RichTrial(n), t.f.Trial(n), to.silent, nil)
	return err
}

// SampleTrial is a made-up case for the Test button.
func SampleTrial() TrialNotice {
	return TrialNotice{
		Action:   "notify",
		Trial:    TrialUser{ID: 1101, Username: "sample_trial", TelegramID: 777000222, Status: "ACTIVE", CreatedAt: time.Date(2026, 11, 28, 10, 2, 0, 0, time.UTC)},
		Previous: TrialUser{ID: 1001, Username: "sample_user", TelegramID: 777000111, Status: "EXPIRED", Paid: true},
		Others:   1, Platform: "Android", Model: "Pixel 8", OS: "14",
		AddedAt: time.Date(2026, 11, 28, 10, 5, 0, 0, time.UTC),
	}
}
