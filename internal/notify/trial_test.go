package notify

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTrialCardTexts(t *testing.T) {
	n := SampleTrial()
	ru, en := &Formatter{Lang: "ru"}, &Formatter{Lang: "en"}

	n.Action = "notify"
	s := ru.RichTrial(n)
	for _, want := range []string{"<h3>🆓 Повторный триал</h3>", "👤 Новый триал", "✈️ Telegram", "📅 Создан", "📱 Устройство", "🕓 Добавлено", "👥 Прежний аккаунт", "➕ Ещё аккаунтов на устройстве", "⚖️ Действие", "оплачен", "💡 Чтобы такие триалы отключались сами", "<footer>"} {
		if !strings.Contains(s, want) {
			t.Errorf("ru notify has no %q:\n%s", want, s)
		}
	}
	if s := en.RichTrial(n); !strings.Contains(s, "Repeat trial") || !strings.Contains(s, "paid") || !strings.Contains(s, "Notify and disable") {
		t.Errorf("en notify:\n%s", s)
	}

	n.Action = "disable"
	s = ru.RichTrial(n)
	if !strings.Contains(s, "<h3>🔒 Повторный триал отключён</h3>") || strings.Contains(s, "💡") {
		t.Errorf("ru disable:\n%s", s)
	}
	n.Action, n.Error = "disable_failed", "HTTP <500>"
	s = ru.RichTrial(n)
	if !strings.Contains(s, "<h3>⚠️ Не удалось отключить триал</h3>") || !strings.Contains(s, "<blockquote>") || !strings.Contains(s, "HTTP &lt;500&gt;") {
		t.Errorf("ru disable_failed:\n%s", s)
	}
	n.Others = 0
	if s := ru.RichTrial(n); strings.Contains(s, "➕") {
		t.Errorf("others row at 0:\n%s", s)
	}
	if p := ru.Trial(n); !strings.Contains(p, "Не удалось отключить триал") || !strings.Contains(p, "<code>1101</code>") {
		t.Errorf("plain:\n%s", p)
	}
	if p := en.Trial(SampleTrial()); !strings.Contains(p, "Repeat trial") {
		t.Errorf("plain en:\n%s", p)
	}
}

func TestTrialCardTimeAndNoSecrets(t *testing.T) {
	n := SampleTrial()
	n.AddedAt = time.Date(2026, 11, 28, 9, 5, 0, 0, time.UTC)
	loc := time.FixedZone("x", 3*3600)
	s := (&Formatter{Lang: "ru", Loc: loc}).RichTrial(n)
	if !strings.Contains(s, "28.11 12:05") {
		t.Errorf("time not in the formatter zone:\n%s", s)
	}
	for _, bad := range []string{"requestIp", "hwid", "HWID", "203.0.113."} {
		if strings.Contains(s, bad) {
			t.Errorf("card contains %q:\n%s", bad, s)
		}
	}
}

func TestTrialFollowsItsRoute(t *testing.T) {
	tg, calls := fakeBot(t, TelegramConfig{Routes: map[string]Route{EventTrial: {Topic: 42, Silent: true}}})
	if err := tg.NotifyTrial(context.Background(), SampleTrial()); err != nil {
		t.Fatal(err)
	}
	if c := calls(); len(c) != 1 || c[0].topic != 42 || !c[0].silent || !c[0].rich {
		t.Fatalf("calls %+v", c)
	}
	off, calls := fakeBot(t, TelegramConfig{Routes: map[string]Route{EventTrial: {Off: true}}})
	if err := off.NotifyTrial(context.Background(), SampleTrial()); err != nil {
		t.Fatal(err)
	}
	if c := calls(); len(c) != 0 {
		t.Fatalf("a muted route sent %+v", c)
	}
}

func TestTrialTestIsASampleCard(t *testing.T) {
	if s := (&Formatter{Lang: "ru"}).EventTitle(EventTrial); s != "Повторный триал" {
		t.Fatalf("title %q", s)
	}
	tg, calls := fakeBot(t, TelegramConfig{})
	if err := tg.SendTest(context.Background(), EventTrial); err != nil {
		t.Fatal(err)
	}
	if c := calls(); len(c) != 1 || !c[0].rich || !strings.Contains(c[0].text, "<table") || !strings.Contains(c[0].text, "Повтор") && !strings.Contains(c[0].text, "Repeat") {
		t.Fatalf("calls %+v", c)
	}
}

func TestSparedCard(t *testing.T) {
	n := SampleTrial()
	n.Action = "spared"
	ru, en := &Formatter{Lang: "ru"}, &Formatter{Lang: "en"}
	s := ru.RichTrial(n)
	for _, want := range []string{"<h3>🆓 Повторный триал</h3>", "🔔 не отключён: на устройстве есть активный оплаченный аккаунт"} {
		if !strings.Contains(s, want) {
			t.Errorf("ru spared has no %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "💡") || strings.Contains(ru.Trial(n), "💡") {
		t.Errorf("spared carries the notify hint:\n%s", s)
	}
	if s := en.Trial(n); !strings.Contains(s, "not disabled: an active paid account is on the device") || strings.Contains(s, "💡") {
		t.Errorf("en spared:\n%s", s)
	}
}

// In disable mode a trial the panel has disabled already is said so, without
// the hint to turn auto-disable on (it is on).
func TestAlreadyDisabledCard(t *testing.T) {
	n := SampleTrial()
	n.Action, n.Trial.Status = "already_disabled", "DISABLED"
	ru, en := &Formatter{Lang: "ru"}, &Formatter{Lang: "en"}
	for _, s := range []string{ru.RichTrial(n), ru.Trial(n)} {
		if !strings.Contains(s, "🔒 уже отключён в панели") || strings.Contains(s, "💡") || strings.Contains(s, "только уведомление") {
			t.Errorf("ru already_disabled:\n%s", s)
		}
	}
	for _, s := range []string{en.RichTrial(n), en.Trial(n)} {
		if !strings.Contains(s, "already disabled in the panel") || strings.Contains(s, "💡") || strings.Contains(s, "notice only") {
			t.Errorf("en already_disabled:\n%s", s)
		}
	}
}

// The disable went through but closing the connections failed: the action row
// must not say they were closed.
func TestDisabledButNotDroppedCard(t *testing.T) {
	n := SampleTrial()
	n.Action, n.Error = "disable", "HTTP 502"
	ru, en := &Formatter{Lang: "ru"}, &Formatter{Lang: "en"}
	for _, s := range []string{ru.RichTrial(n), ru.Trial(n)} {
		if !strings.Contains(s, "отключён, но подключения не оборваны") || strings.Contains(s, "подключения оборваны") || !strings.Contains(s, "HTTP 502") {
			t.Errorf("ru disable without drop:\n%s", s)
		}
	}
	for _, s := range []string{en.RichTrial(n), en.Trial(n)} {
		if !strings.Contains(s, "disabled, connections not closed") || strings.Contains(s, "connections closed") || !strings.Contains(s, "HTTP 502") {
			t.Errorf("en disable without drop:\n%s", s)
		}
	}
	n.Error = ""
	if s := ru.RichTrial(n); !strings.Contains(s, "триал отключён, подключения оборваны") {
		t.Errorf("ru disable:\n%s", s)
	}
}
