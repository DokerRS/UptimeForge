package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
	"github.com/wh3r3ar3you/uptimeforge/internal/trials"
)

// trialT0 is now: the Trials tab lists the cases of the last 30 days.
var trialT0 = time.Now().UTC().Truncate(time.Minute)

const trialHWID = "HWID-0f9e8d7c-raw"

// trialPanel is a Remnawave panel with a paid account (10) that had a device
// since October, and a fresh trial (20, 2 devices · 30 GB · 7 days) that got
// the same device an hour ago. The device list says it has a second page.
type trialPanel struct {
	failDis   atomic.Bool // disable answers 500
	page2Down atomic.Bool // the second page of devices fails
	disabled  atomic.Bool // the trial is DISABLED in the panel already
	prevGone  atomic.Bool // the paid account (10) has EXPIRED
	twoDevs   atomic.Bool // both accounts share a second device too
	mu        sync.Mutex
	actions   []string
	onDisable func() // runs when a disable arrives
	onDevices func() // runs when the device list is read
	*httptest.Server
}

const trialHWID2 = "HWID-second-tablet"

func newTrialPanel(t *testing.T) *trialPanel {
	p := &trialPanel{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == "/api/users":
			status := "ACTIVE"
			if p.disabled.Load() {
				status = "DISABLED"
			}
			created := trialT0.Add(-2 * time.Hour)
			prev := "ACTIVE"
			if p.prevGone.Load() {
				prev = "EXPIRED"
			}
			fmt.Fprintf(w, `{"response":{"total":2,"users":[
				{"id":10,"username":"paid_one","telegramId":111,"status":"%s","tag":null,"hwidDeviceLimit":null,"createdAt":"2026-10-01T00:00:00Z","expireAt":"2027-01-01T00:00:00Z","trafficLimitBytes":0,"subscriptionUrl":"https://sub/s3cr3t"},
				{"id":20,"username":"trial_again","telegramId":222,"status":"%s","tag":null,"hwidDeviceLimit":2,"createdAt":"%s","expireAt":"%s","trafficLimitBytes":%d,"vlessUuid":"11111111-2222-3333-4444-555555555555"}]}}`,
				prev, status, created.Format(time.RFC3339), created.Add(7*24*time.Hour).Format(time.RFC3339), int64(30)<<30)
		case path == "/api/subscription-settings":
			io.WriteString(w, `{"response":{"hwidSettings":{"enabled":true,"fallbackDeviceLimit":5,"maxDevicesAnnounce":null}}}`)
		case path == "/api/hwid/devices":
			p.mu.Lock()
			hook := p.onDevices
			p.mu.Unlock()
			if hook != nil {
				hook()
			}
			if r.URL.Query().Get("start") != "0" {
				if p.page2Down.Load() {
					w.WriteHeader(502)
					io.WriteString(w, `{"message":"bad gateway"}`)
					return
				}
				io.WriteString(w, `{"response":{"total":2,"devices":[]}}`)
				return
			}
			total := 2
			second := ""
			if p.twoDevs.Load() {
				total = 4
				second = fmt.Sprintf(`,
				{"hwid":"%s","userId":10,"platform":"iPadOS","osVersion":"18","deviceModel":"iPad","createdAt":"2026-10-02T10:00:00Z"},
				{"hwid":"%s","userId":20,"platform":"iPadOS","osVersion":"18","deviceModel":"iPad","createdAt":"%s"}`,
					trialHWID2, trialHWID2, trialT0.Add(-50*time.Minute).Format(time.RFC3339))
			}
			if p.page2Down.Load() {
				total = 3000
			}
			fmt.Fprintf(w, `{"response":{"total":%d,"devices":[
				{"hwid":"%s","userId":10,"platform":"Android","osVersion":"14","deviceModel":"Pixel 8","userAgent":"Happ/3.1","requestIp":"83.1.2.3","createdAt":"2026-10-01T10:00:00Z"},
				{"hwid":"%s","userId":20,"platform":"Android","osVersion":"14","deviceModel":"Pixel 8","userAgent":"Happ/3.1","requestIp":"83.1.2.3","createdAt":"%s"}%s]}}`,
				total, trialHWID, trialHWID, trialT0.Add(-time.Hour).Format(time.RFC3339), second)
		case r.Method == "POST" && (strings.HasSuffix(path, "/actions/disable") || strings.HasSuffix(path, "/actions/enable") || path == "/api/connections/drop"):
			body, _ := io.ReadAll(r.Body)
			p.mu.Lock()
			p.actions = append(p.actions, strings.TrimSpace(path+" "+string(body)))
			hook := p.onDisable
			p.mu.Unlock()
			if hook != nil && strings.HasSuffix(path, "/disable") {
				hook()
			}
			if strings.HasSuffix(path, "/disable") && p.failDis.Load() {
				w.WriteHeader(500)
				io.WriteString(w, `{"message":"boom"}`)
				return
			}
			io.WriteString(w, `{"response":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *trialPanel) acts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.actions...)
}

// trialApp is an app on the panel with the repeat-trial cards captured.
func trialApp(t *testing.T, dbURL string, p *trialPanel, rule *trials.Rule) (*App, func() []notify.TrialNotice) {
	t.Helper()
	a := newApp(t, Options{DatabaseURL: dbURL, DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	if err := a.SaveSettings(context.Background(), hub.Config{Remnawave: &hub.Remnawave{URL: p.URL, Token: "t0ken-s3cr3t", Trials: rule}}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sent []notify.TrialNotice
	a.trials.notify = func(_ context.Context, n notify.TrialNotice) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, n)
		return nil
	}
	return a, func() []notify.TrialNotice {
		mu.Lock()
		defer mu.Unlock()
		return append([]notify.TrialNotice(nil), sent...)
	}
}

func oneCase(t *testing.T, a *App) TrialsView {
	t.Helper()
	v := a.TrialCases(context.Background())
	if len(v.Cases) != 1 {
		t.Fatalf("cases %+v", v)
	}
	c := v.Cases[0]
	if c.Trial != 20 || c.Previous != 10 || c.Hash != trials.HashHWID(trialHWID) || c.TrialName != "trial_again" || c.PreviousName != "paid_one" ||
		c.Platform != "Android" || c.Model != "Pixel 8" || c.OS != "14" || !c.DeviceAt.Equal(trialT0.Add(-time.Hour)) {
		t.Fatalf("case %+v", c)
	}
	return v
}

func TestTrialNotifyModeOnlyNotifies(t *testing.T) {
	p := newTrialPanel(t)
	a, sent := trialApp(t, pgtest.URL(t), p, nil)
	a.trialsRound(context.Background(), trialT0)
	a.trialsRound(context.Background(), trialT0.Add(5*time.Minute))
	s := sent()
	if len(s) != 1 {
		t.Fatalf("cards %+v", s)
	}
	n := s[0]
	if n.Action != "notify" || n.Trial.ID != 20 || n.Trial.Username != "trial_again" || n.Trial.TelegramID != 222 || n.Trial.Paid ||
		!n.Trial.CreatedAt.Equal(trialT0.Add(-2*time.Hour)) || n.Previous.ID != 10 || !n.Previous.Paid || n.Previous.Status != "ACTIVE" ||
		!n.Previous.CreatedAt.Equal(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)) || n.Others != 0 ||
		n.Platform != "Android" || n.Model != "Pixel 8" || n.OS != "14" || !n.AddedAt.Equal(trialT0.Add(-time.Hour)) || n.Error != "" {
		t.Fatalf("card %+v", n)
	}
	if acts := p.acts(); len(acts) != 0 {
		t.Fatalf("notify mode touched the panel: %v", acts)
	}
	v := oneCase(t, a)
	if v.Mode != "notify" || v.Error != "" || !v.At.Equal(trialT0.Add(5*time.Minute)) || v.Cases[0].Action != "notify" {
		t.Fatalf("view %+v", v)
	}
}

func TestTrialDisableMode(t *testing.T) {
	p := newTrialPanel(t)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	if acts := p.acts(); strings.Join(acts, "|") != `/api/users/20/actions/disable|/api/connections/drop {"dropBy":{"by":"userIds","userIds":[20]}}` {
		t.Fatalf("panel calls %v", acts)
	}
	if s := sent(); len(s) != 1 || s[0].Action != "disable" || s[0].Error != "" {
		t.Fatalf("cards %+v", s)
	}
	if v := oneCase(t, a); v.Cases[0].Action != "disable" || v.Cases[0].Error != "" {
		t.Fatalf("case %+v", v.Cases[0])
	}
}

func TestTrialDisableFailureIsStored(t *testing.T) {
	p := newTrialPanel(t)
	p.failDis.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	a.trialsRound(context.Background(), trialT0.Add(5*time.Minute)) // not retried silently
	if acts := p.acts(); len(acts) != 1 || acts[0] != "/api/users/20/actions/disable" {
		t.Fatalf("panel calls %v", acts)
	}
	s := sent()
	if len(s) != 1 || s[0].Action != "disable_failed" || !strings.Contains(s[0].Error, "HTTP 500") {
		t.Fatalf("cards %+v", s)
	}
	if strings.Contains(s[0].Error, "t0ken") || strings.Contains(s[0].Error, trialHWID) {
		t.Fatalf("a secret in the card: %q", s[0].Error)
	}
	if v := oneCase(t, a); v.Cases[0].Action != "disable_failed" || !strings.Contains(v.Cases[0].Error, "HTTP 500") {
		t.Fatalf("case %+v", v.Cases[0])
	}
}

func TestTrialCaseOnceAcrossRestart(t *testing.T) {
	p := newTrialPanel(t)
	db := pgtest.URL(t)
	a, sentA := trialApp(t, db, p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	b, sentB := trialApp(t, db, p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare}) // the hub restarted
	b.trialsRound(context.Background(), trialT0.Add(5*time.Minute))
	if len(sentA()) != 1 || len(sentB()) != 0 {
		t.Fatalf("cards before %d, after the restart %d", len(sentA()), len(sentB()))
	}
	if acts := p.acts(); len(acts) != 2 {
		t.Fatalf("acted again after a restart: %v", acts)
	}
	oneCase(t, b)
}

func TestPartialDevicesActOnNothing(t *testing.T) {
	p := newTrialPanel(t)
	p.page2Down.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	if s := sent(); len(s) != 0 {
		t.Fatalf("acted on a partial list: %+v", s)
	}
	if acts := p.acts(); len(acts) != 0 {
		t.Fatalf("panel calls %v", acts)
	}
	v := a.TrialCases(context.Background())
	if len(v.Cases) != 0 || v.Error == "" || strings.Contains(v.Error, "t0ken") {
		t.Fatalf("view %+v", v)
	}
	// The panel is whole again: the case is found, and the error is gone.
	p.page2Down.Store(false)
	a.trialsRound(context.Background(), trialT0.Add(5*time.Minute))
	if v := oneCase(t, a); v.Error != "" {
		t.Fatalf("error kept: %q", v.Error)
	}
}

func TestAlreadyDisabledTrialIsNotDisabledAgain(t *testing.T) {
	p := newTrialPanel(t)
	p.disabled.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	if acts := p.acts(); len(acts) != 0 {
		t.Fatalf("disabled again: %v", acts)
	}
	if s := sent(); len(s) != 1 || s[0].Action != "already_disabled" || s[0].Trial.Status != "DISABLED" {
		t.Fatalf("cards %+v", s)
	}
	if v := oneCase(t, a); v.Cases[0].Action != "already_disabled" {
		t.Fatalf("case %+v", v.Cases[0])
	}
}

// In notify mode a disabled trial is a plain notice: auto-disable is off, so
// the card's hint to turn it on holds.
func TestAlreadyDisabledTrialInNotifyMode(t *testing.T) {
	p := newTrialPanel(t)
	p.disabled.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, nil)
	a.trialsRound(context.Background(), trialT0)
	if s := sent(); len(s) != 1 || s[0].Action != "notify" || s[0].Trial.Status != "DISABLED" || len(p.acts()) != 0 {
		t.Fatalf("cards %+v, calls %v", s, p.acts())
	}
}

func TestTrialOffDoesNotPoll(t *testing.T) {
	p := newTrialPanel(t)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeOff})
	a.trialsRound(context.Background(), trialT0)
	if len(sent()) != 0 || len(p.acts()) != 0 {
		t.Fatal("off mode acted")
	}
	if v := a.TrialCases(context.Background()); v.Mode != "off" || len(v.Cases) != 0 {
		t.Fatalf("view %+v", v)
	}
}

// The hub shuts down while a case is being acted on: the case is stored as
// acted on already, so the disable, its record and the card still finish, or
// the case would stay half-done (action "") forever.
func TestTrialShutdownMidCaseFinishesIt(t *testing.T) {
	p := newTrialPanel(t)
	a, _ := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	var mu sync.Mutex
	var sent []notify.TrialNotice
	var sendErr error
	a.trials.notify = func(ctx context.Context, n notify.TrialNotice) error {
		mu.Lock()
		defer mu.Unlock()
		sent, sendErr = append(sent, n), ctx.Err()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.mu.Lock()
	p.onDisable = cancel // the deploy lands right as the panel takes the disable
	p.mu.Unlock()
	a.trialsRound(ctx, trialT0)
	if acts := p.acts(); len(acts) != 2 || !strings.HasSuffix(acts[0], "/disable") || !strings.HasPrefix(acts[1], "/api/connections/drop") {
		t.Fatalf("panel calls %v", acts)
	}
	if v := oneCase(t, a); v.Cases[0].Action != "disable" || v.Cases[0].Error != "" {
		t.Fatalf("case %+v", v.Cases[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0].Action != "disable" || sendErr != nil {
		t.Fatalf("cards %+v, send ctx %v", sent, sendErr)
	}
}

var noSpare = false

func TestDisableModeSparesActivePaid(t *testing.T) {
	p := newTrialPanel(t)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable})
	a.trialsRound(context.Background(), trialT0)
	a.trialsRound(context.Background(), trialT0.Add(5*time.Minute))
	if acts := p.acts(); len(acts) != 0 {
		t.Fatalf("a spared case touched the panel: %v", acts)
	}
	if s := sent(); len(s) != 1 || s[0].Action != "spared" || s[0].Error != "" || s[0].Trial.Status != "ACTIVE" {
		t.Fatalf("cards %+v", s)
	}
	if v := oneCase(t, a); v.Cases[0].Action != "spared" || v.Cases[0].Error != "" {
		t.Fatalf("case %+v", v.Cases[0])
	}
}

// Spare_paid is on by default, but nobody pays on the device: the earlier
// account has expired, so the trial is disabled.
func TestTrialDefaultDisableWhenNobodyPays(t *testing.T) {
	p := newTrialPanel(t)
	p.prevGone.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable})
	a.trialsRound(context.Background(), trialT0)
	if acts := p.acts(); strings.Join(acts, "|") != `/api/users/20/actions/disable|/api/connections/drop {"dropBy":{"by":"userIds","userIds":[20]}}` {
		t.Fatalf("panel calls %v", acts)
	}
	if s := sent(); len(s) != 1 || s[0].Action != "disable" || s[0].Previous.Status != "EXPIRED" {
		t.Fatalf("cards %+v", s)
	}
}

// The trial got two devices the paid account had: two cases in one round. The
// first disables; the second must not disable again (a second "could not
// disable" would be false) and says the trial is disabled already.
func TestTwoCasesOfOneTrialInOneRound(t *testing.T) {
	p := newTrialPanel(t)
	p.twoDevs.Store(true)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	a.trialsRound(context.Background(), trialT0)
	if acts := p.acts(); strings.Join(acts, "|") != `/api/users/20/actions/disable|/api/connections/drop {"dropBy":{"by":"userIds","userIds":[20]}}` {
		t.Fatalf("panel calls %v", acts)
	}
	s := sent()
	if len(s) != 2 || s[0].Action != "disable" || s[1].Action != "already_disabled" || s[1].Trial.Status != "DISABLED" || s[1].Error != "" {
		t.Fatalf("cards %+v", s)
	}
	v := a.TrialCases(context.Background())
	got := map[string]string{}
	for _, c := range v.Cases {
		got[c.Hash] = c.Action
	}
	if len(v.Cases) != 2 || got[trials.HashHWID(trialHWID)] != "disable" || got[trials.HashHWID(trialHWID2)] != "already_disabled" {
		t.Fatalf("cases %+v", v.Cases)
	}
}

// Remnawave is removed from the settings while a round reads the panel: the
// round acts with the client it read with, and does not crash the hub on a
// client that is gone.
func TestTrialRoundKeepsItsPanelClient(t *testing.T) {
	p := newTrialPanel(t)
	a, sent := trialApp(t, pgtest.URL(t), p, &trials.Rule{Mode: trials.ModeDisable, SparePaid: &noSpare})
	var once sync.Once
	p.mu.Lock()
	p.onDevices = func() {
		once.Do(func() {
			if err := a.SaveSettings(context.Background(), hub.Config{}); err != nil {
				t.Error(err)
			}
		})
	}
	p.mu.Unlock()
	a.trialsRound(context.Background(), trialT0)
	if a.Hub.Config().Remnawave != nil {
		t.Fatal("the settings change did not land mid-round")
	}
	if acts := p.acts(); len(acts) != 2 || !strings.HasSuffix(acts[0], "/users/20/actions/disable") {
		t.Fatalf("panel calls %v", acts)
	}
	if s := sent(); len(s) != 1 || s[0].Action != "disable" {
		t.Fatalf("cards %+v", s)
	}
}
