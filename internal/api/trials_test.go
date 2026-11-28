package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/trials"
)

// trialPanel is a panel with: 1 and 2 on the default trial profile (2 devices,
// 30 GB, 7 days), 3 with no limit of its own (the fallback 2) on the same
// profile, 4 a paid account (5 devices, 100 GB, 30 days). One device is shared
// by users 4 and 1.
func trialPanel(t *testing.T) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var acts []string
	user := func(id int, limit string, gb int64, days int) string {
		return fmt.Sprintf(`{"id":%d,"username":"u%d","status":"ACTIVE","hwidDeviceLimit":%s,"trafficLimitBytes":%d,"createdAt":"2026-11-01T00:00:00Z","expireAt":"%s"}`,
			id, id, limit, gb<<30, time.Date(2026, 11, 1+days, 0, 0, 0, 0, time.UTC).Format(time.RFC3339))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/api/users":
			io.WriteString(w, `{"response":{"total":4,"users":[`+strings.Join([]string{
				user(1, "2", 30, 7), user(2, "2", 30, 7), user(3, "null", 30, 7), user(4, "5", 100, 30)}, ",")+`]}}`)
		case p == "/api/subscription-settings":
			io.WriteString(w, `{"response":{"hwidSettings":{"enabled":true,"fallbackDeviceLimit":2}}}`)
		case p == "/api/hwid/devices":
			io.WriteString(w, `{"response":{"total":3,"devices":[
				{"hwid":"dev-A","userId":4,"platform":"android","deviceModel":"Pixel","requestIp":"1.2.3.4","userAgent":"Happ","createdAt":"2026-11-02T00:00:00Z"},
				{"hwid":"dev-A","userId":1,"platform":"android","deviceModel":"Pixel","requestIp":"1.2.3.4","userAgent":"Happ","createdAt":"2026-11-03T00:00:00Z"},
				{"hwid":"dev-B","userId":2,"platform":"ios","createdAt":"2026-11-03T00:00:00Z"}]}}`)
		case r.Method == "POST" && (strings.HasSuffix(p, "/actions/disable") || strings.HasSuffix(p, "/actions/enable") || p == "/api/connections/drop"):
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			acts = append(acts, strings.TrimSpace(p+" "+string(body)))
			mu.Unlock()
			io.WriteString(w, `{"response":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), acts...) }
}

func TestTrialProfilesPreview(t *testing.T) {
	panel, acts := trialPanel(t)
	a, srv, ctx := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)
	if code := c.do("GET", "/api/v1/trials/profiles/preview", nil, nil); code < 400 {
		t.Fatalf("preview without a panel: %d", code)
	}
	if err := a.SaveSettings(ctx, hub.Config{Remnawave: &hub.Remnawave{URL: panel.URL, Token: "t",
		Trials: &trials.Rule{Profiles: []trials.Profile{{Devices: 2, TrafficGB: 30, Days: 7}, {Devices: 5, TrafficGB: 100, Days: 30}, {Devices: 9, TrafficGB: 1, Days: 3}}}}}); err != nil {
		t.Fatal(err)
	}
	var got []struct {
		Profile trials.Profile `json:"profile"`
		Users   int            `json:"users"`
	}
	if code := c.do("GET", "/api/v1/trials/profiles/preview", nil, &got); code != 200 {
		t.Fatalf("preview: %d", code)
	}
	// Users 1, 2 and 3 (fallback limit 2) fit the first profile; 4 the second.
	if len(got) != 3 || got[0].Users != 3 || got[1].Users != 1 || got[2].Users != 0 || got[0].Profile.Devices != 2 {
		t.Fatalf("preview %+v", got)
	}

	var hw struct {
		Hash    string `json:"hash"`
		Devices []struct {
			User     int64  `json:"user"`
			Username string `json:"username"`
			Status   string `json:"status"`
			HWID     string `json:"hwid"`
			Platform string `json:"platform"`
			Model    string `json:"model"`
			IP       string `json:"ip"`
		} `json:"devices"`
	}
	h := trials.HashHWID("dev-A")
	if code := c.do("GET", "/api/v1/trials/hwid/"+h, nil, &hw); code != 200 || hw.Hash != h || len(hw.Devices) != 2 ||
		hw.Devices[0].HWID != "dev-A" || hw.Devices[0].IP != "1.2.3.4" || hw.Devices[0].Username == "" || hw.Devices[1].User != 1 {
		t.Fatalf("hwid: %d %+v", code, hw)
	}
	if code := c.do("GET", "/api/v1/trials/hwid/"+trials.HashHWID("none"), nil, &hw); code != 200 || len(hw.Devices) != 0 {
		t.Fatalf("unknown hash: %d %+v", code, hw)
	}

	if code := c.do("POST", "/api/v1/trials/x/disable", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", code)
	}
	if code := c.do("POST", "/api/v1/trials/1/disable", nil, nil); code != 204 {
		t.Fatalf("disable: %d", code)
	}
	if code := c.do("POST", "/api/v1/trials/1/enable", nil, nil); code != 204 {
		t.Fatalf("enable: %d", code)
	}
	if got := strings.Join(acts(), "|"); got != `/api/users/1/actions/disable|/api/connections/drop {"dropBy":{"by":"userIds","userIds":[1]}}|/api/users/1/actions/enable` {
		t.Fatalf("panel calls %s", got)
	}
	if code := c.do("POST", "/api/v1/trials/1/allow", nil, nil); code != 204 {
		t.Fatalf("allow: %d", code)
	}
	if rw := a.Settings().Config.Remnawave; rw == nil || rw.Abuse == nil || len(rw.Abuse.AllowUsers) != 1 || rw.Abuse.AllowUsers[0] != 1 {
		t.Fatalf("allowlist %+v", rw)
	}
}

// Trial cases show client devices and addresses: admins only.
func TestTrialsAreAdminOnly(t *testing.T) {
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)
	var view struct {
		Cases []any `json:"cases"`
	}
	if code := c.do("GET", "/api/v1/trials", nil, &view); code != 200 || view.Cases == nil {
		t.Fatalf("admin list: %d %+v", code, view)
	}
	c.do("POST", "/api/v1/users", map[string]string{"username": "viewer", "password": "viewer-pass", "role": "viewer"}, nil)
	v := newClient(t, srv.URL)
	if code := v.do("POST", "/api/v1/auth/login", map[string]string{"username": "viewer", "password": "viewer-pass"}, nil); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	for _, r := range [][2]string{{"GET", "/api/v1/trials"}, {"GET", "/api/v1/trials/hwid/abc"}, {"GET", "/api/v1/trials/profiles/preview"},
		{"POST", "/api/v1/trials/7/disable"}, {"POST", "/api/v1/trials/7/enable"}, {"POST", "/api/v1/trials/7/allow"}} {
		if code := v.do(r[0], r[1], nil, nil); code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}
}
