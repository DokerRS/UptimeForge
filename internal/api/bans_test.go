package api

import (
	"strconv"
	"testing"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The TSPU tab: admins add addresses (lines, a small subnet), edit, switch
// off and delete them; viewers only read.
func TestBansAPI(t *testing.T) {
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)

	var added struct {
		Added []struct {
			ID      int64  `json:"id"`
			Address string `json:"address"`
			Port    int    `json:"port"`
			Mode    string `json:"mode"`
		} `json:"added"`
	}
	body := map[string]any{"target": map[string]any{"mode": "tls", "sni": "a.example", "enabled": false}, "addresses": []string{"198.51.100.0/31", "de.example:8443"}}
	if code := c.do("POST", "/api/v1/bans", body, &added); code != 200 || len(added.Added) != 3 {
		t.Fatalf("add: %d %+v", code, added)
	}
	if a := added.Added[2]; a.Address != "de.example" || a.Port != 8443 || a.Mode != "tls" {
		t.Fatalf("host:port %+v", a)
	}
	if code := c.do("POST", "/api/v1/bans", map[string]any{"target": map[string]any{"mode": "ping"}, "addresses": []string{"1.2.3.4"}}, nil); code != 400 {
		t.Fatalf("bad mode: %d", code)
	}
	if code := c.do("POST", "/api/v1/bans", map[string]any{"addresses": []string{"10.0.0.0/8"}}, nil); code != 400 {
		t.Fatalf("huge subnet: %d", code)
	}
	id := added.Added[0].ID
	upd := map[string]any{"address": "198.51.100.0", "port": 22, "mode": "ssh", "label": "de-3", "enabled": false, "notify": "unban", "at": "04:00"}
	if code := c.do("PUT", "/api/v1/bans/"+itoa(id), upd, nil); code != 200 {
		t.Fatalf("update: %d", code)
	}
	if code := c.do("PUT", "/api/v1/bans/99999", upd, nil); code != 404 {
		t.Fatalf("update missing: %d", code)
	}
	var view struct {
		Targets []struct {
			ID      int64  `json:"id"`
			Label   string `json:"label"`
			Notify  string `json:"notify"`
			Verdict string `json:"verdict"`
			Enabled bool   `json:"enabled"`
		} `json:"targets"`
	}
	if code := c.do("GET", "/api/v1/bans", nil, &view); code != 200 || len(view.Targets) != 3 || view.Targets[0].Label != "de-3" || view.Targets[0].Notify != "unban" || view.Targets[0].Verdict != "unknown" {
		t.Fatalf("list: %d %+v", code, view)
	}
	if code := c.do("POST", "/api/v1/bans/enable", map[string]any{"ids": []int64{id}, "enabled": true}, nil); code != 200 {
		t.Fatalf("enable: %d", code)
	}
	if code := c.do("PUT", "/api/v1/bans/settings", map[string]any{"concurrency": 100}, nil); code != 400 {
		t.Fatalf("bad settings: %d", code)
	}
	if code := c.do("PUT", "/api/v1/bans/settings", map[string]any{"digest": "09:00", "keep_days": 30}, nil); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	var hist struct {
		Events  []any `json:"events"`
		Results []any `json:"results"`
	}
	if code := c.do("GET", "/api/v1/bans/"+itoa(id)+"/history", nil, &hist); code != 200 || hist.Events == nil {
		t.Fatalf("history: %d %+v", code, hist)
	}

	v := viewerClient(c)
	if code := v.do("GET", "/api/v1/bans", nil, nil); code != 200 {
		t.Fatalf("viewer list: %d", code)
	}
	for _, r := range []struct{ m, p string }{{"POST", "/api/v1/bans"}, {"POST", "/api/v1/bans/run"}, {"POST", "/api/v1/bans/delete"}, {"PUT", "/api/v1/bans/settings"}, {"DELETE", "/api/v1/bans/" + itoa(id)}} {
		if code := v.do(r.m, r.p, map[string]any{}, nil); code != 403 {
			t.Fatalf("viewer %s %s: %d", r.m, r.p, code)
		}
	}
	if code := c.do("POST", "/api/v1/bans/delete", map[string]any{"ids": []int64{id, added.Added[1].ID}}, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code := c.do("DELETE", "/api/v1/bans/"+itoa(added.Added[2].ID), nil, nil); code != 200 {
		t.Fatalf("delete one: %d", code)
	}
	c.do("GET", "/api/v1/bans", nil, &view)
	if len(view.Targets) != 0 {
		t.Fatalf("left %+v", view.Targets)
	}
}
