package api

import (
	"testing"
)

// The firewall page: admins edit categories and turn servers on; viewers
// read without the allow list (the admins' own addresses).
func TestFirewallAPI(t *testing.T) {
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)

	var view struct {
		Settings struct {
			Categories []struct {
				ID      string `json:"id"`
				Enabled bool   `json:"enabled"`
			} `json:"categories"`
			Allow []string `json:"allow"`
		} `json:"settings"`
		Defaults []map[string]any `json:"defaults"`
	}
	if code := c.do("GET", "/api/v1/firewall", nil, &view); code != 200 || len(view.Settings.Categories) == 0 || len(view.Defaults) == 0 {
		t.Fatalf("view: %d %+v", code, view)
	}
	set := map[string]any{"allow": []string{"198.51.100.7"}, "categories": []map[string]any{
		{"id": "custom", "name": "Custom", "enabled": true, "action": "drop", "cidrs": []string{"203.0.113.0/24"}},
	}}
	if code := c.do("PUT", "/api/v1/firewall/settings", set, nil); code != 200 {
		t.Fatalf("put: %d", code)
	}
	bad := map[string]any{"categories": []map[string]any{{"id": "Bad Id", "action": "drop"}}}
	if code := c.do("PUT", "/api/v1/firewall/settings", bad, nil); code != 400 {
		t.Fatalf("bad category: %d", code)
	}
	if code := c.do("POST", "/api/v1/firewall/servers", map[string]any{"ids": []string{"nope"}, "enabled": true}, nil); code != 404 {
		t.Fatalf("unknown server: %d", code)
	}
	if code := c.do("GET", "/api/v1/firewall", nil, &view); code != 200 || len(view.Settings.Allow) != 1 {
		t.Fatalf("admin allow: %d %+v", code, view.Settings)
	}

	c.do("POST", "/api/v1/users", map[string]string{"username": "viewer", "password": "viewer-pass", "role": "viewer"}, nil)
	v := newClient(t, srv.URL)
	if code := v.do("POST", "/api/v1/auth/login", map[string]string{"username": "viewer", "password": "viewer-pass"}, nil); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	view.Settings.Allow = nil
	if code := v.do("GET", "/api/v1/firewall", nil, &view); code != 200 || len(view.Settings.Allow) != 0 {
		t.Fatalf("viewer saw the allow list: %d %+v", code, view.Settings.Allow)
	}
	for _, r := range [][2]string{{"PUT", "/api/v1/firewall/settings"}, {"POST", "/api/v1/firewall/update"}, {"POST", "/api/v1/firewall/servers"}, {"GET", "/api/v1/firewall/lists/custom"}} {
		if code := v.do(r[0], r[1], map[string]any{}, nil); code != 403 {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}
}
