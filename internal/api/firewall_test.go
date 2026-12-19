package api

import (
	"encoding/json"
	"strings"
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
	// A server's own allow list is the admins' addresses too.
	if code := c.do("POST", "/api/v1/probes", map[string]any{"id": "de", "firewall": map[string]any{"enabled": true, "allow": []string{"192.0.2.77"}}}, nil); code != 201 {
		t.Fatalf("probe: %d", code)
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
	// Every endpoint that shows a server hides it from viewers, not only
	// the firewall page.
	for _, path := range []string{"/api/v1/probes", "/api/v1/firewall"} {
		var raw json.RawMessage
		if code := v.do("GET", path, nil, &raw); code != 200 || strings.Contains(string(raw), "192.0.2.77") || strings.Contains(string(raw), "198.51.100.7") {
			t.Errorf("viewer %s: %d, allow list shown: %s", path, code, raw)
		}
	}
	var raw json.RawMessage
	if c.do("GET", "/api/v1/probes", nil, &raw); !strings.Contains(string(raw), "192.0.2.77") {
		t.Errorf("admin lost the server's allow list: %s", raw)
	}
	for _, r := range [][2]string{{"PUT", "/api/v1/firewall/settings"}, {"POST", "/api/v1/firewall/update"}, {"POST", "/api/v1/firewall/servers"}, {"GET", "/api/v1/firewall/lists/custom"}} {
		if code := v.do(r[0], r[1], map[string]any{}, nil); code != 403 {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}
}
