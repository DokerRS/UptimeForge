package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Tokens open the public Checks API: only admins mint, list or revoke them,
// and the raw token is shown once.
func TestAPITokenRoutesAdminOnly(t *testing.T) {
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)

	var made struct {
		Token string `json:"token"`
		Item  struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Points  string `json:"points"`
			Secrets bool   `json:"secrets"`
		} `json:"item"`
	}
	if code := c.do("POST", "/api/v1/api-tokens", map[string]any{"name": "ci", "points": "checkers+hub", "concurrent": 2, "per_hour": 30, "secrets": false}, &made); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	if !strings.HasPrefix(made.Token, "uf_") || made.Item.ID == "" || made.Item.Name != "ci" || made.Item.Points != "checkers+hub" || made.Item.Secrets {
		t.Fatalf("created: %+v", made)
	}
	if code := c.do("POST", "/api/v1/api-tokens", map[string]any{"name": ""}, nil); code != http.StatusBadRequest {
		t.Fatalf("empty name: %d", code)
	}

	var raw map[string]any
	if code := c.do("GET", "/api/v1/api-tokens", nil, &raw); code != 200 {
		t.Fatalf("list: %d", code)
	}
	items, _ := raw["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("list: %+v", raw)
	}
	b, _ := json.Marshal(raw)
	body := string(b)
	if strings.Contains(body, made.Token) || strings.Contains(strings.ToLower(body), "hash") {
		t.Fatalf("list leaks the token or its hash: %s", body)
	}

	c.do("POST", "/api/v1/users", map[string]string{"username": "viewer", "password": "viewer-pass", "role": "viewer"}, nil)
	v := newClient(t, srv.URL)
	if code := v.do("POST", "/api/v1/auth/login", map[string]string{"username": "viewer", "password": "viewer-pass"}, nil); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	for _, r := range [][2]string{{"GET", "/api/v1/api-tokens"}, {"POST", "/api/v1/api-tokens"}, {"DELETE", "/api/v1/api-tokens/" + made.Item.ID}} {
		if code := v.do(r[0], r[1], map[string]any{"name": "x"}, nil); code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}

	if code := c.do("DELETE", "/api/v1/api-tokens/nope", nil, nil); code != http.StatusNotFound {
		t.Fatalf("revoke unknown: %d", code)
	}
	if code := c.do("DELETE", "/api/v1/api-tokens/"+made.Item.ID, nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	if code := c.do("GET", "/api/v1/api-tokens", nil, &raw); code != 200 || len(raw["items"].([]any)) != 0 {
		t.Fatalf("after revoke: %d %+v", code, raw)
	}
}
