package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
	"github.com/wh3r3ar3you/uptimeforge/internal/statusrelay"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// The relay serves the very JSON the hub's own public route answers: the
// pusher and the route share one builder (and its cache). The relay's state
// and test are for admins only, and the secret stays masked.
func TestStatusRelayBodyEqualsPublicRoute(t *testing.T) {
	const secret = "relay-secret-0123456789abcdef-0123456789"
	rl, err := statusrelay.New(statusrelay.Config{Secret: []byte(secret), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewServer(rl.Handler(nil))
	defer relay.Close()

	_, srv, _ := startHub(t)
	admin := newClient(t, srv.URL)
	admin.do("POST", "/api/v1/auth/setup", map[string]string{"username": "leo", "password": "s3cret-pass", "setup_token": testSetupToken}, nil)
	if code := admin.do("POST", "/api/v1/checks", map[string]any{"id": "web", "name": "Сайт <b>&", "type": "tcp",
		"tcp": map[string]string{"address": "127.0.0.1:1"}}, nil); code != 201 {
		t.Fatalf("check: %d", code)
	}
	if code := admin.do("PUT", "/api/v1/status-pages/main", map[string]any{"title": "Main", "description": "a <page> & more",
		"groups": []map[string]any{{"name": "Web", "checks": []string{"web"}}}}, nil); code != 200 {
		t.Fatalf("page: %d", code)
	}
	if code := admin.do("PUT", "/api/v1/status-pages/vpn", map[string]any{"title": "VPN", "kind": "locations"}, nil); code != 200 {
		t.Fatalf("page: %d", code)
	}

	// Not configured yet: the test says so.
	if code := admin.do("POST", "/api/v1/status-relay/test", nil, nil); code != 400 {
		t.Fatalf("test without a relay: %d", code)
	}
	var st app.Settings
	admin.do("GET", "/api/v1/settings", nil, &st)
	st.Config.StatusRelay = nil
	cfg, _ := json.Marshal(st.Config)
	var body map[string]any
	json.Unmarshal(cfg, &body)
	body["status_relay"] = map[string]any{"url": relay.URL, "secret": secret, "interval": "1m"}
	var saved app.Settings
	if code := admin.do("PUT", "/api/v1/settings", body, &saved); code != 200 {
		t.Fatalf("save: %d", code)
	}
	if saved.Config.StatusRelay == nil || saved.Config.StatusRelay.Secret != hidden {
		t.Fatalf("the secret must come back masked: %+v", saved.Config.StatusRelay)
	}

	var res app.StatusRelayState
	if code := admin.do("POST", "/api/v1/status-relay/test", nil, &res); code != 200 {
		t.Fatalf("test: %d", code)
	}
	if !res.Configured || res.URL != relay.URL || len(res.Results) != 2 {
		t.Fatalf("test result: %+v", res)
	}
	for _, p := range res.Results {
		if p.State != app.RelayOK || p.LastStatus != 204 {
			t.Fatalf("page %s: %+v", p.Slug, p)
		}
	}
	for _, slug := range []string{"main", "vpn"} {
		var fromRelay, fromHub map[string]any
		resp, err := http.Get(relay.URL + "/api/public/status/" + slug)
		if err != nil {
			t.Fatal(err)
		}
		json.NewDecoder(resp.Body).Decode(&fromRelay)
		resp.Body.Close()
		rb, _ := fromRelay["relay"].(map[string]any)
		if rb == nil || rb["stale"] != false {
			t.Fatalf("%s: relay block %v", slug, fromRelay["relay"])
		}
		delete(fromRelay, "relay")
		if code := newClient(t, srv.URL).do("GET", "/api/public/status/"+slug, nil, &fromHub); code != 200 {
			t.Fatalf("%s on the hub: %d", slug, code)
		}
		if slug == "main" {
			g, _ := fromHub["groups"].([]any)
			if len(g) != 1 || len(g[0].(map[string]any)["items"].([]any)) != 1 || fromHub["updated"] == nil {
				t.Fatalf("the page must carry its check: %v", fromHub)
			}
		}
		if !reflect.DeepEqual(fromRelay, fromHub) {
			a, _ := json.Marshal(fromRelay)
			b, _ := json.Marshal(fromHub)
			t.Fatalf("%s differs:\nrelay %s\nhub   %s", slug, a, b)
		}
	}
	if code := newClient(t, srv.URL).do("GET", "/api/public/status/nope", nil, nil); code != 404 {
		t.Fatalf("unknown page on the hub: %d", code)
	}

	var state app.StatusRelayState
	if code := admin.do("GET", "/api/v1/status-relay/state", nil, &state); code != 200 || len(state.Results) != 2 || state.LastRound == nil {
		t.Fatalf("state: %d %+v", code, state)
	}
	for _, path := range []string{"/api/v1/status-relay/state", "/api/v1/settings"} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		resp, err := admin.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(raw), secret[:20]) {
			t.Fatalf("%s carries the secret", path)
		}
	}

	admin.do("POST", "/api/v1/users", map[string]string{"username": "viewer", "password": "viewer-pass", "role": "viewer"}, nil)
	v := newClient(t, srv.URL)
	if code := v.do("POST", "/api/v1/auth/login", map[string]string{"username": "viewer", "password": "viewer-pass"}, nil); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	if code := v.do("GET", "/api/v1/status-relay/state", nil, nil); code != 403 {
		t.Fatalf("viewer state: %d", code)
	}
	if code := v.do("POST", "/api/v1/status-relay/test", nil, nil); code != 403 {
		t.Fatalf("viewer test: %d", code)
	}
	if code := newClient(t, srv.URL).do("GET", "/api/v1/status-relay/state", nil, nil); code != 401 {
		t.Fatalf("anonymous state: %d", code)
	}
}

// A slug outside the slug rule never reaches the store: anyone may ask, and
// bytes the database refuses (%FF, %00) must be a plain 404, not a 500 and
// an error in the log.
func TestPublicStatusBadSlug(t *testing.T) {
	logs := &syncLog{}
	a, err := app.New(app.Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()}, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Store.Close()
	srv := httptest.NewServer(New(a, Options{SetupToken: testSetupToken}).Handler())
	defer srv.Close()
	for _, slug := range []string{"%FF", "%00", "a%00b", "Main", "-x", strings.Repeat("a", 64)} {
		resp, err := http.Get(srv.URL + "/api/public/status/" + slug)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: %d", slug, resp.StatusCode)
		}
	}
	if s := logs.String(); strings.Contains(s, "level=ERROR") {
		t.Fatalf("a bad slug logged an error:\n%s", s)
	}
}

type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
