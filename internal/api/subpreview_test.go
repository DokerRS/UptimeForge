package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
)

// The form shows what a subscription turns into before it is saved: every
// config with its id, name and group, or why it is left out. The request
// goes out with the form's user agent and headers.
func TestSubscriptionPreview(t *testing.T) {
	var ua, model string
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, model = r.UserAgent(), r.Header.Get("x-device-model")
		io.WriteString(w, `[{"remarks":"🇩🇪 Германия","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}}]},
		 {"remarks":"⚠️ Обновите","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443}]}}]}]`)
	}))
	defer sub.Close()
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)

	var out struct {
		Rows        []hub.SubPlanRow `json:"rows"`
		Total, Kept int
	}
	body := map[string]any{"id": "canary", "name": "Canary", "type": "xray", "xray": map[string]any{
		"subscription": sub.URL, "user_agent": "Happ/6.6.0/ios/2612071357505", "headers": map[string]string{"x-device-model": "iPhone18,2"}, "group_by": "country"}}
	if code := c.do("POST", "/api/v1/subscriptions/preview", body, &out); code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if ua != "Happ/6.6.0/ios/2612071357505" || model != "iPhone18,2" {
		t.Fatalf("request ua %q model %q", ua, model)
	}
	if out.Total != 2 || out.Kept != 1 || len(out.Rows) != 2 {
		t.Fatalf("preview %+v", out)
	}
	if r := out.Rows[0]; r.ID != "canary/de-example-443" || r.Group != "🇩🇪" || r.Skip != "" || r.Protocol != "vless" {
		t.Fatalf("first row %+v", r)
	}
	if out.Rows[1].Skip != "stub" {
		t.Fatalf("stub row %+v", out.Rows[1])
	}

	// A bad setting is the form's error, not a fetch.
	body["xray"].(map[string]any)["exclude"] = "("
	if code := c.do("POST", "/api/v1/subscriptions/preview", body, nil); code != 400 {
		t.Fatalf("bad exclude: %d", code)
	}
	// An unreachable panel is an error that does not echo the URL.
	var e struct{ Error string }
	body["xray"] = map[string]any{"subscription": "http://127.0.0.1:1/sub/secret-token"}
	if code := c.do("POST", "/api/v1/subscriptions/preview", body, &e); code != 400 || strings.Contains(e.Error, "secret-token") {
		t.Fatalf("unreachable: %d %q", code, e.Error)
	}
}

// A subscription's request headers (an Authorization, a device id) are as
// secret as its URL: a viewer sees only that they are there.
func TestRedactSubscriptionOptions(t *testing.T) {
	c := hub.CheckConfig{Spec: checks.Spec{ID: "s", Type: "xray", Xray: &checks.XrayParams{Subscription: "https://p.example/sub/tok",
		SubscriptionOptions: checks.SubscriptionOptions{HWID: "dev-1", Headers: map[string]string{"Authorization": "Bearer t"}, GroupBy: "country"}}}}
	got := redactCheck(c).Xray
	if got.HWID != hidden || got.Headers["Authorization"] != hidden || got.GroupBy != "country" {
		t.Fatalf("redacted %+v", got)
	}
	if c.Xray.Headers["Authorization"] != "Bearer t" || c.Xray.HWID != "dev-1" {
		t.Fatalf("redaction changed the stored config: %+v", c.Xray)
	}
	off := hub.CheckConfig{Spec: checks.Spec{ID: "s", Type: "xray", Xray: &checks.XrayParams{Subscription: "https://p.example/x",
		SubscriptionOptions: checks.SubscriptionOptions{HWID: "off"}}}}
	if redactCheck(off).Xray.HWID != "off" {
		t.Fatal("hwid off is a setting, not a secret")
	}
}
