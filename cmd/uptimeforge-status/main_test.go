package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/statusrelay"
)

const goodSecret = "0123456789abcdef0123456789abcdef"

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestParseEnvDefaults(t *testing.T) {
	o, err := parseEnv(lookupFrom(map[string]string{"UF_STATUS_SECRET": goodSecret}))
	if err != nil {
		t.Fatal(err)
	}
	if o.listen != ":8080" || o.relay.DataFile != "/data/status.json" || o.relay.Stale != 0 ||
		o.relay.Default != "" || o.relay.TrustProxy || o.relay.TrustedProxies != nil || o.relay.PushFrom != nil {
		t.Fatalf("defaults: %+v", o)
	}
	if string(o.relay.Secret) != goodSecret {
		t.Fatal("secret not taken")
	}
}

func TestParseEnvSecret(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte("  "+goodSecret+"\n"), 0o600)
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("too-short-secret\n"), 0o600)

	for _, tc := range []struct {
		name    string
		env     map[string]string
		wantErr string // "" = ok
	}{
		{"missing", map[string]string{}, "UF_STATUS_SECRET or UF_STATUS_SECRET_FILE is required"},
		{"empty", map[string]string{"UF_STATUS_SECRET": ""}, "is required"},
		{"short", map[string]string{"UF_STATUS_SECRET": "short-secret"}, "UF_STATUS_SECRET: the secret is 12 bytes"},
		{"short after trim", map[string]string{"UF_STATUS_SECRET": "  " + goodSecret[:31] + "  \n"}, "UF_STATUS_SECRET: the secret is 31 bytes"},
		{"ok", map[string]string{"UF_STATUS_SECRET": goodSecret}, ""},
		{"file", map[string]string{"UF_STATUS_SECRET_FILE": good}, ""},
		{"short file", map[string]string{"UF_STATUS_SECRET_FILE": short}, "UF_STATUS_SECRET_FILE: the secret is 16 bytes"},
		{"missing file", map[string]string{"UF_STATUS_SECRET_FILE": filepath.Join(dir, "nope")}, "UF_STATUS_SECRET_FILE:"},
		{"both", map[string]string{"UF_STATUS_SECRET": goodSecret, "UF_STATUS_SECRET_FILE": good}, "not both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parseEnv(lookupFrom(tc.env))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if string(o.relay.Secret) != goodSecret {
					t.Fatalf("secret %d bytes, want the trimmed one", len(o.relay.Secret))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			// The secret itself never shows in an error.
			for _, v := range tc.env {
				if s := strings.TrimSpace(v); len(s) > 8 && !strings.Contains(s, string(filepath.Separator)) && strings.Contains(err.Error(), s) {
					t.Fatalf("the secret is in the error: %v", err)
				}
			}
		})
	}
}

func TestParseEnvValues(t *testing.T) {
	o, err := parseEnv(lookupFrom(map[string]string{
		"UF_STATUS_SECRET":          goodSecret,
		"UF_STATUS_LISTEN":          "127.0.0.1:9000",
		"UF_STATUS_DATA":            "/tmp/s.json",
		"UF_STATUS_STALE":           "90s",
		"UF_STATUS_DEFAULT":         "main",
		"UF_STATUS_TRUST_PROXY":     "true",
		"UF_STATUS_TRUSTED_PROXIES": "172.16.0.0/12, ::1",
		"UF_STATUS_PUSH_FROM":       "198.51.100.7, 2001:db8::/48,::ffff:192.0.2.1, 203.0.113.9/24,",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if o.listen != "127.0.0.1:9000" || o.relay.DataFile != "/tmp/s.json" || o.relay.Stale != 90*time.Second ||
		o.relay.Default != "main" || !o.relay.TrustProxy {
		t.Fatalf("values: %+v", o)
	}
	want := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	if got, w := o.relay.TrustedProxies, want("172.16.0.0/12", "::1/128"); !equal(got, w) {
		t.Fatalf("trusted proxies %v, want %v", got, w)
	}
	if got, w := o.relay.PushFrom, want("198.51.100.7/32", "2001:db8::/48", "192.0.2.1/32", "203.0.113.0/24"); !equal(got, w) {
		t.Fatalf("push from %v, want %v", got, w)
	}
}

func equal(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestParseEnvErrors(t *testing.T) {
	for _, tc := range []struct {
		k, v, want string
	}{
		{"UF_STATUS_STALE", "soon", "UF_STATUS_STALE"},
		{"UF_STATUS_STALE", "-1m", "UF_STATUS_STALE"},
		{"UF_STATUS_STALE", "0s", "UF_STATUS_STALE"},
		{"UF_STATUS_TRUST_PROXY", "yes please", "UF_STATUS_TRUST_PROXY"},
		{"UF_STATUS_PUSH_FROM", "198.51.100.7, example.com", "UF_STATUS_PUSH_FROM"},
		{"UF_STATUS_PUSH_FROM", "198.51.100.0/33", "UF_STATUS_PUSH_FROM"},
		{"UF_STATUS_PUSH_FROM", "fe80::1%eth0", "UF_STATUS_PUSH_FROM"},
		{"UF_STATUS_TRUSTED_PROXIES", "proxy", "UF_STATUS_TRUSTED_PROXIES"},
		// Trusted proxies without TrustProxy would be ignored silently.
		{"UF_STATUS_TRUSTED_PROXIES", "10.0.0.0/8", "UF_STATUS_TRUST_PROXY"},
	} {
		_, err := parseEnv(lookupFrom(map[string]string{"UF_STATUS_SECRET": goodSecret, tc.k: tc.v}))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%q: err = %v, want one naming %s", tc.k, tc.v, err, tc.want)
		}
	}
	for _, v := range []string{"1", "0", "false", "TRUE"} {
		if _, err := parseEnv(lookupFrom(map[string]string{"UF_STATUS_SECRET": goodSecret, "UF_STATUS_TRUST_PROXY": v})); err != nil {
			t.Errorf("UF_STATUS_TRUST_PROXY=%s: %v", v, err)
		}
	}
}

func TestServerTimeouts(t *testing.T) {
	srv := newServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 10*time.Second || srv.ReadTimeout != 30*time.Second || srv.WriteTimeout != 30*time.Second ||
		srv.IdleTimeout != 60*time.Second || srv.MaxHeaderBytes != 16<<10 {
		t.Fatalf("server limits: %+v", srv)
	}
}

// The relay serves pushes and pages, and on shutdown saves what it got.
func TestRunServesAndSavesOnShutdown(t *testing.T) {
	data := filepath.Join(t.TempDir(), "status.json")
	opts := options{relay: statusrelay.Config{Secret: []byte(goodSecret), DataFile: data}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>status</html>")}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, ln, opts, ui, slog.New(slog.NewJSONHandler(io.Discard, nil))) }()

	body := []byte(`{"title":"Shadowq"}`)
	now := time.Now()
	req, _ := http.NewRequest(http.MethodPut, base+"/api/relay/status/main", bytes.NewReader(body))
	req.Header.Set("X-UF-Time", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("X-UF-Signature", statusrelay.Sign([]byte(goodSecret), now, http.MethodPut, "main", body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("push: %d", resp.StatusCode)
	}
	for _, p := range []string{"/healthz", "/api/public/status/main", "/status/main"} {
		resp, err := http.Get(base + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", p, resp.StatusCode)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return after the context ended")
	}
	b, err := os.ReadFile(data)
	if err != nil || !bytes.Contains(b, []byte("Shadowq")) {
		t.Fatalf("data file after shutdown: %v %q", err, b)
	}
}

// A relay that cannot start (bad config) returns the error and frees the
// listener.
func TestRunFailsOnBadConfig(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := options{relay: statusrelay.Config{Secret: []byte(goodSecret), Default: "Not A Slug"}}
	if err := run(context.Background(), ln, opts, nil, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("a bad default slug accepted")
	}
	if c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		c.Close()
		t.Fatal("the listener is still open")
	}
}
