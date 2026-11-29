package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fileMap(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
}

func goodEnv() map[string]string {
	return map[string]string{
		"TG_BOT_TOKEN": "tok-secret", "TG_CHAT_ID": "-1003820944879",
		"UF_API_URL": "http://hub:8080", "UF_API_TOKEN": "api-secret", "TG_THREAD_ID": "5",
	}
}

func TestConfigFromEnv(t *testing.T) {
	c, err := configFromEnv(envMap(goodEnv()), fileMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.TGToken != "tok-secret" || c.APIToken != "api-secret" || c.Chat != -1003820944879 ||
		c.Thread != 5 || c.TZName != "Europe/Moscow" || len(c.Admins) != 0 || c.APIURL != "http://hub:8080" ||
		c.HubLabel != "🏠 Хаб" || c.HostParallel != 2 {
		t.Fatalf("defaults: %+v", c)
	}

	e := goodEnv()
	e["TG_THREAD_ID"] = " 8611 "
	e["TG_ADMIN_IDS"] = "1, 22 ,,333"
	e["TZ_NAME"] = "Asia/Tbilisi"
	e["HUB_LABEL"] = "  🇷🇺   Подмосковье "
	e["HOST_PARALLEL"] = " 1 "
	c, err = configFromEnv(envMap(e), fileMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Thread != 8611 || !c.Admins[1] || !c.Admins[22] || !c.Admins[333] || len(c.Admins) != 3 || c.TZName != "Asia/Tbilisi" ||
		c.HubLabel != "🇷🇺 Подмосковье" || c.HostParallel != 1 {
		t.Fatalf("parsed: %+v", c)
	}

	// *_FILE is read and trimmed.
	e = goodEnv()
	delete(e, "TG_BOT_TOKEN")
	delete(e, "UF_API_TOKEN")
	e["TG_BOT_TOKEN_FILE"] = "/run/secrets/tg_token"
	e["UF_API_TOKEN_FILE"] = "/run/secrets/api_token"
	c, err = configFromEnv(envMap(e), fileMap(map[string]string{
		"/run/secrets/tg_token": "  file-tok\n", "/run/secrets/api_token": "file-api\r\n",
	}))
	if err != nil || c.TGToken != "file-tok" || c.APIToken != "file-api" {
		t.Fatalf("files: %+v %v", c, err)
	}
}

func TestConfigFromEnvErrors(t *testing.T) {
	cases := []struct {
		name   string
		drop   string
		set    map[string]string
		files  map[string]string
		wantIn string
	}{
		{"no token", "TG_BOT_TOKEN", nil, nil, "TG_BOT_TOKEN"},
		{"no chat", "TG_CHAT_ID", nil, nil, "TG_CHAT_ID"},
		{"no api url", "UF_API_URL", nil, nil, "UF_API_URL"},
		{"no api token", "UF_API_TOKEN", nil, nil, "UF_API_TOKEN"},
		{"bad chat", "", map[string]string{"TG_CHAT_ID": "abc-secret"}, nil, "TG_CHAT_ID"},
		{"bad thread", "", map[string]string{"TG_THREAD_ID": "x-secret"}, nil, "TG_THREAD_ID"},
		{"no thread", "TG_THREAD_ID", nil, nil, "TG_THREAD_ID"},
		{"zero thread", "", map[string]string{"TG_THREAD_ID": "0"}, nil, "TG_THREAD_ID"},
		{"bad admins", "", map[string]string{"TG_ADMIN_IDS": "1,x-secret"}, nil, "TG_ADMIN_IDS"},
		{"missing file", "TG_BOT_TOKEN", map[string]string{"TG_BOT_TOKEN_FILE": "/nope"}, nil, "TG_BOT_TOKEN_FILE"},
		{"empty file", "UF_API_TOKEN", map[string]string{"UF_API_TOKEN_FILE": "/e"}, map[string]string{"/e": " \n"}, "UF_API_TOKEN_FILE"},
		{"host parallel 3", "", map[string]string{"HOST_PARALLEL": "3"}, nil, "HOST_PARALLEL"},
		{"host parallel 0", "", map[string]string{"HOST_PARALLEL": "0"}, nil, "HOST_PARALLEL"},
		{"host parallel word", "", map[string]string{"HOST_PARALLEL": "two-secret"}, nil, "HOST_PARALLEL"},
	}
	for _, tc := range cases {
		e := goodEnv()
		delete(e, tc.drop)
		for k, v := range tc.set {
			e[k] = v
		}
		_, err := configFromEnv(envMap(e), fileMap(tc.files))
		if err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("%s: %q does not name %s", tc.name, err, tc.wantIn)
		}
		for _, secret := range []string{"secret", "tok-", "api-"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error leaks a value: %q", tc.name, err)
			}
		}
	}
}

func TestPollLoopSurvivesPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var offsets []int
	var handled []int
	batches := [][]Update{{{ID: 10}, {ID: 11}}, {{ID: 12}}}
	updates := func(ctx context.Context, off int) ([]Update, error) {
		offsets = append(offsets, off)
		if len(batches) == 0 {
			cancel()
			return nil, ctx.Err()
		}
		b := batches[0]
		batches = batches[1:]
		return b, nil
	}
	handle := func(u Update) {
		handled = append(handled, u.ID)
		if u.ID == 10 {
			panic("poison")
		}
	}
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	pollLoop(ctx, lg, updates, handle, time.Millisecond)
	if fmt.Sprint(handled) != "[10 11 12]" {
		t.Fatalf("handled %v", handled)
	}
	if fmt.Sprint(offsets) != "[0 12 13]" {
		t.Fatalf("offsets %v", offsets)
	}
}

func TestSweepLoopSurvivesPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var n atomic.Int32
	done := make(chan struct{})
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		defer close(done)
		sweepLoop(ctx, lg, time.Millisecond, func(time.Time) {
			if n.Add(1) == 1 {
				panic("boom")
			}
			if n.Load() >= 3 {
				cancel()
			}
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweeper did not continue after a panic")
	}
	if n.Load() < 3 {
		t.Fatalf("sweeps: %d", n.Load())
	}
}

func TestGuardKeepsValueOutOfLog(t *testing.T) {
	var buf strings.Builder
	lg := slog.New(slog.NewTextHandler(&buf, nil))
	func() {
		defer guard(lg, "x")
		panic("MESSAGE-TEXT-vless://key")
	}()
	if !strings.Contains(buf.String(), "panic") || strings.Contains(buf.String(), "MESSAGE-TEXT") {
		t.Fatalf("log: %s", buf.String())
	}
}

// TestDeployFiles: the deploy files keep the tokens out of the image's
// build context (the repository root) and match main's shutdown.
func TestDeployFiles(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ignore := strings.Fields(read(".dockerignore"))
	for _, want := range []string{"**/secrets", "**/.env"} {
		if !slices.Contains(ignore, want) {
			t.Errorf(".dockerignore lacks %s", want)
		}
	}

	compose := read("deploy/checkbot/compose.yml")
	if !strings.Contains(compose, "file: ${CHECKBOT_SECRETS:-/opt/uptimeforge-checkbot/secrets}/tg_token") ||
		!strings.Contains(compose, "file: ${CHECKBOT_SECRETS:-/opt/uptimeforge-checkbot/secrets}/api_token") {
		t.Error("compose secrets do not live outside the checkout by default")
	}
	if strings.Contains(compose, "./secrets") {
		t.Error("compose still reads secrets from the checkout")
	}
	// main waits shutdownWait for the work; docker must wait longer.
	if !strings.Contains(compose, "stop_grace_period: 30s") || shutdownWait >= 30*time.Second {
		t.Errorf("stop_grace_period must be 30s, above shutdownWait %v", shutdownWait)
	}

	docker := read("deploy/checkbot/Dockerfile")
	if strings.Contains(docker, "go mod download") || strings.Contains(docker, "COPY . .") {
		t.Error("the Dockerfile downloads modules or copies the whole repository")
	}
	for _, want := range []string{"COPY go.mod go.sum ./", "COPY cmd/uptimeforge-checkbot ./cmd/uptimeforge-checkbot", "distroless/static-debian12:nonroot", "USER nonroot:nonroot"} {
		if !strings.Contains(docker, want) {
			t.Errorf("the Dockerfile lacks %q", want)
		}
	}
}
