package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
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
		c.Thread != 5 || c.TZName != "Europe/Moscow" || len(c.Admins) != 0 || c.APIURL != "http://hub:8080" {
		t.Fatalf("defaults: %+v", c)
	}

	e := goodEnv()
	e["TG_THREAD_ID"] = " 8611 "
	e["TG_ADMIN_IDS"] = "1, 22 ,,333"
	e["TZ_NAME"] = "Asia/Tbilisi"
	c, err = configFromEnv(envMap(e), fileMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Thread != 8611 || !c.Admins[1] || !c.Admins[22] || !c.Admins[333] || len(c.Admins) != 3 || c.TZName != "Asia/Tbilisi" {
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
