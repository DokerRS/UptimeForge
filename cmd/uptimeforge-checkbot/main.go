// Command uptimeforge-checkbot is a Telegram bot that checks a proxy, key,
// site or host through the UptimeForge hub's checks API and answers in one
// topic of one group and in private chats with that group's members.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sweepEvery   = 30 * time.Second
	shutdownWait = 20 * time.Second
	backoffMin   = time.Second
	backoffMax   = 30 * time.Second
)

// envConfig is what the process reads from its environment.
type envConfig struct {
	TGToken  string
	Chat     int64
	Thread   int
	APIURL   string
	APIToken string
	Admins   map[int64]bool
	TZName   string
	HubLabel string
	// HostParallel: how many of a host's checks run at once, 1 or 2; 1 when
	// the hub's public_api.point_runs is 1.
	HostParallel int
}

// secretVar reads NAME, or the file named by NAME_FILE (trimmed). Errors name
// the variable, never its value.
func secretVar(getenv func(string) string, readFile func(string) ([]byte, error), name string) (string, error) {
	if path := strings.TrimSpace(getenv(name + "_FILE")); path != "" {
		b, err := readFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: cannot read the file", name)
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			return "", fmt.Errorf("%s_FILE: the file is empty", name)
		}
		return v, nil
	}
	if v := strings.TrimSpace(getenv(name)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s (or %s_FILE) is not set", name, name)
}

// configFromEnv builds the configuration; getenv and readFile are injected
// for tests.
func configFromEnv(getenv func(string) string, readFile func(string) ([]byte, error)) (envConfig, error) {
	var c envConfig
	var err error
	if c.TGToken, err = secretVar(getenv, readFile, "TG_BOT_TOKEN"); err != nil {
		return c, err
	}
	if c.APIToken, err = secretVar(getenv, readFile, "UF_API_TOKEN"); err != nil {
		return c, err
	}
	if c.APIURL = strings.TrimSpace(getenv("UF_API_URL")); c.APIURL == "" {
		return c, errors.New("UF_API_URL is not set")
	}
	chat := strings.TrimSpace(getenv("TG_CHAT_ID"))
	if chat == "" {
		return c, errors.New("TG_CHAT_ID is not set")
	}
	if c.Chat, err = strconv.ParseInt(chat, 10, 64); err != nil {
		return c, errors.New("TG_CHAT_ID is not a number")
	}
	th := strings.TrimSpace(getenv("TG_THREAD_ID"))
	if th == "" {
		return c, errors.New("TG_THREAD_ID is not set (the bot works in one topic)")
	}
	n, err := strconv.Atoi(th)
	if err != nil || n <= 0 {
		return c, errors.New("TG_THREAD_ID must be a positive topic id")
	}
	c.Thread = n
	c.Admins = map[int64]bool{}
	for _, s := range strings.Split(getenv("TG_ADMIN_IDS"), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return c, errors.New("TG_ADMIN_IDS: a value is not a number")
		}
		c.Admins[id] = true
	}
	c.TZName = strings.TrimSpace(getenv("TZ_NAME"))
	if c.TZName == "" {
		c.TZName = defaultZone
	}
	// The hub's point as the group sees it, e.g. "🇷🇺 Подмосковье".
	c.HubLabel = truncate(strings.Join(strings.Fields(getenv("HUB_LABEL")), " "), maxHeading)
	if c.HubLabel == "" {
		c.HubLabel = defaultHubLabel
	}
	switch hp := strings.TrimSpace(getenv("HOST_PARALLEL")); hp {
	case "":
		c.HostParallel = defaultHostPair
	case "1", "2":
		c.HostParallel, _ = strconv.Atoi(hp)
	default:
		return c, errors.New("HOST_PARALLEL must be 1 or 2")
	}
	return c, nil
}

func logLevel(s string) slog.Level {
	s = strings.TrimSpace(s)
	var l slog.Level
	if s == "" || l.UnmarshalText([]byte(s)) != nil {
		return slog.LevelInfo
	}
	return l
}

// sleepCtx waits d or until ctx ends; it reports whether ctx is still live.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextBackoff(d time.Duration) time.Duration {
	if d *= 2; d > backoffMax {
		return backoffMax
	}
	return d
}

func main() {
	lg := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel(os.Getenv("LOG_LEVEL"))}))
	slog.SetDefault(lg)

	ec, err := configFromEnv(os.Getenv, os.ReadFile)
	if err != nil {
		lg.Error("config", "err", err.Error())
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	tg := &TG{Token: ec.TGToken}
	api := &API{URL: ec.APIURL, Token: ec.APIToken}

	var zone *time.Location
	if z, err := time.LoadLocation(ec.TZName); err != nil {
		lg.Warn("TZ_NAME is not a known time zone, cards use +3", "tz", ec.TZName)
	} else {
		zone = z
	}
	hubLabel = ec.HubLabel

	// Who am I: retried until it works.
	var me User
	for wait := backoffMin; ; wait = nextBackoff(wait) {
		if me, err = tg.Me(ctx); err == nil {
			break
		}
		lg.Warn("getMe failed", "err", err.Error(), "retry_in", wait.String())
		if !sleepCtx(ctx, wait) {
			lg.Info("stopped before start")
			return
		}
	}
	lg.Info("telegram ok", "bot_id", me.ID, "chat", ec.Chat, "thread", ec.Thread)

	if locs, err := api.Locations(ctx); err != nil {
		lg.Warn("hub check", "result", "fail", "err", err.Error())
	} else {
		lg.Info("hub check", "result", "ok", "locations", len(locs))
	}

	b := New(Config{
		Chat: ec.Chat, Thread: ec.Thread, Admins: ec.Admins,
		Username: me.Username, BotID: me.ID, Zone: zone, HostParallel: ec.HostParallel,
	}, api, tg, time.Now)

	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		sweepLoop(ctx, lg, sweepEvery, b.Sweep)
	}()

	pollLoop(ctx, lg, tg.Updates, func(u Update) { b.Handle(ctx, u) }, backoffMin)

	lg.Info("stopping")
	<-sweepDone // the sweeper stops before the handlers are awaited
	done := make(chan struct{})
	go func() { b.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownWait):
		lg.Warn("work still running after the shutdown wait")
	}
}

// sweepLoop calls sweep every d until ctx ends; a panic in one sweep is
// logged and the next tick still runs.
func sweepLoop(ctx context.Context, lg *slog.Logger, d time.Duration, sweep func(time.Time)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			func() {
				defer guard(lg, "sweep")
				sweep(now)
			}()
		}
	}
}

// pollLoop long-polls until ctx ends. The offset moves past an update before
// it is handled, so one that panics is not delivered again; the panic is
// logged and the loop goes on with the next update.
func pollLoop(ctx context.Context, lg *slog.Logger, updates func(context.Context, int) ([]Update, error), handle func(Update), minWait time.Duration) {
	offset := 0
	wait := minWait
	for ctx.Err() == nil {
		ups, err := updates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			lg.Warn("getUpdates failed", "err", err.Error(), "retry_in", wait.String())
			if !sleepCtx(ctx, wait) {
				return
			}
			wait = nextBackoff(wait)
			continue
		}
		wait = minWait
		for _, u := range ups {
			if u.ID >= offset {
				offset = u.ID + 1
			}
			func() {
				defer guard(lg, "handle")
				handle(u)
			}()
		}
	}
}
