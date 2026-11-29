// Command uptimeforge-status runs the status relay: a small public server
// the hub, at home behind NAT, pushes signed status-page snapshots to. It
// serves them with the hub's own status page UI, so nothing has to be
// opened on the hub's side. See internal/statusrelay and
// deploy/status-relay.
//
// Configuration is by environment:
//
//	UF_STATUS_SECRET / UF_STATUS_SECRET_FILE  the secret shared with the hub (required, at least 32 bytes)
//	UF_STATUS_LISTEN                          listen address (:8080)
//	UF_STATUS_DATA                            data file (/data/status.json)
//	UF_STATUS_STALE                           a page is stale without a push for this long (3m)
//	UF_STATUS_DEFAULT                         the slug "/" redirects to (none: 404)
//	UF_STATUS_TRUST_PROXY                     take the client from X-Forwarded-For (false)
//	UF_STATUS_TRUSTED_PROXIES                 proxies whose X-Forwarded-For counts (loopback)
//	UF_STATUS_PUSH_FROM                       where pushes may come from (anywhere)
//	UF_DEBUG                                  debug logging
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/statusrelay"
	"github.com/wh3r3ar3you/uptimeforge/internal/version"
	"github.com/wh3r3ar3you/uptimeforge/web"
)

const (
	defaultListen = ":8080"
	defaultData   = "/data/status.json"
	shutdownWait  = 10 * time.Second
)

// options is the parsed environment.
type options struct {
	listen string
	relay  statusrelay.Config // without the logger
}

func main() {
	if args := os.Args[1:]; len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Println(version.Version)
			return
		default:
			fmt.Fprintf(os.Stderr, "uptimeforge-status takes no arguments but \"version\": it is configured by UF_STATUS_* variables (see deploy/status-relay/README.md)\n")
			os.Exit(2)
		}
	}
	log := newLogger(os.Getenv("UF_DEBUG") != "")
	opts, err := parseEnv(os.LookupEnv)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	ui := web.FS()
	if ui == nil {
		log.Warn("the web UI is not built into this binary: only the API is served (build web/ before go build)")
	}
	ln, err := net.Listen("tcp", opts.listen)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, ln, opts, ui, log); err != nil {
		log.Error("status relay stopped", "err", err)
		os.Exit(1)
	}
}

// run serves on ln until ctx ends, then shuts the server down (waiting up
// to shutdownWait for requests in flight) and saves the pages.
func run(ctx context.Context, ln net.Listener, opts options, ui fs.FS, log *slog.Logger) error {
	cfg := opts.relay
	cfg.Logger = log
	relay, err := statusrelay.New(cfg, nil)
	if err != nil {
		ln.Close()
		return err
	}
	srv := newServer(relay.Handler(ui))
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	log.Info("UptimeForge status relay listening", "addr", ln.Addr().String(), "version", version.Version,
		"ui", ui != nil, "data", cfg.DataFile, "trust_proxy", cfg.TrustProxy, "push_from", len(cfg.PushFrom))

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-served:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownWait)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		log.Warn("shutdown: requests still running were cut", "err", err)
	}
	closeErr := relay.Close()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	if closeErr != nil {
		return fmt.Errorf("save the pages: %w", closeErr)
	}
	log.Info("status relay stopped")
	return nil
}

// newServer bounds every phase of a request. The read timeout is above the
// relay's own 10 s deadline for a pushed body, so that one answers first.
func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func newLogger(debug bool) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if debug {
		opts.Level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

// parseEnv reads the configuration through lookup (os.LookupEnv). Errors
// name the variable and never carry the secret.
func parseEnv(lookup func(string) (string, bool)) (options, error) {
	get := func(k string) string {
		v, _ := lookup(k)
		return strings.TrimSpace(v)
	}
	var o options
	secret, err := readSecret(lookup)
	if err != nil {
		return o, err
	}
	o.relay.Secret = secret

	o.listen = get("UF_STATUS_LISTEN")
	if o.listen == "" {
		o.listen = defaultListen
	}
	o.relay.DataFile = get("UF_STATUS_DATA")
	if o.relay.DataFile == "" {
		o.relay.DataFile = defaultData
	}
	if v := get("UF_STATUS_STALE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return o, fmt.Errorf("UF_STATUS_STALE: %q is not a positive duration (like 3m or 90s)", v)
		}
		o.relay.Stale = d
	}
	o.relay.Default = get("UF_STATUS_DEFAULT")
	if v := get("UF_STATUS_TRUST_PROXY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return o, fmt.Errorf("UF_STATUS_TRUST_PROXY: %q is not true or false", v)
		}
		o.relay.TrustProxy = b
	}
	if o.relay.TrustedProxies, err = parsePrefixes("UF_STATUS_TRUSTED_PROXIES", get("UF_STATUS_TRUSTED_PROXIES")); err != nil {
		return o, err
	}
	if len(o.relay.TrustedProxies) > 0 && !o.relay.TrustProxy {
		return o, errors.New("UF_STATUS_TRUSTED_PROXIES is set but UF_STATUS_TRUST_PROXY is not true: X-Forwarded-For would be ignored")
	}
	if o.relay.PushFrom, err = parsePrefixes("UF_STATUS_PUSH_FROM", get("UF_STATUS_PUSH_FROM")); err != nil {
		return o, err
	}
	return o, nil
}

// readSecret takes UF_STATUS_SECRET or the file UF_STATUS_SECRET_FILE names
// (one of them, not both), trimmed of surrounding whitespace.
func readSecret(lookup func(string) (string, bool)) ([]byte, error) {
	val, hasVal := lookup("UF_STATUS_SECRET")
	file, hasFile := lookup("UF_STATUS_SECRET_FILE")
	hasVal, hasFile = hasVal && val != "", hasFile && strings.TrimSpace(file) != ""
	var name, secret string
	switch {
	case hasVal && hasFile:
		return nil, errors.New("set UF_STATUS_SECRET or UF_STATUS_SECRET_FILE, not both")
	case hasVal:
		name, secret = "UF_STATUS_SECRET", val
	case hasFile:
		name = "UF_STATUS_SECRET_FILE"
		b, err := os.ReadFile(strings.TrimSpace(file))
		if err != nil {
			// The path is not secret; the error is about the file only.
			return nil, fmt.Errorf("UF_STATUS_SECRET_FILE: %w", err)
		}
		secret = string(b)
	default:
		return nil, errors.New("UF_STATUS_SECRET or UF_STATUS_SECRET_FILE is required (the secret shared with the hub; make one with: openssl rand -hex 32)")
	}
	secret = strings.TrimSpace(secret)
	if len(secret) < statusrelay.MinSecret {
		return nil, fmt.Errorf("%s: the secret is %d bytes, it must be at least %d (make one with: openssl rand -hex 32)",
			name, len(secret), statusrelay.MinSecret)
	}
	return []byte(secret), nil
}

// parsePrefixes reads a comma-separated list of CIDRs and addresses; a bare
// address is a /32 or /128. IPv4-mapped forms become IPv4.
func parsePrefixes(name, s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			p = p.Masked()
			if a := p.Addr(); a.Is4In6() {
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
			}
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%s: %q is neither an address nor a CIDR", name, f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
