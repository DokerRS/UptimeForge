package checks

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/ssh"
)

// Reach modes: how far into a real exchange a check goes. A DPI box that
// bans an address often lets the TCP handshake through and drops what comes
// after (the server's answer, or everything past ~16 KB), so "the port is
// open" proves nothing; each mode goes up to data that only the real server
// sends.
const (
	ReachSSH     = "ssh"     // banner, key exchange, host key, an encrypted auth round trip
	ReachTLS     = "tls"     // TLS handshake (browser hello), then an HTTP GET read past min_bytes
	ReachHTTP    = "http"    // plain HTTP GET read past min_bytes
	ReachBanner  = "banner"  // the server's first bytes (optionally after sending ours)
	ReachConnect = "connect" // the TCP handshake only: what nc -z sees, for comparison
)

// Stages a reach check fails at, in Info["stage"]: "connect" (no TCP
// handshake: the address is blackholed or down), "handshake" (TCP up, the
// protocol's handshake never finished: DPI), "data" (handshake done, data
// stopped: the ~16 KB freeze), "auth" for SSH.
func init() {
	registerType(TypeInfo{
		Type: "reach", Category: "network",
		Fields: []Field{
			fHost, fPort("22"),
			{Name: "mode", Kind: "select", Default: ReachSSH, Options: []string{ReachSSH, ReachTLS, ReachHTTP, ReachBanner, ReachConnect}},
			{Name: "sni", Kind: "text", ShowIf: "mode=" + ReachTLS},
			{Name: "hello", Kind: "select", Default: "chrome", Options: []string{"chrome", "firefox", "safari", "go"}, ShowIf: "mode=" + ReachTLS, Advanced: true},
			{Name: "path", Kind: "text", Default: "/", Advanced: true},
			{Name: "min_bytes", Kind: "number", Default: "32768", Advanced: true},
			{Name: "stall_ms", Kind: "number", Default: "8000", Advanced: true},
			{Name: "host_key", Kind: "text", ShowIf: "mode=" + ReachSSH, Advanced: true},
			{Name: "send", Kind: "text", ShowIf: "mode=" + ReachBanner, Advanced: true},
		},
		target: targetAddr,
		validate: func(p params) error {
			switch p["mode"] {
			case "", ReachSSH, ReachTLS, ReachHTTP, ReachBanner, ReachConnect:
			default:
				return fmt.Errorf("mode must be ssh, tls, http, banner or connect")
			}
			if n := p.int("min_bytes"); n < 0 || n > 64<<20 {
				return fmt.Errorf("min_bytes must be 0…64 MiB")
			}
			if k := p["host_key"]; k != "" && !strings.HasPrefix(k, "SHA256:") {
				return fmt.Errorf("host_key must be a SHA256:… fingerprint (ssh-keygen -lf)")
			}
			return nil
		},
	}, checkReach)
}

func checkReach(ctx context.Context, s *Spec, env *Env) Result {
	p := paramsOf(s)
	mode := p["mode"]
	if mode == "" {
		mode = ReachSSH
	}
	addr := p.addr()
	start := time.Now()
	conn, err := env.Dial(ctx, "tcp", addr)
	if err != nil {
		return reachFail(ctx, "connect", 0, err)
	}
	defer conn.Close()
	stop := closeOnDone(ctx, conn)
	defer stop()
	connected := time.Since(start)
	r := Result{Phases: map[string]float64{"connect": ms(connected)}, Info: map[string]string{"mode": mode}}
	if env.Via != nil && mode == ReachConnect {
		if err := tunnelSettled(ctx, conn); err != nil {
			return reachFail(ctx, "connect", 0, fmt.Errorf("connection closed by the far end (%v)", err))
		}
	}
	stall := time.Duration(p.int("stall_ms")) * time.Millisecond
	if stall <= 0 {
		stall = 8 * time.Second
	}
	var res Result
	switch mode {
	case ReachConnect:
		res = Result{}
	case ReachSSH:
		res = reachSSH(ctx, conn, p, addr)
	case ReachBanner:
		res = reachBanner(ctx, conn, p, stall)
	case ReachHTTP:
		res = reachHTTP(ctx, conn, p, p["host"], stall)
	case ReachTLS:
		sni := p["sni"]
		if sni == "" {
			sni = p["host"]
		}
		hs := time.Now()
		tc, err := reachTLSClient(ctx, conn, sni, p["hello"])
		if err != nil {
			return reachFail(ctx, "handshake", 0, err).withPhases(r.Phases)
		}
		r.Phases["tls"] = ms(time.Since(hs))
		res = reachHTTP(ctx, tc, p, sni, stall)
	}
	for k, v := range res.Phases {
		r.Phases[k] = v
	}
	for k, v := range res.Info {
		r.Info[k] = v
	}
	r.Status, r.Reason, r.Error, r.Bytes = res.Status, res.Reason, res.Error, res.Bytes
	r.LatencyMS = ms(time.Since(start))
	if r.Status == Down && r.Info["stage"] == "" {
		r.Info["stage"] = "handshake"
	}
	return r
}

func (r Result) withPhases(ph map[string]float64) Result {
	if r.Phases == nil {
		r.Phases = map[string]float64{}
	}
	for k, v := range ph {
		r.Phases[k] = v
	}
	return r
}

// reachFail is a failure at a stage; a stall past the handshake keeps the
// byte count, which is what tells the ~16 KB freeze.
func reachFail(ctx context.Context, stage string, n int64, err error) Result {
	reason := reasonOf(ctx, err)
	if stage != "connect" && reason == "timeout" {
		reason = "stalled"
	}
	r := fail(reason, plainErr(err))
	r.Bytes = n
	r.Info = map[string]string{"stage": stage}
	if n > 0 {
		r.Info["bytes"] = strconv.FormatInt(n, 10)
	}
	return r
}

// bannerConn keeps the server's identification line as the SSH library
// reads past it.
type bannerConn struct {
	net.Conn
	line []byte
	done bool
}

// Read keeps the server's identification line ("SSH-2.0-OpenSSH_9.6").
func (c *bannerConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.done {
		for _, x := range b[:n] {
			if x == '\n' || len(c.line) > 250 {
				c.done = true
				break
			}
			c.line = append(c.line, x)
		}
	}
	return n, err
}

func reachSSH(ctx context.Context, conn net.Conn, p params, addr string) Result {
	bc := &bannerConn{Conn: conn}
	var key ssh.PublicKey
	start := time.Now()
	cfg := &ssh.ClientConfig{
		User: "uptimeforge",
		// No credentials: the server answers "none" with the methods it takes,
		// which is the first encrypted round trip after the key exchange.
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			if want := p["host_key"]; want != "" && ssh.FingerprintSHA256(k) != want {
				return fmt.Errorf("host key %s, want %s", ssh.FingerprintSHA256(k), want)
			}
			return nil
		},
	}
	c, chans, reqs, err := ssh.NewClientConn(bc, addr, cfg)
	info := map[string]string{}
	if l := strings.TrimSpace(string(bc.line)); l != "" {
		info["banner"] = clip(l, 120)
	}
	if key != nil {
		info["host_key"] = ssh.FingerprintSHA256(key)
		info["key_type"] = key.Type()
	}
	r := Result{Phases: map[string]float64{"ssh": ms(time.Since(start))}, Info: info}
	if err == nil {
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				ch.Reject(ssh.Prohibited, "")
			}
		}()
		c.Close()
		return r
	}
	switch {
	case strings.Contains(err.Error(), "unable to authenticate"):
		return r // key exchange and an encrypted round trip done: the server is reachable
	case key != nil && strings.Contains(err.Error(), "host key"):
		r.Status, r.Reason, r.Error = Down, "host_key", plainErr(err).Error()
		info["stage"] = "auth"
		return r
	}
	stage := "handshake"
	if key != nil {
		stage = "auth"
	}
	if info["banner"] == "" {
		err = fmt.Errorf("no SSH banner: %w", err)
	}
	f := reachFail(ctx, stage, 0, err)
	for k, v := range info {
		f.Info[k] = v
	}
	f.Phases = r.Phases
	return f
}

func reachBanner(ctx context.Context, conn net.Conn, p params, stall time.Duration) Result {
	if s := p["send"]; s != "" {
		payload := strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace(s)
		if _, err := conn.Write([]byte(payload)); err != nil {
			return reachFail(ctx, "handshake", 0, err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(stall))
	b := make([]byte, 512)
	n, err := conn.Read(b)
	if n == 0 {
		if err == nil || errors.Is(err, io.EOF) {
			err = errors.New("closed without a byte")
		}
		return reachFail(ctx, "handshake", 0, err)
	}
	return Result{Bytes: int64(n), Info: map[string]string{"banner": clip(printable(b[:n]), 120)}}
}

func printable(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c == '\r' || c == '\n' {
			sb.WriteByte(' ')
		} else if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return strings.TrimSpace(sb.String())
}

// reachHTTP sends a GET and reads the answer until min_bytes or its end. A
// server that answers is what a ban takes away; a response cut off before
// min_bytes with no data for stall is the DPI freeze.
func reachHTTP(ctx context.Context, conn net.Conn, p params, host string, stall time.Duration) Result {
	path := p["path"]
	if path == "" {
		path = "/"
	}
	want := int64(32768)
	if v, ok := p["min_bytes"]; ok && v != "" {
		want = int64(p.int("min_bytes"))
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0 Safari/537.36\r\n" +
		"Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	start := time.Now()
	if _, err := conn.Write([]byte(req)); err != nil {
		return reachFail(ctx, "handshake", 0, err)
	}
	br := bufio.NewReaderSize(conn, 32<<10)
	var n int64
	var status string
	buf := make([]byte, 32<<10)
	var ttfb time.Duration
	for want <= 0 || n < want {
		_ = conn.SetReadDeadline(time.Now().Add(stall))
		k, err := br.Read(buf)
		if k > 0 && n == 0 {
			ttfb = time.Since(start)
			line, _, _ := strings.Cut(string(buf[:k]), "\r\n")
			status = clip(line, 60)
		}
		n += int64(k)
		if err != nil {
			if errors.Is(err, io.EOF) && n > 0 {
				break // the whole answer, shorter than min_bytes
			}
			stage := "data"
			if n == 0 {
				stage = "handshake"
				err = fmt.Errorf("no answer to the request: %w", err)
			} else {
				err = fmt.Errorf("data stopped after %d bytes: %w", n, err)
			}
			f := reachFail(ctx, stage, n, err)
			if status != "" {
				f.Info["status"] = status
			}
			return f
		}
		if want <= 0 {
			break
		}
	}
	return Result{Bytes: n, Phases: map[string]float64{"ttfb": ms(ttfb), "data": ms(time.Since(start))},
		Info: map[string]string{"status": status, "bytes": strconv.FormatInt(n, 10)}}
}

// reachTLSClient does the TLS handshake with a browser's ClientHello: DPI
// treats Go's own hello differently from the ones real clients send.
// tlsVerify asks browserTLS to check the certificate.
type tlsVerify struct{ Roots *x509.CertPool }

func reachTLSClient(ctx context.Context, conn net.Conn, sni, hello string) (net.Conn, error) {
	return browserTLS(ctx, conn, sni, hello, nil)
}

// browserTLS is a TLS client with a browser's hello. With verify nil the
// certificate is not checked (reachability: Reality nodes show someone
// else's); otherwise the chain is checked against verify.Roots (nil: the
// system's) and the host name against sni.
func browserTLS(ctx context.Context, conn net.Conn, sni, hello string, verify *tlsVerify) (net.Conn, error) {
	insecure := verify == nil
	var roots *x509.CertPool
	if verify != nil {
		roots = verify.Roots
	}
	if hello == "go" {
		tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: insecure, RootCAs: roots}) //nolint:gosec // only reachability runs skip it
		return tc, tc.HandshakeContext(ctx)
	}
	id := utls.HelloChrome_Auto
	switch hello {
	case "firefox":
		id = utls.HelloFirefox_Auto
	case "safari":
		id = utls.HelloSafari_Auto
	}
	// The browser hellos offer h2; this GET speaks HTTP/1.1, so the ALPN of
	// the preset is narrowed before it is applied.
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if a, ok := ext.(*utls.ALPNExtension); ok {
			a.AlpnProtocols = []string{"http/1.1"}
		}
	}
	u := utls.UClient(conn, &utls.Config{ServerName: sni, InsecureSkipVerify: insecure, RootCAs: roots}, utls.HelloCustom) //nolint:gosec // only reachability runs skip it: Reality nodes show someone else's certificate
	if err := u.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return u, u.HandshakeContext(ctx)
}
