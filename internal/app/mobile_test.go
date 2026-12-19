package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The exit address comes from the first service that answers with one: a
// Cloudflare trace, then plain-text services.
func TestExitIP(t *testing.T) {
	trace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fl=1\nh=www.cloudflare.com\nip=::ffff:85.140.1.2\nloc=RU\n")
	}))
	defer trace.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer broken.Close()
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<html>blocked</html>") }))
	defer junk.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "2a00:1fa0::1\n") }))
	defer plain.Close()

	old := exitURLs
	defer func() { exitURLs = old }()
	dial := (&net.Dialer{}).DialContext
	ctx := context.Background()

	exitURLs = []string{trace.URL}
	if ip, err := exitIP(ctx, dial); err != nil || ip.String() != "85.140.1.2" {
		t.Fatalf("trace: %v %v", ip, err)
	}
	exitURLs = []string{broken.URL, junk.URL, plain.URL}
	if ip, err := exitIP(ctx, dial); err != nil || ip.String() != "2a00:1fa0::1" {
		t.Fatalf("fallback: %v %v", ip, err)
	}
	exitURLs = []string{broken.URL, junk.URL}
	if _, err := exitIP(ctx, dial); err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("all failed: %v", err)
	}
	// A proxy that refuses: the error names the kind, not the proxy.
	refuse := func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errString("socks connect tcp 10.9.9.9:1080->x: connection refused")}
	}
	exitURLs = []string{trace.URL}
	_, err := exitIP(ctx, refuse)
	if err == nil || strings.Contains(err.Error(), "10.9.9.9") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("refused: %v", err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
