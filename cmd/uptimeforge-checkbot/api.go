package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Client for the hub's public Checks API (docs/api-contract.md).

const (
	apiBase = "/api/v1/public"

	// maxErrorBody caps what we read from an error answer.
	maxErrorBody = 64 << 10
	// maxStreamLine is the longest NDJSON line we accept. The hub's lines are
	// far shorter (detail is at most 120 characters); this is a safety net.
	maxStreamLine = 64 << 10
	// maxJSONBody caps the decoded answer of /locations and /detect.
	maxJSONBody = 4 << 20

	// defaultRetryAfter is used when a 429 carries no usable Retry-After.
	defaultRetryAfter = 30 * time.Second
)

// requestTimeout bounds the short calls (/locations, /detect). The streaming
// /checks call has no overall timeout: ctx bounds it. A var so tests can
// shorten it.
var requestTimeout = 20 * time.Second

const (
	// maxRetryAfter caps a hub-supplied Retry-After.
	maxRetryAfter = time.Hour
	// maxMessage caps APIError.Message.
	maxMessage = 512
)

type Net struct {
	Country string `json:"country"`
	ASN     string `json:"asn"`
	Org     string `json:"org"`
	ISP     string `json:"isp"`
}

type Location struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Country string `json:"country"`
	ASN     string `json:"asn"`
	ISP     string `json:"isp"`
	Region  string `json:"region"`
	Via     *Net   `json:"via"`
	Secrets bool   `json:"secrets"`
	Online  bool   `json:"online"`
}

type Detected struct {
	Type      string   `json:"type"`
	Display   string   `json:"display"`
	Secret    bool     `json:"secret"`
	Locations []string `json:"locations"`
}

// Line is one answer of a check point. Done is never set on lines passed to
// the callback of Check; the end of a run is reported by its return value.
type Line struct {
	Location string `json:"location"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail"`
	MS       int    `json:"ms"`
	Done     bool   `json:"done"`
}

type API struct {
	URL, Token string
	HTTP       *http.Client
}

// ErrUnavailable means the hub could not be used right now: the network
// failed, the hub answered 503, or it rejected the token (401).
var ErrUnavailable = errors.New("checks API unavailable")

// RateLimited is a 429; After is how long to wait.
type RateLimited struct{ After time.Duration }

func (e *RateLimited) Error() string { return "checks API: rate limited, retry in " + e.After.String() }

// APIError is any other non-200 answer. Message is the hub's {"error"} text,
// kept so a 400 can be classified.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("checks API: status %d: %s", e.Status, e.Message)
}

// The hub's exact 400 messages (docs/api-contract.md), matched by prefix.
func (e *APIError) is400(prefix string) bool {
	return e.Status == http.StatusBadRequest &&
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.Message)), prefix)
}

// IsHysteria: Hysteria links are refused as "host could not be determined".
func (e *APIError) IsHysteria() bool { return e.is400("target host could not be determined") }

// IsRefusedAddr: private, unresolvable or otherwise refused address.
func (e *APIError) IsRefusedAddr() bool {
	return e.is400("target is not a public address or could not be resolved")
}

func (e *APIError) IsNotUnderstood() bool { return e.is400("target not understood") }

func (e *APIError) IsNoLocation() bool { return e.is400("no location can run this check now") }

// newHTTPClient has timeouts for dialing, TLS and response headers but no
// overall timeout, so the long /checks stream is bounded by ctx only.
func newHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}}
}

func (a *API) client() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return defaultHTTP
}

var defaultHTTP = newHTTPClient()

// do sends a request and maps every non-200 answer to a typed error. On
// success the caller owns resp.Body. Transport errors become ErrUnavailable
// (their text carries the hub URL, which is of no use to callers), except a
// cancelled ctx, which is returned as is.
func (a *API) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.URL, "/")+apiBase+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusServiceUnavailable:
		return nil, ErrUnavailable
	case http.StatusTooManyRequests:
		after := defaultRetryAfter
		if n, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && n > 0 {
			after = time.Duration(n) * time.Second
		}
		if after > maxRetryAfter {
			after = maxRetryAfter
		}
		return nil, &RateLimited{After: after}
	}
	var e struct {
		Error string `json:"error"`
	}
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	if len(msg) > maxMessage {
		msg = strings.ToValidUTF8(msg[:maxMessage], "")
	}
	return nil, &APIError{Status: resp.StatusCode, Message: msg}
}

// getJSON runs a short call and decodes its answer into out. The call's own
// timeout is a hub problem (ErrUnavailable); only the caller's ctx ending is
// returned as ctx.Err().
func (a *API) getJSON(ctx context.Context, method, path string, body, out any) error {
	tctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	err := a.getJSONCtx(tctx, method, path, body, out)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ErrUnavailable
	}
	return err
}

func (a *API) getJSONCtx(ctx context.Context, method, path string, body, out any) error {
	resp, err := a.do(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBody)).Decode(out); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (a *API) Locations(ctx context.Context) ([]Location, error) {
	var out struct {
		Locations []Location `json:"locations"`
	}
	if err := a.getJSON(ctx, http.MethodGet, "/locations", nil, &out); err != nil {
		return nil, err
	}
	return out.Locations, nil
}

func (a *API) Detect(ctx context.Context, target string) (Detected, error) {
	var out Detected
	err := a.getJSON(ctx, http.MethodPost, "/detect", map[string]string{"target": target}, &out)
	return out, err
}

// Check runs the check and calls each for every answer line, in arrival
// order. done reports whether the stream ended with {"done":true}. A cut
// stream returns (false, nil) on a clean EOF and (false, ErrUnavailable) on a
// read error; a cancelled caller ctx returns (false, ctx.Err()). ids nil or
// empty means all.
func (a *API) Check(ctx context.Context, target string, ids []string, each func(Line)) (done bool, err error) {
	var locs any = "all"
	if len(ids) > 0 {
		locs = ids
	}
	resp, err := a.do(ctx, http.MethodPost, "/checks", struct {
		Target    string `json:"target"`
		Locations any    `json:"locations"`
	}{target, locs})
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), maxStreamLine)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var l Line
		if err := json.Unmarshal(raw, &l); err != nil {
			return false, errors.New("checks API: malformed stream line")
		}
		switch {
		case l.Done:
			return true, nil
		case l.Location == "": // the header line
		default:
			each(l)
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return false, ErrUnavailable
	}
	return false, nil
}
