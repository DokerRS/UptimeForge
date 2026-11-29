package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testToken = "uf_faketoken"

// newTestAPI starts a fake hub and checks method, path, auth and exact body
// before handing the request to h.
func newTestAPI(t *testing.T, method, path, wantBody string, h http.HandlerFunc) *API {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method || r.URL.Path != path {
			t.Errorf("request = %s %s, want %s %s", r.Method, r.URL.Path, method, path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("Authorization = %q", got)
		}
		if method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			if string(b) != wantBody {
				t.Errorf("body = %s, want %s", b, wantBody)
			}
			if ct := r.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return &API{URL: srv.URL, Token: testToken}
}

func TestLocations(t *testing.T) {
	api := newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"locations":[
{"id":"p_1","kind":"checker","country":"ru","asn":"as12389","isp":"rostelecom","region":"Moscow","secrets":true,"online":true,
 "via":{"country":"es","asn":"as57169","org":"H2NEXUS LTD","isp":"h2nexus","at":"2026-11-28T09:12:44Z"}},
{"id":"p_2","kind":"hub","country":"de","asn":"as24940","isp":"hetzner-online","secrets":false,"online":false}]}`)
	})
	got, err := api.Locations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d", len(got))
	}
	a := got[0]
	if a.ID != "p_1" || a.Kind != "checker" || a.Country != "ru" || a.ASN != "as12389" || a.ISP != "rostelecom" ||
		a.Region != "Moscow" || !a.Secrets || !a.Online {
		t.Errorf("loc0 = %+v", a)
	}
	if a.Via == nil || *a.Via != (Net{Country: "es", ASN: "as57169", Org: "H2NEXUS LTD", ISP: "h2nexus"}) {
		t.Errorf("via = %+v", a.Via)
	}
	if b := got[1]; b.Via != nil || b.Kind != "hub" || b.Online || b.Secrets {
		t.Errorf("loc1 = %+v", b)
	}
}

func TestDetect(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/detect", `{"target":"https://example.com/"}`, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"type":"http","display":"https://example.com/","secret":true,"locations":["p_1","p_2"]}`)
	})
	got, err := api.Detect(context.Background(), "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "http" || got.Display != "https://example.com/" || !got.Secret ||
		strings.Join(got.Locations, ",") != "p_1,p_2" {
		t.Errorf("detected = %+v", got)
	}
}

const streamBody = `{"check":{"type":"http","display":"https://example.com/"},"locations":["p_1","p_2"]}
{"location":"p_2","status":"up","ms":87,"reason":""}
{"location":"p_1","status":"down","reason":"timeout","detail":"context deadline exceeded"}
{"done":true}
`

func TestCheckStreamsLinesInOrder(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"https://example.com/","locations":["p_1","p_2"]}`,
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			io.WriteString(w, streamBody)
		})
	var lines []Line
	done, err := api.Check(context.Background(), "https://example.com/", []string{"p_1", "p_2"}, func(l Line) { lines = append(lines, l) })
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	want := []Line{
		{Location: "p_2", Status: "up", MS: 87},
		{Location: "p_1", Status: "down", Reason: "timeout", Detail: "context deadline exceeded"},
	}
	if len(lines) != len(want) || lines[0] != want[0] || lines[1] != want[1] {
		t.Errorf("lines = %+v", lines)
	}
}

func TestCheckNilIDsMeansAll(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"1.1.1.1:443","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{\"done\":true}\n") })
	done, err := api.Check(context.Background(), "1.1.1.1:443", nil, func(Line) { t.Error("unexpected line") })
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
}

func TestCheckEOFWithoutDone(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"check":{"type":"tcp","display":"a.b:1"},"locations":["p_1"]}`+"\n"+`{"location":"p_1","status":"up","ms":5,"reason":""}`+"\n")
		})
	n := 0
	done, err := api.Check(context.Background(), "a.b:1", nil, func(Line) { n++ })
	if err != nil || done || n != 1 {
		t.Errorf("done=%v err=%v lines=%d", done, err, n)
	}
}

func TestCheckLastLineWithoutNewline(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"done":true}`) })
	done, err := api.Check(context.Background(), "a.b:1", nil, func(Line) {})
	if err != nil || !done {
		t.Errorf("done=%v err=%v", done, err)
	}
}

func TestCheckLongLine(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"location":"p_1","status":"down","detail":"`+strings.Repeat("x", 60<<10)+`"}`+"\n{\"done\":true}\n")
		})
	var got Line
	done, err := api.Check(context.Background(), "a.b:1", nil, func(l Line) { got = l })
	if err != nil || !done || len(got.Detail) != 60<<10 {
		t.Errorf("done=%v err=%v detail=%d", done, err, len(got.Detail))
	}
}

func TestCheckCancelStopsStream(t *testing.T) {
	release := make(chan struct{})
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"location":"p_1","status":"up","reason":""}`+"\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := make(chan error, 1)
	go func() {
		_, err := api.Check(ctx, "a.b:1", nil, func(Line) { cancel() })
		res <- err
	}()
	select {
	case err := <-res:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Check did not return after cancel")
	}
}

func TestRateLimited(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{{"7", 7 * time.Second}, {"", 30 * time.Second}, {"soon", 30 * time.Second}} {
		api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
			func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(429)
				io.WriteString(w, `{"error":"too many runs for this token, see Retry-After"}`)
			})
		_, err := api.Check(context.Background(), "a.b:1", nil, func(Line) {})
		var rl *RateLimited
		if !errors.As(err, &rl) || rl.After != tc.want {
			t.Errorf("header %q: err = %v, want RateLimited{%v}", tc.header, err, tc.want)
		}
	}
}

func TestAPIErrorClassification(t *testing.T) {
	cases := []struct {
		msg                                          string
		hysteria, refused, notUnderstood, noLocation bool
	}{
		{"target host could not be determined", true, false, false, false},
		{"Target Host could not be determined", true, false, false, false},
		{"target is not a public address or could not be resolved", false, true, false, false},
		{"target not understood: send a share link (vless://, vmess://, trojan://, ss://, hy2://), an http(s) URL, a tg://proxy link or host:port", false, false, true, false},
		{"no location can run this check now", false, false, false, true},
		{"locations: unknown id", false, false, false, false},
	}
	for _, tc := range cases {
		api := newTestAPI(t, "POST", "/api/v1/public/detect", `{"target":"x"}`, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"`+tc.msg+`"}`)
		})
		_, err := api.Detect(context.Background(), "x")
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != 400 || ae.Message != tc.msg {
			t.Fatalf("%q: err = %#v", tc.msg, err)
		}
		if ae.IsHysteria() != tc.hysteria || ae.IsRefusedAddr() != tc.refused ||
			ae.IsNotUnderstood() != tc.notUnderstood || ae.IsNoLocation() != tc.noLocation {
			t.Errorf("%q classified wrong: %v %v %v %v", tc.msg, ae.IsHysteria(), ae.IsRefusedAddr(), ae.IsNotUnderstood(), ae.IsNoLocation())
		}
	}
}

func TestClassificationOnlyFor400(t *testing.T) {
	e := &APIError{Status: 500, Message: "no location can run this check now"}
	if e.IsNoLocation() {
		t.Error("500 must not classify")
	}
}

func TestUnavailable(t *testing.T) {
	for _, status := range []int{401, 503} {
		api := newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"x"}`)
		})
		if _, err := api.Locations(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Errorf("status %d: err = %v", status, err)
		}
	}
}

func TestConnectionRefusedIsUnavailable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	api := &API{URL: "http://" + addr, Token: testToken}
	if _, err := api.Locations(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Locations err = %v", err)
	}
	if _, err := api.Check(context.Background(), "a.b:1", nil, func(Line) {}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Check err = %v", err)
	}
}

func TestErrorBodyIsCapped(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/detect", `{"target":"x"}`, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"`+strings.Repeat("a", 1<<20)+`"}`)
	})
	_, err := api.Detect(context.Background(), "x")
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v", err)
	}
	if len(ae.Message) > 64<<10 {
		t.Errorf("message length %d exceeds cap", len(ae.Message))
	}
}

func TestNonJSONErrorBody(t *testing.T) {
	api := newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		io.WriteString(w, "bad gateway")
	})
	_, err := api.Locations(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 502 || ae.Message != "bad gateway" {
		t.Errorf("err = %#v", err)
	}
}

func TestShortCallTimeoutIsUnavailable(t *testing.T) {
	old := requestTimeout
	requestTimeout = 100 * time.Millisecond
	defer func() { requestTimeout = old }()
	release := make(chan struct{})
	api := newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	_, err := api.Locations(context.Background())
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
	// The caller's own cancellation still surfaces as ctx.Err().
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := api.Locations(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled caller: err = %v", err)
	}
}

func TestCheckCancelWhileScanBlocked(t *testing.T) {
	release := make(chan struct{})
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"check":{"type":"tcp","display":"a.b:1"},"locations":["p_1"]}`+"\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(150*time.Millisecond, cancel)
	start := time.Now()
	done, err := api.Check(ctx, "a.b:1", nil, func(Line) { t.Error("unexpected line") })
	if done || !errors.Is(err, context.Canceled) {
		t.Errorf("done=%v err=%v", done, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("returned after %v, want < 1s", d)
	}
}

func TestCheckReadErrorMidStream(t *testing.T) {
	api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
		func(w http.ResponseWriter, r *http.Request) {
			// Promise more bytes than are sent: the client sees an unexpected EOF.
			w.Header().Set("Content-Length", "100000")
			io.WriteString(w, `{"location":"p_1","status":"up","reason":""}`+"\n")
		})
	n := 0
	done, err := api.Check(context.Background(), "a.b:1", nil, func(Line) { n++ })
	if done || !errors.Is(err, ErrUnavailable) || n != 1 {
		t.Errorf("done=%v err=%v lines=%d", done, err, n)
	}
}

func TestCheckStatusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		msg    string
	}{{400, "no location can run this check now"}, {503, "try later"}} {
		api := newTestAPI(t, "POST", "/api/v1/public/checks", `{"target":"a.b:1","locations":"all"}`,
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				io.WriteString(w, `{"error":"`+tc.msg+`"}`)
			})
		_, err := api.Check(context.Background(), "a.b:1", nil, func(Line) {})
		if tc.status == 503 {
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("503: err = %v", err)
			}
			continue
		}
		var ae *APIError
		if !errors.As(err, &ae) || !ae.IsNoLocation() {
			t.Errorf("400: err = %#v", err)
		}
	}
}

func TestRetryAfterCappedAndMessageTruncated(t *testing.T) {
	api := newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "999999")
		w.WriteHeader(429)
	})
	_, err := api.Locations(context.Background())
	var rl *RateLimited
	if !errors.As(err, &rl) || rl.After != time.Hour {
		t.Errorf("err = %v, want RateLimited{1h}", err)
	}
	api = newTestAPI(t, "GET", "/api/v1/public/locations", "", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"`+strings.Repeat("a", 5000)+`"}`)
	})
	_, err = api.Locations(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || len(ae.Message) != 512 {
		t.Errorf("err = %#v", err)
	}
}
