package remnawave

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePanel answers the antifraud endpoints the way Remnawave 3.4 does.
type fakePanel struct {
	mu      sync.Mutex
	calls   []string // "METHOD path body"
	polls   int      // GETs of a job before it completes
	failJob bool
}

func (f *fakePanel) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		f.mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/connections/by-node/node-1":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"response":{"jobId":"job-1"}}`)
		case r.Method == "GET" && r.URL.Path == "/api/connections/by-node/job-1":
			f.mu.Lock()
			f.polls++
			done := f.polls >= 2
			f.mu.Unlock()
			if f.failJob {
				fmt.Fprint(w, `{"response":{"isCompleted":true,"isFailed":true,"result":null}}`)
				return
			}
			if !done {
				fmt.Fprint(w, `{"response":{"isCompleted":false,"isFailed":false,"result":null}}`)
				return
			}
			fmt.Fprint(w, `{"response":{"isCompleted":true,"isFailed":false,"result":{"success":true,"nodeUuid":"node-1","users":[
				{"userId":7,"ips":[{"ip":"83.149.47.17","lastSeen":"2026-11-20T09:56:11.000Z"},{"ip":"2a00:1fa0::1","lastSeen":"2026-11-22T09:56:11.000Z"}]},
				{"userId":9,"ips":[{"ip":"5.6.7.8","lastSeen":"2026-11-22T09:56:11.000Z"}]}]}}}`)
		case r.Method == "GET" && r.URL.Path == "/api/users":
			start := r.URL.Query().Get("start")
			if r.URL.Query().Get("size") != "1000" {
				t.Errorf("page size %q", r.URL.Query().Get("size"))
			}
			if start == "0" {
				fmt.Fprint(w, `{"response":{"total":2,"users":[{"id":7,"uuid":"u7","username":"saveoleshki","telegramId":8620400077,"status":"ACTIVE","tag":null,"hwidDeviceLimit":1,"createdAt":"2026-11-20T10:00:00.000Z","expireAt":"2026-11-27T10:00:00.000Z","trafficLimitBytes":32212254720,
					"vlessUuid":"11111111-2222-3333-4444-555555555555","trojanPassword":"trojan-secret","ssPassword":"ss-secret","subscriptionUrl":"https://sub.example/s3cr3t"}]}}`)
				return
			}
			fmt.Fprint(w, `{"response":{"total":2,"users":[{"id":9,"username":"bob","telegramId":null,"status":"DISABLED","tag":"WHITELIST","hwidDeviceLimit":null,"createdAt":"2026-01-02T03:04:05Z","expireAt":null,"trafficLimitBytes":null,"vlessUuid":"x"}]}}`)
		case r.Method == "GET" && r.URL.Path == "/api/subscription-settings":
			fmt.Fprint(w, `{"response":{"uuid":"s","hwidSettings":{"enabled":true,"fallbackDeviceLimit":5,"maxDevicesAnnounce":null}}}`)
		case r.Method == "POST" && (r.URL.Path == "/api/users/7/actions/disable" || r.URL.Path == "/api/users/7/actions/enable"):
			fmt.Fprint(w, `{"response":{"id":7,"status":"DISABLED","vlessUuid":"leak"}}`)
		case r.Method == "POST" && r.URL.Path == "/api/connections/drop":
			w.WriteHeader(202)
			fmt.Fprint(w, `{"response":{"eventSent":true}}`)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"message":"no route","errorCode":"X"}`)
		}
	})
}

func TestNodeConnectionsWaitsForTheJob(t *testing.T) {
	f := &fakePanel{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := New(srv.URL, token)
	c.JobPoll = 0
	got, err := c.NodeConnections(context.Background(), "node-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[7]) != 2 || got[7][0].IP != "83.149.47.17" || got[7][1].IP != "2a00:1fa0::1" || got[9][0].IP != "5.6.7.8" ||
		!got[7][0].LastSeen.Equal(time.Date(2026, 11, 20, 9, 56, 11, 0, time.UTC)) {
		t.Fatalf("got %v", got)
	}
	if f.polls != 2 {
		t.Fatalf("polled %d times", f.polls)
	}

	f2 := &fakePanel{failJob: true}
	srv2 := httptest.NewServer(f2.handler(t))
	defer srv2.Close()
	c2 := New(srv2.URL, token)
	c2.JobPoll = 0
	if _, err := c2.NodeConnections(context.Background(), "node-1"); err == nil {
		t.Fatal("a failed job gave no error")
	}
}

func TestAbuseUsersReadsNoSecrets(t *testing.T) {
	f := &fakePanel{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := New(srv.URL, token)
	users, err := c.AbuseUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 {
		t.Fatalf("users %+v", users)
	}
	u := users[0]
	if u.ID != 7 || u.Username != "saveoleshki" || u.TelegramID != 8620400077 || u.Status != "ACTIVE" || u.DeviceLimit == nil || *u.DeviceLimit != 1 {
		t.Fatalf("user 7 %+v", u)
	}
	if !u.CreatedAt.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) || !u.ExpireAt.Equal(time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)) || u.TrafficBytes != 32212254720 {
		t.Fatalf("user 7 dates %+v", u)
	}
	if b := users[1]; !b.ExpireAt.IsZero() || b.TrafficBytes != 0 || !b.CreatedAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("user 9 dates %+v", b)
	}
	if b := users[1]; b.DeviceLimit != nil || b.Tag != "WHITELIST" || b.TelegramID != 0 {
		t.Fatalf("user 9 %+v", b)
	}
	dump, _ := json.Marshal(users)
	for _, secret := range []string{"11111111-2222", "trojan-secret", "ss-secret", "s3cr3t"} {
		if strings.Contains(fmt.Sprintf("%+v", users)+string(dump), secret) {
			t.Fatalf("a secret field was read: %s", secret)
		}
	}
	limit, err := c.FallbackDeviceLimit(context.Background())
	if err != nil || limit != 5 {
		t.Fatalf("fallback %d %v", limit, err)
	}
}

func TestUserActions(t *testing.T) {
	f := &fakePanel{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := New(srv.URL, token)
	ctx := context.Background()
	if err := c.DisableUser(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if err := c.DropUserConnections(ctx, []int64{7}); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableUser(ctx, 7); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"POST /api/users/7/actions/disable",
		`POST /api/connections/drop {"dropBy":{"by":"userIds","userIds":[7]}}`,
		"POST /api/users/7/actions/enable",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(f.calls, "\n"))
	}
	err := c.DisableUser(ctx, 8)
	var ae *APIError
	if err == nil || !strings.Contains(err.Error(), "POST /api/users/8/actions/disable: HTTP 404") || !asAPIError(err, &ae) {
		t.Fatalf("error %v", err)
	}
}

func asAPIError(err error, out **APIError) bool {
	e, ok := err.(*APIError)
	*out = e
	return ok
}

func hwidServer(t *testing.T, total int, failStart string, reqs *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/hwid/devices" {
			w.WriteHeader(404)
			return
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		if r.URL.Query().Get("size") != "1000" {
			t.Errorf("page size %q", r.URL.Query().Get("size"))
		}
		*reqs = append(*reqs, r.URL.Query().Get("start"))
		if r.URL.Query().Get("start") == failStart {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"message":"boom"}`)
			return
		}
		var devs []string
		for i := start; i < total && i < start+1000; i++ {
			if i%2 == 0 {
				devs = append(devs, fmt.Sprintf(`{"hwid":"h%d","userId":%d,"platform":"ios","osVersion":"18","deviceModel":"iPhone","userAgent":"Happ","requestIp":"1.2.3.4","createdAt":"2026-11-20T10:00:00.000Z","updatedAt":"2026-11-21T10:00:00.000Z"}`, i, i))
			} else {
				devs = append(devs, fmt.Sprintf(`{"hwid":"h%d","userId":%d,"platform":null,"osVersion":null,"deviceModel":null,"userAgent":null,"requestIp":null,"createdAt":"2026-11-20T10:00:00Z","updatedAt":"2026-11-21T10:00:00Z"}`, i, i))
			}
		}
		fmt.Fprintf(w, `{"response":{"devices":[%s],"total":%d}}`, strings.Join(devs, ","), total)
	}))
}

func TestHWIDDevicesPages(t *testing.T) {
	var reqs []string
	srv := hwidServer(t, 2300, "", &reqs)
	defer srv.Close()
	got, err := New(srv.URL, token).HWIDDevices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2300 || strings.Join(reqs, ",") != "0,1000,2000" {
		t.Fatalf("devices %d, requests %v", len(got), reqs)
	}
	d := got[0]
	if d.HWID != "h0" || d.UserID != 0 || d.Platform != "ios" || d.OSVersion != "18" || d.Model != "iPhone" || d.UserAgent != "Happ" || d.RequestIP != "1.2.3.4" ||
		!d.CreatedAt.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("device %+v", d)
	}
	if n := got[2299]; n.HWID != "h2299" || n.Platform != "" || n.OSVersion != "" || n.Model != "" || n.UserAgent != "" || n.RequestIP != "" {
		t.Fatalf("nullable device %+v", n)
	}
}

func TestHWIDDevicesFailsWhole(t *testing.T) {
	var reqs []string
	srv := hwidServer(t, 2300, "1000", &reqs)
	defer srv.Close()
	got, err := New(srv.URL, token).HWIDDevices(context.Background())
	if err == nil || got != nil {
		t.Fatalf("got %d devices, err %v", len(got), err)
	}
}

// shortPanel says it has total items but its second page comes back empty:
// the list is partial and must not be taken as complete.
func shortPanel(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := r.URL.Query().Get("start") == "0"
		switch r.URL.Path {
		case "/api/hwid/devices":
			if !first {
				fmt.Fprint(w, `{"response":{"devices":[],"total":1500}}`)
				return
			}
			var devs []string
			for i := 0; i < 1000; i++ {
				devs = append(devs, fmt.Sprintf(`{"hwid":"h%d","userId":%d,"createdAt":"2026-11-20T10:00:00Z"}`, i, i))
			}
			fmt.Fprintf(w, `{"response":{"devices":[%s],"total":1500}}`, strings.Join(devs, ","))
		case "/api/users":
			if !first {
				fmt.Fprint(w, `{"response":{"users":[],"total":1500}}`)
				return
			}
			var users []string
			for i := 0; i < 1000; i++ {
				users = append(users, fmt.Sprintf(`{"id":%d,"username":"u%d","status":"ACTIVE","createdAt":"2026-11-20T10:00:00Z"}`, i, i))
			}
			fmt.Fprintf(w, `{"response":{"users":[%s],"total":1500}}`, strings.Join(users, ","))
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestEarlyEmptyPageIsAnError(t *testing.T) {
	srv := shortPanel(t)
	defer srv.Close()
	c := New(srv.URL, token)
	devs, err := c.HWIDDevices(context.Background())
	if err == nil || devs != nil || !strings.Contains(err.Error(), "1000 of 1500") {
		t.Errorf("devices: got %d, err %v", len(devs), err)
	}
	users, err := c.AbuseUsers(context.Background())
	if err == nil || users != nil || !strings.Contains(err.Error(), "1000 of 1500") {
		t.Fatalf("users: got %d, err %v", len(users), err)
	}
}

// An empty panel is a whole, empty list.
func TestEmptyPanelIsNoError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/users" {
			fmt.Fprint(w, `{"response":{"users":[],"total":0}}`)
			return
		}
		fmt.Fprint(w, `{"response":{"devices":[],"total":0}}`)
	}))
	defer srv.Close()
	c := New(srv.URL, token)
	if d, err := c.HWIDDevices(context.Background()); err != nil || len(d) != 0 {
		t.Fatalf("devices %v %v", d, err)
	}
	if u, err := c.AbuseUsers(context.Background()); err != nil || len(u) != 0 {
		t.Fatalf("users %v %v", u, err)
	}
}
