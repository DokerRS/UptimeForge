//go:build uftest

// Tests that need a "public" server on loopback (checks.TreatAsPublicForTest):
// go test -tags uftest ./internal/hub/

package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

// On the hub's own probe a public HTTP run does not follow a redirect to
// loopback (forced off), where an admin run does.
func TestPublicRunOnHubNoRedirect(t *testing.T) {
	h := runningLocHub(t)
	inner, hits := countingListener(t)
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+inner+"/", http.StatusFound)
	}))
	defer outer.Close()
	defer checks.TreatAsPublicForTest(netip.MustParseAddrPort(strings.TrimPrefix(outer.URL, "http://")))()
	spec := checks.Spec{Type: "http", Timeout: checks.Duration(5 * time.Second), HTTP: &checks.HTTPParams{URL: outer.URL + "/"}}
	o := outcomeOf(streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{Public: true}), "hub-own")
	settle()
	if o.Result == nil || hits.Load() != 0 {
		t.Fatalf("public run followed the redirect: %+v, %d connections", o.Result, hits.Load())
	}
	streamAll(context.Background(), h, spec, []string{"hub-own"}, RunOptions{})
	waitHits(t, hits)
	if hits.Load() == 0 {
		t.Fatal("the admin run did not follow the redirect")
	}
}
