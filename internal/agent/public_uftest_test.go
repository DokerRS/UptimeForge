//go:build uftest

// Tests that need a "public" server on loopback (checks.TreatAsPublicForTest):
// go test -tags uftest ./internal/agent/

package agent

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

// A redirect is a new dial: from a public first hop to loopback it is
// refused, even when the spec lets redirects be followed (an older hub).
func TestAgentRefusesRedirectToPrivateOnPublicRun(t *testing.T) {
	inner, hits := countingListener(t)
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+inner+"/", http.StatusFound)
	}))
	defer outer.Close()
	defer checks.TreatAsPublicForTest(netip.MustParseAddrPort(strings.TrimPrefix(outer.URL, "http://")))()
	a := runAgent(t)
	res := publicRunOn(t, a, checks.Spec{ID: "p", Type: "http", HTTP: &checks.HTTPParams{URL: outer.URL + "/"}}, true)
	settle()
	if res.Status != checks.Down || res.Reason != "refused" || hits.Load() != 0 {
		t.Fatalf("redirect to loopback: %+v, %d connections", res, hits.Load())
	}
}
