package api

import (
	"context"
	"net/http"
	"time"
)

// statusRelayState is how the pushes to the status relay go (admins only:
// it names the relay). It never carries the secret.
func (s *Server) statusRelayState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.StatusRelayState())
}

// statusRelayTest pushes every published page now and answers the state
// with each page's result.
func (s *Server) statusRelayTest(w http.ResponseWriter, r *http.Request) {
	// A browser that gives up must not cut a round short halfway through
	// the pages; the round has its own deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	st, err := s.app.TestStatusRelay(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}
