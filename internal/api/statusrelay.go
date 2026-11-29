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
	// Pages go one by one, each within the pusher's 10 s.
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	st, err := s.app.TestStatusRelay(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}
