package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
)

func trialID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("user"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, errors.New("want a Remnawave user id"))
		return 0, false
	}
	return id, true
}

// panelFail answers a failed panel call: not configured is the caller's 400,
// anything else the panel's 502.
func (s *Server) panelFail(w http.ResponseWriter, err error) {
	var ve *app.ValidationError
	if errors.As(err, &ve) {
		s.fail(w, err)
		return
	}
	writeError(w, http.StatusBadGateway, err)
}

func (s *Server) trialList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.TrialCases(r.Context()))
}

func (s *Server) trialHWID(w http.ResponseWriter, r *http.Request) {
	v, err := s.app.TrialHWID(r.Context(), r.PathValue("hash"))
	if err != nil {
		s.panelFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) trialPreview(w http.ResponseWriter, r *http.Request) {
	v, err := s.app.TrialProfilesPreview(r.Context())
	if err != nil {
		s.panelFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) trialDisable(w http.ResponseWriter, r *http.Request) {
	id, ok := trialID(w, r)
	if !ok {
		return
	}
	if err := s.app.TrialDisable(r.Context(), id); err != nil {
		s.panelFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) trialEnable(w http.ResponseWriter, r *http.Request) {
	id, ok := trialID(w, r)
	if !ok {
		return
	}
	if err := s.app.TrialEnable(r.Context(), id); err != nil {
		s.panelFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) trialAllow(w http.ResponseWriter, r *http.Request) {
	id, ok := trialID(w, r)
	if !ok {
		return
	}
	if err := s.app.AbuseAllow(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
