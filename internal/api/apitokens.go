package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
)

// The token routes are for admins: a token opens the public Checks API, so
// whoever mints one decides who may run checks from our check points. The raw
// token is in the answer to the create call and nowhere else.

func (s *Server) apiTokenList(w http.ResponseWriter, r *http.Request) {
	list, err := s.app.APITokens(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	if list == nil {
		list = []app.APIToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) apiTokenCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Points     string `json:"points"`
		Concurrent int    `json:"concurrent"`
		PerHour    int    `json:"per_hour"`
		Secrets    *bool  `json:"secrets"`
	}
	if err := decode(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	raw, item, err := s.app.CreateAPIToken(r.Context(), app.APIToken{
		Name: req.Name, Points: req.Points, Concurrent: req.Concurrent, PerHour: req.PerHour,
		NoSecrets: req.Secrets != nil && !*req.Secrets,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"token": raw, "item": item})
}

func (s *Server) apiTokenRevoke(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, errors.New("want a token id"))
		return
	}
	if err := s.app.RevokeAPIToken(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
