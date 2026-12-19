package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/store"
)

func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	v, err := s.app.Bans(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// addBans adds addresses (one per line: IP, host, host:port, a CIDR up to
// /24) with the settings of target.
func (s *Server) addBans(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target    bans.Target `json:"target"`
		Addresses []string    `json:"addresses"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if len(req.Addresses) == 0 {
		writeError(w, http.StatusBadRequest, errors.New("no addresses"))
		return
	}
	got, err := s.app.AddBans(r.Context(), req.Target, req.Addresses)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Target.Enabled && len(got) > 0 {
		ids := make([]int64, len(got))
		for i, t := range got {
			ids[i] = t.ID
		}
		_, _ = s.app.RunBansNow(ids)
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": got})
}

func banID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) updateBan(w http.ResponseWriter, r *http.Request) {
	id, err := banID(r)
	if err != nil {
		s.fail(w, store.ErrNotFound)
		return
	}
	var t bans.Target
	if err := decode(r, &t); err != nil {
		s.fail(w, err)
		return
	}
	t.ID = id
	if err := s.app.UpdateBan(r.Context(), t); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

type banIDs struct {
	IDs     []int64 `json:"ids"`
	Enabled *bool   `json:"enabled,omitempty"`
}

func (s *Server) deleteBans(w http.ResponseWriter, r *http.Request) {
	var req banIDs
	if id, err := banID(r); err == nil {
		req.IDs = []int64{id}
	} else if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.app.DeleteBans(r.Context(), req.IDs); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": len(req.IDs)})
}

// enableBans turns scheduled runs of the given addresses on or off.
func (s *Server) enableBans(w http.ResponseWriter, r *http.Request) {
	var req banIDs
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, errors.New("enabled is required"))
		return
	}
	v, err := s.app.Bans(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	n := 0
	for _, row := range v.Targets {
		if !containsID(req.IDs, row.ID) {
			continue
		}
		t := row.Target
		t.Enabled = *req.Enabled
		if err := s.app.UpdateBan(r.Context(), t); err != nil {
			s.fail(w, err)
			return
		}
		n++
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": n})
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func (s *Server) runBans(w http.ResponseWriter, r *http.Request) {
	var req banIDs
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	n, err := s.app.RunBansNow(req.IDs)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"started": n})
}

func (s *Server) banHistory(w http.ResponseWriter, r *http.Request) {
	id, err := banID(r)
	if err != nil {
		s.fail(w, store.ErrNotFound)
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	evs, res, err := s.app.BanHistory(r.Context(), id, days)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": evs, "results": res})
}

func (s *Server) putBanSettings(w http.ResponseWriter, r *http.Request) {
	var set app.BanSettings
	if err := decode(r, &set); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.app.SetBanSettings(r.Context(), set); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, set)
}
