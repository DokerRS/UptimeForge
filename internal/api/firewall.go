package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/app"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
)

func (s *Server) getFirewall(w http.ResponseWriter, r *http.Request) {
	v, err := s.app.Firewall(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	if isViewer(r) {
		// Allow lists name the admins' own addresses; agent errors may too.
		v.Settings.Allow = nil
		for i := range v.Servers {
			v.Servers[i].Config = redactFwConfig(v.Servers[i].Config)
			v.Servers[i].State = redactFwState(v.Servers[i].State)
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// redactFwConfig drops a server's allow list (the admins' own addresses)
// for viewers; every endpoint that shows a probe's config uses it.
func redactFwConfig(c *hub.ProbeFirewall) *hub.ProbeFirewall {
	if c == nil {
		return nil
	}
	cc := *c
	cc.Allow = nil
	return &cc
}

// redactFwState hides the agent's error and revert texts, which may name
// addresses, keeping that there was one.
func redactFwState(st *hub.FirewallView) *hub.FirewallView {
	if st == nil || st.Status == nil {
		return st
	}
	cs, ss := *st, *st.Status
	ss.Error, ss.Reverted = redactNote(ss.Error), redactNote(ss.Reverted)
	cs.Status = &ss
	return &cs
}

// redactNote keeps that there was a problem, not its text.
func redactNote(s string) string {
	if s == "" {
		return ""
	}
	return "•••"
}

func (s *Server) putFirewallSettings(w http.ResponseWriter, r *http.Request) {
	var set app.FirewallSettings
	if err := decode(r, &set); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.app.SetFirewallSettings(r.Context(), set); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// updateFirewall fetches lists now: ids (empty: every category, enabled
// or not, so a new one can be tried before it is switched on), force takes
// a list the change check would refuse.
func (s *Server) updateFirewall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs   []string `json:"ids"`
		Force bool     `json:"force"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	var ids []string
	if len(req.IDs) > 0 {
		ids = req.IDs
	}
	got, err := s.app.UpdateFirewall(ctx, ids, true, req.Force)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": got})
}

func (s *Server) firewallServers(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs        []string  `json:"ids"`
		Enabled    bool      `json:"enabled"`
		Categories *[]string `json:"categories"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	var cats []string
	if req.Categories != nil {
		cats = append([]string{}, *req.Categories...)
	}
	if err := s.app.SetServersFirewall(r.Context(), req.IDs, req.Enabled, cats); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// firewallList downloads a category's list in force, one prefix a line.
func (s *Server) firewallList(w http.ResponseWriter, r *http.Request) {
	ps, err := s.app.FirewallPrefixes(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("id")+`.txt"`)
	_, _ = w.Write([]byte(strings.Join(ps, "\n") + "\n"))
}
