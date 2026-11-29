package hub

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"slices"
)

// Location kinds.
const (
	LocationChecker = "checker"
	LocationHub     = "hub"
)

// Location is a check point as the public API shows it: where it is, never
// whose it is. ID is derived from the probe id with a secret key (see
// locationID), so it is stable but tells nothing about the probe.
type Location struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Country string `json:"country"`
	ASN     string `json:"asn"`
	ISP     string `json:"isp"`
	Region  string `json:"region,omitempty"`
	// Via is the foreign exit of a checker whose router sends foreign
	// traffic through a VPN (NetworkView.Via), without its address.
	Via     *NetworkView `json:"via,omitempty"`
	Secrets bool         `json:"secrets"`
	Online  bool         `json:"online"`

	probe string
}

// locationID is "p_" and the first 16 characters of the base64url
// HMAC-SHA256 of the probe id under key.
func locationID(key []byte, probeID string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(probeID))
	return "p_" + base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:16]
}

// Locations lists the public check points: the checker agents, and the hub's
// own (local) probe when withHub. Our servers and proxy probes are never
// listed. Sorted by country, then operator, then id.
func (h *Hub) Locations(key []byte, withHub bool) []Location {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []Location
	for _, id := range h.probeOrder {
		p := h.probes[id]
		if p == nil {
			continue
		}
		var kind string
		switch {
		case p.cfg.Local && withHub:
			kind = LocationHub
		case p.cfg.Checker() && !p.cfg.Virtual():
			kind = LocationChecker
		default:
			continue
		}
		var via *NetworkView
		if n := p.network; kind == LocationChecker && n != nil && n.Via != nil {
			v := *n.Via
			v.IP, v.Reported = "", false
			via = &v
		}
		l := p.cfg.Labels
		out = append(out, Location{
			ID: locationID(key, id), Kind: kind,
			Country: l["country"], ASN: l["asn"], ISP: l["isp"], Region: l["region"], Via: via,
			Secrets: kind == LocationHub || p.cfg.Trusted,
			Online:  p.runner != nil || p.conn != nil,
			probe:   id,
		})
	}
	slices.SortFunc(out, func(a, b Location) int {
		return cmp.Or(cmp.Compare(a.Country, b.Country), cmp.Compare(a.ISP, b.ISP), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// ProbeOfLocation resolves a location id to its probe, for the points
// Locations(key, true) lists only.
func (h *Hub) ProbeOfLocation(key []byte, id string) (string, bool) {
	for _, l := range h.Locations(key, true) {
		if hmac.Equal([]byte(l.ID), []byte(id)) {
			return l.probe, true
		}
	}
	return "", false
}
