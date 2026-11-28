package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	settingAPITokens   = "api_tokens"
	settingLocationKey = "api_location_key"
	tokenPrefix        = "uf_"
	lastUsedEvery      = time.Minute
)

// APIToken opens the public Checks API. The raw token is shown once; only its
// SHA-256 is stored.
type APIToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Hash       string    `json:"-"`
	Points     string    `json:"points"` // "checkers" | "checkers+hub"
	Concurrent int       `json:"concurrent"`
	PerHour    int       `json:"per_hour"`
	Secrets    bool      `json:"secrets"`
	Created    time.Time `json:"created"`
	LastUsed   time.Time `json:"last_used"`

	// NoSecrets asks CreateAPIToken for a token without secret checks: Secrets
	// is true by default and a bool cannot tell "unset" from "off".
	NoSecrets bool `json:"-"`
}

// storedToken is the settings-row form: APIToken hides Hash from JSON, the
// row must keep it.
type storedToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Hash       string    `json:"hash"`
	Points     string    `json:"points"`
	Concurrent int       `json:"concurrent"`
	PerHour    int       `json:"per_hour"`
	Secrets    bool      `json:"secrets"`
	Created    time.Time `json:"created"`
	LastUsed   time.Time `json:"last_used"`
}

func (s storedToken) token() APIToken {
	return APIToken{ID: s.ID, Name: s.Name, Hash: s.Hash, Points: s.Points, Concurrent: s.Concurrent,
		PerHour: s.PerHour, Secrets: s.Secrets, Created: s.Created, LastUsed: s.LastUsed}
}

var (
	tokenMu   sync.Mutex // token list read-modify-write
	locKeyMu  sync.Mutex // first creation of the location key
	usedWrite = map[string]time.Time{}
)

func hashToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *App) loadTokens(ctx context.Context) ([]storedToken, error) {
	var list []storedToken
	if _, err := a.Store.GetSetting(ctx, settingAPITokens, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// CreateAPIToken validates t, applies defaults and returns the raw token,
// which cannot be read again.
func (a *App) CreateAPIToken(ctx context.Context, t APIToken) (string, APIToken, error) {
	t.Name = strings.TrimSpace(t.Name)
	if n := utf8.RuneCountInString(t.Name); n < 1 || n > 64 {
		return "", APIToken{}, errors.New("name must be 1 to 64 characters")
	}
	if t.Points == "" {
		t.Points = "checkers"
	}
	if t.Points != "checkers" && t.Points != "checkers+hub" {
		return "", APIToken{}, errors.New("points must be checkers or checkers+hub")
	}
	if t.Concurrent == 0 {
		t.Concurrent = 3
	}
	if t.Concurrent < 1 || t.Concurrent > 20 {
		return "", APIToken{}, errors.New("concurrent must be 1 to 20")
	}
	if t.PerHour == 0 {
		t.PerHour = 60
	}
	if t.PerHour < 1 || t.PerHour > 10000 {
		return "", APIToken{}, errors.New("per_hour must be 1 to 10000")
	}
	t.Secrets = !t.NoSecrets
	t.NoSecrets = false

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", APIToken{}, err
	}
	raw := tokenPrefix + base64.RawURLEncoding.EncodeToString(secret)
	id, err := randHex(6)
	if err != nil {
		return "", APIToken{}, err
	}
	t.ID, t.Hash, t.Created, t.LastUsed = id, hashToken(raw), time.Now().UTC(), time.Time{}

	tokenMu.Lock()
	defer tokenMu.Unlock()
	list, err := a.loadTokens(ctx)
	if err != nil {
		return "", APIToken{}, err
	}
	list = append(list, storedToken{ID: t.ID, Name: t.Name, Hash: t.Hash, Points: t.Points, Concurrent: t.Concurrent,
		PerHour: t.PerHour, Secrets: t.Secrets, Created: t.Created})
	if err := a.Store.PutSetting(ctx, settingAPITokens, list); err != nil {
		return "", APIToken{}, err
	}
	t.Hash = ""
	return raw, t, nil
}

// APITokens lists the tokens without their hashes.
func (a *App) APITokens(ctx context.Context) []APIToken {
	tokenMu.Lock()
	list, err := a.loadTokens(ctx)
	tokenMu.Unlock()
	if err != nil {
		a.Log.Warn("api tokens: load", "err", err)
	}
	out := make([]APIToken, 0, len(list))
	for _, s := range list {
		t := s.token()
		t.Hash = ""
		out = append(out, t)
	}
	return out
}

func (a *App) RevokeAPIToken(ctx context.Context, id string) error {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	list, err := a.loadTokens(ctx)
	if err != nil {
		return err
	}
	for i, s := range list {
		if s.ID == id {
			list = append(list[:i], list[i+1:]...)
			delete(usedWrite, id)
			return a.Store.PutSetting(ctx, settingAPITokens, list)
		}
	}
	return errors.New("token not found")
}

// AuthAPIToken finds the token whose hash matches raw. LastUsed is written at
// most once a minute so a busy client does not rewrite the row per request.
func (a *App) AuthAPIToken(ctx context.Context, raw string) (APIToken, bool) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return APIToken{}, false
	}
	want := []byte(hashToken(raw))
	tokenMu.Lock()
	defer tokenMu.Unlock()
	list, err := a.loadTokens(ctx)
	if err != nil {
		a.Log.Warn("api tokens: load", "err", err)
		return APIToken{}, false
	}
	found := -1
	for i, s := range list {
		if subtle.ConstantTimeCompare(want, []byte(s.Hash)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return APIToken{}, false
	}
	now := time.Now().UTC()
	s := &list[found]
	last := s.LastUsed
	if w := usedWrite[s.ID]; w.After(last) {
		last = w
	}
	if now.Sub(last) >= lastUsedEvery {
		s.LastUsed = now
		if err := a.Store.PutSetting(ctx, settingAPITokens, list); err != nil {
			a.Log.Warn("api tokens: last used", "err", err)
		} else {
			usedWrite[s.ID] = now
		}
	}
	t := s.token()
	t.Hash = ""
	return t, true
}

// LocationKey is the secret behind public location ids: 32 random bytes made
// once and kept in settings.
func (a *App) LocationKey(ctx context.Context) ([]byte, error) {
	locKeyMu.Lock()
	defer locKeyMu.Unlock()
	var enc string
	found, err := a.Store.GetSetting(ctx, settingLocationKey, &enc)
	if err != nil {
		return nil, err
	}
	if found {
		if k, err := base64.RawURLEncoding.DecodeString(enc); err == nil && len(k) == 32 {
			return k, nil
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := a.Store.PutSetting(ctx, settingLocationKey, base64.RawURLEncoding.EncodeToString(k)); err != nil {
		return nil, err
	}
	return k, nil
}
