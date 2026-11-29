package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"

	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	settingAPITokens   = "api_tokens"
	settingTokensUsed  = "api_tokens_used" // map[id]time, written at most once a minute per token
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

// apiTokenState is the in-process guard for token settings. The hub is a
// single instance and settings are read-modify-write everywhere, so a mutex
// per App is the whole story; there is no DB-level atomicity. The request
// path never writes the token list: last-used times live in their own
// setting, so a stale read cannot bring a revoked token back.
//
// The request path reads from memory: the token list is loaded once into
// byHash (under mu, so no write is missed) and dropped on every create and
// revoke, so a flood of made-up tokens costs no database read and takes no
// write lock. Every write to tokens goes through this App (one hub).
type apiTokenState struct {
	mu       sync.Mutex // token list and last-used times: load and write under it
	locKeyMu sync.Mutex // first creation of the location key
	locKey   []byte     // the location key once known (locKeyMu)

	cacheMu sync.RWMutex
	byHash  map[string]storedToken // nil: not loaded
	used    map[string]time.Time   // last-used times as last loaded or written

	now func() time.Time // tests replace it
}

func (s *apiTokenState) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// invalidate drops the cached list: the next lookup loads it again.
// Callers hold mu.
func (s *apiTokenState) invalidate() {
	s.cacheMu.Lock()
	s.byHash, s.used = nil, nil
	s.cacheMu.Unlock()
}

// lookup is the cached token with this hash and its last-used time; loaded
// false means the cache is empty.
func (s *apiTokenState) lookup(hash string) (t storedToken, last time.Time, found, loaded bool) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	if s.byHash == nil {
		return storedToken{}, time.Time{}, false, false
	}
	t, found = s.byHash[hash]
	last, seen := s.used[t.ID]
	if !seen {
		last = t.LastUsed
	}
	return t, last, found, true
}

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

func (a *App) loadUsed(ctx context.Context) (map[string]time.Time, error) {
	used := map[string]time.Time{}
	if _, err := a.Store.GetSetting(ctx, settingTokensUsed, &used); err != nil {
		return nil, err
	}
	if used == nil {
		used = map[string]time.Time{}
	}
	return used, nil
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

	a.apiTokens.mu.Lock()
	defer a.apiTokens.mu.Unlock()
	defer a.apiTokens.invalidate()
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
func (a *App) APITokens(ctx context.Context) ([]APIToken, error) {
	a.apiTokens.mu.Lock()
	defer a.apiTokens.mu.Unlock()
	list, err := a.loadTokens(ctx)
	if err != nil {
		return nil, err
	}
	used, err := a.loadUsed(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]APIToken, 0, len(list))
	for _, s := range list {
		t := s.token()
		t.Hash = ""
		if u, ok := used[s.ID]; ok {
			t.LastUsed = u
		}
		out = append(out, t)
	}
	return out, nil
}

func (a *App) RevokeAPIToken(ctx context.Context, id string) error {
	a.apiTokens.mu.Lock()
	defer a.apiTokens.mu.Unlock()
	defer a.apiTokens.invalidate()
	list, err := a.loadTokens(ctx)
	if err != nil {
		return err
	}
	for i, s := range list {
		if s.ID == id {
			list = append(list[:i], list[i+1:]...)
			if err := a.Store.PutSetting(ctx, settingAPITokens, list); err != nil {
				return err
			}
			used, err := a.loadUsed(ctx)
			if err != nil {
				return err
			}
			if _, ok := used[id]; ok {
				delete(used, id)
				return a.Store.PutSetting(ctx, settingTokensUsed, used)
			}
			return nil
		}
	}
	return ErrNotFound
}

// AuthAPIToken finds the token whose hash matches raw. The list is read from
// the database once and then answered from memory (see apiTokenState).
// LastUsed is written at most once a minute so a busy client does not
// rewrite the row per request. A storage failure is an error; an unknown,
// revoked or malformed token is (zero, false, nil).
func (a *App) AuthAPIToken(ctx context.Context, raw string) (APIToken, bool, error) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return APIToken{}, false, nil
	}
	st := &a.apiTokens
	hash := hashToken(raw)
	s, last, found, loaded := st.lookup(hash)
	if !loaded {
		if err := a.loadTokenCache(ctx); err != nil {
			return APIToken{}, false, err
		}
		s, last, found, _ = st.lookup(hash)
	}
	if !found {
		return APIToken{}, false, nil
	}
	if now := st.clock().UTC(); now.Sub(last) >= lastUsedEvery {
		last = a.touchToken(ctx, s.ID, now)
	}
	t := s.token()
	t.Hash, t.LastUsed = "", last
	return t, true, nil
}

// loadTokenCache fills the cache from the database unless it is filled.
func (a *App) loadTokenCache(ctx context.Context) error {
	st := &a.apiTokens
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, _, _, loaded := st.lookup(""); loaded {
		return nil
	}
	list, err := a.loadTokens(ctx)
	if err != nil {
		return err
	}
	used, err := a.loadUsed(ctx)
	if err != nil {
		return err
	}
	byHash := make(map[string]storedToken, len(list))
	for _, s := range list {
		byHash[s.Hash] = s
	}
	st.cacheMu.Lock()
	st.byHash, st.used = byHash, used
	st.cacheMu.Unlock()
	return nil
}

// touchToken records that token id was used at now and returns its
// last-used time. Nothing is written for a token the cache no longer has
// (revoked meanwhile, or the list changed: the next lookup writes), nor
// when another request wrote within the minute. A failed write is logged
// and not retried for the minute.
func (a *App) touchToken(ctx context.Context, id string, now time.Time) time.Time {
	st := &a.apiTokens
	st.mu.Lock()
	defer st.mu.Unlock()
	st.cacheMu.RLock()
	live := false
	for _, s := range st.byHash {
		if s.ID == id {
			live = true
			break
		}
	}
	last, seen := st.used[id]
	used := maps.Clone(st.used)
	st.cacheMu.RUnlock()
	if !live || seen && now.Sub(last) < lastUsedEvery {
		if seen {
			return last
		}
		return now
	}
	if used == nil {
		used = map[string]time.Time{}
	}
	used[id] = now
	if err := a.Store.PutSetting(ctx, settingTokensUsed, used); err != nil {
		a.Log.Warn("api tokens: last used", "err", err)
	}
	st.cacheMu.Lock()
	if st.byHash != nil {
		st.used = used
	}
	st.cacheMu.Unlock()
	return now
}

// LocationKey is the secret behind public location ids: 32 random bytes made
// once and kept in settings, and in memory once read.
func (a *App) LocationKey(ctx context.Context) ([]byte, error) {
	a.apiTokens.locKeyMu.Lock()
	defer a.apiTokens.locKeyMu.Unlock()
	if k := a.apiTokens.locKey; k != nil {
		return slices.Clone(k), nil
	}
	var enc string
	found, err := a.Store.GetSetting(ctx, settingLocationKey, &enc)
	if err != nil {
		return nil, err
	}
	if found {
		if k, err := base64.RawURLEncoding.DecodeString(enc); err == nil && len(k) == 32 {
			a.apiTokens.locKey = slices.Clone(k)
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
	a.apiTokens.locKey = slices.Clone(k)
	return k, nil
}
