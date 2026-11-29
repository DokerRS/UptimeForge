package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

func TestAPITokenLifecycle(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	raw, tok, err := a.CreateAPIToken(ctx, APIToken{Name: "ci", Points: "checkers+hub", Concurrent: 5, PerHour: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "uf_") || tok.ID == "" || tok.Points != "checkers+hub" || tok.Concurrent != 5 || tok.PerHour != 100 {
		t.Fatalf("raw=%q tok=%+v", raw, tok)
	}
	list, err := a.APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != tok.ID {
		t.Fatalf("list: %+v", list)
	}
	if list[0].Hash != "" {
		t.Fatalf("list exposes hash")
	}
	got, ok, err := a.AuthAPIToken(ctx, raw)
	if err != nil || !ok || got.ID != tok.ID {
		t.Fatalf("auth: %v %+v", ok, got)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw+"x"); ok || err != nil {
		t.Fatal("wrong token accepted")
	}
	for _, bad := range []string{"", "uf_", "uf_!!", "Bearer " + raw} {
		if _, ok, err := a.AuthAPIToken(ctx, bad); ok || err != nil {
			t.Fatalf("malformed %q: ok=%v err=%v", bad, ok, err)
		}
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if l, _ := a.APITokens(ctx); len(l) != 0 {
		t.Fatal("not revoked")
	}
}

func TestRevokedTokenFails(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	raw, tok, err := a.CreateAPIToken(ctx, APIToken{Name: "gone"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); ok || err != nil {
		t.Fatal("revoked token still authenticates")
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err == nil {
		t.Fatal("second revoke should fail")
	}
}

func TestTokenDefaults(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	_, tok, err := a.CreateAPIToken(ctx, APIToken{Name: "d"})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Points != "checkers" || tok.Concurrent != 3 || tok.PerHour != 60 || !tok.Secrets {
		t.Fatalf("defaults: %+v", tok)
	}
	_, off, err := a.CreateAPIToken(ctx, APIToken{Name: "n", NoSecrets: true})
	if err != nil || off.Secrets {
		t.Fatalf("no secrets: %+v %v", off, err)
	}
	for _, bad := range []APIToken{
		{Name: ""}, {Name: strings.Repeat("x", 65)}, {Name: "a", Points: "all"},
		{Name: "a", Concurrent: 21}, {Name: "a", Concurrent: -1}, {Name: "a", PerHour: 10001}, {Name: "a", PerHour: -1},
	} {
		if _, _, err := a.CreateAPIToken(ctx, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestLocationKeyStable(t *testing.T) {
	ctx := context.Background()
	db := pgtest.URL(t)
	a := newApp(t, Options{DatabaseURL: db, DataDir: t.TempDir()})
	keys := make([][]byte, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := a.LocationKey(ctx)
			if err != nil {
				t.Error(err)
			}
			keys[i] = k
		}()
	}
	wg.Wait()
	if len(keys[0]) != 32 {
		t.Fatalf("key length %d", len(keys[0]))
	}
	for _, k := range keys {
		if string(k) != string(keys[0]) {
			t.Fatal("concurrent first calls produced different keys")
		}
	}
	a.Store.Close()
	b := newApp(t, Options{DatabaseURL: db, DataDir: t.TempDir()})
	t.Cleanup(func() { b.Store.Close() })
	k2, err := b.LocationKey(ctx)
	if err != nil || string(k2) != string(keys[0]) {
		t.Fatalf("key changed across restart: %v", err)
	}
}

func TestAPITokenLastUsedThrottle(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	raw, _, err := a.CreateAPIToken(ctx, APIToken{Name: "u"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil {
		t.Fatal(ok, err)
	}
	l1, _ := a.APITokens(ctx)
	if l1[0].LastUsed.IsZero() {
		t.Fatal("first auth did not record last_used")
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil {
		t.Fatal(ok, err)
	}
	l2, _ := a.APITokens(ctx)
	if !l2[0].LastUsed.Equal(l1[0].LastUsed) {
		t.Fatal("second auth within a minute rewrote last_used")
	}
	// a minute later the write happens again (the clock moves: lookups are
	// answered from memory, so the stored time alone would not tell)
	old := l1[0].LastUsed
	a.apiTokens.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	a.AuthAPIToken(ctx, raw)
	l3, _ := a.APITokens(ctx)
	if !l3[0].LastUsed.After(old.Add(time.Minute)) {
		t.Fatal("last_used not refreshed after a minute")
	}
}

// A last-used write is due, the token is revoked, and it authenticates again:
// the request path must not bring it back.
func TestRevokedTokenStaysRevokedAfterUsedWrite(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	raw, tok, err := a.CreateAPIToken(ctx, APIToken{Name: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil {
		t.Fatal(ok, err)
	}
	// throttle expired: the next auth would write
	old := time.Now().Add(-2 * time.Minute).UTC()
	if err := a.Store.PutSetting(ctx, settingTokensUsed, map[string]time.Time{tok.ID: old}); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); ok || err != nil {
		t.Fatalf("revoked token authenticated: ok=%v err=%v", ok, err)
	}
	if l, _ := a.APITokens(ctx); len(l) != 0 {
		t.Fatalf("revoked token listed: %+v", l)
	}
	var used map[string]time.Time
	a.Store.GetSetting(ctx, settingTokensUsed, &used)
	if _, ok := used[tok.ID]; ok {
		t.Fatal("revoked id left in last-used times")
	}
}

// public_api comes from config.yaml only: the running hub has it, and a UI
// settings save keeps it.
func TestConfigFilePublicAPI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	os.WriteFile(path, []byte("public_api:\n  deny: [\"185.71.64.0/22\"]\n  point_runs: 1\n"), 0o600)
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: dir, ConfigPath: path})
	defer a.Store.Close()
	check := func(when string) {
		t.Helper()
		pa := a.Hub.Config().PublicAPI
		if pa == nil || !slices.Equal(pa.Deny, []string{"185.71.64.0/22"}) || pa.PointRuns != 1 {
			t.Fatalf("%s: public_api %+v", when, pa)
		}
	}
	check("at start")
	if err := a.SaveSettings(context.Background(), a.Settings().Config); err != nil {
		t.Fatal(err)
	}
	check("after a UI save")
}

// After the first lookup tokens and the location key are answered from
// memory: a flood of made-up tokens reads nothing from the database (here:
// a closed one), and the real token still works.
func TestAPITokenLookupCached(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	raw, _, err := a.CreateAPIToken(ctx, APIToken{Name: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil {
		t.Fatal(ok, err)
	}
	key, err := a.LocationKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a.Store.Close() // from here on any read fails
	for i := range 200 {
		if _, ok, err := a.AuthAPIToken(ctx, fmt.Sprintf("uf_junk%040d", i)); ok || err != nil {
			t.Fatalf("junk token %d: ok=%v err=%v (a database read)", i, ok, err)
		}
	}
	if got, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil || got.Name != "c" {
		t.Fatalf("the real token after warm-up: %+v ok=%v err=%v", got, ok, err)
	}
	if k, err := a.LocationKey(ctx); err != nil || string(k) != string(key) {
		t.Fatalf("location key after warm-up: %v", err)
	}
}

// Creating and revoking change what the cache answers at once.
func TestAPITokenCacheFollowsChanges(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	keep, _, _ := a.CreateAPIToken(ctx, APIToken{Name: "keep"})
	gone, tok, _ := a.CreateAPIToken(ctx, APIToken{Name: "gone"})
	for _, raw := range []string{keep, gone} {
		if _, ok, err := a.AuthAPIToken(ctx, raw); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.AuthAPIToken(ctx, gone); ok || err != nil {
		t.Fatalf("a revoked token still authenticates from the cache: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := a.AuthAPIToken(ctx, keep); !ok {
		t.Fatal("revoking one token dropped another")
	}
	fresh, _, _ := a.CreateAPIToken(ctx, APIToken{Name: "fresh"})
	if _, ok, err := a.AuthAPIToken(ctx, fresh); !ok || err != nil {
		t.Fatalf("a new token is unknown to the cache: ok=%v err=%v", ok, err)
	}
}
