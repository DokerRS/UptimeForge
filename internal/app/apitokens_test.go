package app

import (
	"context"
	"strings"
	"sync"
	"testing"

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
	list := a.APITokens(ctx)
	if len(list) != 1 || list[0].ID != tok.ID {
		t.Fatalf("list: %+v", list)
	}
	if list[0].Hash != "" {
		t.Fatalf("list exposes hash")
	}
	got, ok := a.AuthAPIToken(ctx, raw)
	if !ok || got.ID != tok.ID {
		t.Fatalf("auth: %v %+v", ok, got)
	}
	if _, ok := a.AuthAPIToken(ctx, raw+"x"); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := a.AuthAPIToken(ctx, ""); ok {
		t.Fatal("empty token accepted")
	}
	if err := a.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if len(a.APITokens(ctx)) != 0 {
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
	if _, ok := a.AuthAPIToken(ctx, raw); ok {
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
