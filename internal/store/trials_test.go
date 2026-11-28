package store

import (
	"context"
	"testing"
	"time"
)

func TestTrialCases(t *testing.T) {
	s, ctx := open(t), context.Background()
	t0 := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c := TrialCase{At: t0, Trial: 11, Previous: 5, Hash: "abc", Others: 2, Platform: "android", Model: "Pixel", OS: "15",
		DeviceAt: t0.Add(-time.Hour), Action: "notify", TrialName: "new", PreviousName: "old"}

	if ok, err := s.AddTrialCase(ctx, c); err != nil || !ok {
		t.Fatalf("first add %v %v", ok, err)
	}
	if ok, err := s.AddTrialCase(ctx, c); err != nil || ok {
		t.Fatalf("same pair must report false: %v %v", ok, err)
	}
	c2 := c
	c2.Trial, c2.At, c2.Action = 12, t0.Add(time.Minute), "disabled"
	if ok, err := s.AddTrialCase(ctx, c2); err != nil || !ok {
		t.Fatalf("other trial %v %v", ok, err)
	}
	old := c
	old.Trial, old.At = 13, t0.Add(-48*time.Hour)
	if ok, err := s.AddTrialCase(ctx, old); err != nil || !ok {
		t.Fatal(ok, err)
	}

	keys, err := s.TrialCaseKeys(ctx)
	if err != nil || len(keys) != 3 || !keys["11/abc"] || !keys["12/abc"] || keys["11/zzz"] {
		t.Fatalf("keys %v %v", keys, err)
	}

	list, err := s.TrialCases(ctx, t0.Add(-time.Hour), 10)
	if err != nil || len(list) != 2 || list[0].Trial != 12 || list[1].Trial != 11 {
		t.Fatalf("list %+v %v", list, err)
	}
	g := list[1]
	if g.Previous != 5 || g.Hash != "abc" || g.Others != 2 || g.Platform != "android" || g.Model != "Pixel" || g.OS != "15" ||
		!g.DeviceAt.Equal(t0.Add(-time.Hour)) || g.TrialName != "new" || g.PreviousName != "old" || !g.At.Equal(t0) {
		t.Fatalf("roundtrip %+v", g)
	}
	if one, _ := s.TrialCases(ctx, time.Time{}, 1); len(one) != 1 || one[0].Trial != 12 {
		t.Fatalf("limit %+v", one)
	}

	if err := s.SetTrialAction(ctx, 11, "abc", "disabled", "boom"); err != nil {
		t.Fatal(err)
	}
	list, _ = s.TrialCases(ctx, t0.Add(-time.Hour), 10)
	if list[1].Action != "disabled" || list[1].Error != "boom" || list[0].Error != "" {
		t.Fatalf("action %+v", list)
	}
	if err := s.SetTrialAction(ctx, 99, "nope", "x", ""); err != nil {
		t.Fatalf("missing row is not an error: %v", err)
	}
}
