package store

import (
	"context"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestPortablePreviewRollbackAndConflictPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	pid := reconProgram(t, s)
	keep := 3
	enabled := true
	d := PortableData{Format: PortableFormat, Version: PortableVersion, SavedViews: []PortableView{{Name: "focus", Page: "/programs", Query: "q=acme"}}, ManualScope: []PortableScope{{Platform: "fake", Handle: "acme", Identifier: "api.example.com", AssetType: "domain", InScope: true}}, ReconSettings: []PortableRecon{{Platform: "fake", Handle: "acme", KeepRuns: &keep, Enabled: &enabled, IntervalMinutes: 30}}}
	r, err := s.ImportPortable(ctx, d, PortableImportOptions{DryRun: true})
	if err != nil || !r.DryRun || r.Views != 1 || r.ManualScope != 1 || r.ReconSettings != 1 {
		t.Fatalf("preview=%+v %v", r, err)
	}
	views, _ := s.SavedViews(ctx, "")
	p, _ := s.Program(ctx, "fake", "acme")
	if len(views) != 0 || len(p.Entries) != 0 {
		t.Fatal("preview persisted data")
	}
	if _, ok, _ := s.ReconSchedule(ctx, pid); ok {
		t.Fatal("preview persisted schedule")
	}
	if _, err := s.ImportPortable(ctx, d); err != nil {
		t.Fatal(err)
	}
	exported, err := s.ExportPortable(ctx)
	if err != nil || len(exported.ManualScope) != 1 || len(exported.ReconSettings) != 1 {
		t.Fatalf("export=%+v %v", exported, err)
	}
	d.SavedViews[0].Query = "q=globex"
	if _, err := s.ImportPortable(ctx, d); err != nil {
		t.Fatal(err)
	}
	views, _ = s.SavedViews(ctx, "")
	if views[0].Query != "q=acme" {
		t.Fatal("merge overwrote existing view")
	}
	if _, err := s.ImportPortable(ctx, d, PortableImportOptions{Conflict: "replace"}); err != nil {
		t.Fatal(err)
	}
	views, _ = s.SavedViews(ctx, "")
	if views[0].Query != "q=globex" {
		t.Fatal("explicit replacement failed")
	}
}

func TestPortableFailureRollsBackAllWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	reconProgram(t, s)
	d := PortableData{Format: PortableFormat, Version: PortableVersion, SavedViews: []PortableView{{Name: "first", Page: "/programs"}}, ProgramTags: []PortableTags{{Platform: "fake", Handle: "acme", Tags: []string{"invalid/tag"}}}}
	if _, err := s.ImportPortable(ctx, d); err == nil {
		t.Fatal("invalid tags were accepted")
	}
	views, err := s.SavedViews(ctx, "")
	if err != nil || len(views) != 0 {
		t.Fatalf("partial import persisted: %+v %v", views, err)
	}
}

func TestManualScopeMutationGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	pid := reconProgram(t, s)
	e := platform.ScopeEntry{Identifier: "api.example.com", AssetType: "domain", InScope: true}
	if err := s.AddManualScope(ctx, pid, e); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Program(ctx, "fake", "acme")
	id := p.Entries[0].ID
	if err := s.SetManualScopeRemoved(ctx, pid+1, id, true); err == nil {
		t.Fatal("changed another program")
	}
	for _, removed := range []bool{true, false} {
		if err := s.SetManualScopeRemoved(ctx, pid, id, removed); err != nil {
			t.Fatal(err)
		}
	}
	e.Identifier = "other.example.com"
	if err := s.UpdateManualScope(ctx, pid, id, e); err != nil {
		t.Fatal(err)
	}
	p, _ = s.Program(ctx, "fake", "acme")
	if p.Entries[0].Identifier != e.Identifier || !p.Entries[0].Manual {
		t.Fatal("manual edit not preserved")
	}
}
