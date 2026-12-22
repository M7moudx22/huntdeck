package syncer

import (
	"context"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestManualScopeSurvivesPlatformChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.poll(ModeFull, 0)
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.AddManualScope(ctx, p.ID, platform.ScopeEntry{Identifier: "local.example.net", AssetType: "domain", InScope: true}); err != nil {
		t.Fatal(err)
	}
	e.fake.SetScope("acme", entry("new", "other.example.net", true))
	run := e.poll(ModeFull, 0)
	if run.Status != store.RunOK {
		t.Fatal("poll failed")
	}
	p, err = e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range p.Entries {
		if row.Manual {
			found = true
			if row.RemovedAt != nil || row.Identifier != "local.example.net" || len(row.Targets) == 0 {
				t.Fatal("manual entry changed")
			}
		}
	}
	if !found {
		t.Fatal("manual entry missing")
	}
}
