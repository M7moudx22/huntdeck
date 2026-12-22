package syncer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Polls read the user's reports: details once, then only for changed ones;
// a second identical poll changes nothing; a report missing from a complete
// listing is kept and marked gone; a failure doesn't make the poll partial.
func TestPollReadsReports(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	rp := &fake.Reporting{Platform: e.fake}
	day := func(d int) time.Time { return time.Date(2026, 3, d, 0, 0, 0, 0, time.UTC) }
	rp.Reports = []platform.Report{
		{Key: "1", ProgramHandle: "acme", Title: "XSS", State: platform.ReportResolved, SubmittedAt: day(1), Marker: "a",
			Payments: []platform.ReportPayment{{Kind: "bounty", Amount: 100, Currency: "USD", AwardedAt: day(3)}}},
		{Key: "2", ProgramHandle: "globex", Title: "IDOR", State: platform.ReportNew, SubmittedAt: day(2), Marker: "b"},
	}
	ctx := context.Background()
	poll := func(mode string) store.Run {
		t.Helper()
		e.clock = e.clock.Add(time.Minute)
		run, err := e.sync.Poll(ctx, rp, Options{Mode: mode, Trigger: "manual"})
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	if run := poll(ModeFull); run.Status != store.RunOK || len(rp.Detailed) != 2 {
		t.Fatalf("first poll %s, details %v", run.Status, rp.Detailed)
	}
	rs, err := e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 2 || rs[1].ProgramID == nil || len(rs[1].Payments) != 1 {
		t.Fatalf("stored: %+v %v", rs, err)
	}
	if run := poll(ModeFull); run.Status != store.RunOK || len(rp.Detailed) != 0 || run.Changes != 0 {
		t.Errorf("identical second poll: %s, details %v, changes %d", run.Status, rp.Detailed, run.Changes)
	}

	// A quick poll within the hour doesn't ask.
	asks := rp.Asks
	poll(ModeQuick)
	if rp.Asks != asks {
		t.Errorf("quick poll within the hour read reports")
	}

	// Report 2 is gone from a complete listing: kept, marked gone. A
	// failure is reported without failing the poll.
	rp.Reports = rp.Reports[:1]
	rp.Err = errors.New("boom")
	if run := poll(ModeFull); run.Status != store.RunOK || run.Error == "" {
		t.Errorf("failed report sync: %s %q", run.Status, run.Error)
	}
	rs, _ = e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	if len(rs) != 2 || rs[0].GoneAt == nil {
		t.Errorf("gone report: %+v", rs)
	}

	// Turned off in Settings: not read.
	if err := e.store.SetReportsEnabled(ctx, "fake", false); err != nil {
		t.Fatal(err)
	}
	asks = rp.Asks
	poll(ModeFull)
	if rp.Asks != asks {
		t.Errorf("read reports while turned off")
	}
}

// A reports run (Update all) reads only the reports, within the hour of
// the last read too: details only for those that changed. It holds the
// poll lease, keeps the listing out of it, and refuses a platform whose
// reports are turned off.
func TestReportsRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	rp := &fake.Reporting{Platform: e.fake}
	day := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	rp.Reports = []platform.Report{
		{Key: "1", ProgramHandle: "acme", Title: "XSS", State: platform.ReportNew, SubmittedAt: day, Marker: "a"},
		{Key: "2", ProgramHandle: "globex", Title: "IDOR", State: platform.ReportNew, SubmittedAt: day, Marker: "b"},
	}
	ctx := context.Background()
	run := func() store.Run {
		t.Helper()
		e.clock = e.clock.Add(time.Minute)
		r, err := e.sync.Poll(ctx, rp, Options{Mode: ModeReports, Trigger: "manual"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// The listing would fail: a reports run never asks for it.
	e.fake.FailListing(errors.New("listing down"), false)
	if r := run(); r.Status != store.RunOK || r.Mode != ModeReports || r.ProgramsSeen != 0 || len(rp.Detailed) != 2 || r.Changes == 0 {
		t.Fatalf("first: %+v, details %v", r, rp.Detailed)
	}
	// A minute later (a quick poll wouldn't read them yet), one changed.
	rp.Reports[1].State, rp.Reports[1].Marker = platform.ReportTriaged, "b2"
	if r := run(); r.Status != store.RunOK || len(rp.Detailed) != 1 || rp.Detailed[0] != "2" {
		t.Errorf("second: %s, details %v, want only the changed one", r.Status, rp.Detailed)
	}
	last, err := e.store.LastRun(ctx, "fake", ModeReports)
	if err != nil || last == nil || last.Status != store.RunOK {
		t.Errorf("last reports run %+v %v", last, err)
	}
	if err := e.store.SetReportsEnabled(ctx, "fake", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sync.Poll(ctx, rp, Options{Mode: ModeReports, Trigger: "manual"}); err == nil {
		t.Error("a reports run read reports turned off in Settings")
	}
}
