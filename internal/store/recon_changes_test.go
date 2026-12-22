package store

import (
	"context"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func reconProgram(t *testing.T, s *Store) int64 {
	t.Helper()
	var pid int64
	if err := s.Write(context.Background(), func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(context.Background(), "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return pid
}

func TestReconChangesAndHostState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	pid := reconProgram(t, s)

	run := func(kind string, results []string, probes []ReconProbe) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: kind, Targets: []string{"acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CompleteReconJob(ctx, id, "w", "", "", "", results, probes); err != nil {
			t.Fatal(err)
		}
		return id
	}
	apiProbe := func(title, location string) ReconProbe {
		return ReconProbe{URL: "http://api.acme.example", Status: "200", Title: title, Tech: "nginx", Location: location}
	}
	first := run(ReconProgramJob, []string{"api.acme.example", "www.acme.example"}, []ReconProbe{apiProbe("API", "")})
	// A target job may add and update, never mark anything gone.
	run(ReconTargetJob, []string{"partial.acme.example"}, []ReconProbe{{URL: "https://other.acme.example", Status: "404"}})
	rows, total, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Kind: "gone"})
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("target run recorded gone: %+v, %v", rows, err)
	}
	hosts, n, err := s.ReconHostStates(ctx, pid, false, 10, 0)
	if err != nil || n != 2 || len(hosts) != 2 {
		t.Fatalf("live hosts = %+v, %v", hosts, err)
	}

	// A whole-program run marks what it didn't see gone and reports a moved
	// field; scheme churn alone isn't a change.
	now = now.Add(time.Hour)
	run(ReconProgramJob, []string{"api.acme.example"}, []ReconProbe{{URL: "https://api.acme.example/", Status: "200", Title: "API v2", Tech: "nginx", Location: "https://login.acme.example"}})
	all, total, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 || len(all) == 0 {
		t.Fatal("no recon changes recorded")
	}
	older, olderTotal, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Before: now, Limit: 100})
	if err != nil || olderTotal == 0 || olderTotal >= total {
		t.Fatalf("date upper bound: %d, %v", olderTotal, err)
	}
	for _, row := range older {
		if !row.DetectedAt.Before(now) {
			t.Fatal("exclusive upper bound not applied")
		}
	}
	empty, n, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Since: now, Before: now})
	if err != nil || n != 0 || len(empty) != 0 {
		t.Fatal("empty date range returned rows")
	}
	counts := map[string]int{}
	for _, c := range all {
		counts[c.Kind+"/"+c.Field]++
		if c.JobID == first && c.Kind == "gone" {
			t.Errorf("first job has gone change: %+v", c)
		}
	}
	if counts["changed/title"] != 1 || counts["changed/location"] != 1 || counts["changed/status"] != 0 || counts["changed/url"] != 0 {
		t.Errorf("changed counts = %v", counts)
	}
	if counts["gone/subdomain"] != 2 || counts["gone/probe"] != 1 {
		t.Errorf("gone counts = %v", counts)
	}
	// Filtering by kind and query narrows the page.
	gone, total, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Kind: "gone"})
	if err != nil || total != 3 || len(gone) != 3 {
		t.Fatalf("gone = %d %+v, %v", total, gone, err)
	}
	if hits, _, _ := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Query: "api.acme"}); len(hits) == 0 {
		t.Error("query found no host")
	}
	if hits, _, _ := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Query: "nomatch"}); len(hits) != 0 {
		t.Errorf("unexpected query hits %+v", hits)
	}
	// Only the live host remains; gone hosts are kept when asked for.
	hosts, n, err = s.ReconHostStates(ctx, pid, false, 10, 0)
	if err != nil || n != 1 || len(hosts) != 1 || hosts[0].Title != "API v2" || hosts[0].Location != "https://login.acme.example" {
		t.Fatalf("live hosts = %+v, %v", hosts, err)
	}
	if _, n, _ := s.ReconHostStates(ctx, pid, true, 10, 0); n != 2 {
		t.Errorf("all hosts = %d, want 2", n)
	}
	ov, err := s.ReconProgramOverview(ctx, pid)
	if err != nil || ov.Hosts != 2 || ov.Live != 1 || ov.Gone != 1 || ov.New == 0 || ov.Changed == 0 || ov.GoneChanges != 3 {
		t.Errorf("overview = %+v, %v", ov, err)
	}
	if ov.StatusClasses["2"] != 1 || len(ov.TopTech) != 1 || ov.TopTech[0].Tech != "nginx" {
		t.Errorf("overview details = %+v", ov)
	}
}

func TestReconNotificationsAndCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	pid := reconProgram(t, s)
	var jobIDs []int64
	for range 5 {
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CompleteReconJob(ctx, id, "w", "", "", "", []string{"api.acme.example"}, nil); err != nil {
			t.Fatal(err)
		}
		jobIDs = append(jobIDs, id)
		now = now.Add(time.Minute)
	}
	// One queued job is active and never counted or pruned.
	active, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetReconRetention(ctx, pid, 3); err != nil {
		t.Fatal(err)
	}
	if keep, _ := s.EffectiveReconKeep(ctx, pid, 10); keep != 3 {
		t.Errorf("effective keep = %d, want override 3", keep)
	}
	if keep, _ := s.EffectiveReconKeep(ctx, pid+100, 10); keep != 10 {
		t.Errorf("effective keep for other = %d, want default 10", keep)
	}
	previews, total, err := s.ReconCleanupDryRun(ctx, pid, 10)
	if err != nil || total != 2 || len(previews) != 1 || previews[0].Keep != 3 || previews[0].Remove != 2 {
		t.Fatalf("dry run = %+v total %d, %v", previews, total, err)
	}
	if err := s.PruneReconJobs(ctx, pid, 3); err != nil {
		t.Fatal(err)
	}
	jobs, _, err := s.ReconJobs(ctx, ReconJobFilter{ProgramID: pid, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	finished := 0
	hasActive := false
	for _, j := range jobs {
		if j.ID == active {
			hasActive = true
			continue
		}
		finished++
		if j.ID != jobIDs[len(jobIDs)-1] && j.ID != jobIDs[len(jobIDs)-2] && j.ID != jobIDs[len(jobIDs)-3] {
			t.Errorf("old job %d survived pruning", j.ID)
		}
	}
	if finished != 3 || !hasActive {
		t.Errorf("after prune finished=%d active=%v jobs=%d", finished, hasActive, len(jobs))
	}

	// Changes are unnotified until queued, then marked in one transaction.
	pending, err := s.UnnotifiedReconChanges(ctx, 100)
	if err != nil || len(pending) == 0 {
		t.Fatalf("unnotified = %d, %v", len(pending), err)
	}
	if pending[0].Program.Name != "Acme" || pending[0].Program.Handle != "acme" {
		t.Errorf("notify change program = %+v", pending[0].Program)
	}
	ids := []int64{pending[0].ID}
	cid, err := s.SaveNotifyChannel(ctx, NotifyChannel{Name: "hook", Kind: NotifyWebhook, Config: `{"url":"http://127.0.0.1/h"}`, Rules: `{}`, Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.QueueReconChanges(ctx, ids, []OutboxMessage{{ChannelID: cid, Kind: OutboxPoll, Events: "[]"}}, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := s.UnnotifiedReconChanges(ctx, 100)
	if len(after) != len(pending)-1 {
		t.Errorf("unnotified after queue = %d, want %d", len(after), len(pending)-1)
	}
}

func TestReconSchedules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	pid := reconProgram(t, s)
	if _, has, err := s.ReconSchedule(ctx, pid); err != nil || has {
		t.Fatalf("initial schedule has=%v err=%v", has, err)
	}
	if err := s.SetReconSchedule(ctx, pid, true, 5); err != nil {
		t.Fatal(err)
	}
	sc, has, err := s.ReconSchedule(ctx, pid)
	if err != nil || !has || !sc.Enabled || sc.IntervalMinutes != 15 {
		t.Fatalf("schedule = %+v has=%v err=%v", sc, has, err)
	}
	due, err := s.DueReconSchedules(ctx, now)
	if err != nil || len(due) != 1 || due[0] != pid {
		t.Fatalf("due = %v, %v", due, err)
	}
	rows, err := s.ReconSchedules(ctx, now)
	if err != nil || len(rows) != 1 || !rows[0].Due || rows[0].Program.Handle != "acme" {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if err := s.MarkReconScheduleQueued(ctx, pid, now); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.DueReconSchedules(ctx, now.Add(14*time.Minute)); len(due) != 0 {
		t.Errorf("due before interval: %v", due)
	}
	if due, _ := s.DueReconSchedules(ctx, now.Add(15*time.Minute)); len(due) != 1 {
		t.Errorf("not due after interval: %v", due)
	}
	// An active job holds the schedule back.
	now = now.Add(20 * time.Minute)
	if _, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}}); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.DueReconSchedules(ctx, now); len(due) != 0 {
		t.Errorf("due with active job: %v", due)
	}
	// Disabled schedules aren't due; clearing retention removes the override.
	if err := s.SetReconSchedule(ctx, pid, false, 60); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.DueReconSchedules(ctx, now); len(due) != 0 {
		t.Errorf("disabled schedule due: %v", due)
	}
	if err := s.SetReconRetention(ctx, pid, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.SetReconRetention(ctx, pid, 0); err != nil {
		t.Fatal(err)
	}
	if keep, _ := s.ReconRetention(ctx, pid); keep != 0 {
		t.Errorf("retention after clear = %d", keep)
	}
}

// A notification write that fails partway leaves both the outbox and the
// changes' notified marks as they were.
func TestQueueReconChangesRollsBackOnError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	pid := reconProgram(t, s)
	id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteReconJob(ctx, id, "w", "", "", "", []string{"api.acme.example"}, nil); err != nil {
		t.Fatal(err)
	}
	pending, err := s.UnnotifiedReconChanges(ctx, 100)
	if err != nil || len(pending) == 0 {
		t.Fatalf("unnotified = %d, %v", len(pending), err)
	}
	cid, err := s.SaveNotifyChannel(ctx, NotifyChannel{Name: "hook", Kind: NotifyWebhook, Config: `{"url":"http://127.0.0.1/h"}`, Rules: `{}`, Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	ids := []int64{pending[0].ID}
	// The first outbox row is valid; the second has no channel and fails.
	err = s.QueueReconChanges(ctx, ids, []OutboxMessage{
		{ChannelID: cid, Kind: OutboxPoll, Events: "[]"},
		{ChannelID: 999999, Kind: OutboxPoll, Events: "[]"},
	}, nil)
	if err == nil {
		t.Fatal("QueueReconChanges succeeded with an unknown channel")
	}
	after, err := s.UnnotifiedReconChanges(ctx, 100)
	if err != nil || len(after) != len(pending) {
		t.Fatalf("unnotified after failed queue = %d, want %d (err %v)", len(after), len(pending), err)
	}
	if due, err := s.DueOutbox(ctx, now); err != nil || len(due) != 0 {
		t.Fatalf("outbox after failed queue = %+v, %v; want none", due, err)
	}
	// The same operation succeeds once the bad row is gone.
	if err := s.QueueReconChanges(ctx, ids, []OutboxMessage{{ChannelID: cid, Kind: OutboxPoll, Events: "[]"}}, nil); err != nil {
		t.Fatal(err)
	}
	after, err = s.UnnotifiedReconChanges(ctx, 100)
	if err != nil || len(after) != len(pending)-1 {
		t.Fatalf("unnotified after queue = %d, want %d (err %v)", len(after), len(pending)-1, err)
	}
}
