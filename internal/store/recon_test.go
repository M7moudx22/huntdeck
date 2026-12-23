package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// A recon job is queued, claimed by a worker, finished with its results,
// and the program's findings carry each subdomain once across runs.
func TestReconJobLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob,
		Targets: []string{"acme.example"}, TargetKind: "wildcard"})
	if err != nil {
		t.Fatal(err)
	}
	if active, err := s.HasActiveReconJob(ctx, pid, ReconProgramJob, ""); err != nil || !active {
		t.Fatalf("active = %v, %v; want true", active, err)
	}

	job, err := s.ClaimReconJob(ctx, "wsl")
	if err != nil || job == nil || job.ID != id {
		t.Fatalf("claim = %+v, %v", job, err)
	}
	if job.Status != ReconRunning || job.Worker != "wsl" || job.Program.Handle != "acme" {
		t.Fatalf("claimed job = %+v", job)
	}
	if again, err := s.ClaimReconJob(ctx, "wsl"); err != nil || again != nil {
		t.Fatalf("second claim = %+v, %v; want none", again, err)
	}

	results := []string{"api.acme.example", "www.acme.example", "api.acme.example"}
	probes := []ReconProbe{{Seq: 0, Line: "http://api.acme.example [200] [1] [API]", URL: "http://api.acme.example",
		Status: "200", Length: "1", Title: "API", Screenshot: "output/screenshot/api.acme.example/x_1.png",
		Response: "output/response/api.acme.example/x_1.txt"}}
	if n, err := s.CompleteReconJob(ctx, id, "wsl", "/tmp/acme_subs.txt", "/tmp/acme_subs_httpx.txt", "", results, probes); err != nil || n != len(results) {
		t.Fatalf("complete = %d, %v", n, err)
	}
	job, err = s.ReconJob(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != ReconDone || job.ResultCount != 3 || job.OutputPath != "/tmp/acme_subs.txt" || job.FinishedAt == nil {
		t.Fatalf("finished job = %+v", job)
	}
	if job.ProbePath != "/tmp/acme_subs_httpx.txt" || job.ProbeError != "" {
		t.Errorf("probe = %q, %q; want the worker's file", job.ProbePath, job.ProbeError)
	}
	if job.ProbeCount != 1 {
		t.Errorf("probe lines = %d; want 1", job.ProbeCount)
	}
	if lines, total, err := s.ReconProbeLines(ctx, id, "", 10, 0); err != nil || total != 1 || len(lines) != 1 ||
		lines[0].URL != "http://api.acme.example" || lines[0].Status != "200" || lines[0].Title != "API" ||
		lines[0].Screenshot != "output/screenshot/api.acme.example/x_1.png" {
		t.Errorf("probe lines = %+v, %d, %v", lines, total, err)
	}
	if p, err := s.ReconProbe(ctx, id, 0); err != nil || p.Response != "output/response/api.acme.example/x_1.txt" {
		t.Errorf("probe row = %+v, %v", p, err)
	}
	if err := s.FailReconJob(ctx, id, "wsl", "too late"); !errors.Is(err, ErrReconNotRunning) {
		t.Fatalf("fail after done = %v; want ErrReconNotRunning", err)
	}

	// A second run updates last_seen for what it finds and adds the rest.
	now = now.Add(time.Hour)
	id2, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
		Target: "acme.example", TargetKind: "wildcard", Targets: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimReconJob(ctx, "wsl"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteReconJob(ctx, id2, "wsl", "/tmp/acme2_subs.txt", "", "", []string{"api.acme.example", "dev.acme.example"}, nil); err != nil {
		t.Fatal(err)
	}
	findings, total, err := s.ReconFindings(ctx, pid, "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(findings))
	for i, f := range findings {
		got[i] = f.Subdomain
	}
	slices.Sort(got)
	if want := []string{"api.acme.example", "dev.acme.example", "www.acme.example"}; total != 3 || !slices.Equal(got, want) {
		t.Fatalf("findings = %v (%d); want %v", got, total, want)
	}
	if f := findings[slices.Index(got, "api.acme.example")]; !f.FirstSeenAt.Equal(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("api.acme.example first seen %v; want the first run", f.FirstSeenAt)
	}
	if _, total, err := s.ReconFindings(ctx, pid, "dev", 100, 0); err != nil || total != 1 {
		t.Errorf("filtered findings = %d, %v; want 1", total, err)
	}
	resultsList, total, err := s.ReconResults(ctx, id2, "", 100, 0)
	if err != nil || total != 2 || len(resultsList) != 2 {
		t.Errorf("run results = %d/%d, %v; want 2", len(resultsList), total, err)
	}
	var exported []string
	if err := s.EachReconFinding(ctx, pid, func(v string) error { exported = append(exported, v); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(exported) != 3 || exported[0] != "api.acme.example" {
		t.Errorf("export = %v", exported)
	}
}

// A job left running by a worker that died goes back in the queue and is
// claimed again; a canceled job is never claimed.
func TestReconStaleAndCancel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "globex", Name: "Globex", URL: "https://globex.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
		Target: "globex.example", Targets: []string{"globex.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "dead"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimReconJob(ctx, "dead"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(reconStaleAfter + time.Minute)
	job, err := s.ClaimReconJob(ctx, "alive")
	if err != nil || job == nil || job.ID != id || job.Worker != "alive" {
		t.Fatalf("reclaim = %+v, %v; want the stale job", job, err)
	}

	if err := s.CancelReconJob(ctx, id); err != nil {
		t.Fatal(err)
	}
	job, err = s.ReconJob(ctx, id)
	if err != nil || job.Status != ReconCanceled {
		t.Fatalf("canceled = %+v, %v", job, err)
	}
	if err := s.CancelReconJob(ctx, id); !errors.Is(err, ErrReconNotRunning) {
		t.Errorf("canceling a canceled job = %v; want ErrReconNotRunning", err)
	}
	if job, err := s.ClaimReconJob(ctx, "alive"); err != nil || job != nil {
		t.Errorf("claiming after cancel = %+v, %v; want none", job, err)
	}
}

// Stop all cancels every queued and running job, Resume all puts the
// canceled ones back in the queue, and the control settings round-trip to
// the worker (pause and delete-output requests).
func TestReconStopResumeAndControl(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "initech", Name: "Initech", URL: "https://initech.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 2 {
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob, Target: "host" + strconv.Itoa(i) + ".initech.example",
			Targets: []string{"initech.example"}})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, err := s.ClaimReconJob(ctx, "wsl"); err != nil {
		t.Fatal(err)
	}

	if n, err := s.CancelReconJobs(ctx); err != nil || n != 2 {
		t.Fatalf("cancel all = %d, %v; want 2", n, err)
	}
	for _, id := range ids {
		j, err := s.ReconJob(ctx, id)
		if err != nil || j.Status != ReconCanceled {
			t.Fatalf("job %d after stop = %+v, %v", id, j, err)
		}
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job != nil {
		t.Errorf("claim after stop = %+v, %v; want none", job, err)
	}

	if n, err := s.ResumeReconJobs(ctx); err != nil || n != 2 {
		t.Fatalf("resume all = %d, %v; want 2", n, err)
	}
	for _, id := range ids {
		j, err := s.ReconJob(ctx, id)
		if err != nil || j.Status != ReconQueued || j.Worker != "" || j.StartedAt != nil || j.FinishedAt != nil {
			t.Fatalf("job %d after resume = %+v, %v", id, j, err)
		}
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil {
		t.Fatalf("claim after resume = %+v, %v; want a job", job, err)
	}

	if stopped, purge, err := s.ReconControl(ctx); err != nil || stopped || purge != "" {
		t.Fatalf("control before requests = %v, %q, %v", stopped, purge, err)
	}
	if err := s.RequestReconStop(ctx); err != nil {
		t.Fatal(err)
	}
	if stopped, _, err := s.ReconControl(ctx); err != nil || !stopped {
		t.Fatalf("control after stop request = %v, %v; want stopped", stopped, err)
	}
	if err := s.ClearReconStop(ctx); err != nil {
		t.Fatal(err)
	}
	if stopped, _, err := s.ReconControl(ctx); err != nil || stopped {
		t.Fatalf("control after clear = %v, %v; want running", stopped, err)
	}

	token, err := s.RequestReconPurge(ctx)
	if err != nil || token == "" {
		t.Fatalf("purge request = %q, %v", token, err)
	}
	if _, purge, err := s.ReconControl(ctx); err != nil || purge != token {
		t.Fatalf("control purge = %q, %v; want %q", purge, err, token)
	}
	if ok, err := s.AckReconPurge(ctx, "another-token"); err != nil || ok {
		t.Fatalf("ack another token = %v, %v; want false", ok, err)
	}
	if ok, err := s.AckReconPurge(ctx, token); err != nil || !ok {
		t.Fatalf("ack = %v, %v; want true", ok, err)
	}
	if _, purge, err := s.ReconControl(ctx); err != nil || purge != "" {
		t.Fatalf("control after ack = %q, %v; want none", purge, err)
	}
}

// Run all programs hands the queue out up to 25 jobs at a time by default.
// Explicit pacing still bounds claims and turns itself off once the queue
// drains so later runs batch again.
func TestReconParallelClaims(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "hooli", Name: "Hooli", URL: "https://hooli.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 12 {
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob, Target: "host" + strconv.Itoa(i) + ".hooli.example",
			Targets: []string{"hooli.example"}})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := s.SetReconParallel(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ReconParallel(ctx); err != nil || n != 10 {
		t.Fatalf("parallel after setting = %d, %v; want 10", n, err)
	}
	var running []int64
	for i := range 10 {
		job, err := s.ClaimReconJob(ctx, "wsl")
		if err != nil || job == nil || job.ID != ids[i] {
			t.Fatalf("claim %d = %+v, %v; want job %d", i, job, err, ids[i])
		}
		running = append(running, job.ID)
	}
	if again, err := s.ClaimReconJob(ctx, "wsl"); err != nil || again != nil {
		t.Fatalf("claim with 25 running = %+v, %v; want none", again, err)
	}
	// Finishing one makes room for the next queued job.
	if err := s.CancelReconJob(ctx, running[0]); err != nil {
		t.Fatal(err)
	}
	running = running[1:]
	next, err := s.ClaimReconJob(ctx, "wsl")
	if err != nil || next == nil || next.ID != ids[10] {
		t.Fatalf("claim after one ended = %+v, %v; want job %d", next, err, ids[10])
	}
	running = append(running, next.ID)
	for _, id := range running {
		if err := s.CancelReconJob(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	last, err := s.ClaimReconJob(ctx, "wsl")
	if err != nil || last == nil || last.ID != ids[11] {
		t.Fatalf("last claim = %+v, %v; want job %d", last, err, ids[11])
	}
	if err := s.CancelReconJob(ctx, last.ID); err != nil {
		t.Fatal(err)
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job != nil {
		t.Fatalf("claim on an empty queue = %+v, %v; want none", job, err)
	}
	if n, err := s.ReconParallel(ctx); err != nil || n != 0 {
		t.Fatalf("parallel after the queue drained = %d, %v; want 0", n, err)
	}
	// The old serial switch now means the 25-at-a-time run-all pace.
	if err := s.Write(ctx, func(tx *Tx) error { return tx.PutSetting(ctx, reconSerialSetting, "old") }); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ReconParallel(ctx); err != nil || n != 25 {
		t.Fatalf("parallel with the old serial switch = %d, %v; want 25", n, err)
	}
	if err := s.SetReconParallel(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ReconParallel(ctx); err != nil || n != 0 {
		t.Fatalf("parallel after clearing = %d, %v; want 0", n, err)
	}
}

// A running job is judged by its worker's heartbeat, not by how long it has
// run: a batch may take more than the stale period while its worker is alive.
func TestReconStaleFollowsWorkerHeartbeat(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "globex", Name: "Globex", URL: "https://globex.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	create := func(target string) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
			Target: target, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := create("first.globex.example"), create("second.globex.example")

	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "live"}); err != nil {
		t.Fatal(err)
	}
	if job, err := s.ClaimReconJob(ctx, "live"); err != nil || job == nil || job.ID != first {
		t.Fatalf("claim = %+v, %v; want the first job", job, err)
	}
	// Two hours pass, but the worker keeps checking in: its job is not stale.
	now = now.Add(reconStaleAfter + time.Minute)
	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "live"}); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimReconJob(ctx, "other")
	if err != nil || job == nil || job.ID != second {
		t.Fatalf("claim = %+v, %v; want the second job, not the live worker's", job, err)
	}
	// The live worker stops checking in: after another stale period its job
	// goes back in the queue, ahead of the unregistered worker's.
	now = now.Add(reconStaleAfter + time.Minute)
	job, err = s.ClaimReconJob(ctx, "third")
	if err != nil || job == nil || job.ID != first {
		t.Fatalf("reclaim = %+v, %v; want the first job back", job, err)
	}
}

// A worker that starts again asks for the jobs its previous process left
// running; another worker's jobs are untouched.
func TestReconRequeueWorkerJobs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "globex", Name: "Globex", URL: "https://globex.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	create := func(target string) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
			Target: target, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second, other := create("first.globex.example"), create("second.globex.example"), create("other.globex.example")
	for _, w := range []string{"wsl", "wsl", "other"} {
		if _, err := s.ClaimReconJob(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.RequeueReconJobs(ctx, "wsl")
	if err != nil || n != 2 {
		t.Fatalf("requeue = %d, %v; want 2", n, err)
	}
	if job, err := s.ReconJob(ctx, first); err != nil || job.Status != ReconQueued || job.Worker != "" {
		t.Errorf("first = %+v, %v; want queued", job, err)
	}
	if job, err := s.ReconJob(ctx, second); err != nil || job.Status != ReconQueued {
		t.Errorf("second = %+v, %v; want queued", job, err)
	}
	if job, err := s.ReconJob(ctx, other); err != nil || job.Status != ReconRunning || job.Worker != "other" {
		t.Errorf("other worker's job = %+v, %v; want still running", job, err)
	}
	if n, err := s.RequeueReconJobs(ctx, "nobody"); err != nil || n != 0 {
		t.Errorf("requeue unknown worker = %d, %v; want 0", n, err)
	}
}

// Workers check in and are listed newest first; the program picker counts
// in-scope entries and findings.
func TestReconWorkersAndPrograms(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "initech", Name: "Initech", URL: "https://initech.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.W.ExecContext(ctx, `UPDATE programs SET n_in_scope = 1 WHERE id = ?`, pid); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "wsl", Version: "1", OutputDir: "/tmp/out", Subfinder: "/usr/bin/subfinder"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "laptop", OutputDir: "/home/me/out"}); err != nil {
		t.Fatal(err)
	}
	workers, err := s.ReconWorkers(ctx)
	if err != nil || len(workers) != 2 || workers[0].Name != "laptop" {
		t.Fatalf("workers = %+v, %v", workers, err)
	}
	if workers[1].OutputDir != "/tmp/out" || workers[1].Subfinder != "/usr/bin/subfinder" {
		t.Errorf("first heartbeat lost: %+v", workers[1])
	}

	// A worker that stopped is forgotten; forgetting it again reports that
	// it was already gone. One that hasn't checked in for longer than the
	// keep window drops off when another heartbeats.
	if ok, err := s.ForgetReconWorker(ctx, "wsl"); err != nil || !ok {
		t.Fatalf("forget wsl = %v, %v; want true, nil", ok, err)
	}
	if ok, err := s.ForgetReconWorker(ctx, "wsl"); err != nil || ok {
		t.Errorf("forgetting a gone worker = %v, %v; want false, nil", ok, err)
	}
	now = now.Add(reconWorkerKeep + time.Hour)
	if err := s.SaveReconWorker(ctx, ReconWorker{Name: "new"}); err != nil {
		t.Fatal(err)
	}
	if workers, err = s.ReconWorkers(ctx); err != nil || len(workers) != 1 || workers[0].Name != "new" {
		t.Errorf("workers after prune = %+v, %v; want only new", workers, err)
	}

	progs, total, err := s.ReconPrograms(ctx, "init", "", 10, 0)
	if err != nil || total != 1 || len(progs) != 1 || progs[0].Handle != "initech" {
		t.Fatalf("programs = %+v (%d), %v", progs, total, err)
	}
	if _, total, err := s.ReconPrograms(ctx, "missing", "", 10, 0); err != nil || total != 0 {
		t.Errorf("filtered programs = %d, %v; want 0", total, err)
	}
	if _, total, err := s.ReconPrograms(ctx, "", "other", 10, 0); err != nil || total != 0 {
		t.Errorf("other-platform programs = %d, %v; want 0", total, err)
	}
}

// The scheduled rescan refreshes an open program that has been scanned
// before, once its last run is old enough, and never while a job is queued
// or running. A program never scanned is left alone.
func TestReconProgramsDue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ids := map[string]int64{}
	if err := s.Write(ctx, func(tx *Tx) error {
		for _, p := range []struct {
			handle, state string
		}{{"acme", "open"}, {"globex", "open"}, {"hooli", "open"}, {"umbrella", "open"}, {"initech", "paused"}} {
			id, err := tx.UpsertProgram(ctx, "fake", platform.Program{
				Handle: p.handle, Name: p.handle, URL: "https://" + p.handle + ".example/", State: p.state})
			if err != nil {
				return err
			}
			ids[p.handle] = id
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.W.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"acme", "globex", "hooli", "umbrella"} {
		exec(`INSERT INTO scope_entries (program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier,
			bounty_eligible, content_hash, first_seen_at, updated_at, added_at, added_bound)
			VALUES (?, '1', 1, 'wildcard', 'WILDCARD', ?, 1, 'h', ?, ?, ?, 1)`,
			ids[h], "*."+h+".example", ts(now), ts(now), ts(now))
		exec(`INSERT INTO scope_targets (scope_entry_id, program_id, kind, value, host, apex)
			SELECT id, program_id, 'wildcard', ?, ?, ? FROM scope_entries WHERE program_id = ?`,
			"*."+h+".example", h+".example", h+".example", ids[h])
		exec(`UPDATE programs SET n_in_scope = 1 WHERE id = ?`, ids[h])
	}
	// acme and globex were scanned a month ago, hooli too but it is
	// ignored; umbrella never was.
	for _, h := range []string{"acme", "globex", "hooli"} {
		exec(`INSERT INTO recon_jobs (program_id, kind, targets, status, requested_at, finished_at)
			VALUES (?, 'program', ?, 'done', ?, ?)`, ids[h], `["`+h+`.example"]`,
			ts(now.Add(-30*24*time.Hour)), ts(now.Add(-30*24*time.Hour)))
	}
	exec(`UPDATE programs SET ignored = 1 WHERE id = ?`, ids["hooli"])

	due := func() []ProgramKey {
		t.Helper()
		keys, err := s.ReconProgramsDue(ctx, now.Add(-14*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	has := func(keys []ProgramKey, handle string) bool {
		for _, k := range keys {
			if k.Handle == handle {
				return true
			}
		}
		return false
	}

	// Both previously scanned, non-ignored programs are due; umbrella
	// (never run), hooli (ignored) and the paused one are not.
	keys := due()
	if len(keys) != 2 || !has(keys, "acme") || !has(keys, "globex") || has(keys, "hooli") || has(keys, "umbrella") || has(keys, "initech") {
		t.Fatalf("due = %+v; want acme and globex", keys)
	}

	// A job made now is active: that program waits for it, not a second one.
	id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: ids["acme"], Kind: ReconProgramJob, Targets: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if keys = due(); has(keys, "acme") || !has(keys, "globex") {
		t.Fatalf("due with an active job = %+v; want only globex", keys)
	}
	// A paused active job still keeps the program out of the scheduled queue.
	if err := s.PauseReconJob(ctx, id); err != nil {
		t.Fatal(err)
	}
	if keys = due(); has(keys, "acme") || !has(keys, "globex") {
		t.Fatalf("due with a paused job = %+v; want only globex", keys)
	}
	if err := s.ResumeReconJob(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimReconJob(ctx, "wsl"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteReconJob(ctx, id, "wsl", "", "", "", []string{"www.acme.example"}, nil); err != nil {
		t.Fatal(err)
	}
	if keys = due(); has(keys, "acme") {
		t.Fatalf("due after a run made now = %+v; want acme left out", keys)
	}

	// Two weeks after that run it is due again.
	now = now.Add(14*24*time.Hour + time.Minute)
	if keys = due(); !has(keys, "acme") || has(keys, "umbrella") {
		t.Fatalf("due two weeks later = %+v; want acme and still not umbrella", keys)
	}
}

// Pruning keeps a program's newest finished runs, leaves queued ones alone,
// and forgets findings that pointed at a removed run.
func TestPruneReconJobs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sequence := 0
	mk := func() int64 {
		t.Helper()
		sequence++
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob, Target: "host" + strconv.Itoa(sequence) + ".acme.example", Targets: []string{"acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	done := func(id int64, sub string) {
		t.Helper()
		if _, err := s.CompleteReconJob(ctx, id, "wsl", "", "", "", []string{sub}, nil); err != nil {
			t.Fatal(err)
		}
	}
	old := mk()
	done(old, "old.acme.example")
	canceled := mk()
	if err := s.CancelReconJob(ctx, canceled); err != nil {
		t.Fatal(err)
	}
	queued := mk() // never claimed: pruning must leave it
	a, b := mk(), mk()
	done(a, "a.acme.example")
	done(b, "b.acme.example")

	if err := s.PruneReconJobs(ctx, pid, 2); err != nil {
		t.Fatal(err)
	}
	jobs, total, err := s.ReconJobs(ctx, ReconJobFilter{Limit: 10})
	if err != nil || total != 3 || len(jobs) != 3 {
		t.Fatalf("jobs after prune = %+v (%d), %v; want the newest two and the queued one", jobs, total, err)
	}
	got := map[int64]bool{}
	for _, j := range jobs {
		got[j.ID] = true
	}
	if !got[b] || !got[a] || !got[queued] || got[old] || got[canceled] {
		t.Errorf("jobs after prune = %v; want %d, %d, %d", got, a, b, queued)
	}
	if _, n, err := s.ReconResults(ctx, old, "", 10, 0); err != nil || n != 0 {
		t.Errorf("removed run's results = %d, %v; want none", n, err)
	}
	findings, _, err := s.ReconFindings(ctx, pid, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	last := map[string]int64{}
	for _, f := range findings {
		last[f.Subdomain] = f.LastJobID
	}
	if len(last) != 3 || last["old.acme.example"] != 0 || last["a.acme.example"] != a || last["b.acme.example"] != b {
		t.Errorf("findings' last runs = %v; want old forgot its run", last)
	}

	// 0 keeps every run.
	if err := s.PruneReconJobs(ctx, pid, 0); err != nil {
		t.Fatal(err)
	}
	if _, total, err := s.ReconJobs(ctx, ReconJobFilter{Limit: 10}); err != nil || total != 3 {
		t.Errorf("prune with 0 = %d, %v; want every run kept", total, err)
	}
}

// The picker accounts for every open program, marks the ones with nothing
// subfinder can enumerate, and the bulk queue only takes those that have a
// domain.
func TestReconProgramsAndScopes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ids := map[string]int64{}
	if err := s.Write(ctx, func(tx *Tx) error {
		for _, p := range []struct{ platformName, handle string }{
			{"fake", "acme"}, {"fake", "globex"}, {"other", "hooli"},
		} {
			id, err := tx.UpsertProgram(ctx, p.platformName, platform.Program{
				Handle: p.handle, Name: p.handle, URL: "https://" + p.handle + ".example/", State: "open"})
			if err != nil {
				return err
			}
			ids[p.handle] = id
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.W.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// acme lists a wildcard; globex a URL; hooli nothing.
	exec(`INSERT INTO scope_entries (program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier,
		bounty_eligible, content_hash, first_seen_at, updated_at, added_at, added_bound)
		VALUES (?, '1', 1, 'wildcard', 'WILDCARD', '*.acme.example', 1, 'h', ?, ?, ?, 1)`,
		ids["acme"], ts(now), ts(now), ts(now))
	exec(`INSERT INTO scope_targets (scope_entry_id, program_id, kind, value, host, apex)
		SELECT id, program_id, 'wildcard', '*.acme.example', 'acme.example', 'acme.example' FROM scope_entries WHERE program_id = ?`,
		ids["acme"])
	exec(`INSERT INTO scope_entries (program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier,
		bounty_eligible, content_hash, first_seen_at, updated_at, added_at, added_bound)
		VALUES (?, '1', 1, 'url', 'URL', 'https://app.globex.example/v1', 1, 'h', ?, ?, ?, 1)`,
		ids["globex"], ts(now), ts(now), ts(now))
	exec(`INSERT INTO scope_targets (scope_entry_id, program_id, kind, value, host, apex)
		SELECT id, program_id, 'url', 'https://app.globex.example/v1', 'app.globex.example', 'globex.example' FROM scope_entries WHERE program_id = ?`,
		ids["globex"])
	exec(`UPDATE programs SET n_in_scope = 1 WHERE id IN (?, ?)`, ids["acme"], ids["globex"])

	programs, total, err := s.ReconPrograms(ctx, "", "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(programs) != 3 {
		t.Fatalf("programs = %+v (%d); want every open program", programs, total)
	}
	got := map[string]bool{}
	for _, p := range programs {
		got[p.Handle] = p.Domains
	}
	if !got["acme"] || !got["globex"] || got["hooli"] {
		t.Errorf("domains = %v; want acme and globex only", got)
	}
	// Platform filtering narrows the picker, its queueable count and the
	// scopes queue-all uses, together.
	if progs, total, err := s.ReconPrograms(ctx, "", "fake", 10, 0); err != nil || total != 2 || len(progs) != 2 {
		t.Errorf("fake programs = %+v (%d), %v; want acme and globex", progs, total, err)
	}
	if progs, total, err := s.ReconPrograms(ctx, "", "other", 10, 0); err != nil || total != 1 || len(progs) != 1 || progs[0].Handle != "hooli" {
		t.Errorf("other programs = %+v (%d), %v; want hooli", progs, total, err)
	}
	if n, err := s.ReconQueueableCount(ctx, "", ""); err != nil || n != 2 {
		t.Errorf("queueable = %d, %v; want 2", n, err)
	}
	if n, err := s.ReconQueueableCount(ctx, "", "fake"); err != nil || n != 2 {
		t.Errorf("fake queueable = %d, %v; want 2", n, err)
	}
	if n, err := s.ReconQueueableCount(ctx, "", "other"); err != nil || n != 0 {
		t.Errorf("other queueable = %d, %v; want 0", n, err)
	}
	scopes, err := s.ReconScopes(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 {
		t.Fatalf("scopes = %+v; want acme and globex", scopes)
	}
	if scopes, err := s.ReconScopes(ctx, "", "fake"); err != nil || len(scopes) != 2 {
		t.Errorf("fake scopes = %+v, %v; want acme and globex", scopes, err)
	}
	if scopes, err := s.ReconScopes(ctx, "", "other"); err != nil || len(scopes) != 0 {
		t.Errorf("other scopes = %+v, %v; want none", scopes, err)
	}
	if err := s.CreateReconJobs(ctx, []ReconJob{
		{ProgramID: ids["acme"], Kind: ReconProgramJob, Targets: []string{"acme.example"}},
		{ProgramID: ids["globex"], Kind: ReconProgramJob, Targets: []string{"app.globex.example"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, total, err := s.ReconJobs(ctx, ReconJobFilter{Limit: 10}); err != nil || total != 2 {
		t.Errorf("jobs = %d, %v; want the two bulk jobs", total, err)
	}
}

// A single job can be paused and resumed: pausing a running job keeps its
// worker so the next heartbeat tells it to stop, and pausing doesn't claim or
// complete as running. Releasing a paused job's batch puts its other claimed
// jobs back in the queue without touching paused jobs or another worker's.
func TestReconPauseResumeAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func(target string) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
			Target: target, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b, c, d := mk("a.acme.example"), mk("b.acme.example"), mk("c.acme.example"), mk("d.acme.example")
	for _, worker := range []string{"wsl", "wsl", "other"} {
		job, err := s.ClaimReconJob(ctx, worker)
		if err != nil || job == nil {
			t.Fatalf("claim for %s = %+v, %v", worker, job, err)
		}
	}

	// Pausing a queued job only changes its state; resuming clears the
	// run fields, and both report a job that is already in the wrong state.
	if err := s.PauseReconJob(ctx, d); err != nil {
		t.Fatalf("pause queued job: %v", err)
	}
	if j, err := s.ReconJob(ctx, d); err != nil || j.Status != ReconPaused || j.Worker != "" {
		t.Fatalf("queued job after pause = %+v, %v", j, err)
	}
	if err := s.PauseReconJob(ctx, d); !errors.Is(err, ErrReconNotRunning) {
		t.Errorf("pause an already paused job = %v; want ErrReconNotRunning", err)
	}
	if err := s.ResumeReconJob(ctx, d); err != nil {
		t.Fatalf("resume paused job: %v", err)
	}
	if j, err := s.ReconJob(ctx, d); err != nil || j.Status != ReconQueued || j.Worker != "" ||
		j.StartedAt != nil || j.FinishedAt != nil || j.Error != "" {
		t.Errorf("queued job after resume = %+v, %v", j, err)
	}
	if err := s.ResumeReconJob(ctx, d); !errors.Is(err, ErrReconNotPaused) {
		t.Errorf("resume a queued job = %v; want ErrReconNotPaused", err)
	}

	// A running job keeps its worker when paused so the heartbeat can see it.
	if err := s.PauseReconJob(ctx, a); err != nil {
		t.Fatalf("pause running job: %v", err)
	}
	if j, err := s.ReconJob(ctx, a); err != nil || j.Status != ReconPaused || j.Worker != "wsl" || j.StartedAt == nil {
		t.Fatalf("running job after pause = %+v, %v; want paused with its worker", j, err)
	}
	paused, err := s.ReconPausedJobs(ctx, "wsl")
	if err != nil || !slices.Equal(paused, []int64{a}) {
		t.Errorf("paused jobs for wsl = %v, %v; want [%d]", paused, err, a)
	}
	if paused, err := s.ReconPausedJobs(ctx, "nobody"); err != nil || len(paused) != 0 {
		t.Errorf("paused jobs for nobody = %v, %v; want none", paused, err)
	}

	// Releasing the batch requeues b (running under wsl) but leaves a paused
	// and c alone (running under another worker). The released job is next.
	if n, err := s.ReleaseReconJobs(ctx, "wsl", []int64{a, b, c, 9999}); err != nil || n != 1 {
		t.Fatalf("release batch = %d, %v; want 1", n, err)
	}
	if j, err := s.ReconJob(ctx, a); err != nil || j.Status != ReconPaused || j.Worker != "wsl" {
		t.Errorf("paused job after release = %+v, %v; want still paused", j, err)
	}
	if j, err := s.ReconJob(ctx, b); err != nil || j.Status != ReconQueued || j.Worker != "" ||
		j.StartedAt != nil || j.FinishedAt != nil {
		t.Errorf("released job = %+v, %v; want queued clean", j, err)
	}
	if j, err := s.ReconJob(ctx, c); err != nil || j.Status != ReconRunning || j.Worker != "other" {
		t.Errorf("another worker's job after release = %+v, %v; want still running", j, err)
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != b {
		t.Errorf("claim after release = %+v, %v; want job %d", job, err, b)
	}

	// Pausing the resumed running job updates the worker's paused set; a
	// paused job can be canceled, and resuming a canceled one is refused.
	if err := s.PauseReconJob(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelReconJob(ctx, a); err != nil {
		t.Fatalf("cancel paused job: %v", err)
	}
	paused, err = s.ReconPausedJobs(ctx, "wsl")
	if err != nil || !slices.Equal(paused, []int64{b}) {
		t.Errorf("paused jobs after cancel = %v, %v; want [%d]", paused, err, b)
	}
	if err := s.ResumeReconJob(ctx, a); !errors.Is(err, ErrReconNotPaused) {
		t.Errorf("resume canceled job = %v; want ErrReconNotPaused", err)
	}
	if err := s.ResumeReconJob(ctx, b); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.ReconPausedJobs(ctx, "wsl"); err != nil || len(paused) != 0 {
		t.Errorf("paused jobs after resume = %v, %v; want none", paused, err)
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != b {
		t.Errorf("claim resumed job = %+v, %v; want %d", job, err, b)
	}
	if err := s.CancelReconJob(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelReconJob(ctx, c); err != nil {
		t.Fatal(err)
	}
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != d {
		t.Errorf("claim last queued job = %+v, %v; want %d", job, err, d)
	}
}

// Pause all holds queued and running jobs, leaves finished and canceled
// ones alone, and sets the stop request the worker sees. Resume all queues
// canceled and paused jobs; Stop all cancels paused jobs too.
func TestReconPauseAllCancelAndResume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "globex", Name: "Globex", URL: "https://globex.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func(target string) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
			Target: target, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	done := mk("done.globex.example")
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != done {
		t.Fatalf("claim done job = %+v, %v", job, err)
	}
	if _, err := s.CompleteReconJob(ctx, done, "wsl", "", "", "", nil, nil); err != nil {
		t.Fatal(err)
	}
	canceled := mk("canceled.globex.example")
	if err := s.CancelReconJob(ctx, canceled); err != nil {
		t.Fatal(err)
	}
	paused := mk("paused.globex.example")
	if err := s.PauseReconJob(ctx, paused); err != nil {
		t.Fatal(err)
	}
	running := mk("running.globex.example")
	if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != running {
		t.Fatalf("claim running job = %+v, %v", job, err)
	}
	queued := mk("queued.globex.example")

	if stopped, _, err := s.ReconControl(ctx); err != nil || stopped {
		t.Fatalf("control before pause all = %v, %v", stopped, err)
	}
	if n, err := s.PauseReconJobs(ctx); err != nil || n != 2 {
		t.Fatalf("pause all = %d, %v; want queued and running (2)", n, err)
	}
	if stopped, _, err := s.ReconControl(ctx); err != nil || !stopped {
		t.Errorf("control after pause all = %v, %v; want stopped", stopped, err)
	}
	for _, tc := range []struct {
		id   int64
		want string
	}{
		{queued, ReconPaused}, {running, ReconPaused}, {paused, ReconPaused},
		{canceled, ReconCanceled}, {done, ReconDone},
	} {
		j, err := s.ReconJob(ctx, tc.id)
		if err != nil || j.Status != tc.want {
			t.Errorf("job %d after pause all = %+v, %v; want %s", tc.id, j, err, tc.want)
		}
	}
	if n, err := s.PauseReconJobs(ctx); err != nil || n != 0 {
		t.Errorf("pause all again = %d, %v; want 0", n, err)
	}

	// Stop all cancels paused jobs as well as running/queued ones.
	if n, err := s.CancelReconJobs(ctx); err != nil || n != 3 {
		t.Fatalf("cancel all = %d, %v; want the three paused jobs", n, err)
	}
	if j, err := s.ReconJob(ctx, paused); err != nil || j.Status != ReconCanceled {
		t.Errorf("paused job after cancel all = %+v, %v", j, err)
	}
	if err := s.ClearReconStop(ctx); err != nil {
		t.Fatal(err)
	}
	// Resume all queues every canceled and paused job, clearing run fields.
	if n, err := s.ResumeReconJobs(ctx); err != nil || n != 4 {
		t.Fatalf("resume all = %d, %v; want four canceled", n, err)
	}
	for _, id := range []int64{queued, running, paused, canceled} {
		j, err := s.ReconJob(ctx, id)
		if err != nil || j.Status != ReconQueued || j.Worker != "" || j.StartedAt != nil || j.FinishedAt != nil {
			t.Errorf("job %d after resume all = %+v, %v; want queued clean", id, j, err)
		}
	}
	if j, err := s.ReconJob(ctx, done); err != nil || j.Status != ReconDone {
		t.Errorf("done job after resume all = %+v, %v; want still done", j, err)
	}
}

// A paused job keeps a program active for duplicate and scheduled-run
// checks, is never pruned, and shows in ActiveReconPrograms.
func TestReconPausedIsActiveAndKept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PauseReconJob(ctx, id); err != nil {
		t.Fatal(err)
	}
	if active, err := s.HasActiveReconJob(ctx, pid, ReconProgramJob, ""); err != nil || !active {
		t.Errorf("paused job active = %v, %v; want true", active, err)
	}
	active, err := s.ActiveReconPrograms(ctx)
	if err != nil || !active[pid] {
		t.Errorf("active programs = %v, %v; want program %d", active, err, pid)
	}
	if err := s.PruneReconJobs(ctx, pid, 1); err != nil {
		t.Fatal(err)
	}
	if j, err := s.ReconJob(ctx, id); err != nil || j.Status != ReconPaused {
		t.Errorf("paused job after prune = %+v, %v; want kept paused", j, err)
	}
	// The paused job can still be edited by pause/resume without producing
	// results, and canceling the last job releases the active guard.
	if err := s.CancelReconJob(ctx, id); err != nil {
		t.Fatal(err)
	}
	if active, err := s.HasActiveReconJob(ctx, pid, ReconProgramJob, ""); err != nil || active {
		t.Errorf("canceled job active = %v, %v; want false", active, err)
	}
	if active, err := s.ActiveReconPrograms(ctx); err != nil || active[pid] {
		t.Errorf("active programs after cancel = %v, %v; want false", active, err)
	}
}

// A worker's terminal lines are stored once and linked to every job that
// showed them (a batch shares its subfinder/httpx lines), can be read after a
// cursor or as a tail, trim from the oldest end, and disappear with their
// jobs and on reset.
func TestReconLogsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func(target string) int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconTargetJob,
			Target: target, TargetKind: "wildcard", Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := mk("a.acme.example"), mk("b.acme.example")
	at := now.Add(90 * time.Second)
	stored, err := s.AppendReconLogs(ctx, []ReconLogEntry{
		{At: at, Source: "worker", Kind: "log", Text: "batch start", JobIDs: []int64{a, b, a, -3}},
		{Source: "subfinder", Kind: "command", Text: "subfinder -v -nc -d acme.example", JobIDs: []int64{a, b, 99999}},
		{Source: "httpx", Kind: "stderr", Text: "[DBG] GET https://api.acme.example", JobIDs: []int64{b}},
		{Source: "worker", Kind: "log", Text: "nobody's line", JobIDs: []int64{99999}},
	})
	if err != nil || stored != 3 {
		t.Fatalf("append = %d, %v; want 3", stored, err)
	}
	var logRows, linkRows int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs`).Scan(&logRows); err != nil || logRows != 3 {
		t.Errorf("log rows = %d, %v; want 3", logRows, err)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs`).Scan(&linkRows); err != nil || linkRows != 5 {
		t.Errorf("job log links = %d, %v; want 5", linkRows, err)
	}

	first, total, more, err := s.ReconLogs(ctx, a, 0, 1)
	if err != nil || total != 2 || !more || len(first) != 1 || first[0].Text != "batch start" ||
		!first[0].At.Equal(at) || first[0].Source != "worker" || first[0].Kind != "log" {
		t.Fatalf("first page = %+v (%d, %v, %v), want batch start and more", first, total, more, err)
	}
	rest, total, more, err := s.ReconLogs(ctx, a, first[0].ID, 10)
	if err != nil || total != 2 || more || len(rest) != 1 || rest[0].Text != "subfinder -v -nc -d acme.example" {
		t.Fatalf("after page = %+v (%d, %v, %v)", rest, total, more, err)
	}
	bLogs, total, more, err := s.ReconLogs(ctx, b, 0, 10)
	if err != nil || total != 3 || more || len(bLogs) != 3 {
		t.Fatalf("batch job logs = %+v (%d, %v, %v); want 3", bLogs, total, more, err)
	}
	if bLogs[0].ID != first[0].ID || bLogs[1].ID != rest[0].ID ||
		bLogs[2].Text != "[DBG] GET https://api.acme.example" {
		t.Errorf("batch shared logs = %+v", bLogs)
	}

	tail, total, err := s.ReconLogTail(ctx, a, 1)
	if err != nil || total != 2 || len(tail) != 1 || tail[0].ID != rest[0].ID {
		t.Errorf("tail = %+v (%d, %v); want newest command", tail, total, err)
	}
	all, total, err := s.ReconLogTail(ctx, a, 10)
	if err != nil || total != 2 || len(all) != 2 || all[0].ID != first[0].ID || all[1].ID != rest[0].ID {
		t.Errorf("tail in order = %+v (%d, %v)", all, total, err)
	}

	// Trimming a job's oldest links leaves a shared line for the other job.
	if n, err := s.TrimReconLogs(ctx, a, 1); err != nil || n != 1 {
		t.Fatalf("trim one = %d, %v; want 1", n, err)
	}
	if _, total, _, err := s.ReconLogs(ctx, a, 0, 10); err != nil || total != 1 {
		t.Errorf("a after trim = %d, %v; want 1", total, err)
	}
	if _, total, _, err := s.ReconLogs(ctx, b, 0, 10); err != nil || total != 3 {
		t.Errorf("b after trimming a = %d, %v; want 3", total, err)
	}
	// Removing every link for b drops b's own line (now orphaned) but keeps
	// the shared command linked to a.
	if n, err := s.TrimReconLogs(ctx, b, 0); err != nil || n != 3 {
		t.Fatalf("trim all b = %d, %v; want 3", n, err)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs`).Scan(&logRows); err != nil || logRows != 1 {
		t.Errorf("log rows after trimming b = %d, %v; want shared command only", logRows, err)
	}
	if n, err := s.TrimReconLogs(ctx, a, 0); err != nil || n != 1 {
		t.Fatalf("trim all a = %d, %v; want 1", n, err)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs`).Scan(&logRows); err != nil || logRows != 0 {
		t.Errorf("log rows after trimming all = %d, %v; want 0", logRows, err)
	}

	// Reset removes logs and links with the jobs.
	if _, err := s.AppendReconLogs(ctx, []ReconLogEntry{
		{Source: "worker", Kind: "log", Text: "before reset", JobIDs: []int64{a, b}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResetRecon(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs`).Scan(&logRows); err != nil || logRows != 0 {
		t.Errorf("log rows after reset = %d, %v; want 0", logRows, err)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs`).Scan(&linkRows); err != nil || linkRows != 0 {
		t.Errorf("job log links after reset = %d, %v; want 0", linkRows, err)
	}
}

// Each job keeps only its newest ReconLogMaxPerJob terminal lines, and
// pruning an old run removes the lines only it linked to.
func TestReconLogCapAndPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{
			Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func() int64 {
		t.Helper()
		id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	done := func(id int64) {
		t.Helper()
		if job, err := s.ClaimReconJob(ctx, "wsl"); err != nil || job == nil || job.ID != id {
			t.Fatalf("claim %d = %+v, %v", id, job, err)
		}
		if _, err := s.CompleteReconJob(ctx, id, "wsl", "", "", "", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	old := mk()
	done(old)
	kept := mk()
	done(kept)
	if _, err := s.AppendReconLogs(ctx, []ReconLogEntry{
		{Source: "worker", Kind: "log", Text: "old job line", JobIDs: []int64{old}},
		{Source: "worker", Kind: "log", Text: "shared line", JobIDs: []int64{old, kept}},
		{Source: "worker", Kind: "log", Text: "kept job line", JobIDs: []int64{kept}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneReconJobs(ctx, pid, 1); err != nil {
		t.Fatal(err)
	}
	if _, total, _, err := s.ReconLogs(ctx, old, 0, 10); err != nil || total != 0 {
		t.Errorf("pruned job logs = %d, %v; want 0", total, err)
	}
	logs, total, _, err := s.ReconLogs(ctx, kept, 0, 10)
	if err != nil || total != 2 || len(logs) != 2 || logs[0].Text != "shared line" || logs[1].Text != "kept job line" {
		t.Errorf("kept job logs = %+v (%d, %v); want shared and its own line", logs, total, err)
	}
	var orphanRows int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs WHERE text = 'old job line'`).Scan(&orphanRows); err != nil || orphanRows != 0 {
		t.Errorf("pruned job's own log rows = %d, %v; want 0", orphanRows, err)
	}

	// More lines than the per-job cap: the oldest links are trimmed and their
	// now-unlinked rows removed.
	many := mk()
	entries := make([]ReconLogEntry, 0, ReconLogMaxPerJob+2)
	for i := range ReconLogMaxPerJob + 2 {
		entries = append(entries, ReconLogEntry{Source: "worker", Kind: "log", Text: "line " + strconv.Itoa(i), JobIDs: []int64{many}})
	}
	if n, err := s.AppendReconLogs(ctx, entries); err != nil || n != len(entries) {
		t.Fatalf("append cap batch = %d, %v; want %d", n, err, len(entries))
	}
	first, total, _, err := s.ReconLogs(ctx, many, 0, 1)
	if err != nil || total != ReconLogMaxPerJob || len(first) != 1 || first[0].Text != "line 2" {
		t.Fatalf("after cap = first %+v, total %d, %v; want line 2 and %d", first, total, err, ReconLogMaxPerJob)
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs WHERE text IN ('line 0', 'line 1')`).Scan(&orphanRows); err != nil || orphanRows != 0 {
		t.Errorf("trimmed rows = %d, %v; want 0", orphanRows, err)
	}
}
