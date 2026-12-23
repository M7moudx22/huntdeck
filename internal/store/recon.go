package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/recon"
	"github.com/mdpsec/huntdeck/internal/scope"
)

// Recon job states.
const (
	ReconQueued   = "queued"
	ReconRunning  = "running"
	ReconPaused   = "paused"
	ReconDone     = "done"
	ReconFailed   = "failed"
	ReconCanceled = "canceled"
)

// ReconKinds are the two ways a job is started: a whole program's in-scope
// assets, or one target of it.
const (
	ReconProgramJob = "program"
	ReconTargetJob  = "target"
)

// ErrReconNotRunning means a job doesn't accept the action in its current
// state: it finished, failed, was canceled or is paused where running is required.
var ErrReconNotRunning = errors.New("recon job isn't running")

// ErrReconAlreadyActive prevents competing queue/schedule requests duplicating work.
var ErrReconAlreadyActive = errors.New("recon job is already active")

// ErrReconNotPaused means a job wasn't paused when resuming it.
var ErrReconNotPaused = errors.New("recon job isn't paused")

// reconStaleAfter is how long a running job may go without completing
// before another claim puts it back in the queue (a worker that died).
const reconStaleAfter = 2 * time.Hour

// ReconJob is one enumeration and the program it belongs to.
type ReconJob struct {
	ID                  int64
	ProgramID           int64
	Program             ProgramRef
	Kind                string               // ReconProgramJob or ReconTargetJob
	Target              string               // the target for a target job, normalised
	TargetKind          string               // domain, url, root or wildcard, as chosen
	Targets             []string             // the domains handed to subfinder (wildcards and roots)
	Probes              []string             // the hosts and URLs handed to httpx directly
	CIDRs               []string             // the IP ranges the worker expands and probes
	Patterns            []recon.ProbePattern // URL paths the worker applies to enumerated hosts
	Status              string
	ResultCount         int
	OutputPath          string
	ProbePath           string // where httpx saved the run's HTTP probe, if it ran
	ProbeError          string // why the probe failed, if it did
	ProbeCount          int    // how many httpx output lines the probe returned
	Error               string
	Worker              string
	RequestedAt         time.Time
	StartedAt           *time.Time
	FinishedAt          *time.Time
	Attempt             int64
	EnumerationComplete bool
	ProbeComplete       bool
	CaptureStatus       string
}

// ReconFinding is one subdomain found for a program, across its runs.
type ReconFinding struct {
	Subdomain   string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	LastJobID   int64
}

// ReconResult is one line of a single run.
type ReconResult struct {
	Subdomain   string
	FirstSeenAt time.Time
}

// ReconProbe is one host the worker's httpx probe answered for: the fields
// httpx printed, where it saved the host's screenshot and response file
// (both relative to the program's directory), and httpx's own line.
type ReconProbe struct {
	Seq        int
	Line       string
	URL        string
	Status     string
	Title      string
	Length     string
	Server     string
	IP         string
	CNAME      string
	Tech       string
	Location   string
	Screenshot string
	Response   string
}

// ReconLog is one line of a run's terminal: the worker's own progress, an
// exact command it ran, or live stdout/stderr from subfinder or httpx.
type ReconLog struct {
	ID     int64
	At     time.Time
	Source string // worker, subfinder or httpx
	Kind   string // log, command, stdout or stderr
	Text   string
}

// ReconLogEntry is one line a worker wants stored for one or more jobs.
type ReconLogEntry struct {
	At     time.Time
	Source string
	Kind   string
	Text   string
	JobIDs []int64
}

// ReconLogMaxPerJob bounds a job's stored terminal history. A batch's lines
// are shared between its jobs, so keeping the newest links per job also
// bounds the whole table as old runs are pruned.
const ReconLogMaxPerJob = 5000

// ReconWorker is a subfinder worker on the user's machine.
type ReconWorker struct {
	Name       string
	Version    string
	OutputDir  string
	Subfinder  string
	CurrentJob *int64
	LastSeenAt time.Time
}

// ReconJobFilter narrows the jobs list.
type ReconJobFilter struct {
	ProgramID int64
	Status    string
	Limit     int
	Offset    int
}

// ReconProgram is a program in the Recon page's picker.
type ReconProgram struct {
	ProgramRef
	InScope  int
	Findings int
	Domains  bool // has a host or URL in scope: a domain to enumerate or a target to probe
}

// ReconScopeTarget is one in-scope target and its entry's asset type:
// wildcards and root domains are enumerated, the rest are probed as listed.
type ReconScopeTarget struct {
	AssetType string
	Target    scope.Target
}

// ReconScopeProgram is one open program's in-scope targets, for queueing a
// whole-program run without loading every program's page.
type ReconScopeProgram struct {
	ID       int64
	Platform string
	Handle   string
	Targets  []ReconScopeTarget
}

// ReconResultProgram is a program with recon results, for the Results page.
type ReconResultProgram struct {
	ProgramRef
	Findings int
	Probes   int // hosts in the program's newest run that probed them
}

// ReconFindingRow is one subdomain on the global Results page.
type ReconFindingRow struct {
	Subdomain   string
	Program     ProgramRef
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	LastJobID   int64
}

// ReconProbeRow is one probed host on the global Results page.
type ReconProbeRow struct {
	ReconProbe
	Program ProgramRef
	JobID   int64
}

// ReconResultsFilter narrows the global Results page.
type ReconResultsFilter struct {
	Programs []int64 // empty means every program
	Query    string
	Class    string // probed hosts whose status starts with this digit, or "none"
	Sort     string // host, program, status, title, tech, ip, subdomain, first or last
	Dir      string // asc, or desc
	Limit    int
	Offset   int
}

// hasWork says whether a job has anything to enumerate, probe or expand.
func (j ReconJob) hasWork() bool {
	return len(j.Targets) > 0 || len(j.Probes) > 0 || len(j.CIDRs) > 0 || len(j.Patterns) > 0
}

// CreateReconJob queues a run and returns its ID. It needs something to do:
// domains to enumerate, hosts or URLs to probe, IP ranges to expand or URL
// patterns to apply to enumerated hosts.
func (s *Store) CreateReconJob(ctx context.Context, j ReconJob) (int64, error) {
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.createReconJob(ctx, j)
		return err
	})
	return id, err
}

func (t *Tx) createReconJob(ctx context.Context, j ReconJob) (int64, error) {
	if !j.hasWork() {
		return 0, errors.New("recon job has no targets")
	}
	targets, err := json.Marshal(j.Targets)
	if err != nil {
		return 0, fmt.Errorf("encode recon targets: %w", err)
	}
	probes, err := json.Marshal(j.Probes)
	if err != nil {
		return 0, fmt.Errorf("encode recon probes: %w", err)
	}
	cidrs, err := json.Marshal(j.CIDRs)
	if err != nil {
		return 0, fmt.Errorf("encode recon CIDRs: %w", err)
	}
	patterns, err := json.Marshal(j.Patterns)
	if err != nil {
		return 0, fmt.Errorf("encode recon URL patterns: %w", err)
	}
	var id int64
	err = t.tx.QueryRowContext(ctx, `
		INSERT INTO recon_jobs (program_id, kind, target, target_kind, targets, probe_targets, cidr_targets, url_patterns,
			requested_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM recon_jobs WHERE program_id = ? AND kind = ? AND target = ? AND status IN ('queued', 'running', 'paused')) RETURNING id`,
		j.ProgramID, j.Kind, j.Target, j.TargetKind, string(targets), string(probes), string(cidrs), string(patterns),
		t.now, j.ProgramID, j.Kind, j.Target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrReconAlreadyActive
	}
	if err != nil {
		return 0, fmt.Errorf("create recon job: %w", err)
	}
	return id, nil
}

// CreateReconJobs queues several runs in one transaction, for the "queue
// every program" button. Jobs with nothing to enumerate or probe are
// skipped.
func (s *Store) CreateReconJobs(ctx context.Context, jobs []ReconJob) error {
	if len(jobs) == 0 {
		return nil
	}
	return s.Write(ctx, func(t *Tx) error {
		stmt, err := t.tx.PrepareContext(ctx, `
			INSERT INTO recon_jobs (program_id, kind, target, target_kind, targets, probe_targets, cidr_targets, url_patterns,
				requested_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS
			(SELECT 1 FROM recon_jobs WHERE program_id = ? AND kind = ? AND target = ? AND status IN ('queued', 'running', 'paused'))`)
		if err != nil {
			return fmt.Errorf("prepare recon job: %w", err)
		}
		defer func() { _ = stmt.Close() }()
		for _, j := range jobs {
			if !j.hasWork() {
				continue
			}
			targets, err := json.Marshal(j.Targets)
			if err != nil {
				return fmt.Errorf("encode recon targets: %w", err)
			}
			probes, err := json.Marshal(j.Probes)
			if err != nil {
				return fmt.Errorf("encode recon probes: %w", err)
			}
			cidrs, err := json.Marshal(j.CIDRs)
			if err != nil {
				return fmt.Errorf("encode recon CIDRs: %w", err)
			}
			patterns, err := json.Marshal(j.Patterns)
			if err != nil {
				return fmt.Errorf("encode recon URL patterns: %w", err)
			}
			if _, err := stmt.ExecContext(ctx, j.ProgramID, j.Kind, j.Target, j.TargetKind, string(targets),
				string(probes), string(cidrs), string(patterns), t.now, j.ProgramID, j.Kind, j.Target); err != nil {
				return fmt.Errorf("create recon job: %w", err)
			}
		}
		return nil
	})
}

// ReconJob returns one job, or ErrNotFound.
func (s *Store) ReconJob(ctx context.Context, id int64) (*ReconJob, error) {
	row := s.db.R.QueryRowContext(ctx, reconJobSelect+` WHERE j.id = ?`, id)
	j, err := scanReconJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return j, nil
}

const reconJobSelect = `
	SELECT j.id, j.program_id, p.platform, p.handle, p.name, p.url, p.private, p.state,
		j.kind, j.target, j.target_kind, j.targets, j.probe_targets, j.cidr_targets, j.url_patterns,
		j.status, j.result_count, j.output_path,
		j.probe_path, j.probe_error,
		(SELECT COUNT(*) FROM recon_probe_lines pl WHERE pl.job_id = j.id),
		j.error, j.worker, j.requested_at, j.started_at, j.finished_at,
		j.attempt, j.enumeration_complete, j.probe_complete, j.capture_status
	FROM recon_jobs j JOIN programs p ON p.id = j.program_id`

type reconScanner interface {
	Scan(dest ...any) error
}

func scanReconJob(sc reconScanner) (*ReconJob, error) {
	var j ReconJob
	var targets, probes, cidrs, patterns, requested string
	var started, finished sql.NullString
	if err := sc.Scan(&j.ID, &j.ProgramID, &j.Program.Platform, &j.Program.Handle, &j.Program.Name,
		&j.Program.URL, &j.Program.Private, &j.Program.State, &j.Kind, &j.Target, &j.TargetKind, &targets, &probes,
		&cidrs, &patterns, &j.Status, &j.ResultCount, &j.OutputPath, &j.ProbePath, &j.ProbeError, &j.ProbeCount, &j.Error,
		&j.Worker, &requested, &started, &finished, &j.Attempt, &j.EnumerationComplete, &j.ProbeComplete, &j.CaptureStatus); err != nil {
		return nil, err
	}
	j.Program.ID = j.ProgramID
	if err := json.Unmarshal([]byte(targets), &j.Targets); err != nil {
		return nil, fmt.Errorf("decode recon targets: %w", err)
	}
	if err := json.Unmarshal([]byte(probes), &j.Probes); err != nil {
		return nil, fmt.Errorf("decode recon probes: %w", err)
	}
	if err := json.Unmarshal([]byte(cidrs), &j.CIDRs); err != nil {
		return nil, fmt.Errorf("decode recon CIDRs: %w", err)
	}
	if err := json.Unmarshal([]byte(patterns), &j.Patterns); err != nil {
		return nil, fmt.Errorf("decode recon URL patterns: %w", err)
	}
	j.RequestedAt = parseTS(requested)
	j.StartedAt, j.FinishedAt = parseTSPtr(started), parseTSPtr(finished)
	return &j, nil
}

// ReconJobs returns a page of jobs, newest first, and the total matching.
func (s *Store) ReconJobs(ctx context.Context, f ReconJobFilter) ([]ReconJob, int, error) {
	where, args := " WHERE 1=1", []any{}
	if f.ProgramID != 0 {
		where += " AND j.program_id = ?"
		args = append(args, f.ProgramID)
	}
	if f.Status != "" {
		where += " AND j.status = ?"
		args = append(args, f.Status)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_jobs j`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.R.QueryContext(ctx, reconJobSelect+where+`
		ORDER BY j.requested_at DESC, j.id DESC LIMIT ? OFFSET ?`, //nolint:gosec // constant fragments; values are bound
		append(args, limit, max(0, f.Offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconJob
	for rows.Next() {
		j, err := scanReconJob(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *j)
	}
	return out, total, rows.Err()
}

// HasActiveReconJob says whether a job for the same program and target (or
// the same program's whole scope, when target is "") is still queued or
// running, so a second click doesn't pile on another enumeration.
func (s *Store) HasActiveReconJob(ctx context.Context, programID int64, kind, target string) (bool, error) {
	var n int
	err := s.db.R.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM recon_jobs
		WHERE program_id = ? AND kind = ? AND target = ? AND status IN ('queued', 'running', 'paused')`,
		programID, kind, target).Scan(&n)
	return n > 0, err
}

// RequeueReconJobs puts every running job claimed under a worker's name back
// in the queue and returns how many. A worker calls it as it starts: those
// jobs belong to a process that is gone (killed, crashed or restarted), and
// the new process's heartbeats would otherwise keep them looking alive.
func (s *Store) RequeueReconJobs(ctx context.Context, worker string) (int64, error) {
	var n int64
	err := s.Write(ctx, func(t *Tx) error {
		res, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'queued', started_at = NULL, worker = ''
			WHERE status = 'running' AND worker = ?`, worker)
		if err != nil {
			return fmt.Errorf("requeue recon jobs: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// UpdateReconJobPlan replaces a running job's plan with freshly computed
// targets, probes, ranges and URL patterns. A whole-program job is planned
// again when a worker claims it, so a run queued before its program's scope
// (or the planner) changed still covers what is in scope now.
func (s *Store) UpdateReconJobPlan(ctx context.Context, id int64, targets, probes, cidrs []string, patterns []recon.ProbePattern) error {
	t, err := json.Marshal(targets)
	if err != nil {
		return fmt.Errorf("encode recon targets: %w", err)
	}
	p, err := json.Marshal(probes)
	if err != nil {
		return fmt.Errorf("encode recon probes: %w", err)
	}
	c, err := json.Marshal(cidrs)
	if err != nil {
		return fmt.Errorf("encode recon CIDRs: %w", err)
	}
	u, err := json.Marshal(patterns)
	if err != nil {
		return fmt.Errorf("encode recon URL patterns: %w", err)
	}
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET targets = ?, probe_targets = ?, cidr_targets = ?, url_patterns = ?
			WHERE id = ? AND status = ?`, string(t), string(p), string(c), string(u), id, ReconRunning)
		if err != nil {
			return fmt.Errorf("update recon job plan: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return err
			}
			return ErrReconNotRunning
		}
		return nil
	})
}

// ClaimReconJob takes the oldest queued job for a worker, marks it running
// and returns it; nil when there's none. A job left running for longer
// than reconStaleAfter (a worker that died) goes back in the queue first. A
// worker that is still checking in keeps its job however long it runs, so a
// batch of programs can take more than one stale period.
func (s *Store) ClaimReconJob(ctx context.Context, worker string) (*ReconJob, error) {
	var id int64
	err := s.Write(ctx, func(t *Tx) error {
		if _, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'queued', started_at = NULL, worker = ''
			WHERE status = 'running' AND started_at < ? AND NOT EXISTS (
				SELECT 1 FROM recon_workers w
				WHERE w.name = recon_jobs.worker AND w.last_seen_at >= ?)`,
			ts(s.Now().Add(-reconStaleAfter)), ts(s.Now().Add(-reconStaleAfter))); err != nil {
			return fmt.Errorf("requeue stale recon jobs: %w", err)
		}
		// Run all programs queues one job per program and hands out up to
		// parallel of them at once (twenty-five, unless the old serial
		// switch is still set): while that many run, every claim answers
		// "nothing", so a worker's batch stops there.
		parallel, err := readReconParallel(ctx, t.tx)
		if err != nil {
			return err
		}
		if parallel > 0 {
			var running int
			if err := t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_jobs WHERE status = 'running'`).
				Scan(&running); err != nil {
				return fmt.Errorf("count running recon jobs: %w", err)
			}
			if running >= parallel {
				return nil
			}
		}
		err = t.tx.QueryRowContext(ctx, `
			SELECT id FROM recon_jobs WHERE status = 'queued' ORDER BY requested_at, id LIMIT 1`).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if parallel > 0 {
				// The run-all queue has drained: later runs batch again.
				if err := t.DeleteSetting(ctx, reconParallelSetting); err != nil {
					return err
				}
				return t.DeleteSetting(ctx, reconSerialSetting)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("pick recon job: %w", err)
		}
		res, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'running', started_at = ?, worker = ?, attempt = attempt + 1
			WHERE id = ? AND status = 'queued'`, t.now, worker, id)
		if err != nil {
			return fmt.Errorf("claim recon job: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			id = 0
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if id == 0 {
		return nil, nil
	}
	return s.ReconJob(ctx, id)
}

// CompleteReconJob stores a run's results, the HTTP probe the worker made of
// them (one row per probed host), updates the program's findings and marks
// the job done. probePath and probeError are empty when the probe didn't run
// or failed. It returns how many result lines were kept.
func (s *Store) CompleteReconJob(ctx context.Context, id int64, worker, outputPath, probePath, probeError string, results []string, probes []ReconProbe, options ...ReconCompletion) (int, error) {
	// Internal callers may supply complete snapshots. Worker uploads must pass
	// explicit completeness and the claim attempt (see apiReconComplete).
	completion := ReconCompletion{EnumerationComplete: true, ProbeComplete: probeError == ""}
	if len(options) > 0 {
		completion = options[0]
	}
	completion.ProbeComplete = completion.ProbeComplete && probeError == ""
	if completion.CaptureStatus != "complete" && completion.CaptureStatus != "partial" && completion.CaptureStatus != "failed" && completion.CaptureStatus != "skipped" {
		completion.CaptureStatus = "unknown"
	}
	err := s.Write(ctx, func(t *Tx) error {
		var programID int64
		var status, assigned string
		var attempt int64
		if err := t.tx.QueryRowContext(ctx, `SELECT program_id, status, worker, attempt FROM recon_jobs WHERE id = ?`, id).
			Scan(&programID, &status, &assigned, &attempt); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("read recon job: %w", err)
		}
		if len(options) > 0 {
			if assigned != worker || completion.Attempt != attempt && (completion.Attempt != 0 || attempt != 1) {
				return ErrReconNotRunning
			}
			if status == ReconDone {
				return nil // Retry after an acknowledged/lost upload is idempotent.
			}
			if status != ReconRunning {
				return ErrReconNotRunning
			}
		}
		if status != ReconQueued && status != ReconRunning {
			return ErrReconNotRunning
		}
		var kind string
		if err := t.tx.QueryRowContext(ctx, `SELECT kind FROM recon_jobs WHERE id = ?`, id).Scan(&kind); err != nil {
			return fmt.Errorf("read recon job kind: %w", err)
		}
		if err := t.RecordReconDiffTx(ctx, id, programID, kind, results, probes, completion); err != nil {
			return fmt.Errorf("record recon changes: %w", err)
		}
		res, err := t.tx.PrepareContext(ctx, `INSERT OR IGNORE INTO recon_results (job_id, subdomain, first_seen_at) VALUES (?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare recon result: %w", err)
		}
		defer func() { _ = res.Close() }()
		find, err := t.tx.PrepareContext(ctx, `
			INSERT INTO recon_findings (program_id, subdomain, first_seen_at, last_seen_at, last_job_id)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (program_id, subdomain) DO UPDATE SET
				last_seen_at = excluded.last_seen_at, last_job_id = excluded.last_job_id, gone_at = NULL`)
		if err != nil {
			return fmt.Errorf("prepare recon finding: %w", err)
		}
		defer func() { _ = find.Close() }()
		for _, sub := range results {
			if _, err := res.ExecContext(ctx, id, sub, t.now); err != nil {
				return fmt.Errorf("save recon result %q: %w", sub, err)
			}
			if _, err := find.ExecContext(ctx, programID, sub, t.now, t.now, id); err != nil {
				return fmt.Errorf("save recon finding %q: %w", sub, err)
			}
		}
		probe, err := t.tx.PrepareContext(ctx, `
			INSERT INTO recon_probe_lines (job_id, seq, line, url, status, title, length, server, ip,
				cname, tech, location, screenshot, response)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare recon probe line: %w", err)
		}
		defer func() { _ = probe.Close() }()
		for _, p := range probes {
			if _, err := probe.ExecContext(ctx, id, p.Seq, p.Line, p.URL, p.Status, p.Title, p.Length,
				p.Server, p.IP, p.CNAME, p.Tech, p.Location, p.Screenshot, p.Response); err != nil {
				return fmt.Errorf("save recon probe line %d: %w", p.Seq, err)
			}
		}
		if _, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'done', result_count = ?, output_path = ?, probe_path = ?,
				probe_error = ?, error = '', worker = ?, finished_at = ?,
				enumeration_complete = ?, probe_complete = ?, capture_status = ? WHERE id = ?`,
			len(results), outputPath, probePath, probeError, worker, t.now,
			completion.EnumerationComplete, completion.ProbeComplete, completion.CaptureStatus, id); err != nil {
			return fmt.Errorf("finish recon job: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(results), nil
}

// FailReconJob marks a job failed, with the worker's reason (bounded by the
// caller), unless it already finished or was canceled.
func (s *Store) FailReconJob(ctx context.Context, id int64, worker, msg string, attempts ...int64) error {
	where := ""
	var args []any
	if len(attempts) > 0 {
		where = " AND status = 'running' AND worker = ? AND (attempt = ? OR (? = 0 AND attempt = 1))"
		args = append(args, worker, attempts[0], attempts[0])
	}
	res, err := s.db.W.ExecContext(ctx, `
		UPDATE recon_jobs SET status = 'failed', error = ?, worker = ?, finished_at = ?
		WHERE id = ? AND status IN ('queued', 'running')`+where, append([]any{msg, worker, ts(s.Now()), id}, args...)...)
	if err != nil {
		return fmt.Errorf("fail recon job: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrReconNotRunning
	}
	return nil
}

// CancelReconJob stops a queued, running or paused job.
func (s *Store) CancelReconJob(ctx context.Context, id int64) error {
	res, err := s.db.W.ExecContext(ctx, `
		UPDATE recon_jobs SET status = 'canceled', finished_at = ?, error = 'canceled'
		WHERE id = ? AND status IN ('queued', 'running', 'paused')`, ts(s.Now()), id)
	if err != nil {
		return fmt.Errorf("cancel recon job: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrReconNotRunning
	}
	return nil
}

// PauseReconJob holds one queued or running job without canceling it. A
// running job asks its worker to stop through the worker's next heartbeat.
func (s *Store) PauseReconJob(ctx context.Context, id int64) error {
	res, err := s.db.W.ExecContext(ctx, `
		UPDATE recon_jobs SET status = 'paused'
		WHERE id = ? AND status IN ('queued', 'running')`, id)
	if err != nil {
		return fmt.Errorf("pause recon job: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrReconNotRunning
	}
	return nil
}

// ResumeReconJob queues one paused job again.
func (s *Store) ResumeReconJob(ctx context.Context, id int64) error {
	//nolint:gosec // marks contains only ? placeholders; IDs and worker are bound
	res, err := s.db.W.ExecContext(ctx, `
		UPDATE recon_jobs SET status = 'queued', started_at = NULL, finished_at = NULL,
			worker = '', error = ''
		WHERE id = ? AND status = 'paused'`, id)
	if err != nil {
		return fmt.Errorf("resume recon job: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrReconNotPaused
	}
	return nil
}

// PauseReconJobs pauses every queued and running job, for the Recon page's
// Pause all button, asks the worker to stop, and returns how many jobs it
// paused. Resume all puts them back in the queue.
func (s *Store) PauseReconJobs(ctx context.Context) (int, error) {
	var n int64
	err := s.Write(ctx, func(t *Tx) error {
		if err := t.PutSetting(ctx, reconStopSetting, t.now); err != nil {
			return err
		}
		res, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'paused'
			WHERE status IN ('queued', 'running')`)
		if err != nil {
			return fmt.Errorf("pause recon jobs: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return int(n), err
}

// ReconPausedJobs returns the paused jobs claimed by a worker, so its
// heartbeat can end the work it is doing on a per-job pause.
func (s *Store) ReconPausedJobs(ctx context.Context, worker string) ([]int64, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT id FROM recon_jobs WHERE worker = ? AND status = 'paused' ORDER BY id`, worker)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ReleaseReconJobs puts the given jobs claimed by a worker back in the
// queue when a per-job pause ends its batch. Paused jobs stay paused; only
// jobs still running under that worker are returned.
//
//nolint:gosec // concatenated marks are generated placeholders; all values are bound
func (s *Store) ReleaseReconJobs(ctx context.Context, worker string, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	marks := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, worker)
	for i, id := range ids {
		marks[i] = "?"
		args = append(args, id)
	}
	//nolint:gosec // only generated ? placeholders are concatenated; all values are bound
	res, err := s.db.W.ExecContext(ctx, `
		UPDATE recon_jobs SET status = 'queued', started_at = NULL, finished_at = NULL,
			worker = '', error = ''
		WHERE worker = ? AND status = 'running' AND id IN (`+strings.Join(marks, ", ")+`)`, args...)
	if err != nil {
		return 0, fmt.Errorf("release recon jobs: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// CancelReconJobs stops every queued, running or paused job, for the Recon
// page's Stop all button, and returns how many it canceled.
func (s *Store) CancelReconJobs(ctx context.Context) (int, error) {
	var n int64
	err := s.Write(ctx, func(t *Tx) error {
		res, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'canceled', finished_at = ?, error = 'stopped'
			WHERE status IN ('queued', 'running', 'paused')`, t.now)
		if err != nil {
			return fmt.Errorf("cancel recon jobs: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return int(n), err
}

// ResumeReconJobs puts every canceled or paused job back in the queue, for
// the Recon page's Resume all button, and returns how many it resumed. Jobs
// that finished, failed or are already waiting are left as they are.
func (s *Store) ResumeReconJobs(ctx context.Context) (int, error) {
	var n int64
	err := s.Write(ctx, func(t *Tx) error {
		res, err := t.tx.ExecContext(ctx, `
			UPDATE recon_jobs SET status = 'queued', started_at = NULL, finished_at = NULL,
				worker = '', error = ''
			WHERE status IN ('canceled', 'paused')`)
		if err != nil {
			return fmt.Errorf("resume recon jobs: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return int(n), err
}

// Recon control settings: the Recon page's buttons tell the worker to pause
// and to delete its saved output. The settings table carries them, so a
// worker that is offline acts on them when it next checks in; the worker
// clears a stop request by resuming, and acknowledges a purge when done.
const (
	reconStopSetting  = "recon.stop"
	reconPurgeSetting = "recon.purge"
)

// ReconControl returns whether the queue is stopped and the token of a
// pending request to delete the worker's saved output, if any.
func (s *Store) ReconControl(ctx context.Context) (stopped bool, purge string, err error) {
	set, err := s.Settings(ctx, "recon.")
	if err != nil {
		return false, "", err
	}
	return set[reconStopSetting] != "", set[reconPurgeSetting], nil
}

// RequestReconStop asks every worker to pause before its next job. The
// request stays until ClearReconStop, so a worker that is offline pauses
// when it next checks in too.
func (s *Store) RequestReconStop(ctx context.Context) error {
	return s.Write(ctx, func(t *Tx) error { return t.PutSetting(ctx, reconStopSetting, t.now) })
}

// ClearReconStop lets the workers carry on.
func (s *Store) ClearReconStop(ctx context.Context) error {
	return s.Write(ctx, func(t *Tx) error { return t.DeleteSetting(ctx, reconStopSetting) })
}

// reconParallelSetting is how many whole-program jobs Run all programs hands
// the worker at once; the queue clears it once the list has drained.
// reconSerialSetting is the old switch Run all programs set before it batched;
// it is read as the same 25-per-batch pace so an install that upgrades
// mid-queue keeps moving, and is dropped when the queue drains.
const (
	reconParallelSetting = "recon.parallel"
	reconSerialSetting   = "recon.serial"
)

// readReconParallel is the claim's view of the run-all pace: the parallel
// setting when set, else twenty-five for the old serial switch, else 0.
func readReconParallel(ctx context.Context, tx *sql.Tx) (int, error) {
	var parallel sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?`,
		reconParallelSetting).Scan(&parallel)
	switch {
	case err == nil:
		if parallel.Valid && parallel.Int64 > 0 {
			return int(parallel.Int64), nil
		}
	case !errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("read recon parallel mode: %w", err)
	}
	var serial int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key = ?`, reconSerialSetting).
		Scan(&serial); err != nil {
		return 0, fmt.Errorf("read recon serial mode: %w", err)
	}
	if serial > 0 {
		return defaultReconParallel, nil
	}
	return 0, nil
}

// defaultReconParallel is how many programs Run all programs hands out at a
// time unless it is told otherwise. It matches the worker's batch size so a
// queue drains in full batches rather than stopping part-way through one.
const defaultReconParallel = 25

// ReconParallel is how many jobs Run all programs hands out at once: 0 when
// the queue isn't working through a run-all, else its number (twenty-five
// from the old serial switch).
func (s *Store) ReconParallel(ctx context.Context) (int, error) {
	set, err := s.Settings(ctx, "recon.")
	if err != nil {
		return 0, err
	}
	if v := strings.TrimSpace(set[reconParallelSetting]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n, nil
		}
	}
	if set[reconSerialSetting] != "" {
		return defaultReconParallel, nil
	}
	return 0, nil
}

// SetReconParallel makes Run all programs hand out up to n jobs at once, or
// clears the limit when n <= 0. It replaces the old one-at-a-time switch.
func (s *Store) SetReconParallel(ctx context.Context, n int) error {
	return s.Write(ctx, func(t *Tx) error {
		if err := t.DeleteSetting(ctx, reconSerialSetting); err != nil {
			return err
		}
		if n <= 0 {
			return t.DeleteSetting(ctx, reconParallelSetting)
		}
		return t.PutSetting(ctx, reconParallelSetting, strconv.Itoa(n))
	})
}

// RequestReconPurge asks a worker to delete its saved output and returns
// the token that identifies the request. A newer request replaces an
// earlier one that hasn't been acknowledged.
func (s *Store) RequestReconPurge(ctx context.Context) (string, error) {
	token := s.Now().Format(time.RFC3339Nano)
	err := s.Write(ctx, func(t *Tx) error { return t.PutSetting(ctx, reconPurgeSetting, token) })
	return token, err
}

// AckReconPurge clears a purge request the worker has carried out. It only
// clears the request named by token, so an old worker's late acknowledgement
// can't cancel a newer request.
func (s *Store) AckReconPurge(ctx context.Context, token string) (bool, error) {
	var cleared bool
	err := s.Write(ctx, func(t *Tx) error {
		res, err := t.tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ? AND value = ?`, reconPurgeSetting, token)
		if err != nil {
			return fmt.Errorf("acknowledge recon purge: %w", err)
		}
		n, err := res.RowsAffected()
		cleared = n > 0
		return err
	})
	return cleared, err
}

// ResetRecon removes every reconnaissance job, its results and probe lines,
// and every subdomain found across runs, returning how many jobs were
// removed. Queued and running jobs go too: the caller stops the worker
// first. The worker rows stay, so its next heartbeat is still known.
func (s *Store) ResetRecon(ctx context.Context) (int, error) {
	var n int
	err := s.Write(ctx, func(t *Tx) error {
		if err := t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_jobs`).Scan(&n); err != nil {
			return fmt.Errorf("count recon jobs: %w", err)
		}
		// recon_results, recon_probe_lines and recon_job_logs cascade with
		// their job; the log rows themselves are shared, so remove them here.
		if _, err := t.tx.ExecContext(ctx, `DELETE FROM recon_jobs`); err != nil {
			return fmt.Errorf("reset recon jobs: %w", err)
		}
		if _, err := t.tx.ExecContext(ctx, `DELETE FROM recon_logs`); err != nil {
			return fmt.Errorf("reset recon logs: %w", err)
		}
		if _, err := t.tx.ExecContext(ctx, `DELETE FROM recon_findings`); err != nil {
			return fmt.Errorf("reset recon findings: %w", err)
		}
		return nil
	})
	return n, err
}

// PruneReconJobs keeps a program's newest keep finished runs and removes the
// rest, with their results and probe lines. Queued, running and paused jobs
// are never removed; keep <= 0 keeps everything. It runs after a run finishes so the
// jobs list matches the files the worker kept on disk, and old run pages
// can't show the current run's screenshots. Findings stay; a finding whose
// last run was removed no longer points at it (last_job_id 0).
func (s *Store) PruneReconJobs(ctx context.Context, programID int64, keep int) error {
	if keep <= 0 {
		return nil
	}
	return s.Write(ctx, func(t *Tx) error {
		if _, err := t.tx.ExecContext(ctx, `
			DELETE FROM recon_jobs
			WHERE program_id = ? AND status NOT IN ('queued', 'running', 'paused')
				AND id NOT IN (
					SELECT id FROM recon_jobs
					WHERE program_id = ? AND status NOT IN ('queued', 'running', 'paused')
					ORDER BY requested_at DESC, id DESC LIMIT ?
				)`, programID, programID, keep); err != nil {
			return fmt.Errorf("prune recon runs: %w", err)
		}
		if _, err := t.tx.ExecContext(ctx, `
			UPDATE recon_findings SET last_job_id = 0
			WHERE program_id = ? AND last_job_id <> 0
				AND last_job_id NOT IN (SELECT id FROM recon_jobs WHERE program_id = ?)`,
			programID, programID); err != nil {
			return fmt.Errorf("forget pruned recon runs: %w", err)
		}
		return cleanupOrphanReconLogsTx(ctx, t.tx)
	})
}

// uniquePositiveIDs drops repeated and non-positive job ids, keeping order.
func uniquePositiveIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// cleanupOrphanReconLogsTx removes log rows no job links to any more. Links
// cascade when a job is removed, and trimming a job leaves its old rows
// orphaned until this runs.
func cleanupOrphanReconLogsTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM recon_logs
		WHERE NOT EXISTS (
			SELECT 1 FROM recon_job_logs jl WHERE jl.log_id = recon_logs.id
		)`); err != nil {
		return fmt.Errorf("clean up orphaned recon logs: %w", err)
	}
	return nil
}

// trimReconJobLogsTx keeps a job's newest keep log links, removing older
// links and returning how many links were removed. The log rows themselves
// are cleaned up by cleanupOrphanReconLogsTx.
func trimReconJobLogsTx(ctx context.Context, tx *sql.Tx, jobID int64, keep int) (int64, error) {
	var res sql.Result
	var err error
	if keep <= 0 {
		res, err = tx.ExecContext(ctx, `DELETE FROM recon_job_logs WHERE job_id = ?`, jobID)
	} else {
		res, err = tx.ExecContext(ctx, `
			DELETE FROM recon_job_logs
			WHERE job_id = ? AND log_id <= (
				SELECT log_id FROM recon_job_logs
				WHERE job_id = ? ORDER BY log_id DESC LIMIT 1 OFFSET ?
			)`, jobID, jobID, keep)
	}
	if err != nil {
		return 0, fmt.Errorf("trim recon job logs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("trim recon job logs: %w", err)
	}
	return n, nil
}

// AppendReconLogs stores one worker batch of terminal lines, linking each
// line only to the jobs that still exist. Lines past ReconLogMaxPerJob per
// job are dropped from the oldest end, and rows no job links to are removed.
// It returns how many lines were stored.
func (s *Store) AppendReconLogs(ctx context.Context, entries []ReconLogEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	stored := 0
	err := s.Write(ctx, func(t *Tx) error {
		stored = 0
		exists, err := t.tx.PrepareContext(ctx, `SELECT 1 FROM recon_jobs WHERE id = ?`)
		if err != nil {
			return fmt.Errorf("prepare recon job check: %w", err)
		}
		defer func() { _ = exists.Close() }()
		insertLog, err := t.tx.PrepareContext(ctx, `
			INSERT INTO recon_logs (created_at, source, kind, text) VALUES (?, ?, ?, ?) RETURNING id`)
		if err != nil {
			return fmt.Errorf("prepare recon log insert: %w", err)
		}
		defer func() { _ = insertLog.Close() }()
		insertLink, err := t.tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO recon_job_logs (job_id, log_id) VALUES (?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare recon job log link: %w", err)
		}
		defer func() { _ = insertLink.Close() }()
		// Worker batches share job ids across many lines; check each job once
		// inside this transaction.
		known := map[int64]bool{}
		affected := map[int64]bool{}
		for _, e := range entries {
			ids := uniquePositiveIDs(e.JobIDs)
			live := make([]int64, 0, len(ids))
			for _, id := range ids {
				ok, cached := known[id]
				if !cached {
					var one int
					err := exists.QueryRowContext(ctx, id).Scan(&one)
					if err != nil && !errors.Is(err, sql.ErrNoRows) {
						return fmt.Errorf("check recon job %d for log: %w", id, err)
					}
					ok = err == nil
					known[id] = ok
				}
				if ok {
					live = append(live, id)
				}
			}
			if len(live) == 0 {
				continue
			}
			at := e.At
			if at.IsZero() {
				at = s.Now()
			}
			var logID int64
			if err := insertLog.QueryRowContext(ctx, ts(at), e.Source, e.Kind, e.Text).Scan(&logID); err != nil {
				return fmt.Errorf("append recon log: %w", err)
			}
			for _, id := range live {
				if _, err := insertLink.ExecContext(ctx, id, logID); err != nil {
					return fmt.Errorf("link recon log to job %d: %w", id, err)
				}
				affected[id] = true
			}
			stored++
		}
		for id := range affected {
			if _, err := trimReconJobLogsTx(ctx, t.tx, id, ReconLogMaxPerJob); err != nil {
				return err
			}
		}
		if len(affected) > 0 {
			return cleanupOrphanReconLogsTx(ctx, t.tx)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return stored, nil
}

// TrimReconLogs keeps a job's newest keep terminal lines and removes the
// older links plus any log rows left orphaned. keep <= 0 removes them all.
func (s *Store) TrimReconLogs(ctx context.Context, jobID int64, keep int) (int, error) {
	var removed int64
	err := s.Write(ctx, func(t *Tx) error {
		var err error
		removed, err = trimReconJobLogsTx(ctx, t.tx, jobID, keep)
		if err != nil {
			return err
		}
		return cleanupOrphanReconLogsTx(ctx, t.tx)
	})
	return int(removed), err
}

// scanReconLogs reads log rows in the order the query returns them.
func scanReconLogs(rows *sql.Rows) ([]ReconLog, error) {
	var out []ReconLog
	for rows.Next() {
		var l ReconLog
		var at string
		if err := rows.Scan(&l.ID, &at, &l.Source, &l.Kind, &l.Text); err != nil {
			return nil, err
		}
		l.At = parseTS(at)
		out = append(out, l)
	}
	return out, rows.Err()
}

// ReconLogs returns a job's terminal lines after cursor id, oldest first,
// and whether more newer lines remain. limit <= 0 uses 500.
func (s *Store) ReconLogs(ctx context.Context, jobID, after int64, limit int) ([]ReconLog, int, bool, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT l.id, l.created_at, l.source, l.kind, l.text
		FROM recon_job_logs jl JOIN recon_logs l ON l.id = jl.log_id
		WHERE jl.job_id = ? AND l.id > ?
		ORDER BY l.id LIMIT ?`, jobID, after, limit+1)
	if err != nil {
		return nil, 0, false, fmt.Errorf("read recon logs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out, err := scanReconLogs(rows)
	if err != nil {
		return nil, 0, false, fmt.Errorf("read recon logs: %w", err)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs WHERE job_id = ?`, jobID).Scan(&total); err != nil {
		return nil, 0, false, fmt.Errorf("count recon logs: %w", err)
	}
	return out, total, more, nil
}

// ReconLogTail returns a job's newest terminal lines in oldest-first order,
// at most limit of them, plus the job's total stored line count.
func (s *Store) ReconLogTail(ctx context.Context, jobID int64, limit int) ([]ReconLog, int, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT l.id, l.created_at, l.source, l.kind, l.text
		FROM recon_job_logs jl JOIN recon_logs l ON l.id = jl.log_id
		WHERE jl.job_id = ?
		ORDER BY l.id DESC LIMIT ?`, jobID, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("read recon log tail: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out, err := scanReconLogs(rows)
	if err != nil {
		return nil, 0, fmt.Errorf("read recon log tail: %w", err)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs WHERE job_id = ?`, jobID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count recon logs: %w", err)
	}
	return out, total, nil
}

// ReconResults returns a page of one run's subdomains, matching q, and the
// total matching.
func (s *Store) ReconResults(ctx context.Context, jobID int64, q string, limit, offset int) ([]ReconResult, int, error) {
	where, args := ` WHERE job_id = ?`, []any{jobID}
	if q != "" {
		where += ` AND instr(lower(subdomain), lower(?)) > 0`
		args = append(args, q)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_results`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 500
	}
	//nolint:gosec // where is static SQL; search input is a bound parameter
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT subdomain, first_seen_at FROM recon_results`+where+`
		ORDER BY subdomain LIMIT ? OFFSET ?`, append(args, limit, max(0, offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconResult
	for rows.Next() {
		var r ReconResult
		var seen string
		if err := rows.Scan(&r.Subdomain, &seen); err != nil {
			return nil, 0, err
		}
		r.FirstSeenAt = parseTS(seen)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ReconFindings returns a page of a program's subdomains, newest sighting
// first, and the total matching q.
//
//nolint:gosec // where contains only static clauses; values are bound
func (s *Store) ReconFindings(ctx context.Context, programID int64, q string, limit, offset int) ([]ReconFinding, int, error) {
	where, args := ` WHERE program_id = ?`, []any{programID}
	if q != "" {
		where += ` AND instr(lower(subdomain), lower(?)) > 0`
		args = append(args, q)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_findings`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT subdomain, first_seen_at, last_seen_at, last_job_id FROM recon_findings`+
		where+` ORDER BY last_seen_at DESC, subdomain LIMIT ? OFFSET ?`,
		append(args, limit, max(0, offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconFinding
	for rows.Next() {
		var f ReconFinding
		var first, last string
		if err := rows.Scan(&f.Subdomain, &first, &last, &f.LastJobID); err != nil {
			return nil, 0, err
		}
		f.FirstSeenAt, f.LastSeenAt = parseTS(first), parseTS(last)
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// EachReconFinding calls fn for every subdomain found for a program, in
// name order, for an export.
func (s *Store) EachReconFinding(ctx context.Context, programID int64, fn func(string) error) error {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT subdomain FROM recon_findings WHERE program_id = ? ORDER BY subdomain`, programID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return err
		}
		if err := fn(sub); err != nil {
			return err
		}
	}
	return rows.Err()
}

// EachReconResult calls fn for every line of one run, in name order.
func (s *Store) EachReconResult(ctx context.Context, jobID int64, fn func(string) error) error {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT subdomain FROM recon_results WHERE job_id = ? ORDER BY subdomain`, jobID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return err
		}
		if err := fn(sub); err != nil {
			return err
		}
	}
	return rows.Err()
}

const reconProbeColumns = `seq, line, url, status, title, length, server, ip, cname, tech, location, screenshot, response`

func scanReconProbe(sc reconScanner) (*ReconProbe, error) {
	var p ReconProbe
	if err := sc.Scan(&p.Seq, &p.Line, &p.URL, &p.Status, &p.Title, &p.Length, &p.Server, &p.IP,
		&p.CNAME, &p.Tech, &p.Location, &p.Screenshot, &p.Response); err != nil {
		return nil, err
	}
	return &p, nil
}

// ReconProbeLines returns a page of one run's httpx results, matching q on
// the host and its fields, in httpx's order, and the total matching.
//
//nolint:gosec // columns and where are static SQL; values are bound
func (s *Store) ReconProbeLines(ctx context.Context, jobID int64, q string, limit, offset int) ([]ReconProbe, int, error) {
	where, args := ` WHERE job_id = ?`, []any{jobID}
	if q != "" {
		where += ` AND instr(lower(url || ' ' || title || ' ' || server || ' ' || cname || ' ' || ip || ' ' || tech), lower(?)) > 0`
		args = append(args, q)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_probe_lines`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT `+reconProbeColumns+` FROM recon_probe_lines`+where+`
		ORDER BY seq LIMIT ? OFFSET ?`, append(args, limit, max(0, offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconProbe
	for rows.Next() {
		p, err := scanReconProbe(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *p)
	}
	return out, total, rows.Err()
}

// ReconProbe returns one host's probe result, or ErrNotFound.
func (s *Store) ReconProbe(ctx context.Context, jobID int64, seq int) (*ReconProbe, error) {
	row := s.db.R.QueryRowContext(ctx, `
		SELECT `+reconProbeColumns+` FROM recon_probe_lines WHERE job_id = ? AND seq = ?`, jobID, seq)
	p, err := scanReconProbe(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// EachReconProbeLine calls fn for every line of a run's httpx output, in
// httpx's order, for an export.
func (s *Store) EachReconProbeLine(ctx context.Context, jobID int64, fn func(string) error) error {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT line FROM recon_probe_lines WHERE job_id = ? ORDER BY seq`, jobID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return rows.Err()
}

// reconDomainExists is the SQL that says a program has something in scope a
// run can use: a wildcard or root domain subfinder enumerates, a domain, URL
// or IP httpx probes, or an IP range the worker expands. Both the picker's
// count and its rows use it, so they always agree.
const reconDomainExists = `EXISTS (
	SELECT 1 FROM scope_entries e JOIN scope_targets t ON t.scope_entry_id = e.id
	WHERE e.program_id = p.id AND e.in_scope = 1 AND e.removed_at IS NULL
		AND (t.kind = 'cidr' OR (t.kind IN ('wildcard', 'domain', 'url', 'ip') AND t.host <> '')))`

// reconIDsWhere adds an IN clause for the given program IDs.
func reconIDsWhere(column string, ids []int64) (string, []any) {
	if len(ids) == 0 {
		return "", nil
	}
	args := make([]any, len(ids))
	marks := make([]string, len(ids))
	for i, id := range ids {
		args[i] = id
		marks[i] = "?"
	}
	return " AND " + column + " IN (" + strings.Join(marks, ", ") + ")", args
}

// ReconResultPrograms returns the programs with subdomains or an HTTP
// probe, for the Results page's picker.
func (s *Store) ReconResultPrograms(ctx context.Context) ([]ReconResultProgram, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT p.id, p.platform, p.handle, p.name, p.url, p.private, p.state,
			(SELECT COUNT(*) FROM recon_findings f WHERE f.program_id = p.id),
			(SELECT COUNT(*) FROM recon_probe_lines pl
				JOIN recon_jobs j ON j.id = pl.job_id
				WHERE j.program_id = p.id AND j.id = (
					SELECT MAX(j2.id) FROM recon_jobs j2
					WHERE j2.program_id = p.id AND j2.status = 'done'
						AND EXISTS (SELECT 1 FROM recon_probe_lines p2 WHERE p2.job_id = j2.id)))
		FROM programs p
		WHERE p.removed_at IS NULL AND (
			EXISTS (SELECT 1 FROM recon_findings f WHERE f.program_id = p.id)
			OR EXISTS (SELECT 1 FROM recon_jobs j WHERE j.program_id = p.id
				AND j.status = 'done' AND EXISTS (SELECT 1 FROM recon_probe_lines pl WHERE pl.job_id = j.id)))
		ORDER BY lower(p.name), p.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconResultProgram
	for rows.Next() {
		var p ReconResultProgram
		if err := rows.Scan(&p.ID, &p.Platform, &p.Handle, &p.Name, &p.URL, &p.Private, &p.State, &p.Findings, &p.Probes); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ReconAllFindings returns a page of every program's subdomains, newest
// sighting first unless sorted otherwise, and the total matching.
//
//nolint:gosec // static filter/order fragments; all user search values are bound
func (s *Store) ReconAllFindings(ctx context.Context, f ReconResultsFilter) ([]ReconFindingRow, int, error) {
	where, args := reconIDsWhere("f.program_id", f.Programs)
	if f.Query != "" {
		where += ` AND instr(lower(f.subdomain), lower(?)) > 0`
		args = append(args, f.Query)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM recon_findings f JOIN programs p ON p.id = f.program_id
		WHERE p.removed_at IS NULL`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT f.subdomain, p.id, p.platform, p.handle, p.name, p.url, p.private, p.state,
			f.first_seen_at, f.last_seen_at, f.last_job_id
		FROM recon_findings f JOIN programs p ON p.id = f.program_id
		WHERE p.removed_at IS NULL`+where+reconFindingOrder(f.Sort, f.Dir)+`
		LIMIT ? OFFSET ?`,
		append(args, f.Limit, max(0, f.Offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconFindingRow
	for rows.Next() {
		var r ReconFindingRow
		var first, last string
		if err := rows.Scan(&r.Subdomain, &r.Program.ID, &r.Program.Platform, &r.Program.Handle, &r.Program.Name,
			&r.Program.URL, &r.Program.Private, &r.Program.State, &first, &last, &r.LastJobID); err != nil {
			return nil, 0, err
		}
		r.FirstSeenAt, r.LastSeenAt = parseTS(first), parseTS(last)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// reconLatestProbeJobs is the newest done run of each program that probed
// hosts: the global Results page shows one line per host, not a line for
// every run still kept.
const reconLatestProbeJobs = `WITH latest AS (
	SELECT j.program_id, MAX(j.id) AS job_id
	FROM recon_jobs j
	WHERE j.status = 'done' AND EXISTS (SELECT 1 FROM recon_probe_lines pl WHERE pl.job_id = j.id)
	GROUP BY j.program_id
)`

// ReconAllProbes returns a page of every program's newest probed hosts, and
// the total matching.
func (s *Store) ReconAllProbes(ctx context.Context, f ReconResultsFilter) ([]ReconProbeRow, int, error) {
	from := reconLatestProbeJobs + `
		SELECT pl.line, pl.seq, pl.url, pl.status, pl.title, pl.length, pl.server, pl.ip, pl.cname, pl.tech, pl.location,
			pl.screenshot, pl.response,
			p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, j.id
		FROM latest l
		JOIN recon_jobs j ON j.id = l.job_id
		JOIN recon_probe_lines pl ON pl.job_id = j.id
		JOIN programs p ON p.id = j.program_id
		WHERE p.removed_at IS NULL`
	where, args := reconIDsWhere("j.program_id", f.Programs)
	if f.Query != "" {
		where += ` AND instr(lower(pl.url || ' ' || pl.title || ' ' || pl.server || ' ' || pl.cname || ' ' || pl.ip || ' ' || pl.tech), lower(?)) > 0`
		args = append(args, f.Query)
	}
	if class, classArgs := reconProbeClassWhere(f.Class); class != "" {
		where += class
		args = append(args, classArgs...)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, reconLatestProbeJobs+`
		SELECT COUNT(*) FROM latest l
		JOIN recon_jobs j ON j.id = l.job_id
		JOIN recon_probe_lines pl ON pl.job_id = j.id
		JOIN programs p ON p.id = j.program_id
		WHERE p.removed_at IS NULL`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, from+where+reconProbeOrder(f.Sort, f.Dir)+`
		LIMIT ? OFFSET ?`,
		append(args, f.Limit, max(0, f.Offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconProbeRow
	for rows.Next() {
		var r ReconProbeRow
		if err := rows.Scan(&r.Line, &r.Seq, &r.URL, &r.Status, &r.Title, &r.Length, &r.Server, &r.IP, &r.CNAME, &r.Tech,
			&r.Location, &r.Screenshot, &r.Response,
			&r.Program.ID, &r.Program.Platform, &r.Program.Handle, &r.Program.Name, &r.Program.URL,
			&r.Program.Private, &r.Program.State, &r.JobID); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// EachReconFindingAll calls fn for every subdomain across programs, in
// name order, for the raw export.
//
//nolint:gosec // static filter fragments; all user search values are bound
func (s *Store) EachReconFindingAll(ctx context.Context, q string, fn func(string) error) error {
	where, args := "", []any{}
	if q != "" {
		where = ` AND instr(lower(f.subdomain), lower(?)) > 0`
		args = append(args, q)
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT DISTINCT f.subdomain FROM recon_findings f JOIN programs p ON p.id = f.program_id
		WHERE p.removed_at IS NULL`+where+` ORDER BY f.subdomain`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return err
		}
		if err := fn(sub); err != nil {
			return err
		}
	}
	return rows.Err()
}

// EachReconProbeAll calls fn for each host in every program's newest probe,
// one per URL, in URL order, for the raw export.
func (s *Store) EachReconProbeAll(ctx context.Context, q string, fn func(string) error) error {
	where, args := "", []any{}
	if q != "" {
		where = ` AND instr(lower(pl.url || ' ' || pl.title || ' ' || pl.server || ' ' || pl.cname || ' ' || pl.ip || ' ' || pl.tech), lower(?)) > 0`
		args = append(args, q)
	}
	rows, err := s.db.R.QueryContext(ctx, reconLatestProbeJobs+`
		SELECT pl.line FROM latest l
		JOIN recon_jobs j ON j.id = l.job_id
		JOIN recon_probe_lines pl ON pl.job_id = j.id
		JOIN programs p ON p.id = j.program_id
		WHERE p.removed_at IS NULL`+where+`
		GROUP BY pl.url ORDER BY pl.url`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return rows.Err()
}

// reconProgramWhere is the shared filter for the Recon program picker:
// open programs matching q by name or handle and platform when set.
func reconProgramWhere(q, platformName string) (string, []any) {
	where, args := ` WHERE p.removed_at IS NULL AND p.state = 'open'`, []any{}
	if q != "" {
		where += ` AND (p.name LIKE ? OR p.handle LIKE ?)`
		args = append(args, "%"+q+"%", "%"+q+"%")
	}
	if platformName != "" {
		where += ` AND p.platform = ?`
		args = append(args, platformName)
	}
	return where, args
}

// ReconPrograms returns every open program, matching q by name or handle and
// platformName when set, with how many targets are in scope, how many
// subdomains were found already, and whether there is something to enumerate
// or probe. A program with no in-scope hosts is still listed so the page
// accounts for every open program; it just can't be picked.
//
//nolint:gosec // static filter fragments; all user search values are bound
func (s *Store) ReconPrograms(ctx context.Context, q, platformName string, limit, offset int) ([]ReconProgram, int, error) {
	where, args := reconProgramWhere(q, platformName)
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM programs p`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, p.n_in_scope,
			(SELECT COUNT(*) FROM recon_findings f WHERE f.program_id = p.id), `+reconDomainExists+`
		FROM programs p`+where+` ORDER BY lower(p.name), p.id LIMIT ? OFFSET ?`,
		append(args, limit, max(0, offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconProgram
	for rows.Next() {
		var p ReconProgram
		if err := rows.Scan(&p.ID, &p.Platform, &p.Handle, &p.Name, &p.URL, &p.Private, &p.State, &p.InScope, &p.Findings, &p.Domains); err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// ReconQueueableCount is how many open programs matching q and platformName
// (when set) have a target to enumerate or probe: how many jobs "queue every
// program" makes.
func (s *Store) ReconQueueableCount(ctx context.Context, q, platformName string) (int, error) {
	where, args := reconProgramWhere(q, platformName)
	where += ` AND ` + reconDomainExists
	var n int
	err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM programs p`+where, args...).Scan(&n)
	return n, err
}

// ReconScopes returns every open program's in-scope targets, matching q and
// platformName (when set), for queueing a whole-program run for each without
// loading each program's page. Programs with no in-scope host or URL are
// left out.
//
//nolint:gosec // static filter fragments; all user search values are bound
func (s *Store) ReconScopes(ctx context.Context, q, platformName string) ([]ReconScopeProgram, error) {
	where, args := reconProgramWhere(q, platformName)
	where += ` AND e.in_scope = 1 AND e.removed_at IS NULL`
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT p.id, p.platform, p.handle, e.asset_type, t.kind, t.value, t.host, t.apex
		FROM programs p
		JOIN scope_entries e ON e.program_id = p.id
		JOIN scope_targets t ON t.scope_entry_id = e.id`+where+`
		ORDER BY p.id, e.id, t.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("recon scopes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ReconScopeProgram
	for rows.Next() {
		var id int64
		var platform, handle, assetType string
		var t scope.Target
		if err := rows.Scan(&id, &platform, &handle, &assetType, &t.Kind, &t.Value, &t.Host, &t.Apex); err != nil {
			return nil, err
		}
		if n := len(out); n == 0 || out[n-1].ID != id {
			out = append(out, ReconScopeProgram{ID: id, Platform: platform, Handle: handle})
		}
		last := &out[len(out)-1]
		last.Targets = append(last.Targets, ReconScopeTarget{AssetType: assetType, Target: t})
	}
	return out, rows.Err()
}

// ActiveReconPrograms is the IDs of programs with a whole-program job
// queued or running, so a bulk queue doesn't make a second one.
func (s *Store) ActiveReconPrograms(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT DISTINCT program_id FROM recon_jobs
		WHERE kind = ? AND status IN ('queued', 'running', 'paused')`, ReconProgramJob)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ReconProgramsDue returns the open programs that have been scanned before
// and whose last run is older than before, with no job queued or running, for
// the scheduled refresh. A program the user never ran is left alone: a
// scheduled pass refreshes what is already being tracked rather than
// starting thousands of scans. Programs with nothing subfinder can enumerate
// are still returned (n_in_scope counts assets such as IPs too); the caller
// drops those whose scope yields no domains.
func (s *Store) ReconProgramsDue(ctx context.Context, before time.Time) ([]ProgramKey, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT p.platform, p.handle FROM programs p
		WHERE p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0 AND p.n_in_scope > 0
			AND EXISTS (SELECT 1 FROM scope_entries e JOIN scope_targets t ON t.scope_entry_id = e.id
				WHERE e.program_id = p.id AND e.in_scope = 1 AND e.removed_at IS NULL
					AND t.kind IN ('wildcard', 'domain', 'url') AND (t.host <> '' OR t.apex <> ''))
			AND EXISTS (SELECT 1 FROM recon_jobs j WHERE j.program_id = p.id AND j.status = 'done')
			AND NOT EXISTS (SELECT 1 FROM recon_jobs j
				WHERE j.program_id = p.id AND j.status IN ('queued', 'running', 'paused'))
			AND NOT EXISTS (SELECT 1 FROM recon_jobs j
				WHERE j.program_id = p.id AND j.requested_at >= ?)
		ORDER BY p.id`, ts(before))
	if err != nil {
		return nil, fmt.Errorf("recon programs due: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ProgramKey
	for rows.Next() {
		var k ProgramKey
		if err := rows.Scan(&k.Platform, &k.Handle); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// reconWorkerKeep is how long a worker's row is kept after its last
// heartbeat. A worker that comes back checks in under the same name and is
// listed again, so a pruned row only loses its last-seen time; this keeps
// machines that were renamed or retired from sitting on the page forever.
const reconWorkerKeep = 30 * 24 * time.Hour

// SaveReconWorker records a worker's heartbeat, and the job it's running.
func (s *Store) SaveReconWorker(ctx context.Context, w ReconWorker) error {
	var current any
	if w.CurrentJob != nil {
		current = *w.CurrentJob
	}
	_, err := s.db.W.ExecContext(ctx, `
		INSERT INTO recon_workers (name, version, output_dir, subfinder, current_job, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET version = excluded.version, output_dir = excluded.output_dir,
			subfinder = excluded.subfinder, current_job = excluded.current_job, last_seen_at = excluded.last_seen_at`,
		w.Name, w.Version, w.OutputDir, w.Subfinder, current, ts(s.Now()))
	if err != nil {
		return fmt.Errorf("save recon worker: %w", err)
	}
	if _, err := s.db.W.ExecContext(ctx, `DELETE FROM recon_workers WHERE last_seen_at < ?`,
		ts(s.Now().Add(-reconWorkerKeep))); err != nil {
		return fmt.Errorf("prune recon workers: %w", err)
	}
	return nil
}

// ForgetReconWorker deletes a worker's row, so one that no longer runs stops
// being listed. It reports whether a row was there.
func (s *Store) ForgetReconWorker(ctx context.Context, name string) (bool, error) {
	res, err := s.db.W.ExecContext(ctx, `DELETE FROM recon_workers WHERE name = ?`, name)
	if err != nil {
		return false, fmt.Errorf("forget recon worker: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("forget recon worker: %w", err)
	}
	return n > 0, nil
}

// ReconWorkers returns the workers seen most recently.
func (s *Store) ReconWorkers(ctx context.Context) ([]ReconWorker, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT name, version, output_dir, subfinder, current_job, last_seen_at
		FROM recon_workers ORDER BY last_seen_at DESC LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconWorker
	for rows.Next() {
		var w ReconWorker
		var current sql.NullInt64
		var seen string
		if err := rows.Scan(&w.Name, &w.Version, &w.OutputDir, &w.Subfinder, &current, &seen); err != nil {
			return nil, err
		}
		if current.Valid {
			w.CurrentJob = &current.Int64
		}
		w.LastSeenAt = parseTS(seen)
		out = append(out, w)
	}
	return out, rows.Err()
}

// ReconJobStatusCounts counts the jobs in each state, for the Recon page's
// filter chips.
func (s *Store) ReconJobStatusCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT status, COUNT(*) FROM recon_jobs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]int, 5)
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		out[status] = n
	}
	return out, rows.Err()
}

// reconProbeClassWhere narrows the Results page's probes to one status
// class: a digit for statuses that start with it, or "none" for a host httpx
// could not answer (an empty status, or FAILED).
func reconProbeClassWhere(class string) (string, []any) {
	switch class {
	case "1", "2", "3", "4", "5":
		return ` AND substr(pl.status, 1, 1) = ?`, []any{class}
	case "none":
		return ` AND substr(pl.status, 1, 1) NOT IN ('1', '2', '3', '4', '5')`, nil
	}
	return "", nil
}

// reconProbeOrder is the Results page's probed-host order. An unknown sort
// falls back to the programs' own order; blanks go last either way so
// turning a column around doesn't fill the top with dashes, and httpx's
// sequence keeps ties stable.
func reconProbeOrder(sort, dir string) string {
	d := "ASC"
	if dir == "desc" {
		d = "DESC"
	}
	var col string
	switch sort {
	case "host":
		col = "lower(pl.url)"
	case "program":
		col = "lower(p.name)"
	case "status":
		col = "pl.status"
	case "title":
		col = "lower(pl.title)"
	case "tech":
		col = "lower(pl.tech)"
	case "ip":
		col = "pl.ip"
	}
	if col == "" {
		return ` ORDER BY lower(p.name), p.id, pl.seq`
	}
	return ` ORDER BY CASE WHEN ` + col + ` = '' THEN 1 ELSE 0 END, ` + col + ` ` + d +
		`, lower(p.name), p.id, pl.seq`
}

// reconFindingOrder is the Results page's subdomain order, newest sighting
// first unless sorted by a column.
func reconFindingOrder(sort, dir string) string {
	d := "ASC"
	if dir == "desc" {
		d = "DESC"
	}
	switch sort {
	case "subdomain":
		return ` ORDER BY lower(f.subdomain) ` + d + `, f.last_seen_at DESC`
	case "first":
		return ` ORDER BY f.first_seen_at ` + d + `, lower(f.subdomain)`
	case "last":
		return ` ORDER BY f.last_seen_at ` + d + `, lower(f.subdomain)`
	}
	return ` ORDER BY f.last_seen_at DESC, f.subdomain`
}

// ReconAllProbeClasses counts each program's newest probed hosts by the
// class of their status, for the Results page's filter chips.
func (s *Store) ReconAllProbeClasses(ctx context.Context, f ReconResultsFilter) (map[string]int, error) {
	where, args := reconIDsWhere("j.program_id", f.Programs)
	if f.Query != "" {
		where += ` AND instr(lower(pl.url || ' ' || pl.title || ' ' || pl.server || ' ' || pl.cname || ' ' || pl.ip || ' ' || pl.tech), lower(?)) > 0`
		args = append(args, f.Query)
	}
	rows, err := s.db.R.QueryContext(ctx, reconLatestProbeJobs+`
		SELECT CASE WHEN substr(pl.status, 1, 1) IN ('1', '2', '3', '4', '5')
			THEN substr(pl.status, 1, 1) ELSE 'none' END AS class, COUNT(*)
		FROM latest l
		JOIN recon_jobs j ON j.id = l.job_id
		JOIN recon_probe_lines pl ON pl.job_id = j.id
		JOIN programs p ON p.id = j.program_id
		WHERE p.removed_at IS NULL`+where+`
		GROUP BY class`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]int, 6)
	for rows.Next() {
		var class string
		var n int
		if err := rows.Scan(&class, &n); err != nil {
			return nil, err
		}
		out[class] = n
	}
	return out, rows.Err()
}
