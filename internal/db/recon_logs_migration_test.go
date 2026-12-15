package db

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Migration 0074 adds the terminal log tables: a job's links cascade when
// the job is deleted, a log's links cascade when the log is deleted, and a
// shared log row survives deleting one of the jobs that linked to it.
func TestReconLogsMigrationCascade(t *testing.T) {
	t.Parallel()
	d, dir := openTemp(t)
	ctx := context.Background()
	all, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, all, filepath.Join(dir, "backups"), discard); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	ts := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO programs (id, platform, handle, platform_id, name, url, private, state, offers_bounty,
			first_seen_at, last_seen_at)
		VALUES (1, 'fake', 'acme', '1', 'Acme', 'https://acme.example/', 0, 'open', 1, ?, ?)`,
		ts, ts); err != nil {
		t.Fatalf("seed program: %v", err)
	}
	for _, id := range []int{1, 2} {
		if _, err := d.W.ExecContext(ctx, `
			INSERT INTO recon_jobs (id, program_id, kind, target, target_kind, targets, requested_at)
			VALUES (?, 1, 'target', 'acme.example', 'wildcard', '["acme.example"]', ?)`, id, ts); err != nil {
			t.Fatalf("seed job %d: %v", id, err)
		}
	}
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO recon_logs (id, created_at, source, kind, text)
		VALUES (10, ?, 'worker', 'log', 'shared line'), (11, ?, 'worker', 'log', 'first job only')`,
		ts, ts); err != nil {
		t.Fatalf("seed logs: %v", err)
	}
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO recon_job_logs (job_id, log_id) VALUES (1, 10), (2, 10), (1, 11)`); err != nil {
		t.Fatalf("seed links: %v", err)
	}

	var links, logs int
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs`).Scan(&links); err != nil || links != 3 {
		t.Fatalf("links before = %d, %v; want 3", links, err)
	}
	if _, err := d.W.ExecContext(ctx, `DELETE FROM recon_jobs WHERE id = 1`); err != nil {
		t.Fatalf("delete job: %v", err)
	}
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs`).Scan(&links); err != nil || links != 1 {
		t.Errorf("links after deleting job = %d, %v; want 1 (the shared log's other job)", links, err)
	}
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs WHERE job_id = 2 AND log_id = 10`).Scan(&links); err != nil || links != 1 {
		t.Errorf("shared log link after deleting job 1 = %d, %v; want 1", links, err)
	}
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_logs`).Scan(&logs); err != nil || logs != 2 {
		t.Errorf("log rows after deleting job = %d, %v; want 2 (orphans are cleaned by the store)", logs, err)
	}
	if _, err := d.W.ExecContext(ctx, `DELETE FROM recon_logs WHERE id = 10`); err != nil {
		t.Fatalf("delete log: %v", err)
	}
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_job_logs`).Scan(&links); err != nil || links != 0 {
		t.Errorf("links after deleting shared log = %d, %v; want 0", links, err)
	}
}
