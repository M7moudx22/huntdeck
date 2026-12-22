package db

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Migration 0073 rebuilds recon_jobs to admit the paused status. Since
// recon_results and recon_probe_lines cascade from recon_jobs, their rows
// must survive the table drop along with every column of the job itself.
func TestReconPausedMigrationPreservesRows(t *testing.T) {
	t.Parallel()
	d, dir := openTemp(t)
	ctx := context.Background()
	all, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var target Migration
	for _, m := range all {
		if m.Version == 73 {
			target = m
		}
	}
	if target.Name != "recon_paused" {
		t.Fatalf("migration 73 = %q; want recon_paused", target.Name)
	}
	pre := make([]Migration, 0, 72)
	for _, m := range all {
		if m.Version <= 72 {
			pre = append(pre, m)
		}
	}
	if len(pre) != 72 {
		t.Fatalf("pre-migration versions = %d; want 72", len(pre))
	}
	if _, err := d.Migrate(ctx, pre, filepath.Join(dir, "backups"), discard); err != nil {
		t.Fatalf("apply through 0072: %v", err)
	}

	ts := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO programs (id, platform, handle, platform_id, name, url, private, state, offers_bounty,
			first_seen_at, last_seen_at)
		VALUES (1, 'fake', 'acme', '1', 'Acme', 'https://acme.example/', 0, 'open', 1, ?, ?)`,
		ts, ts); err != nil {
		t.Fatalf("seed program: %v", err)
	}
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO recon_jobs (id, program_id, kind, target, target_kind, targets, status, result_count,
			output_path, error, worker, requested_at, started_at, finished_at, probe_path, probe_error,
			probe_targets, cidr_targets, url_patterns)
		VALUES (7, 1, 'target', 'acme.example', 'wildcard', '["acme.example"]', 'running', 1,
			'/out/subs.txt', 'old error', 'wsl', ?, ?, NULL, '/out/httpx.json', 'probe note',
			'["https://acme.example/"]', '["192.0.2.0/24"]', '[{"scheme":"https","host":"*.acme.example","base":"acme.example","path":"/app/"}]')`,
		ts, ts); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO recon_results (job_id, subdomain, first_seen_at) VALUES (7, 'api.acme.example', ?), (7, 'www.acme.example', ?)`,
		ts, ts); err != nil {
		t.Fatalf("seed results: %v", err)
	}
	if _, err := d.W.ExecContext(ctx, `
		INSERT INTO recon_probe_lines (job_id, seq, line, url, status, title, length, server, ip,
			cname, tech, location, screenshot, response)
		VALUES (7, 0, 'https://api.acme.example [200] [API] [nginx]', 'https://api.acme.example',
			'200', 'API', '1234', 'nginx', '192.0.2.10', 'api.acme.example.cdn.example', 'nginx', '',
			'output/screenshot/api.acme.example/x_1.png', 'output/response/api.acme.example/x_1.txt')`); err != nil {
		t.Fatalf("seed probe line: %v", err)
	}

	if n, err := d.Migrate(ctx, all, filepath.Join(dir, "backups"), discard); err != nil || n != len(all)-len(pre) {
		t.Fatalf("apply remaining migrations = %d, %v; want %d", n, err, len(all)-len(pre))
	}

	var status, targetName, targets, outputPath, errText, worker, probePath, probeError string
	var probeTargets, cidrTargets, urlPatterns string
	var resultCount int
	var requestedAt string
	var startedAt *string
	if err := d.R.QueryRowContext(ctx, `
		SELECT status, target, targets, result_count, output_path, error, worker, requested_at, started_at,
			probe_path, probe_error, probe_targets, cidr_targets, url_patterns
		FROM recon_jobs WHERE id = 7`).Scan(&status, &targetName, &targets, &resultCount, &outputPath,
		&errText, &worker, &requestedAt, &startedAt, &probePath, &probeError, &probeTargets, &cidrTargets, &urlPatterns); err != nil {
		t.Fatalf("read migrated job: %v", err)
	}
	if status != "running" || targetName != "acme.example" || targets != `["acme.example"]` ||
		resultCount != 1 || outputPath != "/out/subs.txt" || errText != "old error" || worker != "wsl" ||
		requestedAt != ts || startedAt == nil || *startedAt != ts || probePath != "/out/httpx.json" ||
		probeError != "probe note" || probeTargets != `["https://acme.example/"]` ||
		cidrTargets != `["192.0.2.0/24"]` || urlPatterns != `[{"scheme":"https","host":"*.acme.example","base":"acme.example","path":"/app/"}]` {
		t.Errorf("migrated job lost data: status=%q target=%q targets=%q results=%d output=%q err=%q worker=%q requested=%q started=%v probe=%q probeErr=%q probeTargets=%q cidrs=%q patterns=%q",
			status, targetName, targets, resultCount, outputPath, errText, worker, requestedAt, startedAt,
			probePath, probeError, probeTargets, cidrTargets, urlPatterns)
	}
	var results int
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_results WHERE job_id = 7`).Scan(&results); err != nil || results != 2 {
		t.Errorf("results after migration = %d, %v; want 2", results, err)
	}
	var probes int
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_probe_lines WHERE job_id = 7`).Scan(&probes); err != nil || probes != 1 {
		t.Errorf("probe lines after migration = %d, %v; want 1", probes, err)
	}
	var line, lineURL, screenshot, response string
	if err := d.R.QueryRowContext(ctx, `
		SELECT line, url, screenshot, response FROM recon_probe_lines WHERE job_id = 7 AND seq = 0`).
		Scan(&line, &lineURL, &screenshot, &response); err != nil {
		t.Fatalf("read probe line: %v", err)
	}
	if line != "https://api.acme.example [200] [API] [nginx]" || lineURL != "https://api.acme.example" ||
		screenshot != "output/screenshot/api.acme.example/x_1.png" ||
		response != "output/response/api.acme.example/x_1.txt" {
		t.Errorf("probe line after migration = %q %q %q %q", line, lineURL, screenshot, response)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE recon_jobs SET status = 'paused' WHERE id = 7`); err != nil {
		t.Errorf("set migrated job paused: %v", err)
	}
}
