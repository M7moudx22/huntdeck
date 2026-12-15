-- Recon jobs can be paused individually or with Pause all. SQLite can't
-- change a CHECK in place, so recon_jobs is rebuilt. recon_results and
-- recon_probe_lines cascade from recon_jobs, so their rows are kept aside
-- across the DROP TABLE and put back once the new table is in place.
CREATE TEMP TABLE recon_results_saved AS
	SELECT job_id, subdomain, first_seen_at FROM recon_results;
CREATE TEMP TABLE recon_probe_lines_saved AS
	SELECT job_id, seq, line, url, status, title, length, server, ip, cname, tech, location, screenshot, response
	FROM recon_probe_lines;

CREATE TABLE recon_jobs_new (
    id           INTEGER PRIMARY KEY,
    program_id   INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('program', 'target')),
    target       TEXT NOT NULL DEFAULT '',
    target_kind  TEXT NOT NULL DEFAULT '',
    targets      TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'paused', 'done', 'failed', 'canceled')),
    result_count INTEGER NOT NULL DEFAULT 0,
    output_path  TEXT NOT NULL DEFAULT '',
    error        TEXT NOT NULL DEFAULT '',
    worker       TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    probe_path   TEXT NOT NULL DEFAULT '',
    probe_error  TEXT NOT NULL DEFAULT '',
    probe_targets TEXT NOT NULL DEFAULT '[]',
    cidr_targets TEXT NOT NULL DEFAULT '[]',
    url_patterns TEXT NOT NULL DEFAULT '[]'
) STRICT;

INSERT INTO recon_jobs_new (id, program_id, kind, target, target_kind, targets, status, result_count,
    output_path, error, worker, requested_at, started_at, finished_at, probe_path, probe_error,
    probe_targets, cidr_targets, url_patterns)
SELECT id, program_id, kind, target, target_kind, targets, status, result_count,
    output_path, error, worker, requested_at, started_at, finished_at, probe_path, probe_error,
    probe_targets, cidr_targets, url_patterns
FROM recon_jobs;
DROP TABLE recon_jobs;
ALTER TABLE recon_jobs_new RENAME TO recon_jobs;
CREATE INDEX recon_jobs_program ON recon_jobs (program_id, requested_at DESC);
CREATE INDEX recon_jobs_status ON recon_jobs (status, requested_at);

INSERT INTO recon_results (job_id, subdomain, first_seen_at)
	SELECT job_id, subdomain, first_seen_at FROM temp.recon_results_saved;
INSERT INTO recon_probe_lines (job_id, seq, line, url, status, title, length, server, ip, cname, tech, location, screenshot, response)
	SELECT job_id, seq, line, url, status, title, length, server, ip, cname, tech, location, screenshot, response
	FROM temp.recon_probe_lines_saved;
DROP TABLE temp.recon_results_saved;
DROP TABLE temp.recon_probe_lines_saved;
