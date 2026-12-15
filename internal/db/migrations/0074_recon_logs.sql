-- A worker's streamed terminal output for recon jobs: exact commands and
-- live verbose output from subfinder and httpx, plus the worker's own
-- progress lines. One log line can belong to several jobs (a batch runs one
-- subfinder and one httpx for all of them), so lines are stored once and
-- linked to the jobs that showed them. Jobs only keep their newest lines;
-- deleting a job cascades its links, and the store trims orphaned lines.
CREATE TABLE recon_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'worker', -- worker, subfinder or httpx
    kind       TEXT NOT NULL DEFAULT 'log',    -- log, command, stdout or stderr
    text       TEXT NOT NULL
) STRICT;
CREATE INDEX recon_logs_created ON recon_logs (created_at);

CREATE TABLE recon_job_logs (
    job_id INTEGER NOT NULL REFERENCES recon_jobs (id) ON DELETE CASCADE,
    log_id INTEGER NOT NULL REFERENCES recon_logs (id) ON DELETE CASCADE,
    PRIMARY KEY (job_id, log_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX recon_job_logs_log ON recon_job_logs (log_id);
