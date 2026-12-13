-- Subdomain reconnaissance: jobs HuntDeck queues, a subfinder worker on the
-- user's own machine runs, and the subdomains it finds. Only in-scope
-- targets are queued; the worker saves its raw output on its own disk and
-- uploads the lines here so the dashboard can show them.

-- One enumeration: a whole program's in-scope assets, or one target of it.
-- targets is a JSON array of domains to hand to subfinder (-dL), already
-- stripped of wildcards: subfinder doesn't accept "*.example.com".
CREATE TABLE recon_jobs (
    id           INTEGER PRIMARY KEY,
    program_id   INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('program', 'target')),
    target       TEXT NOT NULL DEFAULT '', -- the single target, normalised; '' for a program job
    target_kind  TEXT NOT NULL DEFAULT '', -- how it was chosen: domain, url, root or wildcard
    targets      TEXT NOT NULL,            -- JSON array of domains
    status       TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'canceled')),
    result_count INTEGER NOT NULL DEFAULT 0,
    output_path  TEXT NOT NULL DEFAULT '',
    error        TEXT NOT NULL DEFAULT '',
    worker       TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT
) STRICT;
CREATE INDEX recon_jobs_program ON recon_jobs (program_id, requested_at DESC);
CREATE INDEX recon_jobs_status ON recon_jobs (status, requested_at);

-- The lines one job found, kept as the run's own result (a later run of the
-- same program starts its own list).
CREATE TABLE recon_results (
    job_id        INTEGER NOT NULL REFERENCES recon_jobs (id) ON DELETE CASCADE,
    subdomain     TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (job_id, subdomain)
) STRICT, WITHOUT ROWID;

-- Every subdomain found for a program, across its runs: first seen once,
-- last seen and by which job updated by later runs.
CREATE TABLE recon_findings (
    program_id    INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    subdomain     TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    last_job_id   INTEGER NOT NULL, -- informational: the run that last found it
    PRIMARY KEY (program_id, subdomain)
) STRICT, WITHOUT ROWID;

-- The worker on the user's machine: heartbeat, where it writes, and the job
-- it is running (if any). One row per worker name.
CREATE TABLE recon_workers (
    name        TEXT PRIMARY KEY,
    version     TEXT NOT NULL DEFAULT '',
    output_dir  TEXT NOT NULL DEFAULT '',
    subfinder   TEXT NOT NULL DEFAULT '',
    current_job INTEGER,
    last_seen_at TEXT NOT NULL
) STRICT;
CREATE INDEX recon_workers_seen ON recon_workers (last_seen_at DESC);
