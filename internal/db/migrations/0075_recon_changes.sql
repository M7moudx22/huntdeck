-- Recon change detection, retention overrides and per-program schedules.
-- Changes compare each finished run with what the program had before:
-- new and gone subdomains, and probed host fields that moved (status,
-- title, technologies, server, IP, CNAME, location). Left out of seeds.
ALTER TABLE recon_findings ADD COLUMN gone_at TEXT;

CREATE TABLE recon_host_states (
    program_id   INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    host         TEXT NOT NULL,
    url          TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL DEFAULT '',
    tech         TEXT NOT NULL DEFAULT '',
    ip           TEXT NOT NULL DEFAULT '',
    server       TEXT NOT NULL DEFAULT '',
    cname        TEXT NOT NULL DEFAULT '',
    location     TEXT NOT NULL DEFAULT '',
    last_job_id  INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT NOT NULL,
    gone_at      TEXT,
    PRIMARY KEY (program_id, host)
) STRICT, WITHOUT ROWID;

CREATE TABLE recon_changes (
    id          INTEGER PRIMARY KEY,
    program_id  INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    job_id      INTEGER REFERENCES recon_jobs (id) ON DELETE SET NULL,
    host        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('new', 'gone', 'changed')),
    field       TEXT NOT NULL DEFAULT '',
    old_value   TEXT NOT NULL DEFAULT '',
    new_value   TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL,
    notified_at TEXT
) STRICT;
CREATE INDEX recon_changes_program ON recon_changes (program_id, detected_at DESC, id DESC);
CREATE INDEX recon_changes_unnotified ON recon_changes (id) WHERE notified_at IS NULL;

-- Per-program retention overrides; NULL or <=0 means use the global KEEP_RUNS.
CREATE TABLE recon_retention (
    program_id  INTEGER PRIMARY KEY REFERENCES programs (id) ON DELETE CASCADE,
    keep_runs   INTEGER NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

-- Automatic whole-program rescan schedules per program.
CREATE TABLE recon_schedules (
    program_id        INTEGER PRIMARY KEY REFERENCES programs (id) ON DELETE CASCADE,
    enabled           INTEGER NOT NULL DEFAULT 1,
    interval_minutes  INTEGER NOT NULL DEFAULT 43200,
    last_queued_at    TEXT,
    updated_at        TEXT NOT NULL
) STRICT;
