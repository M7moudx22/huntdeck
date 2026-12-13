-- What the worker's httpx probe found for a run: one row per probed host,
-- with the fields httpx printed, so the dashboard can show status codes,
-- titles, technologies and more, and link each host to its screenshot and
-- stored response. The worker's own files keep the full copies.
CREATE TABLE recon_probe_lines (
    job_id     INTEGER NOT NULL REFERENCES recon_jobs (id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,           -- httpx's order
    line       TEXT NOT NULL,              -- httpx's own line, for the download
    url        TEXT NOT NULL,              -- the host httpx probed, as it printed it
    status     TEXT NOT NULL DEFAULT '',   -- 200, or 301,404 after redirects
    title      TEXT NOT NULL DEFAULT '',
    length     TEXT NOT NULL DEFAULT '',   -- content length
    server     TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    cname      TEXT NOT NULL DEFAULT '',
    tech       TEXT NOT NULL DEFAULT '',
    location   TEXT NOT NULL DEFAULT '',   -- where a redirect went
    screenshot TEXT NOT NULL DEFAULT '',   -- path under the program's directory
    response   TEXT NOT NULL DEFAULT '',   -- path under the program's directory
    PRIMARY KEY (job_id, seq)
) STRICT, WITHOUT ROWID;
