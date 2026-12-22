-- Server-side saved views (portable between browsers), custom-source
-- check history and local export/import history. Never seeded.
CREATE TABLE saved_views (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    page       TEXT NOT NULL,
    query      TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (page, name)
) STRICT;

CREATE TABLE custom_source_checks (
    id          INTEGER PRIMARY KEY,
    source      TEXT NOT NULL,
    checked_at  TEXT NOT NULL,
    ok          INTEGER NOT NULL,
    programs    INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX custom_source_checks_source ON custom_source_checks (source, checked_at DESC, id DESC);

CREATE TABLE portability_runs (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('export', 'import')),
    scope      TEXT NOT NULL,
    at         TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    error      TEXT NOT NULL DEFAULT ''
) STRICT;
