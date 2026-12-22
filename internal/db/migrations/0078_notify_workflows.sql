-- Notification workflow metadata: reusable rule presets (no secrets) and
-- per-event delivery history is already kept in notify_outbox. Slack,
-- ntfy and Pushover ride the webhook channel kind with a provider field in
-- Config, so the original kind CHECK stays valid. Never seeded.
CREATE TABLE notify_presets (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    provider   TEXT NOT NULL DEFAULT '',
    rules      TEXT NOT NULL,
    instant    INTEGER NOT NULL DEFAULT 1,
    digest_at  TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
