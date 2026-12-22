-- Local HuntMail productivity metadata: stars, labels and which new mail
-- has already been notified about so restarts never repeat an OTP alert.
-- Never seeded.
CREATE TABLE mail_flags (
    mail_id    TEXT PRIMARY KEY,
    starred    INTEGER NOT NULL DEFAULT 0,
    label      TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE mail_seen (
    mail_id       TEXT PRIMARY KEY,
    first_seen_at TEXT NOT NULL,
    notified_at   TEXT
) STRICT;
CREATE INDEX mail_seen_unnotified ON mail_seen (mail_id) WHERE notified_at IS NULL;
