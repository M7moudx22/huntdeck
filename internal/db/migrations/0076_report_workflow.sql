-- Report workflow metadata: notes, tags, follow-up reminders and effort
-- estimates (for earnings-per-hour ROI). The user's own; never seeded.
ALTER TABLE my_reports ADD COLUMN follow_up_at TEXT;
ALTER TABLE my_reports ADD COLUMN effort_minutes INTEGER NOT NULL DEFAULT 0;

CREATE TABLE my_report_notes (
    id         INTEGER PRIMARY KEY,
    report_id  INTEGER NOT NULL REFERENCES my_reports (id) ON DELETE CASCADE,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
CREATE INDEX my_report_notes_report ON my_report_notes (report_id, created_at);

CREATE TABLE my_report_tags (
    report_id INTEGER NOT NULL REFERENCES my_reports (id) ON DELETE CASCADE,
    tag       TEXT NOT NULL,
    PRIMARY KEY (report_id, tag)
) STRICT, WITHOUT ROWID;
CREATE INDEX my_report_tags_tag ON my_report_tags (tag, report_id);

CREATE TABLE my_report_reminders (
    id         INTEGER PRIMARY KEY,
    report_id  INTEGER NOT NULL REFERENCES my_reports (id) ON DELETE CASCADE,
    due_at     TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    done_at    TEXT,
    created_at TEXT NOT NULL
) STRICT;
CREATE INDEX my_report_reminders_due ON my_report_reminders (due_at, id) WHERE done_at IS NULL;
CREATE INDEX my_report_reminders_report ON my_report_reminders (report_id, due_at);
