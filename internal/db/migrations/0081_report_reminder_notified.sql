-- Track whether a report reminder's notification has gone out so a restart
-- never sends it twice. Never seeded.
ALTER TABLE my_report_reminders ADD COLUMN notified_at TEXT;
CREATE INDEX my_report_reminders_unnotified ON my_report_reminders (due_at, id) WHERE done_at IS NULL AND notified_at IS NULL;
