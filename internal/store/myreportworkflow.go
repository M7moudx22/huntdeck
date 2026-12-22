package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Report workflow metadata: notes, tags, follow-up dates, effort estimates
// and reminders. All of it is the user's own; syncs never touch it.

// MyReportNote is one note on a report (never synced, never read from the
// platform).
type MyReportNote struct {
	ID        int64
	ReportID  int64
	Body      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// MyReportReminder is a due date and note for following up on a report.
type MyReportReminder struct {
	ID        int64
	ReportID  int64
	DueAt     time.Time
	Note      string
	DoneAt    *time.Time
	CreatedAt time.Time
}

// ReportTag normalises a tag: trimmed, lower-cased, spaces collapsed.
func ReportTag(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// CleanReportTags splits a comma-separated tag list, normalises each,
// drops empties and duplicates, and keeps at most 30 tags.
func CleanReportTags(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' }) {
		t := ReportTag(part)
		if t == "" || len(t) > 40 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) == 30 {
			break
		}
	}
	return out
}

// SetMyReportTags replaces a report's tags.
func (s *Store) SetMyReportTags(ctx context.Context, reportID int64, raw string) error {
	tags := CleanReportTags(raw)
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.requireMyReport(ctx, reportID); err != nil {
			return err
		}
		if _, err := tx.tx.ExecContext(ctx, `DELETE FROM my_report_tags WHERE report_id = ?`, reportID); err != nil {
			return err
		}
		for _, t := range tags {
			if _, err := tx.tx.ExecContext(ctx, `INSERT OR IGNORE INTO my_report_tags (report_id, tag) VALUES (?, ?)`, reportID, t); err != nil {
				return err
			}
		}
		return nil
	})
}

// MyReportTags returns a report's tags in display order.
func (s *Store) MyReportTags(ctx context.Context, reportID int64) ([]string, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT tag FROM my_report_tags WHERE report_id = ? ORDER BY lower(tag), tag`, reportID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AllReportTags lists every distinct report tag with its count.
func (s *Store) AllReportTags(ctx context.Context) ([]NamedCount, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT tag, COUNT(*) FROM my_report_tags GROUP BY tag ORDER BY COUNT(*) DESC, tag`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NamedCount
	for rows.Next() {
		var nc NamedCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			return nil, err
		}
		out = append(out, nc)
	}
	return out, rows.Err()
}

func (tx *Tx) requireMyReport(ctx context.Context, id int64) error {
	var one int
	err := tx.tx.QueryRowContext(ctx, `SELECT 1 FROM my_reports WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// MyReportNotes returns a report's notes, oldest first.
func (s *Store) MyReportNotes(ctx context.Context, reportID int64) ([]MyReportNote, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, report_id, body, created_at, updated_at FROM my_report_notes
		WHERE report_id = ? ORDER BY created_at, id`, reportID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MyReportNote
	for rows.Next() {
		var n MyReportNote
		var created, updated string
		if err := rows.Scan(&n.ID, &n.ReportID, &n.Body, &created, &updated); err != nil {
			return nil, err
		}
		n.CreatedAt, n.UpdatedAt = parseTS(created), parseTS(updated)
		out = append(out, n)
	}
	return out, rows.Err()
}

// AddMyReportNote adds a note to a report.
func (s *Store) AddMyReportNote(ctx context.Context, reportID int64, body string) (int64, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return 0, errors.New("a note needs some text")
	}
	if len(body) > 8000 {
		body = body[:8000]
	}
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		if err := tx.requireMyReport(ctx, reportID); err != nil {
			return err
		}
		return tx.tx.QueryRowContext(ctx, `INSERT INTO my_report_notes (report_id, body, created_at, updated_at)
			VALUES (?, ?, ?, ?) RETURNING id`, reportID, body, tx.now, tx.now).Scan(&id)
	})
	return id, err
}

// UpdateMyReportNote replaces a note's text.
func (s *Store) UpdateMyReportNote(ctx context.Context, reportID, noteID int64, body string) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return errors.New("a note needs some text")
	}
	if len(body) > 8000 {
		body = body[:8000]
	}
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `UPDATE my_report_notes SET body = ?, updated_at = ? WHERE id = ? AND report_id = ?`,
			body, tx.now, noteID, reportID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteMyReportNote deletes one of a report's notes.
func (s *Store) DeleteMyReportNote(ctx context.Context, reportID, noteID int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM my_report_notes WHERE id = ? AND report_id = ?`, noteID, reportID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetMyReportWorkflow saves a report's follow-up date and effort estimate
// (in minutes; 0 clears it). A nil followUpAt clears the date.
func (s *Store) SetMyReportWorkflow(ctx context.Context, reportID int64, followUpAt *time.Time, effortMinutes int) error {
	if effortMinutes < 0 {
		effortMinutes = 0
	}
	if effortMinutes > 100000 {
		effortMinutes = 100000
	}
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.requireMyReport(ctx, reportID); err != nil {
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `UPDATE my_reports SET follow_up_at = ?, effort_minutes = ? WHERE id = ?`,
			tsPtr(followUpAt), effortMinutes, reportID)
		return err
	})
}

// MyReportReminders returns a report's reminders, earliest due first.
func (s *Store) MyReportReminders(ctx context.Context, reportID int64) ([]MyReportReminder, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, report_id, due_at, note, done_at, created_at FROM my_report_reminders
		WHERE report_id = ? ORDER BY done_at IS NOT NULL, due_at, id`, reportID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MyReportReminder
	for rows.Next() {
		var r MyReportReminder
		var due, created string
		var done sql.NullString
		if err := rows.Scan(&r.ID, &r.ReportID, &due, &r.Note, &done, &created); err != nil {
			return nil, err
		}
		r.DueAt, r.DoneAt, r.CreatedAt = parseTS(due), parseTSPtr(done), parseTS(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DueMyReportReminders lists every open reminder due at or before now.
func (s *Store) DueMyReportReminders(ctx context.Context, now time.Time) ([]MyReportReminder, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, report_id, due_at, note, created_at FROM my_report_reminders
		WHERE done_at IS NULL AND due_at <= ? ORDER BY due_at, id LIMIT 500`, ts(now))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MyReportReminder
	for rows.Next() {
		var r MyReportReminder
		var due, created string
		if err := rows.Scan(&r.ID, &r.ReportID, &due, &r.Note, &created); err != nil {
			return nil, err
		}
		r.DueAt, r.CreatedAt = parseTS(due), parseTS(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReportReminderNotice is an open reminder that is due and hasn't been
// notified about yet, with the report it's on.
type ReportReminderNotice struct {
	Reminder MyReportReminder
	Report   MyReport
}

// DueReportReminderNotices lists due, open, unnotified reminders.
func (s *Store) DueReportReminderNotices(ctx context.Context, now time.Time) ([]ReportReminderNotice, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT m.id, m.report_id, m.due_at, m.note, m.created_at,
		r.platform, COALESCE(p.handle, r.program_handle),
		CASE WHEN json_extract(r.edits, '$.program_name') OR p.name IS NULL THEN r.program_name ELSE p.name END,
		COALESCE(p.private, 0), r.title, r.url, r.state, r.severity
		FROM my_report_reminders m
		JOIN my_reports r ON r.id = m.report_id
		LEFT JOIN programs p ON p.id = r.program_id
		WHERE m.done_at IS NULL AND m.notified_at IS NULL AND m.due_at <= ?
		ORDER BY m.due_at, m.id LIMIT 500`, ts(now))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReportReminderNotice
	for rows.Next() {
		var n ReportReminderNotice
		var due, created string
		if err := rows.Scan(&n.Reminder.ID, &n.Reminder.ReportID, &due, &n.Reminder.Note, &created,
			&n.Report.Platform, &n.Report.ProgramHandle, &n.Report.ProgramName, &n.Report.ProgramPrivate,
			&n.Report.Title, &n.Report.URL, &n.Report.State, &n.Report.Severity); err != nil {
			return nil, err
		}
		n.Reminder.DueAt, n.Reminder.CreatedAt = parseTS(due), parseTS(created)
		n.Report.ID = n.Reminder.ReportID
		out = append(out, n)
	}
	return out, rows.Err()
}

// MarkMyReportRemindersNotified records that due reminders were handed to
// the notifier.
func (s *Store) MarkMyReportRemindersNotified(ctx context.Context, ids []int64, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		for _, id := range ids {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE my_report_reminders SET notified_at = ? WHERE id = ? AND notified_at IS NULL`, ts(now), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueueReportReminders queues notification messages for due report
// reminders and marks those reminders notified in one transaction.
func (s *Store) QueueReportReminders(ctx context.Context, ids []int64, outbox []OutboxMessage, pending []PendingEvent, now time.Time) error {
	if len(ids) == 0 && len(outbox) == 0 && len(pending) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.queue(ctx, outbox, pending); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE my_report_reminders SET notified_at = ? WHERE id = ? AND notified_at IS NULL`, ts(now), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddMyReportReminder adds a reminder due at dueAt.
func (s *Store) AddMyReportReminder(ctx context.Context, reportID int64, dueAt time.Time, note string) (int64, error) {
	if dueAt.IsZero() {
		return 0, errors.New("a reminder needs a due date")
	}
	note = strings.TrimSpace(note)
	if len(note) > 2000 {
		note = note[:2000]
	}
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		if err := tx.requireMyReport(ctx, reportID); err != nil {
			return err
		}
		return tx.tx.QueryRowContext(ctx, `INSERT INTO my_report_reminders (report_id, due_at, note, created_at)
			VALUES (?, ?, ?, ?) RETURNING id`, reportID, ts(dueAt), note, tx.now).Scan(&id)
	})
	return id, err
}

// SetMyReportReminderDone marks a reminder done or open again.
func (s *Store) SetMyReportReminderDone(ctx context.Context, reportID, reminderID int64, done bool) error {
	return s.Write(ctx, func(tx *Tx) error {
		var at any
		if done {
			at = tx.now
		}
		res, err := tx.tx.ExecContext(ctx, `UPDATE my_report_reminders SET done_at = ? WHERE id = ? AND report_id = ?`,
			at, reminderID, reportID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteMyReportReminder deletes one of a report's reminders.
func (s *Store) DeleteMyReportReminder(ctx context.Context, reportID, reminderID int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM my_report_reminders WHERE id = ? AND report_id = ?`, reminderID, reportID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// BulkReportState sets the state of every report in ids; synced reports
// keep the set state as edited by hand so syncs leave it alone.
func (s *Store) BulkReportState(ctx context.Context, ids []int64, state string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	if state == "" {
		return 0, errors.New("a state is needed")
	}
	return s.bulkReports(ctx, ids, func(tx *Tx) (int64, error) {
		res, err := tx.tx.ExecContext(ctx, `UPDATE my_reports SET
			edits = CASE WHEN source = 'platform' THEN json_set(COALESCE(NULLIF(edits, ''), '{}'), '$.state', 1) ELSE edits END,
			state = ? WHERE id IN (SELECT value FROM json_each(?))`, state, idsJSON(ids))
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
}

// BulkReportTag adds or removes a tag on every report in ids.
func (s *Store) BulkReportTag(ctx context.Context, ids []int64, rawTag string, add bool) (int, error) {
	tag := ReportTag(rawTag)
	if len(ids) == 0 || tag == "" || len(tag) > 40 {
		return 0, errors.New("a tag is needed")
	}
	return s.bulkReports(ctx, ids, func(tx *Tx) (int64, error) {
		if add {
			res, err := tx.tx.ExecContext(ctx, `INSERT OR IGNORE INTO my_report_tags (report_id, tag)
				SELECT id, ? FROM my_reports WHERE id IN (SELECT value FROM json_each(?))`, tag, idsJSON(ids))
			if err != nil {
				return 0, err
			}
			return res.RowsAffected()
		}
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM my_report_tags WHERE tag = ? AND report_id IN (SELECT value FROM json_each(?))`,
			tag, idsJSON(ids))
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
}

// BulkReportFollowUp sets or clears the follow-up date on every report in ids.
func (s *Store) BulkReportFollowUp(ctx context.Context, ids []int64, at *time.Time) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	return s.bulkReports(ctx, ids, func(tx *Tx) (int64, error) {
		res, err := tx.tx.ExecContext(ctx, `UPDATE my_reports SET follow_up_at = ? WHERE id IN (SELECT value FROM json_each(?))`,
			tsPtr(at), idsJSON(ids))
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
}

func idsJSON(ids []int64) string {
	b, _ := json.Marshal(ids)
	return string(b)
}

func (s *Store) bulkReports(ctx context.Context, ids []int64, fn func(*Tx) (int64, error)) (int, error) {
	var n int64
	err := s.Write(ctx, func(tx *Tx) error {
		got, err := fn(tx)
		n = got
		return err
	})
	return int(n), err
}
