package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// SavedView is a page's filters, sort and columns saved on the server so
// they follow the user between browsers. Never seeded.
type SavedView struct {
	ID        int64
	Name      string
	Page      string
	Query     string
	CreatedAt time.Time
}

// SavedViews lists the views saved for a page (all pages when page is "").
func (s *Store) SavedViews(ctx context.Context, page string) ([]SavedView, error) {
	q := `SELECT id, name, page, query, created_at FROM saved_views`
	var args []any
	if page != "" {
		q += ` WHERE page = ?`
		args = append(args, page)
	}
	q += ` ORDER BY page, name COLLATE NOCASE, id`
	rows, err := s.db.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SavedView
	for rows.Next() {
		var v SavedView
		var created string
		if err := rows.Scan(&v.ID, &v.Name, &v.Page, &v.Query, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = parseTS(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

// SaveSavedView adds or replaces a view of a page under name.
func (s *Store) SaveSavedView(ctx context.Context, name, page, query string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 60 {
		return 0, errors.New("a view needs a name of at most 60 characters")
	}
	page = strings.TrimSpace(page)
	if !strings.HasPrefix(page, "/") || strings.HasPrefix(page, "//") || len(page) > 120 || strings.ContainsAny(page, " \\\t\r\n?#") {
		return 0, errors.New("a view belongs to a path starting with /")
	}
	if len(query) > 4000 || strings.ContainsAny(query, "\r\n") {
		return 0, errors.New("the query is too long or has a line break")
	}
	query = strings.TrimPrefix(query, "?")
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		return tx.tx.QueryRowContext(ctx, `INSERT INTO saved_views (name, page, query, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (page, name) DO UPDATE SET query = excluded.query, created_at = excluded.created_at RETURNING id`,
			name, page, query, tx.now).Scan(&id)
	})
	return id, err
}

// DeleteSavedView removes a server-side saved view.
func (s *Store) DeleteSavedView(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM saved_views WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// CustomSourceCheck is one test read of a custom source document.
type CustomSourceCheck struct {
	ID        int64
	Source    string
	CheckedAt time.Time
	OK        bool
	Programs  int
	Error     string
}

// RecordCustomSourceCheck saves a custom source test result.
func (s *Store) RecordCustomSourceCheck(ctx context.Context, source string, ok bool, programs int, errText string) error {
	source = strings.TrimSpace(source)
	if source == "" {
		source = "-"
	}
	if len(errText) > 500 {
		errText = errText[:500]
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO custom_source_checks (source, checked_at, ok, programs, error) VALUES (?, ?, ?, ?, ?)`,
			source, tx.now, b2i(ok), programs, errText)
		return err
	})
}

// CustomSourceChecks lists a source's latest checks, newest first.
func (s *Store) CustomSourceChecks(ctx context.Context, source string, limit int) ([]CustomSourceCheck, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, source, checked_at, ok, programs, error FROM custom_source_checks
		WHERE source = ? ORDER BY checked_at DESC, id DESC LIMIT ?`, source, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CustomSourceCheck
	for rows.Next() {
		var c CustomSourceCheck
		var at string
		if err := rows.Scan(&c.ID, &c.Source, &at, &c.OK, &c.Programs, &c.Error); err != nil {
			return nil, err
		}
		c.CheckedAt = parseTS(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// PortabilityRun is one export or import in the portability page's history.
type PortabilityRun struct {
	ID     int64
	Kind   string
	Scope  string
	At     time.Time
	Detail string
	Error  string
}

// RecordPortabilityRun saves a portability history entry.
func (s *Store) RecordPortabilityRun(ctx context.Context, kind, scope, detail, errText string) error {
	if len(detail) > 1000 {
		detail = detail[:1000]
	}
	if len(errText) > 1000 {
		errText = errText[:1000]
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO portability_runs (kind, scope, at, detail, error) VALUES (?, ?, ?, ?, ?)`,
			kind, scope, tx.now, detail, errText)
		return err
	})
}

// PortabilityRuns lists recent export/import runs, newest first.
func (s *Store) PortabilityRuns(ctx context.Context, limit int) ([]PortabilityRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, kind, scope, at, detail, error FROM portability_runs ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PortabilityRun
	for rows.Next() {
		var r PortabilityRun
		var at string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Scope, &at, &r.Detail, &r.Error); err != nil {
			return nil, err
		}
		r.At = parseTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// MailFlag is the user's own star and label on a HuntMail message.
type MailFlag struct {
	ID        string
	Starred   bool
	Label     string
	UpdatedAt time.Time
}

// MailFlags returns the flags of the given messages, keyed by mail ID.
func (s *Store) MailFlags(ctx context.Context, ids []string) (map[string]MailFlag, error) {
	out := map[string]MailFlag{}
	if len(ids) == 0 {
		return out, nil
	}
	// Bound the IN list.
	if len(ids) > 500 {
		ids = ids[:500]
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	//nolint:gosec // ph contains only generated placeholders; every ID is bound
	rows, err := s.db.R.QueryContext(ctx, `SELECT mail_id, starred, label, updated_at FROM mail_flags WHERE mail_id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var f MailFlag
		var at string
		if err := rows.Scan(&f.ID, &f.Starred, &f.Label, &at); err != nil {
			return nil, err
		}
		f.UpdatedAt = parseTS(at)
		out[f.ID] = f
	}
	return out, rows.Err()
}

// SetMailFlag saves a message's star and label; empty and unstarred
// removes the row.
func (s *Store) SetMailFlag(ctx context.Context, id string, starred bool, label string) error {
	label = strings.TrimSpace(label)
	if len(label) > 40 {
		label = label[:40]
	}
	return s.Write(ctx, func(tx *Tx) error {
		if !starred && label == "" {
			_, err := tx.tx.ExecContext(ctx, `DELETE FROM mail_flags WHERE mail_id = ?`, id)
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO mail_flags (mail_id, starred, label, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (mail_id) DO UPDATE SET starred = excluded.starred, label = excluded.label, updated_at = excluded.updated_at`,
			id, b2i(starred), label, tx.now)
		return err
	})
}

// MailLabels lists the labels in use on mail flags, with counts.
func (s *Store) MailLabels(ctx context.Context) ([]NamedCount, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT label, COUNT(*) FROM mail_flags WHERE label <> '' GROUP BY label ORDER BY COUNT(*) DESC, label`)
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

// RecordMailSeen remembers when messages were first seen and optionally
// notified; existing rows are kept. Returns the IDs newly inserted.
func (s *Store) RecordMailSeen(ctx context.Context, ids []string, now time.Time) ([]string, error) {
	var added []string
	if len(ids) == 0 {
		return nil, nil
	}
	err := s.Write(ctx, func(tx *Tx) error {
		for _, id := range ids {
			res, err := tx.tx.ExecContext(ctx, `INSERT OR IGNORE INTO mail_seen (mail_id, first_seen_at) VALUES (?, ?)`, id, ts(now))
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				added = append(added, id)
			}
		}
		return nil
	})
	return added, err
}

// UnnotifiedMailSeen lists message IDs first seen but not yet notified
// about, oldest first.
func (s *Store) UnnotifiedMailSeen(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `SELECT mail_id FROM mail_seen WHERE notified_at IS NULL ORDER BY first_seen_at, mail_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// MarkMailNotified records that new-mail notifications went out for ids.
func (s *Store) MarkMailNotified(ctx context.Context, ids []string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		for _, id := range ids {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE mail_seen SET notified_at = ? WHERE mail_id = ? AND notified_at IS NULL`, ts(now), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueueMailNotifications queues notification messages for new mail and
// marks those messages notified in one transaction, so a failure can't
// leave the same alert queued twice or lost.
func (s *Store) QueueMailNotifications(ctx context.Context, ids []string, outbox []OutboxMessage, pending []PendingEvent, now time.Time) error {
	if len(ids) == 0 && len(outbox) == 0 && len(pending) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.queue(ctx, outbox, pending); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE mail_seen SET notified_at = ? WHERE mail_id = ? AND notified_at IS NULL`, ts(now), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Diagnostics is a read-only snapshot for the diagnostics page and CLI
// doctor: counts and sizes, never any secret or private value.
type Diagnostics struct {
	At              time.Time
	DBBytes         int64
	Programs        int
	ProgramsPrivate int
	ScopeEntries    int
	Changes         int
	Runs            int
	Reports         int
	ReconJobs       int
	ReconPending    int
	ReconFindings   int
	ReconProbes     int
	OutboxPending   int
	OutboxFailed    int
	NotifyChannels  int
	SavedViews      int
	CustomChecks    int
	PortabilityRuns int
	SchemaVersion   int
}

// Diagnostics counts what's stored without reading any user secrets.
func (s *Store) Diagnostics(ctx context.Context) (Diagnostics, error) {
	d := Diagnostics{At: s.Now()}
	count := func(q string, args ...any) (int, error) {
		var n int
		err := s.db.R.QueryRowContext(ctx, q, args...).Scan(&n)
		return n, err
	}
	var err error
	if d.SchemaVersion, err = func() (int, error) {
		var v sql.NullInt64
		if err := s.db.R.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
			return 0, err
		}
		return int(v.Int64), nil
	}(); err != nil {
		return d, err
	}
	qs := []struct {
		dst *int
		q   string
	}{
		{&d.Programs, `SELECT COUNT(*) FROM programs`},
		{&d.ProgramsPrivate, `SELECT COUNT(*) FROM programs WHERE private = 1`},
		{&d.ScopeEntries, `SELECT COUNT(*) FROM scope_entries`},
		{&d.Changes, `SELECT COUNT(*) FROM changes`},
		{&d.Runs, `SELECT COUNT(*) FROM poll_runs`},
		{&d.Reports, `SELECT COUNT(*) FROM my_reports`},
		{&d.ReconJobs, `SELECT COUNT(*) FROM recon_jobs`},
		{&d.ReconPending, `SELECT COUNT(*) FROM recon_jobs WHERE status IN ('queued', 'running')`},
		{&d.ReconFindings, `SELECT COUNT(*) FROM recon_findings`},
		{&d.ReconProbes, `SELECT COUNT(*) FROM recon_probe_lines`},
		{&d.OutboxPending, `SELECT COUNT(*) FROM notify_outbox WHERE sent_at IS NULL`},
		{&d.OutboxFailed, `SELECT COUNT(*) FROM notify_outbox WHERE sent_at IS NULL AND failed_at IS NOT NULL`},
		{&d.NotifyChannels, `SELECT COUNT(*) FROM notify_channels WHERE enabled = 1`},
		{&d.SavedViews, `SELECT COUNT(*) FROM saved_views`},
		{&d.CustomChecks, `SELECT COUNT(*) FROM custom_source_checks`},
		{&d.PortabilityRuns, `SELECT COUNT(*) FROM portability_runs`},
	}
	for _, q := range qs {
		n, err := count(q.q)
		if err != nil {
			return d, fmt.Errorf("diagnostics: %w", err)
		}
		*q.dst = n
	}
	return d, nil
}

// FileSize reports bytes of a file, 0 when it can't be read (not an
// error for diagnostics).
func FileSize(path string) int64 {
	if path == "" {
		return 0
	}
	if fi, err := os.Stat(path); err == nil {
		return fi.Size()
	}
	return 0
}

// MyReportSearch is one report matching a quick search, with only the
// fields a suggestion list needs.
type MyReportSearch struct {
	ID            int64
	Platform      string
	Title         string
	ProgramName   string
	ProgramHandle string
}

// SearchMyReports finds the user's own reports whose title or program
// matches q, newest first.
func (s *Store) SearchMyReports(ctx context.Context, q string, limit int) ([]MyReportSearch, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 8
	}
	like := "%" + likeEscape(strings.ToLower(q)) + "%"
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT r.id, r.platform, r.title,
			CASE WHEN json_extract(r.edits, '$.program_name') OR p.name IS NULL THEN r.program_name ELSE p.name END,
			COALESCE(p.handle, r.program_handle)
		FROM my_reports r LEFT JOIN programs p ON p.id = r.program_id
		WHERE r.gone_at IS NULL AND (
			lower(r.title) LIKE ? ESCAPE '\' OR
			lower(COALESCE(p.name, r.program_name)) LIKE ? ESCAPE '\' OR
			lower(COALESCE(p.handle, r.program_handle)) LIKE ? ESCAPE '\')
		ORDER BY r.updated_at DESC, r.id DESC LIMIT ?`, like, like, like, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []MyReportSearch
	for rows.Next() {
		var r MyReportSearch
		if err := rows.Scan(&r.ID, &r.Platform, &r.Title, &r.ProgramName, &r.ProgramHandle); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
