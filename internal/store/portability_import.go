package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type PortableImportOptions struct {
	DryRun   bool
	Conflict string // merge (default), skip, replace
}

// ImportPortable is all-or-nothing. Dry runs execute the identical transaction
// then roll it back. Missing program/report references are itemized skips;
// malformed data and database errors roll everything back.
func (s *Store) ImportPortable(ctx context.Context, d PortableData, options ...PortableImportOptions) (PortableImportResult, error) {
	opt := PortableImportOptions{Conflict: "merge"}
	if len(options) > 0 {
		opt = options[0]
		if opt.Conflict == "" {
			opt.Conflict = "merge"
		}
	}
	if err := validatePortable(d, opt); err != nil {
		return PortableImportResult{}, err
	}
	var res PortableImportResult
	preview := errors.New("portable preview rollback")
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		res, err = tx.importPortable(ctx, d, opt.Conflict)
		if err != nil {
			return err
		}
		if opt.DryRun {
			return preview
		}
		return nil
	})
	if errors.Is(err, preview) {
		err = nil
	}
	if err != nil {
		return PortableImportResult{}, fmt.Errorf("portable import rolled back: %w", err)
	}
	res.DryRun = opt.DryRun
	return res, nil
}

func validatePortable(d PortableData, opt PortableImportOptions) error {
	if d.Format != PortableFormat || d.Version != PortableVersion {
		return errors.New("invalid portable format/version")
	}
	if opt.Conflict != "merge" && opt.Conflict != "skip" && opt.Conflict != "replace" {
		return errors.New("invalid portable conflict policy")
	}
	n := len(d.SavedViews) + len(d.ProgramTags) + len(d.MailAddresses) + len(d.MailFlags) + len(d.NotifyPresets) + len(d.Reports) + len(d.ManualScope) + len(d.ReconSettings)
	for _, r := range d.Reports {
		n += len(r.Notes) + len(r.Reminders) + len(r.Tags)
	}
	if n > 20000 {
		return errors.New("portable export has too many entries")
	}
	for i, v := range d.SavedViews {
		if strings.TrimSpace(v.Name) == "" || len(v.Name) > 60 || !strings.HasPrefix(v.Page, "/") || strings.HasPrefix(v.Page, "//") || len(v.Page) > 120 || strings.ContainsAny(v.Page, " \\\t\r\n") || len(v.Query) > 4000 || strings.ContainsAny(v.Query, "\r\n") {
			return fmt.Errorf("invalid saved view at item %d", i+1)
		}
	}
	for i, r := range d.Reports {
		if r.EffortMinutes < 0 || r.EffortMinutes > 100000 || len(r.Tags) > 30 {
			return fmt.Errorf("invalid report workflow at item %d", i+1)
		}
		for _, note := range r.Notes {
			if len(note.Body) > 8000 {
				return fmt.Errorf("invalid note in report item %d", i+1)
			}
		}
		for _, rem := range r.Reminders {
			if rem.DueAt.IsZero() || len(rem.Note) > 8000 {
				return fmt.Errorf("invalid reminder in report item %d", i+1)
			}
		}
	}
	for i, p := range d.NotifyPresets {
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 60 || len(p.Rules) > 16000 || !json.Valid([]byte(p.Rules)) {
			return fmt.Errorf("invalid notification preset at item %d", i+1)
		}
	}
	for i, a := range d.MailAddresses {
		if !strings.Contains(a.Address, "@") || len(a.Address) > 254 || strings.ContainsAny(a.Address, "\r\n\x00") {
			return fmt.Errorf("invalid mail address at item %d", i+1)
		}
	}
	for i, f := range d.MailFlags {
		if f.MailID == "" || len(f.MailID) > 500 || len(f.Label) > 40 {
			return fmt.Errorf("invalid mail flag at item %d", i+1)
		}
	}
	for i, e := range d.ManualScope {
		if err := validateManualScope(e.entry()); err != nil {
			return fmt.Errorf("invalid manual scope at item %d", i+1)
		}
	}
	for i, r := range d.ReconSettings {
		if r.KeepRuns != nil && *r.KeepRuns < 0 || r.IntervalMinutes < 0 || r.IntervalMinutes > 5256000 {
			return fmt.Errorf("invalid recon settings at item %d", i+1)
		}
	}
	return nil
}

func (tx *Tx) importPortable(ctx context.Context, d PortableData, conflict string) (PortableImportResult, error) {
	var res PortableImportResult
	// All SQL errors are checked in one transaction; never silently succeed
	// after only part of an export was imported.
	exec := func(q string, args ...any) error { _, err := tx.tx.ExecContext(ctx, q, args...); return err }
	skip := func(kind string, index int) {
		res.Skipped++
		res.Details = append(res.Details, fmt.Sprintf("%s item %d: existing conflict or missing reference", kind, index+1))
	}
	program := func(platform, handle string) (int64, error) {
		var id int64
		err := tx.tx.QueryRowContext(ctx, `SELECT id FROM programs WHERE platform=? AND handle=?`, platform, handle).Scan(&id)
		return id, err
	}
	for i, v := range d.SavedViews {
		var exists bool
		if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saved_views WHERE page=? AND name=?)`, v.Page, v.Name).Scan(&exists); err != nil {
			return res, err
		}
		if exists && conflict != "replace" {
			skip("view", i)
			continue
		}
		if err := exec(`INSERT INTO saved_views(name,page,query,created_at) VALUES(?,?,?,?) ON CONFLICT(page,name) DO UPDATE SET query=excluded.query`, v.Name, v.Page, strings.TrimPrefix(v.Query, "?"), tx.now); err != nil {
			return res, err
		}
		res.Views++
	}
	for i, p := range d.ProgramTags {
		id, err := program(p.Platform, p.Handle)
		if errors.Is(err, sql.ErrNoRows) {
			skip("program tags", i)
			continue
		}
		if err != nil {
			return res, err
		}
		tags, err := NormalizeTags(strings.Join(p.Tags, " "))
		if err != nil {
			return res, fmt.Errorf("invalid program tags at item %d", i+1)
		}
		if conflict == "skip" {
			var exists bool
			if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM program_tags WHERE program_id=?)`, id).Scan(&exists); err != nil {
				return res, err
			}
			if exists {
				skip("program tags", i)
				continue
			}
		}
		if conflict == "replace" {
			if err := exec(`DELETE FROM program_tags WHERE program_id=?`, id); err != nil {
				return res, err
			}
		}
		for _, tag := range tags {
			if err := exec(`INSERT OR IGNORE INTO program_tags(program_id,tag) VALUES(?,?)`, id, tag); err != nil {
				return res, err
			}
		}
		res.Tags++
	}
	for i, a := range d.MailAddresses {
		id, err := program(a.Platform, a.Handle)
		if errors.Is(err, sql.ErrNoRows) {
			skip("mail address", i)
			continue
		}
		if err != nil {
			return res, err
		}
		result, err := tx.tx.ExecContext(ctx, `INSERT OR IGNORE INTO mail_addresses(program_id,address,note,created_at) VALUES(?,?,?,?)`, id, strings.ToLower(strings.TrimSpace(a.Address)), trimNote(a.Note), tx.now)
		if err != nil {
			return res, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return res, err
		}
		res.Addresses += int(n)
	}
	for _, f := range d.MailFlags {
		if !f.Starred && f.Label == "" {
			continue
		}
		q := `INSERT INTO mail_flags(mail_id,starred,label,updated_at) VALUES(?,?,?,?) ON CONFLICT(mail_id) DO UPDATE SET starred=MAX(mail_flags.starred,excluded.starred),label=CASE WHEN mail_flags.label='' THEN excluded.label ELSE mail_flags.label END`
		if conflict == "replace" {
			q = `INSERT INTO mail_flags(mail_id,starred,label,updated_at) VALUES(?,?,?,?) ON CONFLICT(mail_id) DO UPDATE SET starred=excluded.starred,label=excluded.label,updated_at=excluded.updated_at`
		}
		if conflict == "skip" {
			q = `INSERT OR IGNORE INTO mail_flags(mail_id,starred,label,updated_at) VALUES(?,?,?,?)`
		}
		if err := exec(q, f.MailID, f.Starred, f.Label, tx.now); err != nil {
			return res, err
		}
		res.Flags++
	}
	for i, p := range d.NotifyPresets {
		var id int64
		err := tx.tx.QueryRowContext(ctx, `SELECT id FROM notify_presets WHERE lower(name)=lower(?)`, p.Name).Scan(&id)
		if err == nil {
			if conflict != "replace" {
				skip("preset", i)
				continue
			}
			if err := exec(`UPDATE notify_presets SET kind=?,provider=?,rules=?,instant=?,digest_at=?,updated_at=? WHERE id=?`, p.Kind, p.Provider, p.Rules, p.Instant, p.DigestAt, tx.now, id); err != nil {
				return res, err
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			if err := exec(`INSERT INTO notify_presets(name,kind,provider,rules,instant,digest_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, p.Name, p.Kind, p.Provider, p.Rules, p.Instant, p.DigestAt, tx.now, tx.now); err != nil {
				return res, err
			}
		} else {
			return res, err
		}
		res.Presets++
	}
	for i, r := range d.Reports {
		var id int64
		err := tx.tx.QueryRowContext(ctx, `SELECT id FROM my_reports WHERE platform=? AND report_key=?`, r.Platform, r.Key).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			skip("report", i)
			continue
		}
		if err != nil {
			return res, err
		}
		if conflict == "skip" {
			skip("report", i)
			continue
		}
		if conflict == "replace" {
			err = exec(`UPDATE my_reports SET follow_up_at=?,effort_minutes=? WHERE id=?`, tsPtr(r.FollowUpAt), r.EffortMinutes, id)
		} else {
			err = exec(`UPDATE my_reports SET follow_up_at=COALESCE(follow_up_at,?),effort_minutes=CASE WHEN effort_minutes=0 THEN ? ELSE effort_minutes END WHERE id=?`, tsPtr(r.FollowUpAt), r.EffortMinutes, id)
		}
		if err != nil {
			return res, err
		}
		res.Reports++
		if conflict == "replace" {
			if err := exec(`DELETE FROM my_report_tags WHERE report_id=?`, id); err != nil {
				return res, err
			}
		}
		for _, tag := range CleanReportTags(strings.Join(r.Tags, ",")) {
			if err := exec(`INSERT OR IGNORE INTO my_report_tags(report_id,tag) VALUES(?,?)`, id, tag); err != nil {
				return res, err
			}
		}
		if len(r.Tags) > 0 {
			res.ReportTags++
		}
		for _, n := range r.Notes {
			body := strings.TrimSpace(n.Body)
			if body == "" {
				continue
			}
			result, err := tx.tx.ExecContext(ctx, `INSERT INTO my_report_notes(report_id,body,created_at,updated_at) SELECT ?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM my_report_notes WHERE report_id=? AND trim(body)=?)`, id, body, tx.now, tx.now, id, body)
			if err != nil {
				return res, err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return res, err
			}
			res.Notes += int(count)
		}
		for _, r := range r.Reminders {
			result, err := tx.tx.ExecContext(ctx, `INSERT INTO my_report_reminders(report_id,due_at,note,done_at,created_at) SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM my_report_reminders WHERE report_id=? AND due_at=? AND note=?)`, id, ts(r.DueAt), r.Note, tsPtr(r.DoneAt), tx.now, id, ts(r.DueAt), r.Note)
			if err != nil {
				return res, err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return res, err
			}
			res.Reminders += int(count)
		}
	}
	if err := tx.importPortableRecon(ctx, d, conflict, &res); err != nil {
		return res, err
	}
	return res, nil
}
