package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PortableData is the user's own metadata in a transferable JSON document:
// trackers, tags, saved views, report workflow and notification presets.
// Credentials, sessions, webhook URLs, platform data and report contents
// are deliberately absent.
type PortableData struct {
	Format        string             `json:"format"`
	Version       int                `json:"version"`
	ExportedAt    time.Time          `json:"exported_at"`
	SavedViews    []PortableView     `json:"saved_views"`
	ProgramTags   []PortableTags     `json:"program_tags"`
	MailAddresses []PortableAddress  `json:"mail_addresses"`
	MailFlags     []PortableMailFlag `json:"mail_flags"`
	NotifyPresets []PortablePreset   `json:"notification_presets"`
	Reports       []PortableReport   `json:"reports"`
}

type PortableView struct {
	Name  string `json:"name"`
	Page  string `json:"page"`
	Query string `json:"query"`
}

type PortableTags struct {
	Platform string   `json:"platform"`
	Handle   string   `json:"handle"`
	Tags     []string `json:"tags"`
}

type PortableAddress struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
	Address  string `json:"address"`
	Note     string `json:"note,omitempty"`
}

type PortableMailFlag struct {
	MailID  string `json:"mail_id"`
	Starred bool   `json:"starred"`
	Label   string `json:"label,omitempty"`
}

type PortablePreset struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Provider string `json:"provider,omitempty"`
	Rules    string `json:"rules"`
	Instant  bool   `json:"instant"`
	DigestAt string `json:"digest_at,omitempty"`
}

type PortableNote struct {
	Body string `json:"body"`
}

type PortableReminder struct {
	DueAt  time.Time  `json:"due_at"`
	Note   string     `json:"note,omitempty"`
	DoneAt *time.Time `json:"done_at,omitempty"`
}

type PortableReport struct {
	Platform      string             `json:"platform"`
	Key           string             `json:"key"`
	Title         string             `json:"title,omitempty"`
	FollowUpAt    *time.Time         `json:"follow_up_at,omitempty"`
	EffortMinutes int                `json:"effort_minutes,omitempty"`
	Tags          []string           `json:"tags,omitempty"`
	Notes         []PortableNote     `json:"notes,omitempty"`
	Reminders     []PortableReminder `json:"reminders,omitempty"`
}

// PortableImportResult says what an import added or changed.
type PortableImportResult struct {
	Views      int `json:"views"`
	Tags       int `json:"tags"`
	ReportTags int `json:"report_tags"`
	Addresses  int `json:"addresses"`
	Flags      int `json:"flags"`
	Presets    int `json:"presets"`
	Reports    int `json:"reports"`
	Notes      int `json:"notes"`
	Reminders  int `json:"reminders"`
	Skipped    int `json:"skipped"`
}

// PortableFormat and PortableVersion identify the JSON document.
const (
	PortableFormat  = "huntdeck-portable"
	PortableVersion = 1
)

// ExportPortable gathers the user's own portable metadata.
func (s *Store) ExportPortable(ctx context.Context) (PortableData, error) {
	d := PortableData{Format: PortableFormat, Version: PortableVersion, ExportedAt: s.Now(),
		SavedViews: []PortableView{}, ProgramTags: []PortableTags{}, MailAddresses: []PortableAddress{},
		MailFlags: []PortableMailFlag{}, NotifyPresets: []PortablePreset{}, Reports: []PortableReport{}}
	views, err := s.SavedViews(ctx, "")
	if err != nil {
		return d, err
	}
	for _, v := range views {
		d.SavedViews = append(d.SavedViews, PortableView{Name: v.Name, Page: v.Page, Query: v.Query})
	}
	rows, err := s.db.R.QueryContext(ctx, `SELECT p.platform, p.handle, pt.tag FROM program_tags pt JOIN programs p ON p.id = pt.program_id
		ORDER BY p.platform, p.handle, pt.tag`)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var platform, handle, tag string
		if err := rows.Scan(&platform, &handle, &tag); err != nil {
			_ = rows.Close()
			return d, err
		}
		if n := len(d.ProgramTags); n == 0 || d.ProgramTags[n-1].Platform != platform || d.ProgramTags[n-1].Handle != handle {
			d.ProgramTags = append(d.ProgramTags, PortableTags{Platform: platform, Handle: handle})
		}
		d.ProgramTags[len(d.ProgramTags)-1].Tags = append(d.ProgramTags[len(d.ProgramTags)-1].Tags, tag)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return d, err
	}
	_ = rows.Close()
	arows, err := s.db.R.QueryContext(ctx, `SELECT p.platform, p.handle, a.address, a.note FROM mail_addresses a JOIN programs p ON p.id = a.program_id
		ORDER BY p.platform, p.handle, a.address`)
	if err != nil {
		return d, err
	}
	for arows.Next() {
		var a PortableAddress
		if err := arows.Scan(&a.Platform, &a.Handle, &a.Address, &a.Note); err != nil {
			_ = arows.Close()
			return d, err
		}
		d.MailAddresses = append(d.MailAddresses, a)
	}
	if err := arows.Err(); err != nil {
		_ = arows.Close()
		return d, err
	}
	_ = arows.Close()
	frows, err := s.db.R.QueryContext(ctx, `SELECT mail_id, starred, label FROM mail_flags ORDER BY mail_id`)
	if err != nil {
		return d, err
	}
	for frows.Next() {
		var f PortableMailFlag
		if err := frows.Scan(&f.MailID, &f.Starred, &f.Label); err != nil {
			_ = frows.Close()
			return d, err
		}
		d.MailFlags = append(d.MailFlags, f)
	}
	if err := frows.Err(); err != nil {
		_ = frows.Close()
		return d, err
	}
	_ = frows.Close()
	presets, err := s.NotifyPresets(ctx)
	if err != nil {
		return d, err
	}
	for _, p := range presets {
		d.NotifyPresets = append(d.NotifyPresets, PortablePreset{Name: p.Name, Kind: p.Kind, Provider: p.Provider, Rules: p.Rules,
			Instant: p.Instant, DigestAt: p.DigestAt})
	}
	reps, err := s.MyReports(ctx, ReportFilter{})
	if err != nil {
		return d, err
	}
	for _, r := range reps {
		pr := PortableReport{Platform: r.Platform, Key: r.Key, Title: r.Title, FollowUpAt: r.FollowUpAt, EffortMinutes: r.EffortMinutes,
			Tags: append([]string{}, r.Tags...)}
		notes, err := s.MyReportNotes(ctx, r.ID)
		if err != nil {
			return d, err
		}
		for _, n := range notes {
			pr.Notes = append(pr.Notes, PortableNote{Body: n.Body})
		}
		rems, err := s.MyReportReminders(ctx, r.ID)
		if err != nil {
			return d, err
		}
		for _, rm := range rems {
			pr.Reminders = append(pr.Reminders, PortableReminder{DueAt: rm.DueAt, Note: rm.Note, DoneAt: rm.DoneAt})
		}
		if len(pr.Tags) > 0 || len(pr.Notes) > 0 || len(pr.Reminders) > 0 || pr.FollowUpAt != nil || pr.EffortMinutes > 0 {
			d.Reports = append(d.Reports, pr)
		}
	}
	return d, nil
}

// ImportPortable merges a PortableData document into what's stored,
// keeping anything already there. Unknown reports or programs are skipped.
func (s *Store) ImportPortable(ctx context.Context, d PortableData) (PortableImportResult, error) {
	var res PortableImportResult
	if d.Format != PortableFormat || d.Version != PortableVersion {
		return res, errors.New("that isn't a HuntDeck portable export (format/version)")
	}
	if len(d.SavedViews)+len(d.ProgramTags)+len(d.MailAddresses)+len(d.MailFlags)+len(d.NotifyPresets)+len(d.Reports) > 20000 {
		return res, errors.New("that export has too many entries")
	}
	for _, v := range d.SavedViews {
		if _, err := s.SaveSavedView(ctx, v.Name, v.Page, v.Query); err != nil {
			res.Skipped++
			continue
		}
		res.Views++
	}
	for _, pt := range d.ProgramTags {
		var pid int64
		if err := s.db.R.QueryRowContext(ctx, `SELECT id FROM programs WHERE platform = ? AND handle = ?`, pt.Platform, pt.Handle).Scan(&pid); err != nil {
			res.Skipped++
			continue
		}
		cur, err := s.ProgramTags(ctx, pid)
		if err != nil {
			return res, err
		}
		merged := mergeStringSet(cur, pt.Tags, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) })
		if tags, err := NormalizeTags(strings.Join(merged, " ")); err == nil {
			if err := s.SetTags(ctx, pid, tags); err == nil {
				res.Tags++
			}
		}
	}
	for _, a := range d.MailAddresses {
		var pid int64
		if err := s.db.R.QueryRowContext(ctx, `SELECT id FROM programs WHERE platform = ? AND handle = ?`, a.Platform, a.Handle).Scan(&pid); err != nil {
			res.Skipped++
			continue
		}
		if _, err := s.AddMailAddress(ctx, pid, a.Address, a.Note); err != nil {
			continue
		}
		res.Addresses++
	}
	for _, f := range d.MailFlags {
		if !f.Starred && f.Label == "" {
			continue
		}
		if err := s.SetMailFlag(ctx, f.MailID, f.Starred, f.Label); err != nil {
			return res, err
		}
		res.Flags++
	}
	for _, p := range d.NotifyPresets {
		_, err := s.SaveNotifyPreset(ctx, NotifyPreset{Name: p.Name, Kind: p.Kind, Provider: p.Provider, Rules: p.Rules,
			Instant: p.Instant, DigestAt: p.DigestAt})
		if err != nil {
			res.Skipped++
			continue
		}
		res.Presets++
	}
	byKey := map[string]int64{}
	all, err := s.MyReports(ctx, ReportFilter{})
	if err != nil {
		return res, err
	}
	for _, r := range all {
		byKey[r.Platform+"\x00"+r.Key] = r.ID
	}
	for _, pr := range d.Reports {
		id, ok := byKey[pr.Platform+"\x00"+pr.Key]
		if !ok {
			res.Skipped++
			continue
		}
		res.Reports++
		if pr.FollowUpAt != nil || pr.EffortMinutes > 0 {
			if err := s.SetMyReportWorkflow(ctx, id, pr.FollowUpAt, pr.EffortMinutes); err != nil {
				return res, err
			}
		}
		if len(pr.Tags) > 0 {
			cur, err := s.MyReportTags(ctx, id)
			if err != nil {
				return res, err
			}
			merged := mergeStringSet(cur, pr.Tags, ReportTag)
			if err := s.SetMyReportTags(ctx, id, strings.Join(merged, ",")); err == nil {
				res.ReportTags++
			}
		}
		existingNotes, err := s.MyReportNotes(ctx, id)
		if err != nil {
			return res, err
		}
		seenNotes := map[string]bool{}
		for _, n := range existingNotes {
			seenNotes[strings.TrimSpace(n.Body)] = true
		}
		for _, n := range pr.Notes {
			body := strings.TrimSpace(n.Body)
			if body == "" || seenNotes[body] {
				continue
			}
			if _, err := s.AddMyReportNote(ctx, id, body); err != nil {
				return res, fmt.Errorf("note: %w", err)
			}
			seenNotes[body] = true
			res.Notes++
		}
		existingRems, err := s.MyReportReminders(ctx, id)
		if err != nil {
			return res, err
		}
		seenRem := map[string]bool{}
		for _, rm := range existingRems {
			seenRem[rm.DueAt.UTC().Format(time.RFC3339)+"\x00"+rm.Note] = true
		}
		for _, rm := range pr.Reminders {
			key := rm.DueAt.UTC().Format(time.RFC3339) + "\x00" + rm.Note
			if rm.DueAt.IsZero() || seenRem[key] {
				continue
			}
			rid, err := s.AddMyReportReminder(ctx, id, rm.DueAt, rm.Note)
			if err != nil {
				return res, fmt.Errorf("reminder: %w", err)
			}
			if rm.DoneAt != nil {
				if err := s.SetMyReportReminderDone(ctx, id, rid, true); err != nil {
					return res, err
				}
			}
			seenRem[key] = true
			res.Reminders++
		}
	}
	return res, nil
}

func mergeStringSet(cur, add []string, norm func(string) string) []string {
	out := append([]string{}, cur...)
	seen := map[string]bool{}
	for _, s := range out {
		seen[norm(s)] = true
	}
	for _, s := range add {
		n := norm(s)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
