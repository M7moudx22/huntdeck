package store

import (
	"context"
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
	ManualScope   []PortableScope    `json:"manual_scope,omitempty"`
	ReconSettings []PortableRecon    `json:"recon_settings,omitempty"`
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
	Views         int      `json:"views"`
	Tags          int      `json:"tags"`
	ReportTags    int      `json:"report_tags"`
	Addresses     int      `json:"addresses"`
	Flags         int      `json:"flags"`
	Presets       int      `json:"presets"`
	Reports       int      `json:"reports"`
	Notes         int      `json:"notes"`
	Reminders     int      `json:"reminders"`
	Skipped       int      `json:"skipped"`
	ManualScope   int      `json:"manual_scope"`
	ReconSettings int      `json:"recon_settings"`
	DryRun        bool     `json:"dry_run"`
	Details       []string `json:"details,omitempty"`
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
	ids := make([]int64, len(reps))
	for i, r := range reps {
		ids[i] = r.ID
	}
	workflows, err := s.ReportWorkflows(ctx, ids)
	if err != nil {
		return d, err
	}
	for _, r := range reps {
		pr := PortableReport{Platform: r.Platform, Key: r.Key, Title: r.Title, FollowUpAt: r.FollowUpAt, EffortMinutes: r.EffortMinutes,
			Tags: append([]string{}, r.Tags...)}
		for _, n := range workflows[r.ID].Notes {
			pr.Notes = append(pr.Notes, PortableNote{Body: n.Body})
		}
		for _, rm := range workflows[r.ID].Reminders {
			pr.Reminders = append(pr.Reminders, PortableReminder{DueAt: rm.DueAt, Note: rm.Note, DoneAt: rm.DoneAt})
		}
		if len(pr.Tags) > 0 || len(pr.Notes) > 0 || len(pr.Reminders) > 0 || pr.FollowUpAt != nil || pr.EffortMinutes > 0 {
			d.Reports = append(d.Reports, pr)
		}
	}
	err = s.exportPortableRecon(ctx, &d)
	return d, err
}
