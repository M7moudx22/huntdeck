package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	neturl "net/url"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Recon changes: what each finished run found different from what the
// program had before. They are kept for the program's history page and
// notifications, separate from the poll-change table.

// ReconChange is one difference a run found: a new or gone subdomain or
// probed host, or a field that moved on a host.
type ReconChange struct {
	ID         int64
	ProgramID  int64
	JobID      int64
	Host       string
	Kind       string // new, gone or changed
	Field      string // subdomain, probe, or status/title/tech/ip/server/cname/location/url
	OldValue   string
	NewValue   string
	DetectedAt time.Time
	NotifiedAt *time.Time
}

// ReconChangeFilter narrows a program's or every program's changes.
type ReconChangeFilter struct {
	ProgramID int64
	Kind      string
	Query     string // matches host or program name/handle
	Since     time.Time
	Before    time.Time // exclusive upper bound
	Limit     int
	Offset    int
}

// ReconChangeRow is a change with its program for the global list.
type ReconChangeRow struct {
	ReconChange
	Program ProgramRef
}

// ReconNotifyChange is an unnotified change with the program fields the
// notifier needs.
type ReconNotifyChange struct {
	ReconChange
	Program     NotifyProgram
	ProgramName string
	ProgramURL  string
}

// RecordReconDiffTx compares a finished run with the program's host state
// and findings, records recon_changes and updates the host states. Only a
// whole-program run marks what it didn't see as gone; a single-target run
// may add and update, never remove.
func (t *Tx) RecordReconDiffTx(ctx context.Context, jobID, programID int64, kind string, results []string, probes []ReconProbe, completion ReconCompletion) error {
	// Findings (subdomains), by the run's lines.
	seen := make(map[string]bool, len(results))
	for _, sub := range results {
		seen[sub] = true
	}
	existing := map[string]*time.Time{}
	rows, err := t.tx.QueryContext(ctx, `SELECT subdomain, gone_at FROM recon_findings WHERE program_id = ?`, programID)
	if err != nil {
		return fmt.Errorf("read recon findings for diff: %w", err)
	}
	for rows.Next() {
		var sub string
		var gone sql.NullString
		if err := rows.Scan(&sub, &gone); err != nil {
			_ = rows.Close()
			return err
		}
		existing[sub] = parseTSPtr(gone)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// New or returned subdomains.
	for _, sub := range results {
		if gone, ok := existing[sub]; !ok || gone != nil {
			if err := t.recordReconChange(ctx, jobID, programID, sub, "new", "subdomain", "", sub); err != nil {
				return err
			}
		}
	}
	if kind == ReconProgramJob && completion.EnumerationComplete {
		for sub, gone := range existing {
			if gone == nil && !seen[sub] {
				if _, err := t.tx.ExecContext(ctx, `UPDATE recon_findings SET gone_at = ? WHERE program_id = ? AND subdomain = ? AND gone_at IS NULL`,
					t.now, programID, sub); err != nil {
					return fmt.Errorf("mark recon finding gone: %w", err)
				}
				if err := t.recordReconChange(ctx, jobID, programID, sub, "gone", "subdomain", sub, ""); err != nil {
					return err
				}
			}
		}
	}

	// Probed hosts, one canonical row per hostname (the first probe with a
	// value for each field wins).
	type hostState struct {
		url, status, title, tech, ip, server, cname, location string
	}
	hosts := map[string]*hostState{}
	var order []string
	// Sort endpoints so httpx's parallel output order cannot change which
	// endpoint supplies a host's representative fields.
	probes = slices.Clone(probes)
	slices.SortStableFunc(probes, func(a, b ReconProbe) int { return strings.Compare(a.URL, b.URL) })
	add := func(dst *string, v string) {
		if *dst == "" && v != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	for _, p := range probes {
		h := probeURLHost(p.URL)
		if h == "" {
			continue
		}
		hs, ok := hosts[h]
		if !ok {
			hs = &hostState{}
			hosts[h] = hs
			order = append(order, h)
		}
		add(&hs.url, p.URL)
		add(&hs.status, p.Status)
		add(&hs.title, p.Title)
		add(&hs.tech, reconSet(p.Tech))
		add(&hs.ip, reconSet(p.IP))
		add(&hs.server, p.Server)
		add(&hs.cname, reconSet(p.CNAME))
		add(&hs.location, p.Location)
	}
	type oldState struct {
		url, status, title, tech, ip, server, cname, location string
		gone                                                  *time.Time
	}
	old := map[string]oldState{}
	hsRows, err := t.tx.QueryContext(ctx, `SELECT host, url, status, title, tech, ip, server, cname, location, gone_at
		FROM recon_host_states WHERE program_id = ?`, programID)
	if err != nil {
		return fmt.Errorf("read recon host states: %w", err)
	}
	for hsRows.Next() {
		var host string
		var o oldState
		var gone sql.NullString
		if err := hsRows.Scan(&host, &o.url, &o.status, &o.title, &o.tech, &o.ip, &o.server, &o.cname, &o.location, &gone); err != nil {
			_ = hsRows.Close()
			return err
		}
		o.gone = parseTSPtr(gone)
		old[host] = o
	}
	if err := hsRows.Close(); err != nil {
		return err
	}
	if err := hsRows.Err(); err != nil {
		return err
	}
	fields := []struct {
		name   string
		get    func(*hostState) string
		getOld func(oldState) string
	}{
		// The URL is kept in host state but scheme or trailing-slash churn
		// alone is noise; a moved redirect is reported as location instead.
		{"status", func(h *hostState) string { return h.status }, func(o oldState) string { return o.status }},
		{"title", func(h *hostState) string { return h.title }, func(o oldState) string { return o.title }},
		{"tech", func(h *hostState) string { return h.tech }, func(o oldState) string { return o.tech }},
		{"ip", func(h *hostState) string { return h.ip }, func(o oldState) string { return o.ip }},
		{"server", func(h *hostState) string { return h.server }, func(o oldState) string { return o.server }},
		{"cname", func(h *hostState) string { return h.cname }, func(o oldState) string { return o.cname }},
		{"location", func(h *hostState) string { return h.location }, func(o oldState) string { return o.location }},
	}
	for _, h := range order {
		hs := hosts[h]
		o, had := old[h]
		if !had || o.gone != nil {
			if err := t.recordReconChange(ctx, jobID, programID, h, "new", "probe", "", hs.url); err != nil {
				return err
			}
		} else {
			for _, f := range fields {
				ov, nv := f.getOld(o), f.get(hs)
				if ov != nv && (ov != "" || nv != "") {
					if err := t.recordReconChange(ctx, jobID, programID, h, "changed", f.name, ov, nv); err != nil {
						return err
					}
				}
			}
		}
		if _, err := t.tx.ExecContext(ctx, `
			INSERT INTO recon_host_states (program_id, host, url, status, title, tech, ip, server, cname, location, last_job_id, last_seen_at, gone_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
			ON CONFLICT (program_id, host) DO UPDATE SET url = excluded.url, status = excluded.status,
				title = excluded.title, tech = excluded.tech, ip = excluded.ip, server = excluded.server,
				cname = excluded.cname, location = excluded.location, last_job_id = excluded.last_job_id,
				last_seen_at = excluded.last_seen_at, gone_at = NULL`,
			programID, h, hs.url, hs.status, hs.title, hs.tech, hs.ip, hs.server, hs.cname, hs.location, jobID, t.now); err != nil {
			return fmt.Errorf("save recon host state %s: %w", h, err)
		}
	}
	if kind == ReconProgramJob && completion.EnumerationComplete && completion.ProbeComplete {
		for h, o := range old {
			if o.gone == nil && hosts[h] == nil {
				if _, err := t.tx.ExecContext(ctx, `UPDATE recon_host_states SET gone_at = ? WHERE program_id = ? AND host = ? AND gone_at IS NULL`,
					t.now, programID, h); err != nil {
					return fmt.Errorf("mark recon host gone: %w", err)
				}
				if err := t.recordReconChange(ctx, jobID, programID, h, "gone", "probe", o.url, ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (t *Tx) recordReconChange(ctx context.Context, jobID, programID int64, host, kind, field, oldVal, newVal string) error {
	trim := func(v string) string {
		v = strings.TrimSpace(v)
		if len(v) > 512 {
			v = strings.ToValidUTF8(v[:512], "")
		}
		return v
	}
	_, err := t.tx.ExecContext(ctx, `
		INSERT INTO recon_changes (program_id, job_id, host, kind, field, old_value, new_value, detected_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		programID, jobID, trim(host), kind, field, trim(oldVal), trim(newVal), t.now)
	if err != nil {
		return fmt.Errorf("record recon change: %w", err)
	}
	return nil
}

func probeURLHost(raw string) string {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func reconSet(raw string) string {
	items := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' })
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	items = slices.DeleteFunc(items, func(v string) bool { return v == "" })
	slices.Sort(items)
	return strings.Join(slices.Compact(items), ",")
}

// ReconChanges returns a page of recorded reconnaissance changes, newest
// first, and the total matching.
//
//nolint:gosec // static filter fragments; all user search values are bound
func (s *Store) ReconChanges(ctx context.Context, f ReconChangeFilter) ([]ReconChangeRow, int, error) {
	where, args := ` WHERE p.removed_at IS NULL`, []any{}
	if f.ProgramID != 0 {
		where += ` AND c.program_id = ?`
		args = append(args, f.ProgramID)
	}
	if f.Kind != "" {
		where += ` AND c.kind = ?`
		args = append(args, f.Kind)
	}
	if !f.Since.IsZero() {
		where += ` AND c.detected_at >= ?`
		args = append(args, ts(f.Since))
	}
	if !f.Before.IsZero() {
		where += ` AND c.detected_at < ?`
		args = append(args, ts(f.Before))
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer("%", "\\%", "_", "\\_").Replace(strings.ToLower(q)) + "%"
		where += ` AND (lower(c.host) LIKE ? ESCAPE '\' OR lower(p.name) LIKE ? ESCAPE '\' OR lower(p.handle) LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_changes c JOIN programs p ON p.id = c.program_id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT c.id, c.program_id, COALESCE(c.job_id, 0), c.host, c.kind, c.field, c.old_value, c.new_value,
			c.detected_at, c.notified_at,
			p.id, p.platform, p.handle, p.name, p.url, p.private, p.state
		FROM recon_changes c JOIN programs p ON p.id = c.program_id`+where+`
		ORDER BY c.detected_at DESC, c.id DESC LIMIT ? OFFSET ?`,
		append(args, f.Limit, max(0, f.Offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconChangeRow
	for rows.Next() {
		var r ReconChangeRow
		var detected string
		var notified sql.NullString
		if err := rows.Scan(&r.ID, &r.ProgramID, &r.JobID, &r.Host, &r.Kind, &r.Field, &r.OldValue, &r.NewValue,
			&detected, &notified,
			&r.Program.ID, &r.Program.Platform, &r.Program.Handle, &r.Program.Name, &r.Program.URL,
			&r.Program.Private, &r.Program.State); err != nil {
			return nil, 0, err
		}
		r.DetectedAt, r.NotifiedAt = parseTS(detected), parseTSPtr(notified)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ReconChangeCounts counts each program's recent changes by kind.
func (s *Store) ReconChangeCounts(ctx context.Context, programID int64) (map[string]int, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT kind, COUNT(*) FROM recon_changes WHERE program_id = ? GROUP BY kind`, programID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// UnnotifiedReconChanges returns changes not yet handed to the notifier,
// with program details.
func (s *Store) UnnotifiedReconChanges(ctx context.Context, limit int) ([]ReconNotifyChange, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT c.id, c.program_id, COALESCE(c.job_id, 0), c.host, c.kind, c.field, c.old_value, c.new_value, c.detected_at,
			p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, p.offers_bounty, p.ignored, `+tagsColumn+`,
			p.hunt_score, p.rewards, `+topBountySQL+`, COALESCE(ps.currency, p.currency)
		FROM recon_changes c JOIN programs p ON p.id = c.program_id
		LEFT JOIN program_public_stats ps ON ps.program_id = p.id AND ps.captured_at = p.stats_at
		WHERE c.notified_at IS NULL AND p.removed_at IS NULL
		ORDER BY c.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconNotifyChange
	for rows.Next() {
		var c ReconNotifyChange
		var detected, tags string
		var hunt, statsTop sql.NullFloat64
		var rewards sql.NullString
		if err := rows.Scan(&c.ID, &c.ProgramID, &c.JobID, &c.Host, &c.Kind, &c.Field, &c.OldValue, &c.NewValue,
			&detected, &c.Program.ID, &c.Program.Platform, &c.Program.Handle, &c.Program.Name, &c.Program.URL,
			&c.Program.Private, &c.Program.State, &c.Program.OffersBounty, &c.Program.Ignored, &tags,
			&hunt, &rewards, &statsTop, &c.Program.Currency); err != nil {
			return nil, err
		}
		c.DetectedAt = parseTS(detected)
		c.Program.Tags, c.Program.HuntScore = splitTags(tags), floatPtr(hunt)
		var table []platform.RewardRow
		if rewards.Valid {
			_ = json.Unmarshal([]byte(rewards.String), &table)
		}
		c.Program.TopBounty = topBounty(table, floatPtr(statsTop))
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkReconChangesNotified marks the given change IDs notified.
func (s *Store) MarkReconChangesNotified(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		stmt, err := tx.tx.PrepareContext(ctx, `UPDATE recon_changes SET notified_at = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		for _, id := range ids {
			if _, err := stmt.ExecContext(ctx, tx.now, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReconHostState is one probed host's current state for a program.
type ReconHostState struct {
	Host       string
	URL        string
	Status     string
	Title      string
	Tech       string
	IP         string
	Server     string
	CNAME      string
	Location   string
	LastJobID  int64
	LastSeenAt time.Time
	GoneAt     *time.Time
}

// ReconHostStates returns a page of a program's host states.
//
//nolint:gosec // static filter fragments; program IDs and limits are bound
func (s *Store) ReconHostStates(ctx context.Context, programID int64, includeGone bool, limit, offset int) ([]ReconHostState, int, error) {
	where, args := ` WHERE program_id = ?`, []any{programID}
	if !includeGone {
		where += ` AND gone_at IS NULL`
	}
	var total int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM recon_host_states`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT host, url, status, title, tech, ip, server, cname, location, last_job_id, last_seen_at, gone_at
		FROM recon_host_states`+where+` ORDER BY lower(host) LIMIT ? OFFSET ?`, append(args, limit, max(0, offset))...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconHostState
	for rows.Next() {
		var h ReconHostState
		var seen string
		var gone sql.NullString
		if err := rows.Scan(&h.Host, &h.URL, &h.Status, &h.Title, &h.Tech, &h.IP, &h.Server, &h.CNAME, &h.Location,
			&h.LastJobID, &seen, &gone); err != nil {
			return nil, 0, err
		}
		h.LastSeenAt, h.GoneAt = parseTS(seen), parseTSPtr(gone)
		out = append(out, h)
	}
	return out, total, rows.Err()
}

// ReconOverview is a program's reconnaissance summary for its tab.
type ReconOverview struct {
	Hosts, Live, Gone         int
	StatusClasses             map[string]int
	TopTech                   []ReconTechCount
	Findings, FindingsGone    int
	New, Changed, GoneChanges int
}

// ReconTechCount is one technology and how many hosts use it.
type ReconTechCount struct {
	Tech  string
	Count int
}

// ReconProgramOverview summarises a program's recon host state.
func (s *Store) ReconProgramOverview(ctx context.Context, programID int64) (ReconOverview, error) {
	o := ReconOverview{StatusClasses: map[string]int{}}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT status, tech, gone_at IS NOT NULL FROM recon_host_states WHERE program_id = ?`, programID)
	if err != nil {
		return o, err
	}
	tech := map[string]int{}
	for rows.Next() {
		var status, techs string
		var gone bool
		if err := rows.Scan(&status, &techs, &gone); err != nil {
			_ = rows.Close()
			return o, err
		}
		o.Hosts++
		if gone {
			o.Gone++
			continue
		}
		o.Live++
		cl := "none"
		if len(status) > 0 && status[0] >= '1' && status[0] <= '5' {
			cl = status[:1]
		}
		o.StatusClasses[cl]++
		for _, t := range strings.Split(techs, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tech[t]++
			}
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return o, err
	}
	for t, n := range tech {
		o.TopTech = append(o.TopTech, ReconTechCount{t, n})
	}
	// Sort descending, then name.
	for i := 0; i < len(o.TopTech); i++ {
		for j := i + 1; j < len(o.TopTech); j++ {
			a, b := o.TopTech[i], o.TopTech[j]
			if b.Count > a.Count || (b.Count == a.Count && b.Tech < a.Tech) {
				o.TopTech[i], o.TopTech[j] = b, a
			}
		}
	}
	if len(o.TopTech) > 10 {
		o.TopTech = o.TopTech[:10]
	}
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(gone_at) FROM recon_findings WHERE program_id = ?`, programID).
		Scan(&o.Findings, &o.FindingsGone); err != nil {
		return o, err
	}
	counts, err := s.ReconChangeCounts(ctx, programID)
	if err != nil {
		return o, err
	}
	o.New, o.Changed, o.GoneChanges = counts["new"], counts["changed"], counts["gone"]
	return o, nil
}

// ReconRetention returns a program's keep-runs override, 0 when none.
func (s *Store) ReconRetention(ctx context.Context, programID int64) (int, error) {
	var n int
	err := s.db.R.QueryRowContext(ctx, `SELECT keep_runs FROM recon_retention WHERE program_id = ?`, programID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// SetReconRetention saves a program's keep-runs override; keep <= 0
// removes it so the global setting applies.
func (s *Store) SetReconRetention(ctx context.Context, programID int64, keep int) error {
	return s.Write(ctx, func(tx *Tx) error {
		if keep <= 0 {
			_, err := tx.tx.ExecContext(ctx, `DELETE FROM recon_retention WHERE program_id = ?`, programID)
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `
			INSERT INTO recon_retention (program_id, keep_runs, updated_at) VALUES (?, ?, ?)
			ON CONFLICT (program_id) DO UPDATE SET keep_runs = excluded.keep_runs, updated_at = excluded.updated_at`,
			programID, keep, tx.now)
		return err
	})
}

// EffectiveReconKeep returns the program's retention override if set, else
// the global default passed in.
func (s *Store) EffectiveReconKeep(ctx context.Context, programID int64, def int) (int, error) {
	if n, err := s.ReconRetention(ctx, programID); err != nil || n > 0 {
		return n, err
	}
	return def, nil
}

// ReconCleanupPreview estimates what pruning a program's (or every
// program's, 0) finished runs to keep would remove.
type ReconCleanupPreview struct {
	ProgramID int64
	Keep      int
	Remove    int
}

// ReconCleanupDryRun counts finished runs a prune would remove without
// removing them.
func (s *Store) ReconCleanupDryRun(ctx context.Context, programID int64, keep int) ([]ReconCleanupPreview, int, error) {
	if keep <= 0 {
		return nil, 0, nil
	}
	var out []ReconCleanupPreview
	total := 0
	query := `SELECT program_id, COUNT(*) FROM recon_jobs WHERE status NOT IN ('queued', 'running', 'paused')`
	args := []any{}
	if programID != 0 {
		query += ` AND program_id = ?`
		args = append(args, programID)
	}
	query += ` GROUP BY program_id`
	rows, err := s.db.R.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var pid int64
		var n int
		if err := rows.Scan(&pid, &n); err != nil {
			return nil, 0, err
		}
		k, err := s.EffectiveReconKeep(ctx, pid, keep)
		if err != nil {
			return nil, 0, err
		}
		if n > k {
			out = append(out, ReconCleanupPreview{pid, k, n - k})
			total += n - k
		}
	}
	return out, total, rows.Err()
}

// ReconSchedule is a program's automatic whole-program rescan schedule.
type ReconSchedule struct {
	ProgramID       int64
	Enabled         bool
	IntervalMinutes int
	LastQueuedAt    *time.Time
	UpdatedAt       time.Time
}

// ReconSchedule returns a program's schedule, creating defaults if absent
// is false; ok reports whether a row exists.
func (s *Store) ReconSchedule(ctx context.Context, programID int64) (ReconSchedule, bool, error) {
	var sc ReconSchedule
	var enabled int
	var last sql.NullString
	var updated string
	err := s.db.R.QueryRowContext(ctx, `
		SELECT program_id, enabled, interval_minutes, last_queued_at, updated_at FROM recon_schedules WHERE program_id = ?`, programID).
		Scan(&sc.ProgramID, &enabled, &sc.IntervalMinutes, &last, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return ReconSchedule{ProgramID: programID}, false, nil
	}
	if err != nil {
		return sc, false, err
	}
	sc.Enabled, sc.LastQueuedAt, sc.UpdatedAt = enabled != 0, parseTSPtr(last), parseTS(updated)
	return sc, true, nil
}

// SetReconSchedule saves a program's schedule (interval in minutes, at
// least 15).
func (s *Store) SetReconSchedule(ctx context.Context, programID int64, enabled bool, intervalMinutes int) error {
	if intervalMinutes < 15 {
		intervalMinutes = 15
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `
			INSERT INTO recon_schedules (program_id, enabled, interval_minutes, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (program_id) DO UPDATE SET enabled = excluded.enabled, interval_minutes = excluded.interval_minutes,
				updated_at = excluded.updated_at`, programID, b2i(enabled), intervalMinutes, tx.now)
		return err
	})
}

// DueReconSchedules lists program IDs whose enabled per-program schedule
// is due (its interval has passed since the last queued run, or it never
// ran) and has no active job, oldest due first.
func (s *Store) DueReconSchedules(ctx context.Context, now time.Time) ([]int64, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT sc.program_id, sc.interval_minutes, sc.last_queued_at
		FROM recon_schedules sc JOIN programs p ON p.id = sc.program_id
		WHERE sc.enabled = 1 AND p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0
			AND NOT EXISTS (SELECT 1 FROM recon_jobs j WHERE j.program_id = sc.program_id AND j.status IN ('queued', 'running', 'paused'))
		ORDER BY COALESCE(sc.last_queued_at, ''), sc.program_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	type due struct {
		id   int64
		last time.Time
	}
	var out []due
	for rows.Next() {
		var id int64
		var mins int
		var last sql.NullString
		if err := rows.Scan(&id, &mins, &last); err != nil {
			return nil, err
		}
		if mins < 15 {
			mins = 15
		}
		var at time.Time
		if last.Valid {
			at = parseTS(last.String)
		}
		if at.IsZero() || !now.Before(at.Add(time.Duration(mins)*time.Minute)) {
			out = append(out, due{id, at})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Never-queued schedules come first; otherwise earliest due.
	slices.SortStableFunc(out, func(a, b due) int { return a.last.Compare(b.last) })
	ids := make([]int64, len(out))
	for i, d := range out {
		ids[i] = d.id
	}
	return ids, nil
}

// MarkReconScheduleQueued records when a scheduled run was queued.
func (s *Store) MarkReconScheduleQueued(ctx context.Context, programID int64, at time.Time) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `UPDATE recon_schedules SET last_queued_at = ?, updated_at = ? WHERE program_id = ?`,
			ts(at), tx.now, programID)
		return err
	})
}

// ReconScheduledInterval returns the interval a program's schedule uses.
func ReconScheduledInterval(sc ReconSchedule) time.Duration {
	return time.Duration(sc.IntervalMinutes) * time.Minute
}

// QueueReconChanges queues notifications for unfinished reconnaissance
// changes and marks them notified in one transaction.
func (s *Store) QueueReconChanges(ctx context.Context, ids []int64, outbox []OutboxMessage, pending []PendingEvent) error {
	return s.Write(ctx, func(tx *Tx) error {
		if err := tx.queue(ctx, outbox, pending); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE recon_changes SET notified_at = ? WHERE id = ?`, tx.now, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReconScheduleRow is a saved schedule with its program, for lists.
type ReconScheduleRow struct {
	ReconSchedule
	Program ProgramRef
	Due     bool
}

// ReconSchedules lists every saved per-program schedule, by program name.
func (s *Store) ReconSchedules(ctx context.Context, now time.Time) ([]ReconScheduleRow, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT sc.program_id, sc.enabled, sc.interval_minutes, sc.last_queued_at, sc.updated_at,
			p.id, p.platform, p.handle, p.name, p.url, p.private, p.state
		FROM recon_schedules sc JOIN programs p ON p.id = sc.program_id
		WHERE p.removed_at IS NULL ORDER BY lower(p.name), p.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconScheduleRow
	for rows.Next() {
		var r ReconScheduleRow
		var enabled int
		var last sql.NullString
		var updated string
		if err := rows.Scan(&r.ProgramID, &enabled, &r.IntervalMinutes, &last, &updated,
			&r.Program.ID, &r.Program.Platform, &r.Program.Handle, &r.Program.Name, &r.Program.URL,
			&r.Program.Private, &r.Program.State); err != nil {
			return nil, err
		}
		r.Enabled, r.LastQueuedAt, r.UpdatedAt = enabled != 0, parseTSPtr(last), parseTS(updated)
		if r.Enabled {
			if r.LastQueuedAt == nil {
				r.Due = true
			} else {
				r.Due = !now.Before(r.LastQueuedAt.Add(ReconScheduledInterval(r.ReconSchedule)))
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
