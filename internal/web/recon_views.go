package web

import (
	"encoding/csv"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// reconChangesData is the /recon/changes page: every recorded change to
// reconnaissance findings and probed hosts, newest first.
type reconChangesData struct {
	Changes          []store.ReconChangeRow
	Pager            pager
	Kind             string
	Query            string
	Kinds            []reconChangeKind
	From, To, CSVURL string
}

type reconChangeKind struct{ Key, Label string }

var reconChangeKinds = []reconChangeKind{
	{"new", "New"}, {"changed", "Changed"}, {"gone", "Gone"},
}

func (s *server) reconChanges(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind != "new" && kind != "changed" && kind != "gone" {
		kind = ""
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	f := store.ReconChangeFilter{Kind: kind, Query: q}
	if err := reconChangeDates(&f, from, to, s.shownZone()); err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		s.reconChangesCSV(w, r, f)
		return
	}
	const perPage = 100
	f.Limit, f.Offset = perPage, (pageFrom(r)-1)*perPage
	changes, total, err := s.Store.ReconChanges(ctx, f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "reconchanges", pageData{Title: "Recon changes", Nav: "recon", Data: reconChangesData{
		Changes: changes, Pager: newPager(r, perPage, total), Kind: kind, Query: q, Kinds: reconChangeKinds,
		From: from, To: to, CSVURL: (listQuery{path: "/recon/changes", query: r.URL.Query()}).with("format", "csv")}})
}

// Date inputs include the entire last day, using the display timezone and
// AddDate rather than 24h so daylight-saving boundaries are respected.
func reconChangeDates(f *store.ReconChangeFilter, from, to string, zone *time.Location) error {
	for _, v := range []struct {
		value string
		dst   *time.Time
	}{{from, &f.Since}, {to, &f.Before}} {
		if v.value != "" {
			t, err := time.ParseInLocation(time.DateOnly, v.value, zone)
			if err != nil {
				return errors.New("Dates must use YYYY-MM-DD.")
			}
			*v.dst = t
		}
	}
	if !f.Before.IsZero() {
		f.Before = f.Before.AddDate(0, 0, 1)
		if !f.Since.IsZero() && !f.Since.Before(f.Before) {
			return errors.New("The start date must not be after the end date.")
		}
	}
	return nil
}

func (s *server) reconChangesCSV(w http.ResponseWriter, r *http.Request, f store.ReconChangeFilter) {
	f.Limit, f.Offset = 1000, 0
	rows, total, err := s.Store.ReconChanges(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-recon-changes.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	cw := csv.NewWriter(w)
	defer cw.Flush()
	_ = cw.Write([]string{"platform", "program", "host", "kind", "field", "old_value", "new_value", "detected_at", "job_id"})
	for {
		for _, row := range rows {
			if err := cw.Write([]string{csvText(row.Program.Platform), csvText(row.Program.Name), csvText(row.Host), row.Kind,
				csvText(row.Field), csvText(row.OldValue), csvText(row.NewValue), row.DetectedAt.Format(time.RFC3339), strconv.FormatInt(row.JobID, 10)}); err != nil {
				return
			}
		}
		f.Offset += len(rows)
		if len(rows) == 0 || f.Offset >= total {
			return
		}
		rows, _, err = s.Store.ReconChanges(r.Context(), f)
		if err != nil {
			return
		}
	}
}

// reconCleanupData is the dry-run retention preview page.
type reconCleanupData struct {
	Previews []store.ReconCleanupPreview
	Programs map[int64]store.ProgramRef
	Total    int
	Keep     int
	Program  int64
}

func (s *server) reconCleanup(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	keep := s.ReconKeep
	if v := strings.TrimSpace(r.URL.Query().Get("keep")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 100000 {
			keep = n
		}
	}
	var programID int64
	if v := strings.TrimSpace(r.URL.Query().Get("program")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			programID = n
		}
	}
	previews, total, err := s.Store.ReconCleanupDryRun(ctx, programID, keep)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	refs := map[int64]store.ProgramRef{}
	// Fill in program names where available without failing the page.
	if ids := make([]int64, 0, len(previews)); len(previews) > 0 {
		for _, pv := range previews {
			ids = append(ids, pv.ProgramID)
		}
		if items, err := s.Store.ProgramListItems(ctx, ids); err == nil {
			for id, it := range items {
				refs[id] = it.ProgramRef
			}
		}
	}
	s.render(w, r, http.StatusOK, "reconcleanup", pageData{Title: "Recon cleanup preview", Nav: "recon", Data: reconCleanupData{
		Previews: previews, Programs: refs, Total: total, Keep: keep, Program: programID}})
}

// reconCleanupRun prunes finished runs past retention, using the same
// preview rules as the dry run. Active jobs are never touched.
func (s *server) reconCleanupRun(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	keep := s.ReconKeep
	if v := strings.TrimSpace(r.PostFormValue("keep")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 100000 {
			keep = n
		}
	}
	var programID int64
	if v := strings.TrimSpace(r.PostFormValue("program")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			programID = n
		}
	}
	previews, _, err := s.Store.ReconCleanupDryRun(r.Context(), programID, keep)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, pv := range previews {
		if err := s.Store.PruneReconJobs(r.Context(), pv.ProgramID, pv.Keep); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	q := url.Values{"msg": {"recon-pruned"}}
	if keep != s.ReconKeep {
		q.Set("keep", strconv.Itoa(keep))
	}
	if programID > 0 {
		q.Set("program", strconv.FormatInt(programID, 10))
	}
	http.Redirect(w, r, "/recon/cleanup?"+q.Encode(), http.StatusSeeOther)
}

func (s *server) reconSaveSchedule(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	enabled := r.PostFormValue("enabled") != ""
	minutes := 43200
	if v := strings.TrimSpace(r.PostFormValue("interval_minutes")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 15 || n > 5256000 {
			s.renderError(w, r, http.StatusBadRequest, "Interval must be between 15 minutes and 10 years.")
			return
		}
		minutes = n
	}
	if err := s.Store.SetReconSchedule(r.Context(), p.ID, enabled, minutes); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/programs/"+p.Platform+"/"+p.Handle+"?tab=subdomains&msg=recon-schedule-saved", http.StatusSeeOther)
}

func (s *server) reconSaveRetention(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	keep, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("keep_runs")))
	if err != nil || keep < 0 || keep > 100000 {
		s.renderError(w, r, http.StatusBadRequest, "Keep runs must be a number between 0 and 100000 (0 uses the global setting).")
		return
	}
	if err := s.Store.SetReconRetention(r.Context(), p.ID, keep); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/programs/"+p.Platform+"/"+p.Handle+"?tab=subdomains&msg=recon-retention-saved", http.StatusSeeOther)
}
