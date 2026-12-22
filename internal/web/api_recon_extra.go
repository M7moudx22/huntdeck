package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Recon metadata in the API: a program's overview, probed hosts, changes,
// per-program rescan schedules and retention overrides. Read-only copies
// refuse these like the rest of recon.

type apiReconTechCount struct {
	Tech  string `json:"tech"`
	Count int    `json:"count"`
}

type apiReconOverview struct {
	Hosts        int                 `json:"hosts"`
	Live         int                 `json:"live"`
	Gone         int                 `json:"gone"`
	Statuses     map[string]int      `json:"status_classes"`
	TopTech      []apiReconTechCount `json:"top_tech"`
	Findings     int                 `json:"findings"`
	FindingsGone int                 `json:"findings_gone"`
	New          int                 `json:"new"`
	Changed      int                 `json:"changed"`
	GoneChanges  int                 `json:"gone_changes"`
}

type apiReconHostState struct {
	Host       string     `json:"host"`
	URL        string     `json:"url,omitempty"`
	Status     string     `json:"status,omitempty"`
	Title      string     `json:"title,omitempty"`
	Tech       string     `json:"tech,omitempty"`
	IP         string     `json:"ip,omitempty"`
	Server     string     `json:"server,omitempty"`
	CNAME      string     `json:"cname,omitempty"`
	Location   string     `json:"location,omitempty"`
	LastJobID  int64      `json:"last_job_id"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	GoneAt     *time.Time `json:"gone_at"`
}

type apiReconChange struct {
	ID         int64         `json:"id"`
	ProgramID  int64         `json:"program_id"`
	Program    apiProgramRef `json:"program"`
	JobID      int64         `json:"job_id,omitempty"`
	Host       string        `json:"host"`
	Kind       string        `json:"kind"`
	Field      string        `json:"field"`
	OldValue   string        `json:"old_value"`
	NewValue   string        `json:"new_value"`
	DetectedAt time.Time     `json:"detected_at"`
	NotifiedAt *time.Time    `json:"notified_at"`
}

type apiReconChangeListJSON struct {
	Total   int              `json:"total"`
	Changes []apiReconChange `json:"changes"`
}

type apiReconSchedule struct {
	Enabled         bool       `json:"enabled"`
	IntervalMinutes int        `json:"interval_minutes"`
	LastQueuedAt    *time.Time `json:"last_queued_at"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
	Due             bool       `json:"due"`
	HasSchedule     bool       `json:"has_schedule"`
}

type apiReconScheduleRow struct {
	Program  apiProgramRef    `json:"program"`
	Schedule apiReconSchedule `json:"schedule"`
}

type apiReconScheduleListJSON struct {
	Total     int                   `json:"total"`
	Schedules []apiReconScheduleRow `json:"schedules"`
}

type apiReconRetentionJSON struct {
	KeepRuns          int  `json:"keep_runs"`
	EffectiveKeepRuns int  `json:"effective_keep_runs"`
	GlobalDefault     int  `json:"global_default"`
	Override          bool `json:"override"`
}

type apiReconProgramJSON struct {
	Program   apiProgramRef         `json:"program"`
	Overview  apiReconOverview      `json:"overview"`
	Retention apiReconRetentionJSON `json:"retention"`
	Schedule  apiReconSchedule      `json:"schedule"`
	Hosts     []apiReconHostState   `json:"hosts"`
	Changes   []apiReconChange      `json:"changes"`
}

func reconScheduleJSON(sc store.ReconSchedule, has bool, now time.Time) apiReconSchedule {
	out := apiReconSchedule{Enabled: sc.Enabled, IntervalMinutes: sc.IntervalMinutes, LastQueuedAt: sc.LastQueuedAt,
		HasSchedule: has}
	if has {
		u := sc.UpdatedAt
		out.UpdatedAt = &u
		if sc.Enabled {
			if sc.LastQueuedAt == nil {
				out.Due = true
			} else {
				out.Due = !now.Before(sc.LastQueuedAt.Add(store.ReconScheduledInterval(sc)))
			}
		}
	}
	return out
}

func reconChangeJSON(c store.ReconChange, p store.ProgramRef) apiReconChange {
	return apiReconChange{ID: c.ID, ProgramID: c.ProgramID, Program: refJSON(p), JobID: c.JobID, Host: c.Host,
		Kind: c.Kind, Field: c.Field, OldValue: c.OldValue, NewValue: c.NewValue, DetectedAt: c.DetectedAt,
		NotifiedAt: c.NotifiedAt}
}

func (s *server) apiReconChanges(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	q := r.URL.Query()
	f := store.ReconChangeFilter{}
	if ps := strings.TrimSpace(q.Get("program")); ps != "" {
		platform, handle, ok := strings.Cut(ps, "/")
		if !ok || platform == "" || handle == "" {
			writeJSONError(w, http.StatusBadRequest, "program must be platform/handle")
			return
		}
		p, err := s.Store.Program(r.Context(), canonicalPlatform(platform), handle)
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "no such program")
			return
		}
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		f.ProgramID = p.ID
	}
	f.Kind = strings.TrimSpace(q.Get("kind"))
	if f.Kind != "" && f.Kind != "new" && f.Kind != "changed" && f.Kind != "gone" {
		writeJSONError(w, http.StatusBadRequest, "kind must be new, changed or gone")
		return
	}
	f.Query = strings.TrimSpace(q.Get("q"))
	since, err := sinceParam(q)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	f.Since = since
	f.Limit = clampInt(q.Get("limit"), 100, 1, 1000)
	f.Offset = clampInt(q.Get("offset"), 0, 0, 1<<30)
	rows, total, err := s.Store.ReconChanges(r.Context(), f)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconChangeListJSON{Total: total, Changes: make([]apiReconChange, 0, len(rows))}
	for _, row := range rows {
		out.Changes = append(out.Changes, reconChangeJSON(row.ReconChange, row.Program))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiReconSchedules(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	now := s.Store.Now()
	rows, err := s.Store.ReconSchedules(r.Context(), now)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconScheduleListJSON{Total: len(rows), Schedules: make([]apiReconScheduleRow, 0, len(rows))}
	for _, row := range rows {
		out.Schedules = append(out.Schedules, apiReconScheduleRow{Program: refJSON(row.Program),
			Schedule: reconScheduleJSON(row.ReconSchedule, true, now)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiReconProgram(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	p, err := s.Store.Program(r.Context(), canonicalPlatform(r.PathValue("platform")), r.PathValue("handle"))
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "no such program")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	now := s.Store.Now()
	ov, err := s.Store.ReconProgramOverview(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	hosts, _, err := s.Store.ReconHostStates(r.Context(), p.ID, false, 100, 0)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	changes, _, err := s.Store.ReconChanges(r.Context(), store.ReconChangeFilter{ProgramID: p.ID, Limit: 50})
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	sc, has, err := s.Store.ReconSchedule(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	keep, err := s.Store.ReconRetention(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	effective, err := s.Store.EffectiveReconKeep(r.Context(), p.ID, s.ReconKeep)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconProgramJSON{
		Program: refJSON(p.ProgramRef),
		Overview: apiReconOverview{Hosts: ov.Hosts, Live: ov.Live, Gone: ov.Gone, Statuses: ov.StatusClasses,
			TopTech: make([]apiReconTechCount, 0, len(ov.TopTech)), Findings: ov.Findings, FindingsGone: ov.FindingsGone,
			New: ov.New, Changed: ov.Changed, GoneChanges: ov.GoneChanges},
		Retention: apiReconRetentionJSON{KeepRuns: keep, EffectiveKeepRuns: effective, GlobalDefault: s.ReconKeep, Override: keep > 0},
		Schedule:  reconScheduleJSON(sc, has, now),
		Hosts:     make([]apiReconHostState, 0, len(hosts)),
		Changes:   make([]apiReconChange, 0, len(changes)),
	}
	for _, t := range ov.TopTech {
		out.Overview.TopTech = append(out.Overview.TopTech, apiReconTechCount{t.Tech, t.Count})
	}
	for _, h := range hosts {
		out.Hosts = append(out.Hosts, apiReconHostState{Host: h.Host, URL: h.URL, Status: h.Status, Title: h.Title,
			Tech: h.Tech, IP: h.IP, Server: h.Server, CNAME: h.CNAME, Location: h.Location, LastJobID: h.LastJobID,
			LastSeenAt: h.LastSeenAt, GoneAt: h.GoneAt})
	}
	for _, c := range changes {
		out.Changes = append(out.Changes, reconChangeJSON(c.ReconChange, c.Program))
	}
	writeJSON(w, http.StatusOK, out)
}

type apiReconScheduleInput struct {
	Enabled         *bool `json:"enabled"`
	IntervalMinutes *int  `json:"interval_minutes"`
}

func (s *server) apiReconSaveSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	p, err := s.Store.Program(r.Context(), canonicalPlatform(r.PathValue("platform")), r.PathValue("handle"))
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "no such program")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in apiReconScheduleInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || (in.Enabled == nil && in.IntervalMinutes == nil) {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with enabled and/or interval_minutes.")
		return
	}
	sc, has, err := s.Store.ReconSchedule(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	enabled, interval := true, 43200
	if has {
		enabled, interval = sc.Enabled, sc.IntervalMinutes
	}
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if in.IntervalMinutes != nil {
		if *in.IntervalMinutes < 15 || *in.IntervalMinutes > 5256000 {
			writeJSONError(w, http.StatusBadRequest, "interval_minutes must be between 15 and 5256000.")
			return
		}
		interval = *in.IntervalMinutes
	}
	if err := s.Store.SetReconSchedule(r.Context(), p.ID, enabled, interval); err != nil {
		s.apiServerError(w, r, err)
		return
	}
	sc, has, err = s.Store.ReconSchedule(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, reconScheduleJSON(sc, has, s.Store.Now()))
}

type apiReconRetentionInput struct {
	KeepRuns *int `json:"keep_runs"`
}

func (s *server) apiReconSaveRetention(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	p, err := s.Store.Program(r.Context(), canonicalPlatform(r.PathValue("platform")), r.PathValue("handle"))
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "no such program")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in apiReconRetentionInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.KeepRuns == nil {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with keep_runs (0 uses the global default).")
		return
	}
	if *in.KeepRuns < 0 || *in.KeepRuns > 100000 {
		writeJSONError(w, http.StatusBadRequest, "keep_runs must be between 0 and 100000.")
		return
	}
	if err := s.Store.SetReconRetention(r.Context(), p.ID, *in.KeepRuns); err != nil {
		s.apiServerError(w, r, err)
		return
	}
	keep, err := s.Store.ReconRetention(r.Context(), p.ID)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	effective, err := s.Store.EffectiveReconKeep(r.Context(), p.ID, s.ReconKeep)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiReconRetentionJSON{KeepRuns: keep, EffectiveKeepRuns: effective,
		GlobalDefault: s.ReconKeep, Override: keep > 0})
}
