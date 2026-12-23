package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mdpsec/huntdeck/internal/recon"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The recon API: the dashboard's own forms queue jobs through
// /recon/start; this is the same in JSON, plus the worker's side (claim,
// complete, fail, heartbeat). It works only on the user's own copy: a
// read-only copy refuses it.

const (
	// reconUploadBytes bounds a worker's completed job. MaxResults and
	// MaxProbeLines keep a large real run below it while leaving room for
	// the whole probe without silently dropping the tail.
	reconUploadBytes = 256 << 20
	reconErrorBytes  = 4 << 10

	reconLogUploadBytes = 2 << 20 // one worker batch of terminal lines
	reconLogMaxEntries  = 1000
	reconLogMaxText     = 4096
	reconLogMaxJobIDs   = 1000
	reconLogPageDefault = 500
	reconLogPageMax     = 1000
)

var reconLogSources = []string{"worker", "subfinder", "httpx"}
var reconLogKinds = []string{"log", "command", "stdout", "stderr"}

type apiReconCreateJSON struct {
	Program   string   `json:"program"` // platform/handle
	Programs  []string `json:"programs"`
	Target    string   `json:"target"`
	Kind      string   `json:"kind"`       // the target's kind: domain, url, root or wildcard
	AssetType string   `json:"asset_type"` // a scope entry's asset type
}

// apiReconProbe is one host httpx tried to probe, as the worker reports it:
// the fields it printed (or FAILED) and where its screenshot and stored response went
// (paths are relative to the program's directory under the output root).
type apiReconProbe struct {
	Line       string `json:"line"` // httpx's own line, for the download
	URL        string `json:"url"`
	Status     string `json:"status,omitempty"`
	Title      string `json:"title,omitempty"`
	Length     string `json:"length,omitempty"`
	Server     string `json:"server,omitempty"`
	IP         string `json:"ip,omitempty"`
	CNAME      string `json:"cname,omitempty"`
	Tech       string `json:"tech,omitempty"`
	Location   string `json:"location,omitempty"`
	Screenshot string `json:"screenshot,omitempty"` // output/screenshot/<host>/<hash>_1.png
	Response   string `json:"response,omitempty"`   // output/response/<host>/<hash>_1.txt
}

type apiReconCompleteJSON struct {
	Attempt             int64           `json:"attempt,omitempty"`
	EnumerationComplete bool            `json:"enumeration_complete"`
	ProbeComplete       bool            `json:"probe_complete"`
	CaptureStatus       string          `json:"capture_status,omitempty"`
	Worker              string          `json:"worker"`
	OutputPath          string          `json:"output_path"`
	ProbePath           string          `json:"probe_path,omitempty"`    // where httpx saved its file
	ProbeError          string          `json:"probe_error,omitempty"`   // why the probe failed, if it did
	ProbeResults        []apiReconProbe `json:"probe_results,omitempty"` // one per attempted host
	Results             []string        `json:"results"`
}

type apiReconFailJSON struct {
	Attempt int64  `json:"attempt,omitempty"`
	Worker  string `json:"worker"`
	Error   string `json:"error"`
}

type apiReconHeartbeatJSON struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	OutputDir  string `json:"output_dir"`
	Subfinder  string `json:"subfinder"`
	CurrentJob *int64 `json:"current_job"`
	Restarted  bool   `json:"restarted,omitempty"` // the worker just started; requeue its old jobs
	Purged     string `json:"purged,omitempty"`    // the purge request the worker just carried out
}

// apiReconHeartbeatReplyJSON tells a worker what to do next: pause before
// its next job while the queue is stopped, end the job that was paused
// individually, and delete its saved output when the Recon page asks for it
// (purge carries the request's token).
type apiReconHeartbeatReplyJSON struct {
	Status     string  `json:"status"`
	Stop       bool    `json:"stop"`
	PausedJobs []int64 `json:"paused_jobs,omitempty"`
	Purge      string  `json:"purge,omitempty"`
}

type apiReconClaimRequest struct {
	Worker   string `json:"worker"`
	Protocol int    `json:"protocol,omitempty"`
}

type apiReconReleaseJSON struct {
	Worker string  `json:"worker"`
	IDs    []int64 `json:"ids"`
}

// apiReconLogAppendEntry is one terminal line a worker reports. JobIDs names
// every job that should show it: a batch's shared subfinder/httpx run reports
// all of its job ids, while a job's own log reports just that job.
type apiReconLogAppendEntry struct {
	At     time.Time `json:"at,omitempty"`
	Source string    `json:"source"` // worker, subfinder or httpx
	Kind   string    `json:"kind"`   // log, command, stdout or stderr
	Text   string    `json:"text"`
	JobIDs []int64   `json:"job_ids"`
}

type apiReconLogAppendJSON struct {
	Worker  string                   `json:"worker"`
	Entries []apiReconLogAppendEntry `json:"entries"`
}

func reconJobJSON(j store.ReconJob) apiReconJob {
	patterns := make([]apiReconPattern, 0, len(j.Patterns))
	for _, p := range j.Patterns {
		patterns = append(patterns, apiReconPattern{Scheme: p.Scheme, Host: p.Host, Base: p.Base, Path: p.Path})
	}
	return apiReconJob{ID: j.ID, Program: refJSON(j.Program), Kind: j.Kind, Target: j.Target, TargetKind: j.TargetKind,
		Attempt: j.Attempt, EnumerationComplete: j.EnumerationComplete, ProbeComplete: j.ProbeComplete, CaptureStatus: j.CaptureStatus,
		Targets: append([]string{}, j.Targets...), Probes: append([]string{}, j.Probes...),
		CIDRs: append([]string{}, j.CIDRs...), Patterns: patterns,
		Status: j.Status, Results: j.ResultCount, ProbeCount: j.ProbeCount,
		OutputPath: j.OutputPath,
		ProbePath:  j.ProbePath, ProbeError: j.ProbeError,
		Error: j.Error, Worker: j.Worker, RequestedAt: j.RequestedAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt}
}

func reconWorkerJSON(w store.ReconWorker) apiReconWorker {
	return apiReconWorker{Name: w.Name, Version: w.Version, OutputDir: w.OutputDir, Subfinder: w.Subfinder,
		CurrentJob: w.CurrentJob, LastSeenAt: w.LastSeenAt}
}

// cleanProbeResults bounds and trims what a worker reported for httpx's
// probe: hosts with no URL dropped, each field cut short, the paths kept
// relative to the program's directory, and at most recon.MaxProbeLines
// kept in httpx's order. Sequence numbers are assigned here, so the worker
// can't name a row twice.
func cleanProbeResults(in []apiReconProbe) []store.ReconProbe {
	out := make([]store.ReconProbe, 0, min(len(in), 256))
	for _, p := range in {
		url := probeCut(p.URL, 2048)
		if url == "" {
			continue
		}
		out = append(out, store.ReconProbe{
			Seq:        len(out),
			Line:       probeCut(p.Line, recon.MaxProbeLine),
			URL:        url,
			Status:     probeCut(p.Status, 16),
			Title:      probeCut(p.Title, 512),
			Length:     probeCut(p.Length, 32),
			Server:     probeCut(p.Server, 256),
			IP:         probeCut(p.IP, 256),
			CNAME:      probeCut(p.CNAME, 1024),
			Tech:       probeCut(p.Tech, 512),
			Location:   probeCut(p.Location, 2048),
			Screenshot: probeCut(p.Screenshot, 1024),
			Response:   probeCut(p.Response, 1024),
		})
		if len(out) == recon.MaxProbeLines {
			break
		}
	}
	return out
}

// probeCut trims a reported value and cuts it to n bytes, never in the
// middle of a UTF-8 sequence (the strings end up in JSON and SQLite).
func probeCut(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// cleanReconLogText makes a reported line safe to keep: valid UTF-8, no
// control characters that would garble a terminal, no embedded newlines (one
// entry is one line), and bounded in bytes without cutting a UTF-8 sequence.
func cleanReconLogText(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = reconLogMaxText
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	runes := []rune(s)
	var b strings.Builder
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// Drop ANSI CSI escape sequences (colours, cursor moves): subfinder
		// and httpx can still colour their banners with -nc.
		if r == 0x1b && i+1 < len(runes) && runes[i+1] == '[' {
			i += 2
			for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7e) {
				i++
			}
			continue
		}
		if r == '\n' || r == '\r' {
			r = ' '
		}
		if r == '\t' {
			// Tabs keep their alignment in the terminal.
		} else if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *server) reconAPI(w http.ResponseWriter) bool {
	if s.ReadOnly {
		writeJSONError(w, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return false
	}
	return true
}

// apiReconCreate queues one or more jobs and answers how many were made.
func (s *server) apiReconCreate(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var in apiReconCreateJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON: program or programs, and optionally target, kind and asset_type.")
		return
	}
	var keys []store.ProgramKey
	for _, v := range in.Programs {
		if k, ok := parseReconKey(v); ok && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		if k, ok := parseReconKey(in.Program); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		writeJSONError(w, http.StatusBadRequest, "Name a program (platform/handle), or programs to run at once.")
		return
	}
	if len(keys) > 50 {
		writeJSONError(w, http.StatusBadRequest, "At most 50 programs at once.")
		return
	}
	created, active, invalid, err := s.queueRecon(r.Context(), keys, strings.TrimSpace(in.Target), in.AssetType, in.Kind)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, apiReconCreatedJSON{Created: created, Skipped: active + invalid})
}

// apiReconJobs lists jobs, newest first.
func (s *server) apiReconJobs(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	q := r.URL.Query()
	f := store.ReconJobFilter{Status: q.Get("status"), Limit: clampInt(q.Get("limit"), 50, 1, 200),
		Offset: clampInt(q.Get("offset"), 0, 0, 1<<30)}
	if f.Status != "" && !slices.Contains(reconStatuses, f.Status) {
		writeJSONError(w, http.StatusBadRequest, "status must be queued, running, paused, done, failed or canceled.")
		return
	}
	if key, ok := parseReconKey(q.Get("program")); ok {
		p, err := s.Store.Program(r.Context(), key.Platform, key.Handle)
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "No such program.")
			return
		}
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		f.ProgramID = p.ID
	}
	jobs, total, err := s.Store.ReconJobs(r.Context(), f)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconJobListJSON{Total: total, Jobs: []apiReconJob{}}
	for _, j := range jobs {
		out.Jobs = append(out.Jobs, reconJobJSON(j))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiReconJob(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	}
	j, err := s.Store.ReconJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, reconJobJSON(*j))
}

// apiReconClaim takes the oldest queued job for a worker.
func (s *server) apiReconClaim(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in apiReconClaimRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) || strings.TrimSpace(in.Worker) == "" {
		writeJSONError(w, http.StatusBadRequest, "Name the worker.")
		return
	}
	in.Worker = strings.TrimSpace(in.Worker)
	j, err := s.Store.ClaimReconJob(r.Context(), in.Worker)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconClaimJSON{}
	if j != nil {
		p, err := s.Store.Program(r.Context(), j.Program.Platform, j.Program.Handle)
		if err != nil {
			// Never fall back to a scope snapshot that could have been revoked.
			_, _ = s.Store.ReleaseReconJobs(r.Context(), in.Worker, []int64{j.ID})
			s.apiServerError(w, r, err)
			return
		}
		plan := refreshedReconPlan(j, p)
		if !reconAutomationAllowed(p) || !plan.hasWork() {
			_ = s.Store.CancelReconJob(r.Context(), j.ID)
			writeJSON(w, http.StatusOK, out)
			return
		}
		if in.Protocol < 2 && reconNeedsPolicy(p) {
			_ = s.Store.FailReconJob(r.Context(), j.ID, in.Worker, "Update the recon worker: this program has exclusions or traffic restrictions.", j.Attempt)
			writeJSON(w, http.StatusOK, out)
			return
		}
		if err := s.Store.UpdateReconJobPlan(r.Context(), j.ID, plan.Domains, plan.Probes, plan.CIDRs, plan.Patterns); err != nil {
			_, _ = s.Store.ReleaseReconJobs(r.Context(), in.Worker, []int64{j.ID})
			s.apiServerError(w, r, err)
			return
		}
		j.Targets, j.Probes, j.CIDRs, j.Patterns = plan.Domains, plan.Probes, plan.CIDRs, plan.Patterns
		job := reconJobJSON(*j)
		job.Policy = reconPolicy(p)
		out.Job = &job
	}
	writeJSON(w, http.StatusOK, out)
}

// apiReconComplete stores what a worker found.
func (s *server) apiReconComplete(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, reconUploadBytes)
	var in apiReconCompleteJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Worker) == "" {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with worker, output_path and results.")
		return
	}
	if len(in.OutputPath) > 1024 || len(in.ProbePath) > 1024 {
		writeJSONError(w, http.StatusBadRequest, "A path is too long.")
		return
	}
	if len(in.ProbeError) > 4096 {
		in.ProbeError = in.ProbeError[:4096]
	}
	results := recon.CleanResults(in.Results)
	probes := cleanProbeResults(in.ProbeResults)
	_, err := s.Store.CompleteReconJob(r.Context(), id, strings.TrimSpace(in.Worker), strings.TrimSpace(in.OutputPath),
		strings.TrimSpace(in.ProbePath), strings.TrimSpace(in.ProbeError), results, probes,
		store.ReconCompletion{Attempt: in.Attempt, EnumerationComplete: in.EnumerationComplete && len(in.Results) <= recon.MaxResults,
			ProbeComplete: in.ProbeComplete && len(in.ProbeResults) <= recon.MaxProbeLines, CaptureStatus: in.CaptureStatus})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	case errors.Is(err, store.ErrReconNotRunning):
		writeJSONError(w, http.StatusConflict, "That job isn't queued or running any more (paused, finished, failed or canceled).")
		return
	case err != nil:
		s.apiServerError(w, r, err)
		return
	}
	j, err := s.Store.ReconJob(r.Context(), id)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.pruneReconRuns(r.Context(), j.ProgramID)
	writeJSON(w, http.StatusOK, reconJobJSON(*j))
}

func (s *server) apiReconFail(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, reconErrorBytes)
	var in apiReconFailJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Worker) == "" {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with worker and error.")
		return
	}
	err := s.Store.FailReconJob(r.Context(), id, strings.TrimSpace(in.Worker), strings.TrimSpace(in.Error), in.Attempt)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	case errors.Is(err, store.ErrReconNotRunning):
		writeJSONError(w, http.StatusConflict, "That job isn't queued or running any more (paused, finished, failed or canceled).")
		return
	case err != nil:
		s.apiServerError(w, r, err)
		return
	}
	j, err := s.Store.ReconJob(r.Context(), id)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.pruneReconRuns(r.Context(), j.ProgramID)
	writeJSON(w, http.StatusOK, reconJobJSON(*j))
}

// apiReconRelease returns a batch's still-running jobs to the queue after a
// per-job pause ends the worker's batch. Paused jobs stay paused.
func (s *server) apiReconRelease(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var in apiReconReleaseJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Worker) == "" {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with worker and ids.")
		return
	}
	if len(in.IDs) > 1000 {
		writeJSONError(w, http.StatusBadRequest, "At most 1000 jobs at once.")
		return
	}
	if _, err := s.Store.ReleaseReconJobs(r.Context(), strings.TrimSpace(in.Worker), in.IDs); err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiOKJSON{Status: "ok"})
}

// apiReconHeartbeat records a worker and where it writes.
func (s *server) apiReconHeartbeat(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in apiReconHeartbeatJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with the worker's name.")
		return
	}
	for _, v := range []string{in.Name, in.Version, in.OutputDir, in.Subfinder} {
		if len(v) > 1024 {
			writeJSONError(w, http.StatusBadRequest, "A worker field is too long.")
			return
		}
	}
	err := s.Store.SaveReconWorker(r.Context(), store.ReconWorker{Name: strings.TrimSpace(in.Name), Version: in.Version,
		OutputDir: in.OutputDir, Subfinder: in.Subfinder, CurrentJob: in.CurrentJob})
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if in.Restarted {
		// A new process: jobs still running under this name were taken by
		// the previous one, which is gone. Its heartbeats would keep them
		// looking alive, so put them back in the queue now.
		if _, err := s.Store.RequeueReconJobs(r.Context(), strings.TrimSpace(in.Name)); err != nil {
			s.apiServerError(w, r, err)
			return
		}
	}
	if in.Purged != "" {
		if _, err := s.Store.AckReconPurge(r.Context(), in.Purged); err != nil {
			s.apiServerError(w, r, err)
			return
		}
	}
	stopped, purge, err := s.Store.ReconControl(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	pausedJobs, err := s.Store.ReconPausedJobs(r.Context(), strings.TrimSpace(in.Name))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiReconHeartbeatReplyJSON{Status: "ok", Stop: stopped,
		PausedJobs: pausedJobs, Purge: purge})
}

// apiReconWorkers lists the workers and whether any is online.
func (s *server) apiReconWorkers(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	workers, online, _, err := s.reconWorkers(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconWorkerListJSON{Online: online, Workers: []apiReconWorker{}}
	for _, wrk := range workers {
		out.Workers = append(out.Workers, reconWorkerJSON(wrk.ReconWorker))
	}
	writeJSON(w, http.StatusOK, out)
}

// apiReconLogs stores a worker's batch of terminal lines for its jobs.
func (s *server) apiReconLogs(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, reconLogUploadBytes)
	var in apiReconLogAppendJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Worker) == "" {
		writeJSONError(w, http.StatusBadRequest, "The body must be JSON with worker and entries.")
		return
	}
	if len(in.Worker) > 1024 {
		writeJSONError(w, http.StatusBadRequest, "The worker name is too long.")
		return
	}
	if len(in.Entries) > reconLogMaxEntries {
		writeJSONError(w, http.StatusBadRequest, "Too many terminal lines in one request.")
		return
	}
	entries := make([]store.ReconLogEntry, 0, len(in.Entries))
	for _, e := range in.Entries {
		source, kind := e.Source, e.Kind
		if source == "" {
			source = "worker"
		}
		if kind == "" {
			kind = "log"
		}
		if !slices.Contains(reconLogSources, source) {
			writeJSONError(w, http.StatusBadRequest, "A terminal line's source must be worker, subfinder or httpx.")
			return
		}
		if !slices.Contains(reconLogKinds, kind) {
			writeJSONError(w, http.StatusBadRequest, "A terminal line's kind must be log, command, stdout or stderr.")
			return
		}
		if len(e.JobIDs) == 0 || len(e.JobIDs) > reconLogMaxJobIDs {
			writeJSONError(w, http.StatusBadRequest, "A terminal line needs 1 to 1000 job_ids.")
			return
		}
		for _, id := range e.JobIDs {
			if id <= 0 {
				writeJSONError(w, http.StatusBadRequest, "job_ids must be positive.")
				return
			}
		}
		text := cleanReconLogText(e.Text, reconLogMaxText)
		if strings.TrimSpace(text) == "" {
			continue
		}
		entries = append(entries, store.ReconLogEntry{At: e.At, Source: source, Kind: kind, Text: text, JobIDs: e.JobIDs})
	}
	n, err := s.Store.AppendReconLogs(r.Context(), entries)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiReconLogsStoredJSON{Stored: n})
}

// apiReconJobLogs reads a job's terminal lines after a cursor, oldest first.
func (s *server) apiReconJobLogs(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	}
	if _, err := s.Store.ReconJob(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "No such recon job.")
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	q := r.URL.Query()
	after := int64(0)
	if raw := strings.TrimSpace(q.Get("after")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "after must be a non-negative terminal line id.")
			return
		}
		after = v
	}
	limit := clampInt(q.Get("limit"), reconLogPageDefault, 1, reconLogPageMax)
	logs, total, more, err := s.Store.ReconLogs(r.Context(), id, after, limit)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconLogListJSON{JobID: id, Logs: make([]apiReconLog, 0, len(logs)), Total: total, HasMore: more, Next: after}
	for _, l := range logs {
		out.Logs = append(out.Logs, apiReconLog{ID: l.ID, At: l.At, Source: l.Source, Kind: l.Kind, Text: l.Text})
	}
	if len(logs) > 0 {
		out.Next = logs[len(logs)-1].ID
	}
	writeJSON(w, http.StatusOK, out)
}
