package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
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
)

type apiReconCreateJSON struct {
	Program   string   `json:"program"` // platform/handle
	Programs  []string `json:"programs"`
	Target    string   `json:"target"`
	Kind      string   `json:"kind"`       // the target's kind: domain, url, root or wildcard
	AssetType string   `json:"asset_type"` // a scope entry's asset type
}

// apiReconProbe is one host httpx answered for, as the worker reports it:
// the fields it printed and where its screenshot and stored response went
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
	Worker       string          `json:"worker"`
	OutputPath   string          `json:"output_path"`
	ProbePath    string          `json:"probe_path,omitempty"`    // where httpx saved its file
	ProbeError   string          `json:"probe_error,omitempty"`   // why the probe failed, if it did
	ProbeResults []apiReconProbe `json:"probe_results,omitempty"` // one per host httpx answered
	Results      []string        `json:"results"`
}

type apiReconFailJSON struct {
	Worker string `json:"worker"`
	Error  string `json:"error"`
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
	Worker string `json:"worker"`
}

type apiReconReleaseJSON struct {
	Worker string  `json:"worker"`
	IDs    []int64 `json:"ids"`
}

func reconJobJSON(j store.ReconJob) apiReconJob {
	patterns := make([]apiReconPattern, 0, len(j.Patterns))
	for _, p := range j.Patterns {
		patterns = append(patterns, apiReconPattern{Scheme: p.Scheme, Host: p.Host, Base: p.Base, Path: p.Path})
	}
	return apiReconJob{ID: j.ID, Program: refJSON(j.Program), Kind: j.Kind, Target: j.Target, TargetKind: j.TargetKind,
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
	j, err := s.Store.ClaimReconJob(r.Context(), strings.TrimSpace(in.Worker))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiReconClaimJSON{}
	if j != nil {
		job := reconJobJSON(*j)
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
		strings.TrimSpace(in.ProbePath), strings.TrimSpace(in.ProbeError), results, probes)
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
	err := s.Store.FailReconJob(r.Context(), id, strings.TrimSpace(in.Worker), strings.TrimSpace(in.Error))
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
