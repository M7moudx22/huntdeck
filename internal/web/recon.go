package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	neturl "net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/recon"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

// reconWorkerView is a worker with whether it checked in recently enough
// to take a job.
type reconWorkerView struct {
	store.ReconWorker
	Online bool
}

// reconWorkerOnline is how recently a worker must have checked in to be
// shown as online.
const reconWorkerOnline = 2 * time.Minute

// reconJobRow is a job in the Recon page's table, with its program's
// Programs-list numbers, how long it ran and whether it can be queued again.
type reconJobRow struct {
	store.ReconJob
	ProgramRow *programRow // the job's program: HuntScore, bounties, trends and requirements
	Elapsed    string      // the run's duration, while running or once finished
	Again      bool        // a finished job can be queued for its program again
}

// reconData is the Recon page: workers, queued and past jobs, and the
// programs a job can be started for.
type reconData struct {
	Workers          []reconWorkerView
	Online           bool
	OutputDir        string
	Jobs             []reconJobRow
	StatusCounts     map[string]int
	Pager            pager
	Status           string
	Programs         []store.ReconProgram
	ProgramPager     pager
	ProgramQuery     string
	ProgramPlatform  string   // platform filter, "" for all
	ProgramPlatforms []string // platform tags offered by the picker
	Queueable        int      // open programs with a domain to enumerate or a host to probe
	TotalJobs        int      // jobs in every state, for Delete all jobs
	Next             string   // where a queued job returns to: this page as it is
	Stopped          bool     // the queue is paused and the worker won't take a new job
	PurgePending     bool     // a request to delete the worker's saved output is waiting
	Parallel         int      // how many jobs Run all programs hands out at once (0: no run-all)
	query            neturl.Values
}

// reconQueryURL is the Recon page with one query parameter changed, back on
// the program picker's first page and without a stale banner.
func (d reconData) reconQueryURL(key, value string, drop ...string) string {
	q := neturl.Values{}
	for k, vs := range d.query {
		if k == key || k == "pp" || k == "msg" || k == "err" || slices.Contains(drop, k) {
			continue
		}
		for _, v := range vs {
			if v != "" {
				q.Add(k, v)
			}
		}
	}
	if value != "" {
		q.Set(key, value)
	}
	if len(q) == 0 {
		return "/recon"
	}
	return "/recon?" + q.Encode()
}

// PlatformURL is the program picker narrowed to a platform ("" for all),
// keeping the search and the jobs status.
func (d reconData) PlatformURL(platform string) string {
	return d.reconQueryURL("platform", platform)
}

// StatusURL filters the jobs list to one status, keeping the program search
// and platform filter.
func (d reconData) StatusURL(status string) string {
	return d.reconQueryURL("status", status)
}

// ClearProgramQueryURL drops the program search while keeping the platform.
func (d reconData) ClearProgramQueryURL() string { return d.reconQueryURL("pq", "") }

// ClearProgramURL drops the program search and platform filter.
func (d reconData) ClearProgramURL() string {
	return d.reconQueryURL("pq", "", "platform")
}

// programReconView is a program's Subdomains tab: everything found for it,
// its runs, and the workers that can run more.
type programReconView struct {
	Workers     []reconWorkerView
	Online      bool
	OutputDir   string
	Jobs        []store.ReconJob
	JobsTotal   int
	Findings    []store.ReconFinding
	Total       int
	Query       string
	Pager       pager
	ExportURL   string
	RunURL      string
	DownloadOn  bool
	Overview    store.ReconOverview
	HostStates  []store.ReconHostState
	HostTotal   int
	Changes     []store.ReconChangeRow
	ChangeTotal int
	Schedule    store.ReconSchedule
	HasSchedule bool
	Retention   int
}

func (s *server) recon(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	const perPage = 30
	status := r.URL.Query().Get("status")
	if status != "" && !slices.Contains(reconStatuses, status) {
		status = ""
	}
	jobs, total, err := s.Store.ReconJobs(ctx, store.ReconJobFilter{Status: status, Limit: perPage,
		Offset: (pageFrom(r) - 1) * perPage})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	workers, online, dir, err := s.reconWorkers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	counts, err := s.Store.ReconJobStatusCounts(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	now := time.Now()
	ids := make([]int64, 0, len(jobs))
	seen := make(map[int64]bool, len(jobs))
	for _, j := range jobs {
		if !seen[j.ProgramID] {
			seen[j.ProgramID] = true
			ids = append(ids, j.ProgramID)
		}
	}
	jobPrograms, err := s.Store.ProgramListItems(ctx, ids)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	items := make([]store.ProgramListItem, 0, len(jobPrograms))
	for _, id := range ids {
		if it, ok := jobPrograms[id]; ok {
			items = append(items, it)
		}
	}
	jobProgramRows, err := s.programRows(ctx, items, now)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	programByID := make(map[int64]*programRow, len(jobProgramRows))
	for i := range jobProgramRows {
		p := jobProgramRows[i]
		programByID[p.ID] = &p
	}
	rows := make([]reconJobRow, 0, len(jobs))
	for _, j := range jobs {
		row := newReconJobRow(j)
		row.ProgramRow = programByID[j.ProgramID]
		if row.ProgramRow == nil {
			row.ProgramRow = &programRow{ProgramListItem: store.ProgramListItem{ProgramRef: j.Program}}
		}
		rows = append(rows, row)
	}
	pq := strings.TrimSpace(r.URL.Query().Get("pq"))
	platformName := canonicalPlatform(r.URL.Query().Get("platform"))
	const programsPerPage = 100
	programs, programTotal, err := s.Store.ReconPrograms(ctx, pq, platformName, programsPerPage,
		(pageParam(r, "pp")-1)*programsPerPage)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	queueable, err := s.Store.ReconQueueableCount(ctx, pq, platformName)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stopped, purge, err := s.Store.ReconControl(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	parallel, err := s.Store.ReconParallel(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "recon", pageData{Title: "Recon", Nav: "recon", Data: reconData{
		Workers: workers, Online: online, OutputDir: dir, Jobs: rows, StatusCounts: counts,
		Pager:  newPager(r, perPage, total),
		Status: status, Programs: programs, ProgramPager: newPagerParam(r, "pp", programsPerPage, programTotal),
		ProgramQuery: pq, ProgramPlatform: platformName, ProgramPlatforms: s.listPlatforms(ctx),
		Queueable: queueable, Next: r.URL.RequestURI(),
		TotalJobs: totalJobs(counts),
		Stopped:   stopped, PurgePending: purge != "", Parallel: parallel, query: r.URL.Query(),
	}})
}

// totalJobs adds up the per-state counts.
func totalJobs(counts map[string]int) int {
	n := 0
	for _, c := range counts {
		n += c
	}
	return n
}

var reconStatuses = []string{store.ReconQueued, store.ReconRunning, store.ReconPaused, store.ReconDone, store.ReconFailed, store.ReconCanceled}

func (s *server) reconWorkers(ctx context.Context) ([]reconWorkerView, bool, string, error) {
	workers, err := s.Store.ReconWorkers(ctx)
	if err != nil {
		return nil, false, "", err
	}
	out := make([]reconWorkerView, 0, len(workers))
	online, dir := false, ""
	for _, wrk := range workers {
		on := time.Since(wrk.LastSeenAt) < reconWorkerOnline
		online = online || on
		if dir == "" && wrk.OutputDir != "" {
			dir = wrk.OutputDir
		}
		out = append(out, reconWorkerView{ReconWorker: wrk, Online: on})
	}
	return out, online, dir, nil
}

func (s *server) reconJob(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Recon is only on your own HuntDeck.")
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	ctx := r.Context()
	job, err := s.Store.ReconJob(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	const perPage = 500
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	results, total, err := s.Store.ReconResults(ctx, id, q, perPage, (pageFrom(r)-1)*perPage)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	const probePerPage = 100
	probeAll := r.URL.Query().Get("all") != ""
	hq := strings.TrimSpace(r.URL.Query().Get("hq"))
	rq := probeCut(r.URL.Query().Get("rq"), 200)
	useRegex := r.URL.Query().Get("regex") != ""
	sortKey := r.URL.Query().Get("sort")
	if !probeSortKey(sortKey) {
		sortKey = "status"
	}
	sortDir := "asc"
	if r.URL.Query().Get("dir") == "desc" {
		sortDir = "desc"
	}
	// The probe's whole list is loaded so its responses can be searched and
	// its columns sorted, then one page is taken from it.
	probeClass := strings.TrimSpace(r.URL.Query().Get("class"))
	if !probeClassKey(probeClass) {
		probeClass = ""
	}
	capturedOnly := r.URL.Query().Get("captured") != ""
	probes, _, err := s.Store.ReconProbeLines(ctx, id, hq, recon.MaxProbeLines, 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	respErr, truncated := "", false
	if rq != "" {
		switch {
		case s.ReconFiles == "":
			respErr = "Stored responses aren't available here: mount the worker's output directory (HUNTDECK_RECON_FILES) to search them."
			probes = nil
		default:
			matches, cut, err := s.searchProbeResponses(job, probes, rq, useRegex)
			switch {
			case errors.Is(err, errBadProbeRegex):
				respErr = "That isn't a valid regular expression: " + strings.TrimPrefix(err.Error(), errBadProbeRegex.Error()+": ")
				probes = nil
			case err != nil:
				s.serverError(w, r, err)
				return
			default:
				probes, truncated = matches, cut
			}
		}
	}
	// Chip counts are taken before the chips narrow the list, so they show
	// what each filter would leave.
	classCounts := map[string]int{}
	for _, p := range probes {
		classCounts[probeClassOf(p.Status)]++
	}
	capturedCount := 0
	for _, p := range probes {
		if p.Screenshot != "" {
			capturedCount++
		}
	}
	probeAllTotal := len(probes)
	classChips := make([]probeClassChip, 0, 6)
	for _, k := range []string{"2", "3", "4", "5", "1", "none"} {
		if classCounts[k] == 0 {
			continue
		}
		label := k + "xx"
		if k == "none" {
			label = "No answer"
		}
		classChips = append(classChips, probeClassChip{Key: k, Label: label, Count: classCounts[k], On: probeClass == k})
	}
	if probeClass != "" {
		probes = slices.DeleteFunc(probes, func(p store.ReconProbe) bool { return probeClassOf(p.Status) != probeClass })
	}
	if capturedOnly {
		probes = slices.DeleteFunc(probes, func(p store.ReconProbe) bool { return p.Screenshot == "" })
	}
	sortProbes(probes, sortKey, sortDir)
	probeTotal := len(probes)
	if !probeAll {
		offset := min((pageParam(r, "hpage")-1)*probePerPage, len(probes))
		probes = probes[offset:min(offset+probePerPage, len(probes))]
	}
	// The all-hosts view reads each index once rather than statting every
	// row, so a run whose rows predate recorded paths still links its files.
	var shotIndex, respIndex map[string]bool
	if probeAll && s.ReconFiles != "" {
		shotIndex = s.probeIndexedURLs(job, "screenshot", "index_screenshot.txt")
		respIndex = s.probeIndexedURLs(job, "response", "index.txt")
	}
	probeLines := make([]reconProbeView, 0, len(probes))
	for _, p := range probes {
		v := reconProbeView{Seq: p.Seq, URL: p.URL, Status: p.Status, Class: probeStatusClass(p.Status),
			Port:  probePort(p.URL),
			Title: p.Title, Length: p.Length, Server: p.Server, CNAME: p.CNAME, IP: p.IP,
			Tech: p.Tech, Location: p.Location}
		if s.ReconFiles != "" {
			// The all-hosts view trusts what the worker recorded rather than
			// statting every file: one request for thousands of rows would
			// crawl on a slow disk, and a bad path falls back when clicked.
			shot := p.Screenshot != "" || shotIndex[p.URL]
			response := p.Response != "" || respIndex[p.URL]
			if probeAll {
				if shot {
					v.ShotURL = "/recon/" + r.PathValue("id") + "/probe/" + strconv.Itoa(p.Seq) + "/shot"
				}
				if response {
					v.RespURL = "/recon/" + r.PathValue("id") + "/probe/" + strconv.Itoa(p.Seq) + "/response"
				}
			} else {
				if _, ok := s.probeShotPath(job, p); ok {
					v.ShotURL = "/recon/" + r.PathValue("id") + "/probe/" + strconv.Itoa(p.Seq) + "/shot"
				}
				if _, ok := s.probeResponsePath(job, p); ok {
					v.RespURL = "/recon/" + r.PathValue("id") + "/probe/" + strconv.Itoa(p.Seq) + "/response"
				}
			}
		}
		probeLines = append(probeLines, v)
	}
	_, findings, err := s.Store.ReconFindings(ctx, job.ProgramID, "", 0, 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	logs, logTotal, err := s.Store.ReconLogTail(ctx, id, 500)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "reconjob", pageData{Title: "Recon: " + job.Program.Name, Nav: "recon", Data: reconJobData{
		Job: *job, Results: results, Total: total, Pager: newPager(r, perPage, total), Query: q,
		Logs: logs, LogTotal: logTotal, LogDownloadURL: "/recon/" + r.PathValue("id") + "/logs.txt",
		ProbeLines: probeLines, ProbeTotal: probeTotal, ProbePager: newPagerParam(r, "hpage", probePerPage, probeTotal),
		ProbeQuery: hq, RespQuery: rq, ProbeRegex: useRegex, RespError: respErr, RespTruncated: truncated,
		ProbeClass: probeClass, ClassChips: classChips, CapturedOnly: capturedOnly, CapturedCount: capturedCount,
		ProbeAll: probeAll, ProbeTotalAll: probeAllTotal,
		ProbeSearchable: job.ProbeCount > 0 && s.ReconFiles != "",
		SortKey:         sortKey, SortDir: sortDir,
		ProbeDownloadURL: "/recon/" + r.PathValue("id") + "/probe.txt?download=1",
		ProgramFound:     findings, DownloadURL: "/recon/" + r.PathValue("id") + "/results.txt",
		probePath: "/recon/" + r.PathValue("id"), probeQuery: r.URL.Query(),
	}})
}

// reconDownload streams one run's results as plain text.
func (s *server) reconDownload(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	job, err := s.Store.ReconJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+reconFileName(job)+`.txt"`)
	w.Header().Set("Cache-Control", "no-store")
	_ = s.Store.EachReconResult(r.Context(), id, func(v string) error {
		_, err := io.WriteString(w, v+"\n")
		return err
	})
}

// reconLogDownload streams one run's stored terminal lines as plain text.
func (s *server) reconLogDownload(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	job, err := s.Store.ReconJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+reconFileName(job)+`_terminal.log"`)
	w.Header().Set("Cache-Control", "no-store")
	var after int64
	for {
		logs, _, more, err := s.Store.ReconLogs(r.Context(), id, after, 1000)
		if err != nil || len(logs) == 0 {
			return
		}
		for _, l := range logs {
			text := l.Text
			if l.Kind == "command" {
				text = "$ " + text
			}
			if _, err := io.WriteString(w, "["+l.At.UTC().Format("2006-01-02 15:04:05")+"] ["+l.Source+"] "+text+"\n"); err != nil {
				return
			}
			after = l.ID
		}
		if !more {
			return
		}
	}
}

// programSubdomains streams every subdomain found for a program.
func (s *server) programSubdomains(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+reconSlug(p.Platform+"-"+p.Handle)+`-subdomains.txt"`)
	w.Header().Set("Cache-Control", "no-store")
	_ = s.Store.EachReconFinding(r.Context(), p.ID, func(v string) error {
		_, err := io.WriteString(w, v+"\n")
		return err
	})
}

// reconProgram loads the program in the request's path, answering the
// error itself when it can't be shown.
func (s *server) reconProgram(w http.ResponseWriter, r *http.Request) (*store.ProgramDetail, bool) {
	p, err := s.Store.Program(r.Context(), canonicalPlatform(r.PathValue("platform")), r.PathValue("handle"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such program.")
		return nil, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	return p, true
}

// programRecon builds a program's Subdomains tab.
func (s *server) programRecon(ctx context.Context, p *store.ProgramDetail, r *http.Request) (*programReconView, error) {
	workers, online, dir, err := s.reconWorkers(ctx)
	if err != nil {
		return nil, err
	}
	jobs, total, err := s.Store.ReconJobs(ctx, store.ReconJobFilter{ProgramID: p.ID, Limit: 20})
	if err != nil {
		return nil, err
	}
	const perPage = 100
	q := strings.TrimSpace(r.URL.Query().Get("rq"))
	findings, found, err := s.Store.ReconFindings(ctx, p.ID, q, perPage, (pageFrom(r)-1)*perPage)
	if err != nil {
		return nil, err
	}
	overview, err := s.Store.ReconProgramOverview(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	hosts, hostTotal, err := s.Store.ReconHostStates(ctx, p.ID, false, 50, 0)
	if err != nil {
		return nil, err
	}
	changes, changeTotal, err := s.Store.ReconChanges(ctx, store.ReconChangeFilter{ProgramID: p.ID, Limit: 20})
	if err != nil {
		return nil, err
	}
	schedule, hasSchedule, err := s.Store.ReconSchedule(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	retention, err := s.Store.ReconRetention(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	view := &programReconView{Workers: workers, Online: online, OutputDir: dir, Jobs: jobs, JobsTotal: total,
		Findings: findings, Total: found, Query: q, Pager: newPager(r, perPage, found),
		ExportURL: "/programs/" + p.Platform + "/" + p.Handle + "/subdomains.txt", DownloadOn: found > 0,
		Overview: overview, HostStates: hosts, HostTotal: hostTotal, Changes: changes, ChangeTotal: changeTotal,
		Schedule: schedule, HasSchedule: hasSchedule, Retention: retention}
	return view, nil
}

// reconStart queues enumerations from the dashboard's forms.
func (s *server) reconStart(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	next := safeReconNext(r.FormValue("next"))
	all := r.FormValue("all") != ""
	// Run all programs hands out 25 programs at a time by default (the
	// worker's batch size); a caller may ask for another pace with
	// parallel=N.
	parallel := 25
	if all {
		if v := strings.TrimSpace(r.FormValue("parallel")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
				parallel = n
			}
		}
	}
	var created, active int
	var err error
	if all {
		// One button for every open program with a domain to enumerate: a
		// whole-program run each, since the worker and the results are
		// per program.
		created, active, _, err = s.queueAllRecon(r.Context(), strings.TrimSpace(r.FormValue("pq")),
			canonicalPlatform(r.FormValue("platform")))
	} else {
		target := strings.TrimSpace(r.FormValue("target"))
		assetType := strings.TrimSpace(r.FormValue("asset_type"))
		kind := strings.TrimSpace(r.FormValue("kind"))
		var keys []store.ProgramKey
		for _, v := range r.Form["programs"] {
			if k, ok := parseReconKey(v); ok && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			if k, ok := parseReconKey(r.FormValue("program")); ok {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 || len(keys) > 500 {
			redirectRecon(w, r, next, "err=recon-program")
			return
		}
		created, active, _, err = s.queueRecon(r.Context(), keys, target, assetType, kind)
	}
	if err != nil {
		s.Log.Error("queue recon", "err", err)
		redirectRecon(w, r, next, "err=recon-failed")
		return
	}
	switch {
	case created > 0:
		// Queuing something while the queue is stopped starts it again:
		// the click means "run this now", not "leave the worker paused".
		if err := s.Store.ClearReconStop(r.Context()); err != nil {
			s.Log.Error("clear recon stop", "err", err)
			redirectRecon(w, r, next, "err=recon-failed")
			return
		}
		if all {
			// A whole-list run hands out this many programs at a time; the
			// queue clears it once it has drained, so later runs batch again.
			if err := s.Store.SetReconParallel(r.Context(), parallel); err != nil {
				s.Log.Error("set recon parallel mode", "err", err)
				redirectRecon(w, r, next, "err=recon-failed")
				return
			}
		}
		redirectRecon(w, r, next, "msg=recon-queued")
	case active > 0:
		if all {
			// Clicking again while the list is already queued still changes
			// its pace, so a queue started one at a time can go 25 at a
			// time without deleting what finished.
			if err := s.Store.SetReconParallel(r.Context(), parallel); err != nil {
				s.Log.Error("set recon parallel mode", "err", err)
				redirectRecon(w, r, next, "err=recon-failed")
				return
			}
			redirectRecon(w, r, next, "msg=recon-all-active")
			return
		}
		redirectRecon(w, r, next, "err=recon-active")
	default:
		redirectRecon(w, r, next, "err=recon-none")
	}
}

// reconCancel stops a queued, running or paused job.
func (s *server) reconCancel(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	err := s.Store.CancelReconJob(r.Context(), id)
	switch {
	case err == nil:
		if job, err := s.Store.ReconJob(r.Context(), id); err == nil {
			s.pruneReconRuns(r.Context(), job.ProgramID)
		}
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "msg=recon-canceled")
	case errors.Is(err, store.ErrReconNotRunning):
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "err=recon-not-running")
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
	default:
		s.serverError(w, r, err)
	}
}

// reconPauseJob holds one queued or running job without canceling it.
func (s *server) reconPauseJob(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	err := s.Store.PauseReconJob(r.Context(), id)
	switch {
	case err == nil:
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "msg=recon-paused-job")
	case errors.Is(err, store.ErrReconNotRunning):
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "err=recon-not-pauseable")
	default:
		s.serverError(w, r, err)
	}
}

// reconResumeJob queues one paused job again.
func (s *server) reconResumeJob(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	err := s.Store.ResumeReconJob(r.Context(), id)
	switch {
	case err == nil:
		// Resuming a job means "run it now", so it also releases a queue
		// paused with Pause all; other paused jobs stay paused.
		if err := s.Store.ClearReconStop(r.Context()); err != nil {
			s.serverError(w, r, err)
			return
		}
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "msg=recon-resumed-job")
	case errors.Is(err, store.ErrReconNotPaused):
		redirectRecon(w, r, "/recon/"+r.PathValue("id"), "err=recon-not-paused")
	default:
		s.serverError(w, r, err)
	}
}

// reconControlJSON is what the Recon page's queue control panel reads while
// the page is open: the counts behind its buttons and whether the queue is
// stopped or a saved-file deletion is waiting, so they follow the worker
// without a reload.
type reconControlJSON struct {
	Queued       int  `json:"queued"`
	Running      int  `json:"running"`
	Paused       int  `json:"paused"`
	Done         int  `json:"done"`
	Failed       int  `json:"failed"`
	Canceled     int  `json:"canceled"`
	Total        int  `json:"total"`
	Queueable    int  `json:"queueable"`
	Stopped      bool `json:"stopped"`
	PurgePending bool `json:"purge_pending"`
	Parallel     int  `json:"parallel"` // Run all programs' jobs at once (0: no run-all)
	Online       bool `json:"online"`
}

// reconControlState answers the queue control panel's poll with the queue's
// current counts. It takes the program filter (pq) so Run all programs knows
// how many programs it would queue.
func (s *server) reconControlState(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	counts, err := s.Store.ReconJobStatusCounts(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	queueable, err := s.Store.ReconQueueableCount(ctx, strings.TrimSpace(r.URL.Query().Get("pq")),
		canonicalPlatform(r.URL.Query().Get("platform")))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stopped, purge, err := s.Store.ReconControl(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	parallel, err := s.Store.ReconParallel(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_, online, _, err := s.reconWorkers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(reconControlJSON{
		Queued: counts[store.ReconQueued], Running: counts[store.ReconRunning],
		Paused: counts[store.ReconPaused],
		Done:   counts[store.ReconDone], Failed: counts[store.ReconFailed],
		Canceled: counts[store.ReconCanceled], Total: totalJobs(counts),
		Queueable: queueable, Stopped: stopped, PurgePending: purge != "", Parallel: parallel, Online: online,
	}); err != nil {
		s.serverError(w, r, err)
	}
}

// reconStopAll stops the queue: every queued, running and paused job is
// canceled and the worker is asked to pause. The canceled jobs stay listed,
// so Resume all can put them back in the queue.
func (s *server) reconStopAll(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	// Pause first: a worker between jobs shouldn't claim another one while
	// the jobs are being canceled.
	if err := s.Store.RequestReconStop(ctx); err != nil {
		s.Log.Error("request recon stop", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	n, err := s.Store.CancelReconJobs(ctx)
	if err != nil {
		s.Log.Error("stop recon jobs", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	s.Log.Info("recon queue stopped", "jobs", n)
	redirectRecon(w, r, "/recon", "msg=recon-stopped")
}

// reconPauseAll holds every queued and running job and asks the worker to
// pause. Resume all puts them back in the queue.
func (s *server) reconPauseAll(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	n, err := s.Store.PauseReconJobs(r.Context())
	if err != nil {
		s.Log.Error("pause recon jobs", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	s.Log.Info("recon queue paused", "jobs", n)
	redirectRecon(w, r, "/recon", "msg=recon-paused")
}

// reconResumeAll puts every canceled or paused job back in the queue and
// lets the worker carry on.
func (s *server) reconResumeAll(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	if err := s.Store.ClearReconStop(ctx); err != nil {
		s.Log.Error("clear recon stop", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	n, err := s.Store.ResumeReconJobs(ctx)
	if err != nil {
		s.Log.Error("resume recon jobs", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	s.Log.Info("recon queue resumed", "jobs", n)
	redirectRecon(w, r, "/recon", "msg=recon-resumed")
}

// reconPurge asks the worker to delete every saved screenshot and response.
// HuntDeck's copy of the files is read-only, so the worker does it when it
// next checks in (or as soon as its current run ends).
func (s *server) reconPurge(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	token, err := s.Store.RequestReconPurge(r.Context())
	if err != nil {
		s.Log.Error("request recon purge", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	s.Log.Info("recon output purge requested", "token", token)
	redirectRecon(w, r, "/recon", "msg=recon-purge")
}

// reconReset deletes every job, finding and probed host: a clean slate. It
// asks the worker to pause first so a running batch doesn't keep writing
// files for rows that are gone; the files themselves stay until the user
// asks for them to be deleted.
func (s *server) reconReset(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	if err := s.Store.RequestReconStop(ctx); err != nil {
		s.Log.Error("request recon stop before delete", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	n, err := s.Store.ResetRecon(ctx)
	if err != nil {
		s.Log.Error("reset recon", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	if err := s.Store.SetReconParallel(ctx, 0); err != nil {
		s.Log.Error("clear recon parallel mode", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	s.Log.Info("recon reset", "jobs", n)
	redirectRecon(w, r, "/recon", "msg=recon-reset")
}

// newReconJobRow adds a job's duration and whether it can be queued again.
func newReconJobRow(j store.ReconJob) reconJobRow {
	row := reconJobRow{ReconJob: j}
	switch j.Status {
	case store.ReconCanceled, store.ReconDone, store.ReconFailed:
		row.Again = true
	}
	var d time.Duration
	switch {
	case j.StartedAt != nil && j.FinishedAt != nil:
		d = j.FinishedAt.Sub(*j.StartedAt)
	case j.StartedAt != nil && j.Status == store.ReconRunning:
		d = time.Since(*j.StartedAt)
	}
	if d > 0 {
		if d < time.Second {
			d = time.Second
		}
		row.Elapsed = humanDuration(d)
	}
	return row
}

// reconAgain queues the same program (and target, for a target run) again,
// once its previous run has finished.
func (s *server) reconAgain(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Recon is only on your own HuntDeck.")
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	ctx := r.Context()
	job, err := s.Store.ReconJob(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such recon job.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if job.Status == store.ReconQueued || job.Status == store.ReconRunning {
		redirectRecon(w, r, "/recon", "err=recon-active")
		return
	}
	target := ""
	if job.Kind == store.ReconTargetJob {
		target = job.Target
	}
	active, err := s.Store.HasActiveReconJob(ctx, job.ProgramID, job.Kind, target)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if active {
		redirectRecon(w, r, "/recon", "err=recon-active")
		return
	}
	if job.Kind == store.ReconProgramJob {
		// Re-read the program's scope: a run queued before a fix (or before
		// the scope changed) shouldn't repeat its stale targets.
		if p, err := s.Store.Program(ctx, job.Program.Platform, job.Program.Handle); err == nil {
			plan := programReconPlan(p)
			job.Targets, job.Probes, job.CIDRs, job.Patterns = plan.Domains, plan.Probes, plan.CIDRs, plan.Patterns
		}
		if len(job.Targets) == 0 && len(job.Probes) == 0 && len(job.CIDRs) == 0 && len(job.Patterns) == 0 {
			redirectRecon(w, r, "/recon", "err=recon-none")
			return
		}
	}
	if _, err := s.Store.CreateReconJob(ctx, store.ReconJob{ProgramID: job.ProgramID, Kind: job.Kind,
		Target: job.Target, TargetKind: job.TargetKind, Targets: job.Targets, Probes: job.Probes,
		CIDRs: job.CIDRs, Patterns: job.Patterns}); err != nil {
		s.Log.Error("queue recon again", "err", err, "job", job.ID)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	if err := s.Store.ClearReconStop(ctx); err != nil {
		s.Log.Error("clear recon stop", "err", err)
		redirectRecon(w, r, "/recon", "err=recon-failed")
		return
	}
	redirectRecon(w, r, "/recon", "msg=recon-queued")
}

// reconForgetWorker removes an offline worker's row. A worker that checks in
// again under the same name is listed again, so this only drops a machine
// that no longer runs.
func (s *server) reconForgetWorker(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Recon is only on your own HuntDeck.")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	ctx := r.Context()
	workers, _, _, err := s.reconWorkers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, wrk := range workers {
		if wrk.Name != name {
			continue
		}
		// An online worker would be back with its next heartbeat within
		// seconds; asking for it to stop first avoids the confusion.
		if wrk.Online {
			redirectRecon(w, r, "/recon", "err=recon-worker-online")
			return
		}
		break
	}
	ok, err := s.Store.ForgetReconWorker(ctx, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		redirectRecon(w, r, "/recon", "err=recon-worker-gone")
		return
	}
	redirectRecon(w, r, "/recon", "msg=recon-worker-forgotten")
}

// pruneReconRuns keeps a program's newest s.ReconKeep runs after one
// finishes, so its jobs list matches the files the worker kept. A failure is
// logged, not returned: the run itself is already saved.
func (s *server) pruneReconRuns(ctx context.Context, programID int64) {
	keep, err := s.Store.EffectiveReconKeep(ctx, programID, s.ReconKeep)
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Warn("read recon retention", "program_id", programID, "err", err)
		}
		return
	}
	if keep <= 0 {
		return
	}
	if err := s.Store.PruneReconJobs(ctx, programID, keep); err != nil && ctx.Err() == nil {
		s.Log.Warn("prune old recon runs", "program_id", programID, "err", err)
	}
}

// queueRecon creates one job per program: the target's own domains when
// target is set, else the program's whole in-scope scope.
func (s *server) queueRecon(ctx context.Context, keys []store.ProgramKey, target, assetType, kind string) (created, active, invalid int, err error) {
	for _, k := range keys {
		p, err := s.Store.Program(ctx, k.Platform, k.Handle)
		if errors.Is(err, store.ErrNotFound) {
			invalid++
			continue
		}
		if err != nil {
			return created, active, invalid, err
		}
		if p.RemovedAt != nil || p.State != "open" {
			invalid++
			continue
		}
		allowed := programReconAllowed(p)
		if target != "" {
			plan := exactReconPlan(assetType, kind, target, allowed)
			if !plan.hasWork() {
				invalid++
				continue
			}
			jobTarget := strings.Join(plan.Domains, ",")
			if jobTarget == "" {
				jobTarget = strings.Join(plan.Probes, ",")
			}
			if jobTarget == "" {
				jobTarget = strings.Join(plan.CIDRs, ",")
			}
			if jobTarget == "" {
				jobTarget = plan.Patterns[0].Host
			}
			targetKind := kind
			if targetKind == "" {
				targetKind = scope.WebType(target)
			}
			running, err := s.Store.HasActiveReconJob(ctx, p.ID, store.ReconTargetJob, jobTarget)
			if err != nil {
				return created, active, invalid, err
			}
			if running {
				active++
				continue
			}
			if _, err := s.Store.CreateReconJob(ctx, store.ReconJob{ProgramID: p.ID, Kind: store.ReconTargetJob,
				Target: jobTarget, TargetKind: targetKind, Targets: plan.Domains, Probes: plan.Probes,
				CIDRs: plan.CIDRs, Patterns: plan.Patterns}); err != nil {
				return created, active, invalid, err
			}
			created++
			continue
		}
		plan := programReconPlan(p)
		if !plan.hasWork() {
			invalid++
			continue
		}
		running, err := s.Store.HasActiveReconJob(ctx, p.ID, store.ReconProgramJob, "")
		if err != nil {
			return created, active, invalid, err
		}
		if running {
			active++
			continue
		}
		if _, err := s.Store.CreateReconJob(ctx, store.ReconJob{ProgramID: p.ID, Kind: store.ReconProgramJob,
			Targets: plan.Domains, Probes: plan.Probes, CIDRs: plan.CIDRs, Patterns: plan.Patterns}); err != nil {
			return created, active, invalid, err
		}
		created++
	}
	return created, active, invalid, nil
}

// queueAllRecon queues one whole-program run for every open program with a
// domain to enumerate or a host to probe, matching q and platformName when
// set. ReconScopes already carries the programs' targets, so this doesn't
// load each program's page; the jobs go in one transaction.
func (s *server) queueAllRecon(ctx context.Context, q, platformName string) (created, active, invalid int, err error) {
	programs, err := s.Store.ReconScopes(ctx, q, platformName)
	if err != nil {
		return 0, 0, 0, err
	}
	running, err := s.Store.ActiveReconPrograms(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	jobs := make([]store.ReconJob, 0, len(programs))
	for _, p := range programs {
		// Classify by what each target is, not by the platform's asset type:
		// HackerOne and others file "*.example.com" as a URL, while its
		// target is a wildcard subfinder must enumerate.
		targets := make([]scope.Target, 0, len(p.Targets))
		for _, st := range p.Targets {
			targets = append(targets, st.Target)
		}
		plan := planRecon(targets, nil)
		if !plan.hasWork() {
			invalid++
			continue
		}
		if running[p.ID] {
			active++
			continue
		}
		jobs = append(jobs, store.ReconJob{ProgramID: p.ID, Kind: store.ReconProgramJob,
			Targets: plan.Domains, Probes: plan.Probes, CIDRs: plan.CIDRs, Patterns: plan.Patterns})
	}
	if err := s.Store.CreateReconJobs(ctx, jobs); err != nil {
		return 0, 0, 0, err
	}
	return len(jobs), active, invalid, nil
}

// reconPlan is everything one run does with a program's in-scope targets:
// the domains to enumerate, the hosts and URLs to probe, the IP ranges the
// worker expands and the URL patterns it applies to the hosts it finds.
type reconPlan struct {
	Domains  []string
	Probes   []string
	CIDRs    []string
	Patterns []recon.ProbePattern
}

// planRecon classifies scope targets by what they are, whichever asset type
// the platform filed them under (HackerOne files "*.example.com" as a URL):
//
//   - a wildcard is enumerated by subfinder;
//   - a root domain or a URL whose host is the root domain ("example.com"
//     or "https://example.com/app") is enumerated by subfinder as well, and
//     still probed as listed;
//   - a URL whose host is a wildcard ("https://*.example.com/x") enumerates
//     the wildcard's base and applies its path to the hosts found;
//   - a URL whose path has a wildcard is probed at the path's prefix;
//   - a domain, URL or IP is probed as listed;
//   - an IP range is expanded and probed by the worker.
//
// Nothing else is widened to a parent: a subdomain target or a URL whose host
// is a subdomain is only probed. allowed, when not nil, keeps only hosts the
// program's in-scope assets name.
func planRecon(targets []scope.Target, allowed map[string]bool) reconPlan {
	var wildcards, rest []scope.Target
	var extra []string
	for _, t := range targets {
		switch {
		case t.Kind == scope.KindWildcard:
			wildcards = append(wildcards, t)
		default:
			if t.Kind == scope.KindURL {
				if base, ok := recon.WildcardHost(t.Value); ok {
					extra = append(extra, base)
				} else if t.Host != "" && t.Apex != "" && t.Host == t.Apex {
					extra = append(extra, t.Host)
				}
			} else if t.Kind == scope.KindDomain && t.Host != "" && t.Apex != "" && t.Host == t.Apex {
				extra = append(extra, t.Host)
			}
			rest = append(rest, t)
		}
	}
	plan := reconPlan{
		Domains:  recon.ReduceDomains(append(recon.Enumerate(wildcards), extra...)),
		Probes:   recon.Probe(rest),
		CIDRs:    recon.CIDRs(targets),
		Patterns: recon.URLPatterns(targets),
	}
	if allowed != nil {
		plan.Domains = filterReconTargets(plan.Domains, allowed)
		plan.Probes = filterReconTargets(plan.Probes, allowed)
		plan.CIDRs = slices.DeleteFunc(plan.CIDRs, func(v string) bool { return !allowed[strings.ToLower(v)] })
		plan.Patterns = slices.DeleteFunc(plan.Patterns, func(p recon.ProbePattern) bool { return !allowed[p.Base] })
	}
	return plan
}

// hasWork says whether a plan would run anything.
func (p reconPlan) hasWork() bool {
	return len(p.Domains) > 0 || len(p.Probes) > 0 || len(p.CIDRs) > 0 || len(p.Patterns) > 0
}

// programReconPlan is the whole-scope plan of a program's in-scope entries.
func programReconPlan(p *store.ProgramDetail) reconPlan {
	var targets []scope.Target
	for _, e := range p.Entries {
		if !e.InScope || e.RemovedAt != nil {
			continue
		}
		targets = append(targets, e.Targets...)
	}
	return planRecon(targets, nil)
}

// programReconDomains are the domains to enumerate for a program's whole
// in-scope scope.
func programReconDomains(p *store.ProgramDetail) []string { return programReconPlan(p).Domains }

// programReconProbes are the hosts and URLs httpx probes for a program's
// whole scope.
func programReconProbes(p *store.ProgramDetail) []string { return programReconPlan(p).Probes }

// programReconAllowed is every host a program's in-scope assets name: a
// chosen target has to be one of them, so out-of-scope hosts can't be
// queued. IPs are kept as written, everything else normalised.
func programReconAllowed(p *store.ProgramDetail) map[string]bool {
	allowed := map[string]bool{}
	for _, e := range p.Entries {
		if !e.InScope || e.RemovedAt != nil {
			continue
		}
		for _, t := range e.Targets {
			if t.Kind == scope.KindCIDR {
				// A range names no host, but it is still what its job may
				// expand, so a chosen range has to be one of these.
				allowed[strings.ToLower(strings.TrimSpace(t.Value))] = true
				continue
			}
			if t.Host == "" {
				continue
			}
			if n, err := recon.NormalizeDomain(t.Host); err == nil {
				allowed[n] = true
			} else {
				allowed[strings.ToLower(t.Host)] = true
			}
		}
	}
	return allowed
}

// filterReconTargets drops targets whose host the program's scope doesn't
// name.
func filterReconTargets(values []string, allowed map[string]bool) []string {
	return slices.DeleteFunc(values, func(v string) bool { return !allowed[reconTargetHost(v)] })
}

// reconTargetHost is the host of a domain, URL or IP target, for checking it
// against the program's scope.
func reconTargetHost(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	if u, err := neturl.Parse(s); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(raw)
}

// exactReconPlan turns one chosen target into what to run for it. The
// target's kind decides, not the asset type the platform filed it under, and
// nothing is widened to its parent.
func exactReconPlan(assetType, kind, raw string, allowed map[string]bool) reconPlan {
	at := assetType
	if at == "" {
		if kind == scope.KindWildcard {
			at = scope.AssetWildcard
		} else {
			at = scope.WebType(raw)
		}
	}
	targets := scope.Targets(at, raw)
	if len(targets) == 0 {
		if d, err := recon.NormalizeDomain(raw); err == nil {
			targets = []scope.Target{{Kind: scope.KindDomain, Value: d, Host: d, Apex: scope.RootDomain(d)}}
		}
	}
	return planRecon(targets, allowed)
}

// exactReconTargets is exactReconPlan's domains and probes.
func exactReconTargets(assetType, kind, raw string) (domains, probes []string) {
	plan := exactReconPlan(assetType, kind, raw, nil)
	return plan.Domains, plan.Probes
}

func parseReconKey(v string) (store.ProgramKey, bool) {
	platform, handle, ok := strings.Cut(strings.TrimSpace(v), "/")
	if !ok || platform == "" || handle == "" || strings.Contains(handle, "/") {
		return store.ProgramKey{}, false
	}
	return store.ProgramKey{Platform: platform, Handle: handle}, true
}

// safeReconNext keeps a return path on this site.
func safeReconNext(v string) string {
	if v == "" || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") {
		return "/recon"
	}
	return v
}

func redirectRecon(w http.ResponseWriter, r *http.Request, path, query string) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	http.Redirect(w, r, path+sep+query, http.StatusSeeOther)
}

func parseID(s string) (int64, bool) {
	var id int64
	for _, c := range s {
		if c < '0' || c > '9' || id > 1<<50 {
			return 0, false
		}
		id = id*10 + int64(c-'0')
	}
	return id, s != ""
}

func reconFileName(job *store.ReconJob) string {
	name := job.Program.Platform + "-" + job.Program.Handle
	if job.Kind == store.ReconTargetJob && job.Target != "" {
		name += "-" + job.Target
	}
	return reconSlug(name)
}

func reconSlug(s string) string {
	var b strings.Builder
	lastDash := false
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' {
			b.WriteRune(c)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "recon"
	}
	return out
}
