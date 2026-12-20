package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/recon"
	"github.com/mdpsec/huntdeck/internal/store"
)

// reconJobData is one job's page.
type reconJobData struct {
	Job              store.ReconJob
	Results          []store.ReconResult
	Total            int
	Pager            pager
	Query            string
	ProbeLines       []reconProbeView
	ProbeTotal       int // matching every filter, for the pager
	ProbeTotalAll    int // matched the search before the chips narrowed it
	ProbePager       pager
	ProbeQuery       string
	ProbeClass       string // the status class the list is narrowed to
	ClassChips       []probeClassChip
	CapturedOnly     bool // show only host rows whose capture this run recorded
	CapturedCount    int
	RespQuery        string
	ProbeRegex       bool
	RespError        string
	RespTruncated    bool
	ProbeSearchable  bool // the run has stored responses this page can search
	SortKey          string
	SortDir          string
	ProbeDownloadURL string
	ProbeAll         bool // show every host at once instead of 100 per page
	ProgramFound     int
	DownloadURL      string
	Logs             []store.ReconLog
	LogTotal         int
	LogDownloadURL   string
	ProgramScoped    bool
	probePath        string
	probeQuery       neturl.Values
}

// SortURL is a probe header's link: the same list sorted by key, the other
// way if it is already the order, back on its first page.
func (d reconJobData) SortURL(key string) string {
	dir := "asc"
	if d.SortKey == key && d.SortDir == "asc" {
		dir = "desc"
	}
	q := neturl.Values{}
	for k, v := range d.probeQuery {
		q[k] = append([]string(nil), v...)
	}
	q.Set("sort", key)
	q.Set("dir", dir)
	q.Del("hpage")
	return d.probePath + "?" + q.Encode()
}

// SortAria is a probe header's aria-sort state for screen readers.
func (d reconJobData) SortAria(key string) string {
	if d.SortKey != key {
		return "none"
	}
	if d.SortDir == "desc" {
		return "descending"
	}
	return "ascending"
}

// SortMark is the arrow beside the column the probe list is sorted by.
func (d reconJobData) SortMark(key string) string {
	if d.SortKey != key {
		return ""
	}
	if d.SortDir == "desc" {
		return " ▼"
	}
	return " ▲"
}

// ProbeFilterURL is a chip's link: the same list with one query value set,
// or dropped when value is empty, back on its first page.
func (d reconJobData) ProbeFilterURL(key, value string) string {
	q := neturl.Values{}
	for k, v := range d.probeQuery {
		q[k] = append([]string(nil), v...)
	}
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	q.Del("hpage")
	if len(q) == 0 {
		return d.probePath
	}
	return d.probePath + "?" + q.Encode()
}

// WithoutHostQuery drops the host filter from the list's address, keeping
// its response search and its order.
func (d reconJobData) WithoutHostQuery() string {
	q := neturl.Values{}
	for k, v := range d.probeQuery {
		q[k] = append([]string(nil), v...)
	}
	q.Del("hq")
	q.Del("hpage")
	if len(q) == 0 {
		return d.probePath
	}
	return d.probePath + "?" + q.Encode()
}

// WithoutResponseQuery drops the stored-response search from the list's
// address, keeping its other filters and its order.
func (d reconJobData) WithoutResponseQuery() string {
	q := neturl.Values{}
	for k, v := range d.probeQuery {
		q[k] = append([]string(nil), v...)
	}
	q.Del("rq")
	q.Del("regex")
	q.Del("hpage")
	if len(q) == 0 {
		return d.probePath
	}
	return d.probePath + "?" + q.Encode()
}

// probeClassChip is one status filter above a run's probe table.
type probeClassChip struct {
	Key   string // "2".."5", or "none" for an unanswered or failed probe
	Label string
	Count int
	On    bool
}

// probeClassKey allows the status classes a probe list can be narrowed to.
func probeClassKey(class string) bool {
	switch class {
	case "", "1", "2", "3", "4", "5", "none":
		return true
	}
	return false
}

// probeClassOf is a status's class: its first digit, or "none" when httpx
// gave it no answer (empty or FAILED).
func probeClassOf(status string) string {
	if status == "" || status[0] < '1' || status[0] > '5' {
		return "none"
	}
	return status[:1]
}

// reconProbeView is one host the HTTP probe tried, with links to the
// screenshot and stored response the worker saved for it.
type reconProbeView struct {
	Seq      int
	URL      string
	Port     string
	Status   string
	Class    string // the status's first digit, for the chip's colour
	Title    string
	Length   string
	Server   string
	CNAME    string
	IP       string
	Tech     string
	Location string
	ShotURL  string // "" when httpx saved no screenshot
	RespURL  string // "" when httpx stored no response
}

// probeStatusClass is the chip class for a status like "200" or "301,404",
// or "none" for a status with no answer (FAILED).
func probeStatusClass(status string) string {
	if status == "" || status[0] < '1' || status[0] > '5' {
		return "none"
	}
	return status[:1]
}

// probePort is the port httpx connected to, from the URL it probed (80 or
// 443 when the URL leaves it out).
func probePort(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// probeHostname is a probed URL's host, for sorting.
func probeHostname(raw string) string {
	if u, err := neturl.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(raw)
}

// probeSortKey says whether a probe column can be ordered by.
func probeSortKey(key string) bool {
	switch key {
	case "host", "port", "status", "title", "tech", "length", "server", "cname", "ip":
		return true
	}
	return false
}

// sortProbes orders one run's probe rows by key; ties go by status, then by
// httpx's own order. Empty values come last either way, so turning a column
// around doesn't fill the top with dashes.
func sortProbes(ps []store.ReconProbe, key, dir string) {
	if !probeSortKey(key) {
		key = "status"
	}
	desc := dir == "desc"
	sort.SliceStable(ps, func(i, j int) bool {
		if probeBlank(ps[i], key) != probeBlank(ps[j], key) {
			return probeBlank(ps[j], key) // the blank one goes last
		}
		c := compareProbes(ps[i], ps[j], key)
		if c == 0 && key != "status" {
			if probeBlank(ps[i], "status") != probeBlank(ps[j], "status") {
				return probeBlank(ps[j], "status")
			}
			c = compareProbes(ps[i], ps[j], "status")
		}
		if c == 0 {
			return ps[i].Seq < ps[j].Seq
		}
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// probeBlank says whether a probe's value in a column is missing.
func probeBlank(p store.ReconProbe, key string) bool {
	switch key {
	case "host":
		return probeHostname(p.URL) == ""
	case "port":
		return probePort(p.URL) == ""
	case "status":
		return strings.TrimSpace(p.Status) == ""
	case "title":
		return strings.TrimSpace(p.Title) == ""
	case "tech":
		return strings.TrimSpace(p.Tech) == ""
	case "length":
		return strings.TrimSpace(p.Length) == ""
	case "server":
		return strings.TrimSpace(p.Server) == ""
	case "cname":
		return strings.TrimSpace(p.CNAME) == ""
	case "ip":
		return strings.TrimSpace(p.IP) == ""
	}
	return true
}

func compareProbes(a, b store.ReconProbe, key string) int {
	switch key {
	case "host":
		return compareProbeText(probeHostname(a.URL), probeHostname(b.URL))
	case "port":
		return compareProbeNumber(probePort(a.URL), probePort(b.URL))
	case "status":
		return compareProbeNumber(a.Status, b.Status)
	case "length":
		return compareProbeNumber(a.Length, b.Length)
	case "title":
		return compareProbeText(a.Title, b.Title)
	case "tech":
		return compareProbeText(a.Tech, b.Tech)
	case "server":
		return compareProbeText(a.Server, b.Server)
	case "cname":
		return compareProbeText(a.CNAME, b.CNAME)
	case "ip":
		return compareProbeText(a.IP, b.IP)
	}
	return 0
}

// compareProbeText orders text case-insensitively, with blanks last.
func compareProbeText(a, b string) int {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	return strings.Compare(a, b)
}

// compareProbeNumber orders numbers ("301,404" by its first code), with
// blanks or non-numbers last.
func compareProbeNumber(a, b string) int {
	ai, aok := probeInt(a)
	bi, bok := probeInt(b)
	switch {
	case !aok && !bok:
		return 0
	case !aok:
		return 1
	case !bok:
		return -1
	case ai < bi:
		return -1
	case ai > bi:
		return 1
	}
	return 0
}

func probeInt(s string) (int, bool) {
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}

// reconProbeDownload streams one run's httpx output as plain text: shown in
// the browser by default, as a whole-run list, and as a file with download=1,
// which the Download button asks for.
func (s *server) reconProbeDownload(w http.ResponseWriter, r *http.Request) {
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
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+reconFileName(job)+`_httpx.txt"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = s.Store.EachReconProbeLine(r.Context(), id, func(v string) error {
		_, err := io.WriteString(w, v+"\n")
		return err
	})
}

// reconProbeShot serves the screenshot httpx saved for one probed host.
func (s *server) reconProbeShot(w http.ResponseWriter, r *http.Request) {
	s.reconProbeFile(w, r, true)
}

// reconProbeResponse serves the response httpx stored for one probed host as
// plain text: a stored response can hold anything, and the page shows it in
// a dialog rather than rendering it.
func (s *server) reconProbeResponse(w http.ResponseWriter, r *http.Request) {
	s.reconProbeFile(w, r, false)
}

// reconShotJSON is one entry of a run's screenshot list: the image's address
// and the host it shows.
type reconShotJSON struct {
	Src   string `json:"src"`
	Label string `json:"label"`
}

// reconShotList lists every host of one run that has a screenshot, in the
// order its probe list shows it, so the page's slideshow can move through the
// whole run rather than only the page it was opened from. It takes the same
// host filter and order as the table, so what the arrows walk is what the
// page shows.
func (s *server) reconShotList(w http.ResponseWriter, r *http.Request) {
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
	shots := make([]reconShotJSON, 0, 16)
	if s.ReconFiles != "" {
		hq := strings.TrimSpace(r.URL.Query().Get("hq"))
		probes, _, err := s.Store.ReconProbeLines(r.Context(), id, hq, recon.MaxProbeLines, 0)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		sortKey := r.URL.Query().Get("sort")
		if !probeSortKey(sortKey) {
			sortKey = "status"
		}
		sortDir := "asc"
		if r.URL.Query().Get("dir") == "desc" {
			sortDir = "desc"
		}
		sortProbes(probes, sortKey, sortDir)
		// One lookup and one entry per host: a host's rows all share its
		// directory and its capture, so a run with thousands of hosts shows
		// each page once and doesn't cost a stat per row.
		seen := make(map[string]bool, len(probes))
		for _, p := range probes {
			host := probeHostname(p.URL)
			if seen[host] {
				continue
			}
			seen[host] = true
			if _, ok := s.probeShotPath(job, p); !ok {
				continue
			}
			shots = append(shots, reconShotJSON{
				Src:   "/recon/" + strconv.FormatInt(job.ID, 10) + "/probe/" + strconv.Itoa(p.Seq) + "/shot",
				Label: p.URL,
			})
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(shots); err != nil {
		s.serverError(w, r, err)
	}
}

// reconResponseViewBytes is how much of a stored response the page shows and
// a search reads.
const reconResponseViewBytes = 1 << 20

// errBadProbeRegex is a stored-response search's regular expression that
// doesn't compile.
var errBadProbeRegex = errors.New("invalid regular expression")

// How much one stored-response search reads: enough for a large program,
// bounded so a page load can't read gigabytes of files.
const (
	probeSearchFiles = 5000
	probeSearchBytes = 64 << 20
)

// searchProbeResponses keeps the rows whose stored response matches q, all
// of its words case-insensitively (or, with useRegex, a regular expression),
// and says whether it stopped at the read limit.
func (s *server) searchProbeResponses(job *store.ReconJob, probes []store.ReconProbe, q string, useRegex bool) ([]store.ReconProbe, bool, error) {
	var match func([]byte) bool
	if useRegex {
		re, err := regexp.Compile("(?i)" + q)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %v", errBadProbeRegex, err)
		}
		match = re.Match
	} else {
		// Plain words are all required, in any order; ToLower is ASCII-safe
		// for the headers and HTML httpx stores.
		needles := strings.Fields(strings.ToLower(q))
		match = func(b []byte) bool {
			low := bytes.ToLower(b)
			for _, n := range needles {
				if !bytes.Contains(low, []byte(n)) {
					return false
				}
			}
			return true
		}
	}
	out := make([]store.ReconProbe, 0, min(len(probes), 256))
	budget := int64(probeSearchBytes)
	scanned := 0
	truncated := false
	for _, p := range probes {
		if p.Response == "" {
			continue
		}
		if scanned >= probeSearchFiles || budget <= 0 {
			truncated = true
			break
		}
		scanned++
		path, ok := s.reconFilePath(job, p.Response)
		if !ok {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(f, reconResponseViewBytes))
		_ = f.Close()
		budget -= int64(len(data))
		if match(data) {
			out = append(out, p)
		}
	}
	return out, truncated, nil
}

func (s *server) reconProbeFile(w http.ResponseWriter, r *http.Request, shot bool) {
	// A missing capture tried before the worker's files are mounted or copied
	// must not leave a cached 404 in the browser once it exists.
	w.Header().Set("Cache-Control", "no-store")
	if s.ReadOnly || s.ReconFiles == "" {
		http.NotFound(w, r)
		return
	}
	id, ok := parseID(r.PathValue("id"))
	seq, err := strconv.Atoi(r.PathValue("seq"))
	if !ok || err != nil {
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
	p, err := s.Store.ReconProbe(r.Context(), id, seq)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if shot {
		path, ok := s.probeShotPath(job, *p)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if !strings.EqualFold(filepath.Ext(path), ".png") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", imagePolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=300")
		http.ServeFile(w, r, path)
		return
	}
	path, ok := s.probeResponsePath(job, *p)
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	data, _ := io.ReadAll(io.LimitReader(f, reconResponseViewBytes))
	_, _ = w.Write(data)
	if st.Size() > reconResponseViewBytes {
		_, _ = io.WriteString(w, "\n\n[Truncated after 1 MiB; the full response is in "+p.Response+" on the worker's disk.]")
	}
}

// reconProbePath resolves a path the worker reported, relative to the
// program's directory, inside the output directory mounted read-only at
// ReconFiles. It refuses anything that resolves outside the program's
// directory, so a worker can't make HuntDeck serve another file.
func (s *server) reconProbePath(job *store.ReconJob, rel string) (string, bool) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", false
	}
	root, err := filepath.Abs(s.ReconFiles)
	if err != nil {
		return "", false
	}
	dir := filepath.Join(root, job.Program.Platform, job.Program.Handle)
	if !strings.HasPrefix(dir, root+string(os.PathSeparator)) {
		return "", false
	}
	full := filepath.Join(dir, filepath.Clean(rel))
	if !strings.HasPrefix(full, dir+string(os.PathSeparator)) {
		return "", false
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", false
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil || !strings.HasPrefix(real, realDir+string(os.PathSeparator)) {
		return "", false
	}
	if _, err := os.Stat(real); err != nil {
		return "", false
	}
	return real, true
}

// reconFilePath is reconProbePath for a file: the worker reported it and it is
// there.
func (s *server) reconFilePath(job *store.ReconJob, rel string) (string, bool) {
	real, ok := s.reconProbePath(job, rel)
	if !ok {
		return "", false
	}
	if st, err := os.Stat(real); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return real, true
}

// probeShotPath returns the screenshot to show for a probe: the file httpx
// saved for that URL when it is non-empty, else the newest non-empty PNG in
// the host's screenshot directory. A page Chrome couldn't load leaves a
// 0-byte file behind, while an earlier run may have captured the same host.
func (s *server) probeShotPath(job *store.ReconJob, p store.ReconProbe) (string, bool) {
	if real, ok := s.reconFilePath(job, p.Screenshot); ok {
		if st, err := os.Stat(real); err == nil && st.Size() > 0 && strings.EqualFold(filepath.Ext(real), ".png") {
			return real, true
		}
	}
	host := probeHostname(p.URL)
	if host == "" || host == "." || host == ".." || strings.ContainsAny(host, `/\`) {
		return "", false
	}
	return s.probeHostFile(job, host, "screenshot", ".png")
}

// probeIndexedURLs reads one of a run's file indexes: every URL httpx saved a
// screenshot or stored response for. The all-hosts view asks this once
// instead of statting thousands of paths; a stale entry still falls back when
// its link is opened.
func (s *server) probeIndexedURLs(job *store.ReconJob, kind, name string) map[string]bool {
	out := map[string]bool{}
	real, ok := s.reconProbePath(job, filepath.Join("output", kind, name))
	if !ok {
		return out
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 {
			out[fields[1]] = true
		}
	}
	return out
}

// probeResponsePath returns the stored response to show for a probe: the file
// the worker recorded, else the newest non-empty text file in the host's
// response directory (runs made before responses were recorded still have
// them on disk).
func (s *server) probeResponsePath(job *store.ReconJob, p store.ReconProbe) (string, bool) {
	if real, ok := s.reconFilePath(job, p.Response); ok {
		return real, true
	}
	host := probeHostname(p.URL)
	if host == "" || host == "." || host == ".." || strings.ContainsAny(host, `/\`) {
		return "", false
	}
	return s.probeHostFile(job, host, "response", ".txt")
}

// probeHostFile is the newest non-empty file with ext in one of a host's
// output directories, so a page shows what a run captured even when the file
// it recorded is gone or was empty.
func (s *server) probeHostFile(job *store.ReconJob, host, kind, ext string) (string, bool) {
	dir, ok := s.reconProbePath(job, filepath.Join("output", kind, host))
	if !ok {
		return "", false
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	best, bestTime := "", time.Time{}
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ext) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) {
			best, bestTime = filepath.Join(dir, e.Name()), info.ModTime()
		}
	}
	return best, best != ""
}
