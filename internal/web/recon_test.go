package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// doJSON sends a JSON body, as the worker does.
func doJSON(t *testing.T, e *testEnv, method, path string, body any) (*http.Response, string) {
	t.Helper()
	// Existing flow tests exercise the current worker protocol. Legacy-worker
	// tests send raw JSON maps so an omitted protocol remains omitted.
	if claim, ok := body.(apiReconClaimRequest); ok {
		claim.Protocol = 2
		body = claim
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	res, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

// A program's Subdomains button queues its whole in-scope scope; the worker
// claims it, uploads results, and the dashboard shows them.
func TestReconProgramFlow(t *testing.T) {
	t.Parallel()
	reconFiles := t.TempDir()
	shot := filepath.Join(reconFiles, "fake", "acme", "output", "screenshot", "www.acme.example", "x_1.png")
	if err := os.MkdirAll(filepath.Dir(shot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shot, []byte("\x89PNG\r\n\x1a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The page only offers a response it can actually serve, so the file the
	// worker recorded has to be there.
	stored := filepath.Join(reconFiles, "fake", "acme", "output", "response", "www.acme.example", "x_1.txt")
	if err := os.MkdirAll(filepath.Dir(stored), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stored, []byte("HTTP/1.1 200 OK\n\nhello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, func(d *Deps) { d.ReconFiles = reconFiles })
	c := e.client()

	// The page offers the worker setup and the program's tab.
	_, body := e.do(c, http.MethodGet, "/recon", nil, nil)
	for _, want := range []string{"Subfinder worker", "No worker is checking in", "scripts/subfinder-worker.py", "Acme Corp", "data-recon-collapse"} {
		if !strings.Contains(body, want) {
			t.Errorf("Recon page lacks %q", want)
		}
	}
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme?tab=subdomains", nil, nil)
	for _, want := range []string{"Run full program", "Nothing found yet", "worker offline"} {
		if !strings.Contains(body, want) {
			t.Errorf("Subdomains tab lacks %q", want)
		}
	}

	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/acme"}, "next": {"/recon"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-queued" {
		t.Fatalf("queue = %d, %q", res.StatusCode, res.Header.Get("Location"))
	}

	// A second click doesn't queue a duplicate while the first waits.
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{"program": {"fake/acme"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?err=recon-active" {
		t.Fatalf("second queue = %q; want the active-job message", got)
	}

	// The worker checks in, claims, and uploads.
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{
		Name: "wsl", Version: "1", OutputDir: "/home/hunter/huntdeck-subdomains", Subfinder: "/usr/local/bin/subfinder"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat = %d: %s", res.StatusCode, body)
	}
	res, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/worker", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("workers=%d: %s", res.StatusCode, body)
	}
	var workers apiReconWorkerListJSON
	if err := json.Unmarshal([]byte(body), &workers); err != nil || !workers.Online || len(workers.Workers) != 1 ||
		workers.Workers[0].OutputDir != "/home/hunter/huntdeck-subdomains" {
		t.Errorf("workers = %s", body)
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim = %d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	job := claim.Job
	if job.Kind != "program" || len(job.Targets) != 1 || job.Targets[0] != "acme.example" {
		t.Fatalf("job = %+v", job)
	}
	// The wildcard is enumerated; the program's URL is probed as listed.
	if len(job.Probes) != 1 || job.Probes[0] != "https://api.acme.example/v2" {
		t.Fatalf("probes = %v; want the in-scope URL", job.Probes)
	}
	if job.Program.Platform != "fake" || job.Program.Handle != "acme" {
		t.Fatalf("job program = %+v", job.Program)
	}

	// The same worker starting again gets the job its previous process left
	// running back in the queue, and claims it again.
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{
		Name: "wsl", Version: "2", OutputDir: "/home/hunter/huntdeck-subdomains", Restarted: true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("restart heartbeat = %d: %s", res.StatusCode, body)
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var again apiReconClaimJSON
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim=%d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &again); err != nil || again.Job == nil || again.Job.ID != job.ID {
		t.Fatalf("claim after restart = %s", body)
	}

	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(job.ID)+"/complete", apiReconCompleteJSON{
		Worker: "wsl", Attempt: again.Job.Attempt, OutputPath: "/home/hunter/huntdeck-subdomains/fake/acme/1_program_subs.txt",
		ProbePath: "/home/hunter/huntdeck-subdomains/fake/acme/1_program_subs_httpx.txt",
		ProbeResults: []apiReconProbe{{
			Line: "https://www.acme.example [200] [Example] [nginx] [192.0.2.10]", URL: "https://www.acme.example",
			Status: "200", Title: "Example", Tech: "nginx", IP: "192.0.2.10", Length: "1256",
			Server: "nginx", CNAME: "www.acme.example.cdn.example", Screenshot: "output/screenshot/www.acme.example/x_1.png",
			Response: "output/response/www.acme.example/x_1.txt",
		}},
		Results: []string{"API.acme.example", "https://www.acme.example/x", "api.acme.example", "192.0.2.7"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	// Normalised, deduplicated results show on the tab and the run's page.
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme?tab=subdomains", nil, nil)
	for _, want := range []string{"api.acme.example", "www.acme.example", `<b>2</b> subdomains`, "worker online", "1_program_subs.txt"} {
		if !strings.Contains(body, want) {
			t.Errorf("Subdomains tab lacks %q", want)
		}
	}
	if strings.Contains(body, "192.0.2.7") {
		t.Error("an IP line was kept")
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID), nil, nil)
	if !strings.Contains(body, "www.acme.example") || !strings.Contains(body, "done") ||
		!strings.Contains(body, "1_program_subs_httpx.txt") {
		t.Errorf("job page = %s", body)
	}
	for _, want := range []string{"HTTP probe", "https://www.acme.example", "recon-http-2", "192.0.2.10",
		"Example", "nginx", "www.acme.example.cdn.example", "/probe/0/shot", "/probe/0/response",
		`role="tablist"`, `data-recon-tab="subdomains"`, `data-recon-tab="probe"`, "data-recon-collapse"} {
		if !strings.Contains(body, want) {
			t.Errorf("job page's probe lacks %q", want)
		}
	}
	// The probe tab's View all list shows every host in the table; its
	// Download button asks for the same list as a file.
	if !strings.Contains(body, `href="/recon/`+itoa(job.ID)+`?all=1"`) ||
		!strings.Contains(body, "View all list") {
		t.Error("the probe tab has no View all list button")
	}
	res, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe.txt", nil, nil)
	if body != "https://www.acme.example [200] [Example] [nginx] [192.0.2.10]\n" {
		t.Errorf("probe export = %q", body)
	}
	if got := res.Header.Get("Content-Disposition"); got != "" {
		t.Errorf("the viewable list is an attachment: %q", got)
	}
	res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe.txt?download=1", nil, nil)
	if got := res.Header.Get("Content-Disposition"); !strings.HasPrefix(got, "attachment;") {
		t.Errorf("download's Content-Disposition = %q", got)
	}
	// Both lists preview five rows: the jobs table and the program picker.
	_, body = e.do(c, http.MethodGet, "/recon", nil, nil)
	if got := strings.Count(body, "data-recon-collapse"); got != 2 {
		t.Errorf("Recon page has %d collapsing lists; want the jobs and picker", got)
	}
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme/subdomains.txt", nil, nil)
	if body != "api.acme.example\nwww.acme.example\n" {
		t.Errorf("program export = %q", body)
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/results.txt", nil, nil)
	if body != "api.acme.example\nwww.acme.example\n" {
		t.Errorf("run export = %q", body)
	}

	// A finished job can't be completed or failed again.
	res, _ = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(job.ID)+"/fail",
		apiReconFailJSON{Worker: "wsl", Error: "late"})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("failing a done job = %d", res.StatusCode)
	}
}

// Only targets from a program's in-scope assets are queueable, and an
// out-of-scope host is refused.
func TestReconTargetOnly(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()

	// A wildcard is queued without its "*." (subfinder refuses it).
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/acme"}, "target": {"*.acme.example"}, "kind": {"wildcard"}, "next": {"/targets?kind=wildcards"}}, nil)
	if got := res.Header.Get("Location"); got != "/targets?kind=wildcards&msg=recon-queued" {
		t.Fatalf("wildcard queue = %q", got)
	}
	// The out-of-scope admin host names no allowed domain.
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/evil"}, "target": {"admin.acme.example"}, "kind": {"url"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?err=recon-none" {
		t.Fatalf("out-of-scope target = %q", got)
	}
	// A CIDR range names no single host but its job still expands it, so a
	// range the program lists is queueable and one it doesn't is refused.
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/evil"}, "target": {"192.0.2.0/24"}, "kind": {"cidr"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?msg=recon-queued" {
		t.Fatalf("cidr target = %q", got)
	}
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/acme"}, "target": {"198.51.100.0/24"}, "kind": {"cidr"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?err=recon-none" {
		t.Fatalf("out-of-scope cidr target = %q", got)
	}

	// A URL is probed as written, never enumerated and never widened to its
	// parent.
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{
		"program": {"fake/acme"}, "target": {"https://api.acme.example/v2"}, "asset_type": {"url"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("url queue = %d", res.StatusCode)
	}

	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?status=queued", nil)
	var queued apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &queued); err != nil || queued.Total != 3 {
		t.Fatalf("queued jobs = %s", body)
	}
	byTarget := map[string]apiReconJob{}
	for _, j := range queued.Jobs {
		byTarget[j.Target] = j
	}
	wild := byTarget["acme.example"]
	if len(wild.Targets) != 1 || wild.Targets[0] != "acme.example" || len(wild.Probes) != 0 {
		t.Errorf("wildcard job = %+v; want the wildcard enumerated only", wild)
	}
	urlJob := byTarget["https://api.acme.example/v2"]
	if len(urlJob.Targets) != 0 || len(urlJob.Probes) != 1 || urlJob.Probes[0] != "https://api.acme.example/v2" {
		t.Errorf("URL job = %+v; want it probed as written", urlJob)
	}
	// An API target that isn't in the program's scope makes no job.
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{
		Program: "fake/acme", Target: "other.example", Kind: "domain"})
	var made apiReconCreatedJSON
	if err := json.Unmarshal([]byte(body), &made); err != nil || res.StatusCode != http.StatusAccepted || made.Created != 0 || made.Skipped != 1 {
		t.Errorf("out-of-scope API target = %d %s", res.StatusCode, body)
	}
}

// Multiple programs queue in one go; a read-only copy serves no recon.
// Forgetting a worker: an online one is refused (its next heartbeat would
// list it again), and one that's already gone says so. The store test covers
// the removal and the automatic prune of long-dead rows.
func TestReconForgetWorker(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/worker",
		map[string]any{"name": "wsl", "output_dir": "/tmp/out", "subfinder": "subfinder"}); res.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat = %d: %s", res.StatusCode, body)
	}
	_, page := e.do(c, http.MethodGet, "/recon", nil, nil)
	if !strings.Contains(page, "wsl") || !strings.Contains(page, "recon-on") {
		t.Error("online worker isn't listed as online")
	}
	if strings.Contains(page, "/recon/workers/wsl/forget") {
		t.Error("offers Forget for an online worker")
	}
	if res, _ := e.do(c, http.MethodPost, "/recon/workers/wsl/forget", nil, nil); res.StatusCode != http.StatusSeeOther ||
		res.Header.Get("Location") != "/recon?err=recon-worker-online" {
		t.Errorf("forget online = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, http.MethodPost, "/recon/workers/never/forget", nil, nil); res.StatusCode != http.StatusSeeOther ||
		res.Header.Get("Location") != "/recon?err=recon-worker-gone" {
		t.Errorf("forget unknown = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), http.MethodPost, "/recon/workers/wsl/forget", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only forget = %d", res.StatusCode)
	}
}

func TestReconManyAndReadOnly(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	res, _ := e.do(e.client(), http.MethodPost, "/recon/start", url.Values{
		"programs": {"fake/acme", "fake/evil", "fake/acme"}, "next": {"/recon"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?msg=recon-queued" {
		t.Fatalf("many queue = %q", got)
	}
	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	// evil has an app URL and a CIDR: the URL queues too.
	if list.Total != 2 {
		t.Errorf("jobs = %d, want 2 (acme and evil)", list.Total)
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), http.MethodGet, "/recon", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only recon page = %d", res.StatusCode)
	}
	if res, _ := ro.do(ro.client(), http.MethodPost, "/recon/start", url.Values{"program": {"fake/acme"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only queue = %d", res.StatusCode)
	}
	if res, _ := doJSON(t, ro, http.MethodGet, "/api/v1/recon/jobs", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only recon API = %d", res.StatusCode)
	}
	_, body = ro.do(ro.client(), http.MethodGet, "/programs/fake/acme?tab=subdomains", nil, nil)
	if strings.Contains(body, "Run full program") || strings.Contains(body, ">Subdomains<") {
		t.Error("read-only program page offers recon")
	}
}

// The scheduled rescan refreshes programs that were scanned before, once a
// worker checks in, and leaves them alone while a job is queued or after a
// run made now.
func TestReconRescan(t *testing.T) {
	// Not parallel: this test waits across the stored timestamp's second precision.
	ctx := context.Background()
	e := newTestEnv(t)
	c := e.client()
	s := &server{Deps: Deps{Store: e.store, Log: slog.New(slog.DiscardHandler)}}
	finish := func() {
		t.Helper()
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(claim.Job.ID)+"/complete",
			apiReconCompleteJSON{Worker: "wsl"}); res.StatusCode != http.StatusOK {
			t.Fatalf("complete = %d: %s", res.StatusCode, body)
		}
	}

	// Scan both programs once by hand, so they are eligible for a refresh.
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{
		"programs": {"fake/acme", "fake/evil"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	finish()
	finish()

	// With no worker online nothing is queued, even though both are due.
	if n, err := s.reconRescanDue(ctx, time.Nanosecond); err != nil || n != 0 {
		t.Fatalf("rescan without a worker = %d, %v; want none", n, err)
	}
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{
		Name: "wsl", Version: "1", OutputDir: "/tmp/out"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat = %d: %s", res.StatusCode, body)
	}

	// Stored timestamps have second precision, so cross that boundary before
	// expecting even a tiny rescan interval to make the finished runs due.
	time.Sleep(time.Second)
	if n, err := s.reconRescanDue(ctx, time.Nanosecond); err != nil || n != 2 {
		t.Fatalf("rescan = %d, %v; want both programs", n, err)
	}
	if n, err := s.reconRescanDue(ctx, time.Nanosecond); err != nil || n != 0 {
		t.Fatalf("rescan while queued = %d, %v; want none", n, err)
	}
	finish()
	finish()
	if n, err := s.reconRescanDue(ctx, 30*24*time.Hour); err != nil || n != 0 {
		t.Fatalf("rescan after recent runs = %d, %v; want none", n, err)
	}
	if n, err := s.reconRescanDue(ctx, 0); err != nil || n != 0 {
		t.Fatalf("disabled rescan = %d, %v; want none", n, err)
	}
}

// Empty results and a failed run still render: the page's empty states use
// the job's status, not only its findings.
func TestReconJobPageEmptyStates(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	queue := func() int64 {
		t.Helper()
		res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"programs": {"fake/acme"}}, nil)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("queue = %d", res.StatusCode)
		}
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		return claim.Job.ID
	}

	failed := queue()
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(failed)+"/fail",
		apiReconFailJSON{Worker: "wsl", Error: "subfinder exploded"}); res.StatusCode != http.StatusOK {
		t.Fatalf("fail = %d: %s", res.StatusCode, body)
	}
	_, body := e.do(c, http.MethodGet, "/recon/"+itoa(failed), nil, nil)
	if !strings.Contains(body, "The run failed") {
		t.Errorf("failed job page lacks its empty state")
	}

	empty := queue()
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(empty)+"/complete",
		apiReconCompleteJSON{Worker: "wsl"}); res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(empty), nil, nil)
	if !strings.Contains(body, "found no subdomains") {
		t.Errorf("empty job page lacks its empty state")
	}
}

// The jobs list and a program's runs keep only the newest runs, so they match
// the files the worker left on disk; an old run's page is gone.
func TestReconKeepsLatestRuns(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, func(d *Deps) { d.ReconKeep = 2 })
	c := e.client()
	var ids []int64
	for range 3 {
		res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"programs": {"fake/acme"}}, nil)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("queue = %d", res.StatusCode)
		}
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		id := claim.Job.ID
		ids = append(ids, id)
		if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(id)+"/complete",
			apiReconCompleteJSON{Worker: "wsl",
				OutputPath: "/home/hunter/huntdeck-subdomains/fake/acme/" + itoa(id) + "_program_subs.txt"}); res.StatusCode != http.StatusOK {
			t.Fatalf("complete = %d: %s", res.StatusCode, body)
		}
	}

	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 2 || len(list.Jobs) != 2 || list.Jobs[0].ID != ids[2] || list.Jobs[1].ID != ids[1] {
		t.Errorf("jobs after three runs = %+v; want only the newest two", list.Jobs)
	}
	if res, _ := e.do(c, http.MethodGet, "/recon/"+itoa(ids[0]), nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("old run page = %d; want 404", res.StatusCode)
	}
	_, body = e.do(c, http.MethodGet, "/recon", nil, nil)
	for _, want := range []string{itoa(ids[1]) + "_program_subs.txt", itoa(ids[2]) + "_program_subs.txt"} {
		if !strings.Contains(body, want) {
			t.Errorf("jobs list lacks %q", want)
		}
	}
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme?tab=subdomains", nil, nil)
	if strings.Contains(body, itoa(ids[0])+"_program_subs.txt") {
		t.Error("Subdomains tab still lists the pruned run")
	}
}

// One button queues every open program with a domain to enumerate, one job
// each, and skips programs already queued.
func TestReconQueueAll(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}, "next": {"/recon"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-queued" {
		t.Fatalf("queue all = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 2 {
		t.Fatalf("queue all made %d jobs; want one per program", list.Total)
	}
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
	var control reconControlJSON
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Queueable != list.Total {
		t.Errorf("control = %s; want queueable to match the jobs queue all makes", body)
	}
	for _, j := range list.Jobs {
		if j.Kind != "program" {
			t.Errorf("job %+v isn't a whole-program run", j)
		}
		if j.Program.Handle == "evil" && (len(j.Targets) != 0 || len(j.Probes) != 1 ||
			j.Probes[0] != "app.evil.example" || !slices.Equal(j.CIDRs, []string{"192.0.2.0/24"})) {
			t.Errorf("evil job = %+v; want its URL probed and its range for the worker", j)
		}
	}
	// Clicking it again while both wait makes no duplicates.
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil)
	if got := res.Header.Get("Location"); got != "/recon?msg=recon-all-active" {
		t.Errorf("second queue all = %q", got)
	}
}

// Platform tags narrow the program picker and the queue-all actions to one
// platform, and the control panel counts what the current filter would queue.
func TestReconPlatformFilter(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, func(d *Deps) {
		d.Platforms = append(d.Platforms, PlatformInfo{Name: "hackerone"}, PlatformInfo{Name: "bugcrowd"})
	})
	c := e.client()
	_, body := e.do(c, http.MethodGet, "/recon", nil, nil)
	for _, want := range []string{"All platforms", `href="/recon?platform=hackerone"`,
		`href="/recon?platform=bugcrowd"`, ">HackerOne</a>", ">Bugcrowd</a>"} {
		if !strings.Contains(body, want) {
			t.Errorf("Recon page lacks platform tag %q", want)
		}
	}

	_, body = e.do(c, http.MethodGet, "/recon?platform=fake", nil, nil)
	for _, want := range []string{`class="fchip on" href="/recon?platform=fake"`, `name="platform" value="fake"`} {
		if !strings.Contains(body, want) {
			t.Errorf("filtered Recon page lacks %q", want)
		}
	}
	// The short name is the same platform, and filtering to a platform with
	// no programs says so with a way back.
	_, body = e.do(c, http.MethodGet, "/recon?platform=H1", nil, nil)
	if !strings.Contains(body, `name="platform" value="hackerone"`) {
		t.Error("?platform=H1 wasn't read as HackerOne")
	}
	if strings.Contains(body, "Acme Corp") || !strings.Contains(body, "Clear the filter") {
		t.Error("platform filter didn't narrow the picker or offer to clear it")
	}

	var control reconControlJSON
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json?platform=fake", nil)
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Queueable != 2 {
		t.Errorf("control for fake = %s; want 2 queueable", body)
	}
	control = reconControlJSON{}
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json?platform=hackerone", nil)
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Queueable != 0 {
		t.Errorf("control for hackerone = %s; want 0 queueable", body)
	}

	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{
		"all": {"1"}, "platform": {"hackerone"}, "next": {"/recon?platform=hackerone"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?platform=hackerone&err=recon-none" {
		t.Errorf("queue all hackerone = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{
		"all": {"1"}, "platform": {"fake"}, "next": {"/recon?platform=fake"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?platform=fake&msg=recon-queued" {
		t.Errorf("queue all fake = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil || list.Total != 2 {
		t.Errorf("jobs after platform-filtered queue all = %s; want 2", body)
	}
}

// Reset removes every run and finding, and a read-only copy refuses it.
func TestReconReset(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"program": {"fake/acme"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	res, _ := e.do(c, http.MethodPost, "/recon/reset", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-reset" {
		t.Fatalf("reset = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil || list.Total != 0 {
		t.Errorf("jobs after reset = %s", body)
	}
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), http.MethodPost, "/recon/reset", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only reset = %d; want 404", res.StatusCode)
	}
}

// Stop all cancels the queue and tells the worker to pause; Resume all
// queues the canceled jobs again and lets it carry on; Delete saved files
// leaves a purge request the worker carries out and acknowledges.
func TestReconStopResumeAndPurge(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	_, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}

	// The page offers the queue controls.
	_, page := e.do(c, http.MethodGet, "/recon", nil, nil)
	for _, want := range []string{"Queue control", "Stop all", "Resume all", "Run all programs",
		"Delete saved files", "Delete all jobs"} {
		if !strings.Contains(page, want) {
			t.Errorf("Recon page lacks %q", want)
		}
	}

	// The control panel's poll carries the counts and state the page shows,
	// so its buttons follow the queue without a reload.
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
	var control reconControlJSON
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Queued == 0 ||
		control.Total != control.Queued+control.Running+control.Done+control.Failed+control.Canceled || control.Stopped {
		t.Fatalf("control = %s", body)
	}

	res, _ := e.do(c, http.MethodPost, "/recon/stop", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-stopped" {
		t.Fatalf("stop = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
	if err := json.Unmarshal([]byte(body), &control); err != nil || !control.Stopped || control.Canceled == 0 || control.Queued != 0 {
		t.Fatalf("control after stop = %s", body)
	}
	var reply apiReconHeartbeatReplyJSON
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: "wsl"})
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || !reply.Stop {
		t.Fatalf("heartbeat after stop = %d %s", res.StatusCode, body)
	}
	_, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil || list.Total == 0 {
		t.Fatalf("jobs = %s", body)
	}
	for _, j := range list.Jobs {
		if j.Status != store.ReconCanceled {
			t.Errorf("job %d after stop = %q; want canceled", j.ID, j.Status)
		}
	}

	res, _ = e.do(c, http.MethodPost, "/recon/resume", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-resumed" {
		t.Fatalf("resume = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: "wsl"})
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || reply.Stop {
		t.Fatalf("heartbeat after resume = %d %s", res.StatusCode, body)
	}
	_, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=10", nil)
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	for _, j := range list.Jobs {
		if j.Status != store.ReconQueued {
			t.Errorf("job %d after resume = %q; want queued", j.ID, j.Status)
		}
	}

	// Delete saved files leaves a token for the worker; its report clears it.
	res, _ = e.do(c, http.MethodPost, "/recon/purge", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-purge" {
		t.Fatalf("purge = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: "wsl"})
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || reply.Purge == "" {
		t.Fatalf("heartbeat with purge pending = %d %s", res.StatusCode, body)
	}
	token := reply.Purge
	reply = apiReconHeartbeatReplyJSON{}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: "wsl", Purged: token})
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || reply.Purge != "" {
		t.Fatalf("heartbeat after purge = %d %s", res.StatusCode, body)
	}

	// Queueing something while stopped clears the stop, so the click runs it.
	if res, _ := e.do(c, http.MethodPost, "/recon/stop", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second stop = %d", res.StatusCode)
	}
	res, _ = e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-queued" {
		t.Fatalf("queue after stop = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	reply = apiReconHeartbeatReplyJSON{}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: "wsl"})
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &reply) != nil || reply.Stop {
		t.Fatalf("heartbeat after queueing = %d %s", res.StatusCode, body)
	}

	// A read-only copy has no queue to control.
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	for _, path := range []string{"/recon/stop", "/recon/resume", "/recon/purge"} {
		if res, _ := ro.do(ro.client(), http.MethodPost, path, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("read-only %s = %d; want 404", path, res.StatusCode)
		}
	}
}

// Run all programs queues every program and has the worker take them 25 at
// a time; Delete all jobs turns that back off.
func TestReconRunAllTenAtATime(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue all = %d", res.StatusCode)
	}
	var control reconControlJSON
	_, body := doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Parallel != 25 || control.Queued == 0 {
		t.Fatalf("control after queue all = %s", body)
	}
	_, page := e.do(c, http.MethodGet, "/recon", nil, nil)
	if !strings.Contains(page, "25 at a time") || strings.Contains(page, "one at a time") {
		t.Error("the Recon page doesn't show that the queue runs 25 at a time")
	}

	// Both programs are claimed: 25 at a time doesn't mean one.
	for range 2 {
		_, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
	}
	_, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	claim := apiReconClaimJSON{}
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job != nil {
		t.Fatalf("claim on an empty queue = %s", body)
	}

	if res, _ := e.do(c, http.MethodPost, "/recon/reset", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset = %d", res.StatusCode)
	}
	control = reconControlJSON{}
	_, body = doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
	if err := json.Unmarshal([]byte(body), &control); err != nil || control.Parallel != 0 || control.Total != 0 {
		t.Fatalf("control after reset = %s", body)
	}
}

// A platform may file "*.example.com" as a URL (HackerOne does): the target's
// kind still makes it a wildcard to enumerate, not a host to probe.
// Root domains (including root-host URLs) are enumerated too, while a
// subdomain or subdomain URL is only probed.
func TestReconWildcardFiledAsURL(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	e.fake.SetScope("acme", platform.ScopeEntry{PlatformID: "1", InScope: true,
		AssetType: scope.AssetURL, Identifier: "*.acme.example", BountyEligible: true})
	if _, err := e.syncer.Poll(context.Background(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	if domains, probes := exactReconTargets(scope.AssetURL, scope.KindURL, "*.acme.example"); len(domains) != 1 ||
		domains[0] != "acme.example" || len(probes) != 0 {
		t.Errorf("exact target = %v, %v; want [acme.example] and no probes", domains, probes)
	}

	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"programs": {"fake/acme"}, "next": {"/recon"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs?limit=100", nil)
	var list apiReconJobListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	var job *apiReconJob
	for i := range list.Jobs {
		if list.Jobs[i].Program.Handle == "acme" {
			job = &list.Jobs[i]
		}
	}
	if job == nil || len(job.Targets) != 1 || job.Targets[0] != "acme.example" || len(job.Probes) != 0 {
		t.Fatalf("job = %+v; want acme.example enumerated and nothing probed", job)
	}
}

// A whole-program run is built from the program's scope, whatever types the
// platform filed its entries under: every in-scope wildcard and root domain
// is enumerated, every in-scope URL, subdomain, domain and IP is probed,
// every IP range is expanded by the worker, and out-of-scope entries name
// nothing to run.
func TestReconProgramFollowsScope(t *testing.T) {
	t.Parallel()
	entry := func(inScope bool, assetType, id string) store.EntryView {
		return store.EntryView{InScope: inScope, AssetType: assetType, Identifier: id,
			Targets: scope.Targets(assetType, id)}
	}
	p := &store.ProgramDetail{Entries: []store.EntryView{
		entry(true, scope.AssetWildcard, "*.acme.example"),
		entry(true, scope.AssetWildcard, "*.mouv.acme.example"), // covered by *.acme.example
		entry(true, scope.AssetURL, "*.globex.example"),         // a wildcard filed as a URL
		entry(true, scope.AssetURL, "https://initech.example/app"),
		entry(true, scope.AssetURL, "https://umbrella.example/api/*"), // probed at its prefix
		entry(true, scope.AssetURL, "https://*.hooli-cdn.example/static/*"),
		entry(true, scope.AssetDomain, "initech.example"),
		entry(true, scope.AssetIP, "203.0.113.9"),
		entry(true, scope.AssetCIDR, "192.0.2.0/24"),
		entry(false, scope.AssetWildcard, "*.out.example"), // out of scope
		entry(false, scope.AssetURL, "https://admin.acme.example/login"),
		entry(false, scope.AssetCIDR, "198.51.100.0/24"),
	}}
	plan := programReconPlan(p)
	if !slices.Equal(plan.Domains, []string{"acme.example", "globex.example", "hooli-cdn.example",
		"initech.example", "umbrella.example"}) {
		t.Errorf("domains = %v; want every in-scope wildcard and root domain enumerated", plan.Domains)
	}
	if !slices.Equal(plan.Probes, []string{"203.0.113.9", "https://initech.example/app",
		"https://umbrella.example/api/", "initech.example"}) {
		t.Errorf("probes = %v; want every in-scope host and URL", plan.Probes)
	}
	if !slices.Equal(plan.CIDRs, []string{"192.0.2.0/24"}) {
		t.Errorf("CIDRs = %v; want only the in-scope range", plan.CIDRs)
	}
	if len(plan.Patterns) != 1 || plan.Patterns[0].Host != "*.hooli-cdn.example" ||
		plan.Patterns[0].Base != "hooli-cdn.example" || plan.Patterns[0].Path != "/static/" {
		t.Errorf("patterns = %+v; want the in-scope wildcard-host URL", plan.Patterns)
	}
}

// Root domains and root-host URLs are enumerated as well as probed, while a
// subdomain target or URL is never widened to its parent.
func TestReconRootDomainEnumeration(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name       string
		assetType  string
		identifier string
		domains    []string
		probes     []string
	}{
		{"root domain", scope.AssetDomain, "acme.example", []string{"acme.example"}, []string{"acme.example"}},
		{"root URL", scope.AssetURL, "https://acme.example/app", []string{"acme.example"}, []string{"https://acme.example/app"}},
		{"subdomain not widened", scope.AssetDomain, "api.acme.example", nil, []string{"api.acme.example"}},
		{"subdomain URL not widened", scope.AssetURL, "https://api.acme.example/v2", nil, []string{"https://api.acme.example/v2"}},
		{"wildcard unchanged", scope.AssetWildcard, "*.acme.example", []string{"acme.example"}, nil},
		{"wildcard-host URL unchanged", scope.AssetURL, "https://*.acme.example/static/*", []string{"acme.example"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plan := planRecon(scope.Targets(tt.assetType, tt.identifier), nil)
			if !slices.Equal(plan.Domains, tt.domains) {
				t.Errorf("domains = %v; want %v", plan.Domains, tt.domains)
			}
			if !slices.Equal(plan.Probes, tt.probes) {
				t.Errorf("probes = %v; want %v", plan.Probes, tt.probes)
			}
		})
	}
	// The chosen-target path uses the same rules.
	if domains, probes := exactReconTargets(scope.AssetDomain, scope.KindDomain, "acme.example"); !slices.Equal(domains, []string{"acme.example"}) ||
		!slices.Equal(probes, []string{"acme.example"}) {
		t.Errorf("root target = %v, %v; want enumerated and probed", domains, probes)
	}
	if domains, probes := exactReconTargets(scope.AssetURL, scope.KindURL, "https://api.acme.example/v2"); len(domains) != 0 ||
		!slices.Equal(probes, []string{"https://api.acme.example/v2"}) {
		t.Errorf("subdomain URL target = %v, %v; want probed only", domains, probes)
	}
}

// A whole-program job queued before the scope changed (or before root domains
// were enumerated) is planned again when the worker claims it, so it runs the
// program's current in-scope targets.
func TestReconClaimRefreshesProgramPlan(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"program": {"fake/acme"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-queued" {
		t.Fatalf("queue = %d, %q", res.StatusCode, res.Header.Get("Location"))
	}
	// While the job waits, the program gains a root domain and a root-host URL.
	e.fake.SetScope("acme",
		platform.ScopeEntry{PlatformID: "1", InScope: true, AssetType: scope.AssetWildcard, Identifier: "*.acme.example"},
		platform.ScopeEntry{PlatformID: "2", InScope: false, AssetType: scope.AssetURL, Identifier: "admin.acme.example"},
		platform.ScopeEntry{PlatformID: "4", InScope: true, AssetType: scope.AssetURL, Identifier: "https://api.acme.example/v2"},
		platform.ScopeEntry{PlatformID: "5", InScope: true, AssetType: scope.AssetDomain, Identifier: "initech.example"},
		platform.ScopeEntry{PlatformID: "6", InScope: true, AssetType: scope.AssetURL, Identifier: "https://umbrella.example/app"})
	if _, err := e.syncer.Poll(context.Background(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatalf("poll updated scope: %v", err)
	}
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim = %d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	if !slices.Equal(claim.Job.Targets, []string{"acme.example", "initech.example", "umbrella.example"}) {
		t.Errorf("targets = %v; want every current wildcard and root domain", claim.Job.Targets)
	}
	for _, want := range []string{"https://api.acme.example/v2", "initech.example", "https://umbrella.example/app"} {
		if !slices.Contains(claim.Job.Probes, want) {
			t.Errorf("probes = %v; missing %q", claim.Job.Probes, want)
		}
	}
	// The refreshed plan is what the job page and later reads show.
	res, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/"+itoa(claim.Job.ID), nil)
	var stored apiReconJob
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &stored) != nil ||
		!slices.Equal(stored.Targets, claim.Job.Targets) {
		t.Errorf("stored job = %s", body)
	}
}

// A queued program job carries everything it will run: the ranges the worker
// expands and the wildcard-host URL patterns it applies are in the claim the
// worker receives, not just the domains to enumerate and direct probes.
func TestReconJobCarriesRangesAndPatterns(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	e.fake.SetScope("acme",
		platform.ScopeEntry{PlatformID: "1", InScope: true, AssetType: scope.AssetWildcard, Identifier: "*.acme.example"},
		platform.ScopeEntry{PlatformID: "2", InScope: true, AssetType: scope.AssetCIDR, Identifier: "192.0.2.0/24"},
		platform.ScopeEntry{PlatformID: "3", InScope: true, AssetType: scope.AssetURL, Identifier: "https://*.acme-cdn.example/static/*"})
	if _, err := e.syncer.Poll(context.Background(), e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"programs": {"fake/acme"}, "next": {"/recon"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	_, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	job := claim.Job
	if !slices.Equal(job.Targets, []string{"acme-cdn.example", "acme.example"}) {
		t.Errorf("targets = %v; want both wildcard bases enumerated", job.Targets)
	}
	if len(job.Probes) != 0 { // the wildcard-host URL is a pattern, not a direct probe
		t.Errorf("probes = %v; want none for wildcard-host URLs", job.Probes)
	}
	if !slices.Equal(job.CIDRs, []string{"192.0.2.0/24"}) {
		t.Errorf("cidrs = %v; want the in-scope range for the worker", job.CIDRs)
	}
	if len(job.Patterns) != 1 || job.Patterns[0].Host != "*.acme-cdn.example" ||
		job.Patterns[0].Base != "acme-cdn.example" || job.Patterns[0].Path != "/static/" {
		t.Errorf("patterns = %+v; want the wildcard-host URL", job.Patterns)
	}
	if _, page := e.do(c, http.MethodGet, "/recon/"+itoa(job.ID), nil, nil); !strings.Contains(page, "IP ranges") ||
		!strings.Contains(page, "192.0.2.0/24") || !strings.Contains(page, "Wildcard URLs") ||
		!strings.Contains(page, "https://*.acme-cdn.example/static/") {
		t.Errorf("job page doesn't show the range and URL pattern")
	}
}

// The Results page lists every program's subdomains and newest probed
// hosts, and its raw buttons serve plain text across programs.
func TestResultsPageAndRawLists(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	ctx := context.Background()
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	for range 2 {
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		results, probes := []string{"api.acme.example", "www.acme.example"}, []apiReconProbe{{
			Line: "https://www.acme.example [200] [Acme] [nginx]", URL: "https://www.acme.example", Status: "200",
			Title: "Acme", Tech: "nginx"}}
		if claim.Job.Program.Handle == "evil" {
			results, probes = []string{"app.evil.example"}, []apiReconProbe{{
				Line: "https://app.evil.example [302] [Evil] [Caddy]", URL: "https://app.evil.example", Status: "302",
				Title: "Evil", Tech: "Caddy"}}
		}
		if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(claim.Job.ID)+"/complete",
			apiReconCompleteJSON{Worker: "wsl", ProbeResults: probes, Results: results}); res.StatusCode != http.StatusOK {
			t.Fatalf("complete = %d: %s", res.StatusCode, body)
		}
	}

	_, body := e.do(c, http.MethodGet, "/results", nil, nil)
	for _, want := range []string{"All results", "api.acme.example", "app.evil.example", "Acme Corp",
		`href="/api/v1/results"`, `href="/api/v1/results_httprobe"`, "data-select-all", "data-recon-collapse"} {
		if !strings.Contains(body, want) {
			t.Errorf("Results page lacks %q", want)
		}
	}
	_, body = e.do(c, http.MethodGet, "/results?tab=probe", nil, nil)
	for _, want := range []string{"https://www.acme.example", "https://app.evil.example", "Caddy", "recon-http-3"} {
		if !strings.Contains(body, want) {
			t.Errorf("probe results lack %q", want)
		}
	}

	acme, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	_, body = e.do(c, http.MethodGet, "/results?programs="+itoa(acme.ID), nil, nil)
	if !strings.Contains(body, "api.acme.example") || strings.Contains(body, "app.evil.example") {
		t.Error("the program filter didn't narrow the results")
	}

	_, body = e.do(c, http.MethodGet, "/api/v1/results", nil, nil)
	if strings.Count(body, "api.acme.example") != 1 || !strings.Contains(body, "app.evil.example") ||
		!strings.Contains(body, "www.acme.example") {
		t.Errorf("raw subdomains = %q", body)
	}
	_, body = e.do(c, http.MethodGet, "/api/v1/results_httprobe", nil, nil)
	if !strings.Contains(body, "https://www.acme.example [200]") || !strings.Contains(body, "https://app.evil.example [302]") {
		t.Errorf("raw hosts = %q", body)
	}
	res, _ = e.do(c, http.MethodGet, "/api/v1/results?download=1", nil, nil)
	if !strings.Contains(res.Header.Get("Content-Disposition"), "subdomains.txt") {
		t.Errorf("download header = %q", res.Header.Get("Content-Disposition"))
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), http.MethodGet, "/results", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only results page = %d", res.StatusCode)
	}
	if res, _ := doJSON(t, ro, http.MethodGet, "/api/v1/results", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only raw results = %d", res.StatusCode)
	}
}

// The Results page's probed hosts narrow by status class and sort by any
// column, blanks last; its subdomains sort by name and sighting.
func TestResultsFilterAndSort(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	for range 2 {
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		results := []string{"zeta.acme.example", "alpha.acme.example"}
		probes := []apiReconProbe{
			{URL: "https://www.acme.example", Status: "200", Title: "beta", IP: "192.0.2.2"},
			{URL: "https://app.acme.example", Status: "302", Title: "", IP: "192.0.2.10"},
			{URL: "https://old.acme.example", Status: "404", Title: "alpha", IP: "192.0.2.1"},
		}
		if claim.Job.Program.Handle == "evil" {
			results = []string{"gamma.evil.example"}
			probes = []apiReconProbe{{URL: "https://app.evil.example", Status: "500", Title: "gamma", IP: "198.51.100.7"}}
		}
		if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(claim.Job.ID)+"/complete",
			apiReconCompleteJSON{Worker: "wsl", Results: results, ProbeResults: probes}); res.StatusCode != http.StatusOK {
			t.Fatalf("complete = %d: %s", res.StatusCode, body)
		}
	}

	// A status chip leaves only that class, and switching tabs drops it.
	_, body := e.do(c, http.MethodGet, "/results?tab=probe&class=2", nil, nil)
	if !strings.Contains(body, "https://www.acme.example") || strings.Contains(body, "https://app.acme.example") {
		t.Error("class=2 didn't leave only the 200 host")
	}
	// Each chip counts the hosts it would leave, before the filter applies.
	for _, want := range []string{"All <span class=\"muted\">4</span>", "2xx <span class=\"muted\">1</span>",
		"5xx <span class=\"muted\">1</span>", "No answer <span class=\"muted\">0</span>"} {
		if !strings.Contains(body, want) {
			t.Errorf("class chips lack %q", want)
		}
	}
	if !strings.Contains(body, `class="fchip on" href="/results?tab=probe&#43;class=2"`) &&
		!strings.Contains(body, `class="fchip on" href="/results?class=2&amp;tab=probe"`) {
		t.Errorf("the 2xx chip isn't marked on: %s", body)
	}
	_, body = e.do(c, http.MethodGet, "/results?tab=probe&class=none", nil, nil)
	if strings.Contains(body, `class="mono probe-host"`) {
		t.Error("class=none showed hosts that have a status")
	}

	// Sorting by host puts app.evil ahead of www.acme; sorting by title
	// keeps the blank title last.
	_, body = e.do(c, http.MethodGet, "/results?tab=probe&sort=host", nil, nil)
	if a, b := strings.Index(body, "https://app.evil.example"), strings.Index(body, "https://www.acme.example"); a < 0 || b < 0 || a > b {
		t.Errorf("host order: app at %d, www at %d", a, b)
	}
	_, body = e.do(c, http.MethodGet, "/results?tab=probe&sort=title", nil, nil)
	if a, b := strings.Index(body, "https://app.acme.example"), strings.Index(body, "https://old.acme.example"); a < 0 || b < 0 || a < b {
		t.Errorf("blank title is not last: blank at %d, alpha at %d", a, b)
	}
	// Sorting a narrowed list keeps the class, and picking a class keeps the
	// order, so a reader can combine them.
	_, body = e.do(c, http.MethodGet, "/results?tab=probe&class=4&sort=host&dir=desc", nil, nil)
	for _, want := range []string{`class="fchip on" href="/results?class=4&amp;dir=desc&amp;sort=host&amp;tab=probe"`,
		`href="/results?dir=desc&amp;sort=host&amp;tab=probe"`} {
		if !strings.Contains(body, want) {
			t.Errorf("sorting lost the class or the chip lost the sort: %s", want)
		}
	}

	// Subdomains sort by name, either way.
	_, body = e.do(c, http.MethodGet, "/results?tab=subdomains&sort=subdomain&dir=desc", nil, nil)
	if a, b := strings.Index(body, "zeta.acme.example"), strings.Index(body, "alpha.acme.example"); a < 0 || b < 0 || a > b {
		t.Errorf("subdomain desc order: zeta at %d, alpha at %d", a, b)
	}
	// A column's header carries its sort arrow and the state screen readers
	// need.
	if !strings.Contains(body, `aria-sort="descending"`) || !strings.Contains(body, "Subdomain ▼") {
		t.Error("the sorted column has no arrow or aria-sort")
	}
}

// The Recon page counts each state, shows how long a run took, and queues a
// finished run's program again in one click without duplicating an active
// one.
func TestReconAgainAndStatusCounts(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	ctx := context.Background()
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"programs": {"fake/acme"}, "next": {"/recon"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	_, body := e.do(c, http.MethodGet, "/recon", nil, nil)
	if !strings.Contains(body, `queued <span class="muted" data-recon-total="queued">1</span>`) {
		t.Errorf("the queued count is missing: %s", body)
	}
	// The jobs list carries the Programs list's metric columns.
	for _, want := range []string{"plist-table cards recon-jobs", "Last 90 days",
		`data-label="HuntScore"`, `data-label="Total paid"`, `data-label="Avg bounty"`,
		`data-label="Paid · 90d"`, `data-label="Received · 90d"`, `data-label="Valid · 90d"`,
		`data-label="Response"`, `data-label="Assets"`, `data-label="Hunters"`,
		`data-label="New · 30d"`, `data-label="Requirements"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the jobs list lacks %q", want)
		}
	}

	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim=%d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	id := claim.Job.ID
	// While it runs, the jobs list shows for how long.
	_, body = e.do(c, http.MethodGet, "/recon", nil, nil)
	if !strings.Contains(body, `class="muted small rj-took">· `) {
		t.Errorf("a running job's duration is missing: %s", body)
	}
	if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(id)+"/complete",
		apiReconCompleteJSON{Worker: "wsl", Results: []string{"www.acme.example"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}
	_, body = e.do(c, http.MethodGet, "/recon", nil, nil)
	if !strings.Contains(body, `done <span class="muted" data-recon-total="done">1</span>`) || !strings.Contains(body, `/recon/`+itoa(id)+`/again`) {
		t.Errorf("the done job lacks its count or its run-again button: %s", body)
	}

	// Running it again queues one job for the same program.
	res, _ = e.do(c, http.MethodPost, "/recon/"+itoa(id)+"/again", nil, nil)
	if got := res.Header.Get("Location"); got != "/recon?msg=recon-queued" {
		t.Fatalf("run again = %q", got)
	}
	queued, _, err := e.store.ReconJobs(ctx, store.ReconJobFilter{Status: store.ReconQueued, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	orig, err := e.store.ReconJob(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 || queued[0].ProgramID != orig.ProgramID || queued[0].Kind != orig.Kind || queued[0].ID == id {
		t.Fatalf("queued again = %+v", queued)
	}
	// A second click while one is queued makes no duplicates.
	res, _ = e.do(c, http.MethodPost, "/recon/"+itoa(id)+"/again", nil, nil)
	if got := res.Header.Get("Location"); got != "/recon?err=recon-active" {
		t.Errorf("second run again = %q", got)
	}
}

// Pause all and per-job pause/resume hold queued and running runs without
// canceling them. A paused running job is reported to its worker's next
// heartbeat, and releasing a batch requeues only jobs that worker still has
// running; Stop all cancels paused jobs and Resume all requeues them.
func TestReconPauseResumeFlow(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue all = %d", res.StatusCode)
	}
	var jobs []apiReconJob
	for range 2 {
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		jobs = append(jobs, *claim.Job)
	}
	first, second := jobs[0], jobs[1]
	id := func(j apiReconJob) string { return itoa(j.ID) }
	status := func(jobID int64) string {
		t.Helper()
		_, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/"+itoa(jobID), nil)
		var j apiReconJob
		if err := json.Unmarshal([]byte(body), &j); err != nil {
			t.Fatal(err)
		}
		return j.Status
	}
	heartbeat := func(name string) apiReconHeartbeatReplyJSON {
		t.Helper()
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/worker", apiReconHeartbeatJSON{Name: name})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("heartbeat = %d: %s", res.StatusCode, body)
		}
		var reply apiReconHeartbeatReplyJSON
		if err := json.Unmarshal([]byte(body), &reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	control := func() reconControlJSON {
		t.Helper()
		_, body := doJSON(t, e, http.MethodGet, "/recon/control.json", nil)
		var ctl reconControlJSON
		if err := json.Unmarshal([]byte(body), &ctl); err != nil {
			t.Fatal(err)
		}
		return ctl
	}

	// The Recon page and a program's Subdomains tab offer per-job pause for
	// running jobs, and the job page offers Pause and Cancel.
	_, page := e.do(c, http.MethodGet, "/recon", nil, nil)
	for _, want := range []string{"Pause all", `data-recon-control-button="pause"`,
		`action="/recon/` + id(first) + `/pause"`, `action="/recon/` + id(first) + `/cancel"`,
		`data-recon-total="paused"`, `href="/recon?status=paused"`} {
		if !strings.Contains(page, want) {
			t.Errorf("Recon page lacks %q", want)
		}
	}
	_, page = e.do(c, http.MethodGet, "/recon/"+id(first), nil, nil)
	for _, want := range []string{`action="/recon/` + id(first) + `/pause"`, `action="/recon/` + id(first) + `/cancel"`} {
		if !strings.Contains(page, want) {
			t.Errorf("job page lacks %q", want)
		}
	}
	_, page = e.do(c, http.MethodGet, "/programs/"+first.Program.Platform+"/"+first.Program.Handle+"?tab=subdomains", nil, nil)
	if !strings.Contains(page, `action="/recon/`+id(first)+`/pause"`) {
		t.Error("program Subdomains tab lacks the pause control")
	}

	// Pause one running job. Its worker learns about it on the heartbeat and
	// the page offers Resume instead.
	res, _ := e.do(c, http.MethodPost, "/recon/"+id(first)+"/pause", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon/"+id(first)+"?msg=recon-paused-job" {
		t.Fatalf("pause job = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got := status(first.ID); got != store.ReconPaused {
		t.Fatalf("paused job status = %q", got)
	}
	_, page = e.do(c, http.MethodGet, "/recon/"+id(first), nil, nil)
	for _, want := range []string{`action="/recon/` + id(first) + `/resume"`, "This run is paused"} {
		if !strings.Contains(page, want) {
			t.Errorf("paused job page lacks %q", want)
		}
	}
	if reply := heartbeat("wsl"); !slices.Equal(reply.PausedJobs, []int64{first.ID}) || reply.Stop {
		t.Errorf("heartbeat after per-job pause = %+v; want paused [%d], not stopped", reply, first.ID)
	}
	if reply := heartbeat("other"); len(reply.PausedJobs) != 0 {
		t.Errorf("other worker heartbeat = %+v; want no paused jobs", reply)
	}
	if res, _ := e.do(c, http.MethodPost, "/recon/"+id(first)+"/pause", nil, nil); res.Header.Get("Location") != "/recon/"+id(first)+"?err=recon-not-pauseable" {
		t.Errorf("second pause = %q; want the not-pauseable message", res.Header.Get("Location"))
	}

	// Releasing the batch requeues only jobs that worker still has running;
	// the paused job stays paused, and another worker can't release it.
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/release",
		apiReconReleaseJSON{Worker: "other", IDs: []int64{first.ID, second.ID}}); res.StatusCode != http.StatusOK {
		t.Fatalf("release by other = %d %s", res.StatusCode, body)
	}
	if got := status(second.ID); got != store.ReconRunning {
		t.Errorf("second job after other worker release = %q; want running", got)
	}
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/release",
		apiReconReleaseJSON{Worker: "wsl", IDs: []int64{first.ID, second.ID}}); res.StatusCode != http.StatusOK {
		t.Fatalf("release = %d %s", res.StatusCode, body)
	}
	if got := status(first.ID); got != store.ReconPaused {
		t.Errorf("paused job after release = %q; want paused", got)
	}
	if got := status(second.ID); got != store.ReconQueued {
		t.Errorf("running job after release = %q; want queued", got)
	}
	_, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil || claim.Job.ID != second.ID {
		t.Fatalf("claim after release = %s; want job %d", body, second.ID)
	}
	if res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/release", apiReconReleaseJSON{}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("release without worker = %d %s; want 400", res.StatusCode, body)
	}

	// Resuming one paused job queues it again and clears the paused set.
	res, _ = e.do(c, http.MethodPost, "/recon/"+id(first)+"/resume", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon/"+id(first)+"?msg=recon-resumed-job" {
		t.Fatalf("resume job = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got := status(first.ID); got != store.ReconQueued {
		t.Fatalf("resumed job status = %q; want queued", got)
	}
	if reply := heartbeat("wsl"); len(reply.PausedJobs) != 0 || reply.Stop {
		t.Errorf("heartbeat after resume = %+v; want no paused jobs", reply)
	}
	if res, _ := e.do(c, http.MethodPost, "/recon/"+id(first)+"/resume", nil, nil); res.Header.Get("Location") != "/recon/"+id(first)+"?err=recon-not-paused" {
		t.Errorf("second resume = %q; want the not-paused message", res.Header.Get("Location"))
	}

	// Pause all holds both the queued job and the running one, shows them
	// under the paused filter, and reports the running one to the worker.
	res, _ = e.do(c, http.MethodPost, "/recon/pause", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-paused" {
		t.Fatalf("pause all = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	for _, jobID := range []int64{first.ID, second.ID} {
		if got := status(jobID); got != store.ReconPaused {
			t.Errorf("job %d after pause all = %q; want paused", jobID, got)
		}
	}
	if ctl := control(); ctl.Paused != 2 || ctl.Queued != 0 || ctl.Running != 0 || !ctl.Stopped {
		t.Errorf("control after pause all = %+v; want two paused and stopped", ctl)
	}
	if reply := heartbeat("wsl"); !reply.Stop || !slices.Equal(reply.PausedJobs, []int64{second.ID}) {
		t.Errorf("heartbeat after pause all = %+v; want stop with the running job paused", reply)
	}
	_, page = e.do(c, http.MethodGet, "/recon?status=paused", nil, nil)
	if !strings.Contains(page, "Pause all") || !strings.Contains(page, `data-recon-total="paused"`) ||
		!strings.Contains(page, id(first)) || !strings.Contains(page, id(second)) {
		t.Error("paused filter lacks the paused jobs or controls")
	}

	// Stop all cancels paused jobs too; Resume all puts them back.
	res, _ = e.do(c, http.MethodPost, "/recon/stop", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-stopped" {
		t.Fatalf("stop all = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	for _, jobID := range []int64{first.ID, second.ID} {
		if got := status(jobID); got != store.ReconCanceled {
			t.Errorf("job %d after stop all = %q; want canceled", jobID, got)
		}
	}
	res, _ = e.do(c, http.MethodPost, "/recon/resume", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/recon?msg=recon-resumed" {
		t.Fatalf("resume all = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	for _, jobID := range []int64{first.ID, second.ID} {
		if got := status(jobID); got != store.ReconQueued {
			t.Errorf("job %d after resume all = %q; want queued", jobID, got)
		}
	}
	if reply := heartbeat("wsl"); reply.Stop {
		t.Errorf("heartbeat after resume all still stops: %+v", reply)
	}

	// Resuming one paused job clears the global stop request; other paused
	// jobs stay paused until resumed individually or by Resume all.
	if res, _ := e.do(c, http.MethodPost, "/recon/pause", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second pause all = %d", res.StatusCode)
	}
	if res, _ := e.do(c, http.MethodPost, "/recon/"+id(first)+"/resume", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("per-job resume while stopped = %d", res.StatusCode)
	}
	if ctl := control(); ctl.Queued != 1 || ctl.Paused != 1 || ctl.Stopped {
		t.Errorf("control after per-job resume = %+v; want one queued, one paused, not stopped", ctl)
	}
	if got := status(first.ID); got != store.ReconQueued {
		t.Errorf("resumed job = %q; want queued", got)
	}
	if got := status(second.ID); got != store.ReconPaused {
		t.Errorf("other paused job = %q; want paused", got)
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	for _, path := range []string{"/recon/pause", "/recon/" + id(first) + "/pause", "/recon/" + id(first) + "/resume"} {
		if res, _ := ro.do(ro.client(), http.MethodPost, path, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("read-only %s = %d; want 404", path, res.StatusCode)
		}
	}
	if res, _ := doJSON(t, ro, http.MethodPost, "/api/v1/recon/jobs/release",
		apiReconReleaseJSON{Worker: "wsl", IDs: []int64{1}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only release API = %d; want 404", res.StatusCode)
	}
}

// A worker's terminal lines are stored per job, read in cursor pages, shown
// on the job page with escaping, and downloadable; shared batch lines appear
// on every job's page. Invalid input is refused and a read-only copy has no
// terminal API.
func TestReconTerminalLogsAPIAndPage(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	if res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"all": {"1"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue all = %d", res.StatusCode)
	}
	var ids []int64
	for range 2 {
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("claim = %d: %s", res.StatusCode, body)
		}
		var claim apiReconClaimJSON
		if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
			t.Fatalf("claim = %s", body)
		}
		ids = append(ids, claim.Job.ID)
	}
	first, second := ids[0], ids[1]

	// Bad batches are refused before anything is stored.
	good := apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{{
		Source: "worker", Kind: "log", Text: "line", JobIDs: []int64{first}}}}
	many := apiReconLogAppendJSON{Worker: "wsl"}
	for range reconLogMaxEntries + 1 {
		many.Entries = append(many.Entries, good.Entries[0])
	}
	bad := []struct {
		name string
		body apiReconLogAppendJSON
	}{
		{"no worker", apiReconLogAppendJSON{Entries: good.Entries}},
		{"bad source", apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{{Source: "nmap", Kind: "log", Text: "x", JobIDs: []int64{first}}}}},
		{"bad kind", apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{{Source: "worker", Kind: "debug", Text: "x", JobIDs: []int64{first}}}}},
		{"no jobs", apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{{Source: "worker", Kind: "log", Text: "x"}}}},
		{"negative job", apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{{Source: "worker", Kind: "log", Text: "x", JobIDs: []int64{-1}}}}},
		{"too many lines", many},
	}
	for _, tt := range bad {
		res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/logs", tt.body)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400: %s", tt.name, res.StatusCode, body)
		}
	}

	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/logs", apiReconLogAppendJSON{Worker: "wsl", Entries: []apiReconLogAppendEntry{
		{At: at, Source: "subfinder", Kind: "command", Text: "subfinder -v -nc -d acme.example", JobIDs: []int64{first, second}},
		{At: at.Add(time.Second), Source: "subfinder", Kind: "stderr", Text: "\x1b[92m[DBG]\x1b[0m found\x00 one\nnext", JobIDs: []int64{first, second, 99999}},
		{At: at.Add(2 * time.Second), Source: "worker", Kind: "log", Text: "<script>alert(1)</script> & done", JobIDs: []int64{first}},
		{At: at.Add(3 * time.Second), Source: "httpx", Kind: "stderr", Text: " \x00\r\n", JobIDs: []int64{first}},
	}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("append logs = %d: %s", res.StatusCode, body)
	}
	var stored apiReconLogsStoredJSON
	if err := json.Unmarshal([]byte(body), &stored); err != nil || stored.Stored != 3 {
		t.Fatalf("append logs = %s; want 3 stored", body)
	}

	// Cursor pages, oldest first, with the shared lines on both jobs.
	read := func(jobID int64, query string) apiReconLogListJSON {
		t.Helper()
		res, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/"+itoa(jobID)+"/logs"+query, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("read logs %s = %d: %s", query, res.StatusCode, body)
		}
		var page apiReconLogListJSON
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	page := read(first, "?limit=1")
	if page.JobID != first || page.Total != 3 || !page.HasMore || len(page.Logs) != 1 ||
		page.Logs[0].Text != "subfinder -v -nc -d acme.example" || page.Logs[0].Source != "subfinder" ||
		page.Logs[0].Kind != "command" || !page.Logs[0].At.Equal(at) || page.Next != page.Logs[0].ID {
		t.Fatalf("first log page = %+v", page)
	}
	page = read(first, "?limit=1&after="+strconv.FormatInt(page.Next, 10))
	if page.Total != 3 || !page.HasMore || len(page.Logs) != 1 ||
		page.Logs[0].Text != "[DBG] found one next" || page.Logs[0].Kind != "stderr" {
		t.Fatalf("second log page = %+v", page)
	}
	page = read(first, "?after="+strconv.FormatInt(page.Next, 10))
	if page.Total != 3 || page.HasMore || len(page.Logs) != 1 ||
		page.Logs[0].Text != "<script>alert(1)</script> & done" {
		t.Fatalf("last log page = %+v", page)
	}
	shared := read(second, "")
	if shared.Total != 2 || len(shared.Logs) != 2 || shared.Logs[0].Text != "subfinder -v -nc -d acme.example" ||
		shared.Logs[1].Text != "[DBG] found one next" {
		t.Fatalf("shared batch logs = %+v; want both shared lines", shared)
	}

	// Bad cursors and unknown jobs are refused; a read-only copy refuses both
	// log operations.
	if res, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/"+itoa(first)+"/logs?after=-1", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("negative after = %d %s; want 400", res.StatusCode, body)
	}
	if res, body := doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/999999/logs", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing job logs = %d %s; want 404", res.StatusCode, body)
	}
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, body := doJSON(t, ro, http.MethodPost, "/api/v1/recon/logs", good); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only append logs = %d %s; want 404", res.StatusCode, body)
	}
	if res, body := doJSON(t, ro, http.MethodGet, "/api/v1/recon/jobs/"+itoa(first)+"/logs", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only read logs = %d %s; want 404", res.StatusCode, body)
	}
	if res, _ := ro.do(ro.client(), http.MethodGet, "/recon/"+itoa(first)+"/logs.txt", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only log download = %d; want 404", res.StatusCode)
	}

	// The job page renders the terminal with the stored lines escaped and the
	// live controls the script wires up.
	_, html := e.do(c, http.MethodGet, "/recon/"+itoa(first), nil, nil)
	for _, want := range []string{
		`data-recon-terminal`, `data-recon-job-log="` + itoa(first) + `"`, `data-recon-job-status="running"`,
		`data-recon-log-live="1"`, `data-term-filter="worker"`, `data-term-filter="subfinder"`,
		`data-term-filter="httpx"`, `data-term-autoscroll`, `data-term-copy`, `data-term-clear`,
		`data-term-refresh`, `role="log"`, `aria-live="polite"`, `term-kind-command`, `term-prompt`,
		`data-log-source="subfinder"`, `<span class="term-text">subfinder -v -nc -d acme.example</span>`,
		`&lt;script&gt;alert(1)&lt;/script&gt; &amp; done`, `href="/recon/` + itoa(first) + `/logs.txt"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("job page lacks %q", want)
		}
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Error("job page rendered stored terminal text as HTML")
	}

	// The download is plain text with timestamps, sources and $ commands.
	res, body = e.do(c, http.MethodGet, "/recon/"+itoa(first)+"/logs.txt", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(res.Header.Get("Content-Disposition"), "_terminal.log") {
		t.Fatalf("log download = %d %v", res.StatusCode, res.Header)
	}
	for _, want := range []string{
		"[2026-12-01 09:00:00] [subfinder] $ subfinder -v -nc -d acme.example\n",
		"[2026-12-01 09:00:01] [subfinder] [DBG] found one next\n",
		"[2026-12-01 09:00:02] [worker] <script>alert(1)</script> & done\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("log download lacks %q; got:\n%s", want, body)
		}
	}
}

// A probe row for a failed attempt is stored, counted, shown in the probe
// lists as FAILED, matched by the "No answer" filter, and exported with
// the other httpx lines.
func TestReconFailedProbeRows(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	res, _ := e.do(c, http.MethodPost, "/recon/start", url.Values{"program": {"fake/acme"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue = %d", res.StatusCode)
	}
	_, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	jobID := claim.Job.ID
	if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(jobID)+"/complete", apiReconCompleteJSON{
		Worker: "wsl", Results: []string{"dead.acme.example", "live.acme.example"},
		ProbeResults: []apiReconProbe{
			{Line: "https://dead.acme.example [FAILED]", URL: "https://dead.acme.example", Status: "FAILED"},
			{Line: "https://live.acme.example [200] [Live] [nginx]", URL: "https://live.acme.example", Status: "200", Title: "Live", Tech: "nginx"},
		},
	}); res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	_, body = doJSON(t, e, http.MethodGet, "/api/v1/recon/jobs/"+itoa(jobID), nil)
	var job apiReconJob
	if err := json.Unmarshal([]byte(body), &job); err != nil {
		t.Fatal(err)
	}
	if job.ProbeCount != 2 {
		t.Errorf("probe_count = %d, want 2 (answered and failed)", job.ProbeCount)
	}

	_, page := e.do(c, http.MethodGet, "/recon/"+itoa(jobID), nil, nil)
	for _, want := range []string{"https://dead.acme.example", "FAILED", "https://live.acme.example", "No answer"} {
		if !strings.Contains(page, want) {
			t.Errorf("job page lacks %q", want)
		}
	}

	_, page = e.do(c, http.MethodGet, "/results?tab=probe", nil, nil)
	for _, want := range []string{"https://dead.acme.example", `recon-http-none">FAILED`, "https://live.acme.example",
		`No answer <span class="muted">1</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("Results probe list lacks %q", want)
		}
	}
	_, page = e.do(c, http.MethodGet, "/results?tab=probe&class=none", nil, nil)
	if !strings.Contains(page, "https://dead.acme.example") || strings.Contains(page, "https://live.acme.example") {
		t.Error("class=none didn't isolate the failed probe")
	}
	_, body = e.do(c, http.MethodGet, "/api/v1/results_httprobe", nil, nil)
	if !strings.Contains(body, "https://dead.acme.example [FAILED]") || !strings.Contains(body, "https://live.acme.example [200]") {
		t.Errorf("raw probe list = %q", body)
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(jobID)+"/probe.txt", nil, nil)
	if !strings.Contains(body, "https://dead.acme.example [FAILED]") {
		t.Errorf("probe download lacks the failed line: %q", body)
	}
}
