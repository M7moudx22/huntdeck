package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/store"
)

// One run's screenshots and stored responses are served from the worker's
// output directory mounted read-only, and only from inside the program's
// own directory.
func TestReconProbeFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "fake", "acme", "output")
	for _, d := range []string{"screenshot/www.acme.example", "response/www.acme.example"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	png := []byte("\x89PNG\r\n\x1a\nnot really")
	if err := os.WriteFile(filepath.Join(dir, "screenshot/www.acme.example/x_1.png"), png, 0o644); err != nil {
		t.Fatal(err)
	}
	const response = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nhello\n"
	if err := os.WriteFile(filepath.Join(dir, "response/www.acme.example/x_1.txt"), []byte(response), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A page Chrome can't load leaves a 0-byte screenshot; it isn't served,
	// nor is a host directory holding only empty ones.
	if err := os.WriteFile(filepath.Join(dir, "screenshot", "empty.png"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "screenshot", "empty.acme.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "screenshot", "empty.acme.example", "zero.png"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A host whose own screenshot is empty but whose directory has an earlier
	// run's capture falls back to it.
	if err := os.MkdirAll(filepath.Join(dir, "screenshot", "fallback.acme.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"old.png", "newer.png"} {
		if err := os.WriteFile(filepath.Join(dir, "screenshot", "fallback.acme.example", name), png, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	e := newTestEnv(t, func(d *Deps) { d.ReconFiles = root })
	c := e.client()
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("queue = %d: %s", res.StatusCode, body)
	}
	_, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	job := claim.Job
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(job.ID)+"/complete", apiReconCompleteJSON{
		Worker: "wsl", OutputPath: "/out/1_program_subs.txt", ProbePath: "/out/1_program_subs_httpx.txt",
		Results: []string{"www.acme.example"},
		ProbeResults: []apiReconProbe{
			{Line: "https://www.acme.example [200] [Example] [nginx] [192.0.2.10]", URL: "https://www.acme.example", Status: "200",
				Title: "Example", Tech: "nginx", IP: "192.0.2.10", Length: "1256", Server: "nginx",
				CNAME:      "www.acme.example.cdn.example",
				Screenshot: "output/screenshot/www.acme.example/x_1.png",
				Response:   "output/response/www.acme.example/x_1.txt"},
			{URL: "https://traversal.acme.example", Status: "200", Screenshot: "../secret.txt"},
			{URL: "https://empty.acme.example", Status: "200", Screenshot: "output/screenshot/empty.png"},
			{URL: "https://escape.acme.example", Status: "200", Response: "../secret.txt"},
			{URL: "https://fallback.acme.example", Status: "200", Screenshot: "output/screenshot/fallback.acme.example/empty.png"},
		}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID), nil, nil)
	for _, want := range []string{"Example", "nginx", "192.0.2.10", "1256", "www.acme.example.cdn.example",
		">Port<", ">443<", "/probe/0/shot", "/probe/0/response", "probe-slides", "probe-slides-next"} {
		if !strings.Contains(body, want) {
			t.Errorf("job page lacks %q", want)
		}
	}
	// The screenshot preview sits on the port and on every value column, but
	// not the host, which opens the stored response instead.
	if strings.Contains(body, `class="mono probe-host" data-probe-shot`) {
		t.Error("the host still carries the screenshot preview")
	}
	for _, cell := range []string{`class="probe-shot" data-probe-shot`, `class="probe-title" data-probe-shot`,
		`class="probe-tech" data-probe-shot`, `class="num probe-len" data-probe-shot`,
		`class="mono probe-server" data-probe-shot`, `class="mono probe-cname" data-probe-shot`,
		`class="mono probe-ip" data-probe-shot`} {
		if !strings.Contains(body, cell) {
			t.Errorf("%s lacks the screenshot preview", cell)
		}
	}
	// Every captured host also has a visible thumbnail link that opens the
	// raw image if JavaScript is unavailable.
	thumb := `class="probe-thumb" href="/recon/` + itoa(job.ID) + `/probe/0/shot"`
	if !strings.Contains(body, thumb) {
		t.Errorf("job page lacks its screenshot thumbnail link %s", thumb)
	}
	if res, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/0/shot", nil, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("screenshot = %d: %s", res.StatusCode, body)
	} else if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "image/png") {
		t.Errorf("screenshot type = %q", ct)
	}
	if res, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/0/response", nil, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("response = %d: %s", res.StatusCode, body)
	} else if body != response {
		t.Errorf("response = %q", body)
	}
	// A path that escapes the program's directory is refused, not served.
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/1/shot", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("escaping screenshot = %d; want 404", res.StatusCode)
	}
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/9/response", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing response = %d; want 404", res.StatusCode)
	}
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/9/response", nil, nil); res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("missing response Cache-Control = %q; want no-store", res.Header.Get("Cache-Control"))
	}
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/2/shot", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("empty screenshot = %d; want 404", res.StatusCode)
	} else if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("missing screenshot Cache-Control = %q; want no-store", res.Header.Get("Cache-Control"))
	}
	// A host's directory supplies a preview when its own file is empty.
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID), nil, nil)
	if !strings.Contains(body, "/probe/4/shot") {
		t.Error("a host with an earlier capture has no preview")
	}
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/4/shot", nil, nil); res.StatusCode != http.StatusOK {
		t.Errorf("fallback screenshot = %d; want 200", res.StatusCode)
	}
	if res, _ = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"/probe/3/response", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("escaping response = %d; want 404", res.StatusCode)
	}

	// Searching inside the stored responses takes a word or a regex.
	for _, q := range []string{"rq=hello", "rq=HELLO", "rq=hello%20text", "rq=h.llo&regex=1"} {
		_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"?"+q, nil, nil)
		if n := strings.Count(body, `class="mono probe-host"`); n != 1 {
			t.Errorf("%s: %d hosts, want 1", q, n)
		}
	}
	for _, q := range []string{"rq=nothing-matches", "rq=hello%20missing"} {
		_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"?"+q, nil, nil)
		if n := strings.Count(body, `class="mono probe-host"`); n != 0 {
			t.Errorf("%s: %d hosts, want 0", q, n)
		}
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"?rq=nothing-matches", nil, nil)
	if !strings.Contains(body, "No stored response matches") {
		t.Error("no-match search lacks its message")
	}
	_, body = e.do(c, http.MethodGet, "/recon/"+itoa(job.ID)+"?rq=%28&regex=1", nil, nil)
	if !strings.Contains(body, "valid regular expression") {
		t.Error("an invalid regex isn't reported")
	}
}

// A run's probe lists 100 hosts a page: page one has Next, page two the
// last host and Previous.
func TestReconProbePaging(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("queue = %d: %s", res.StatusCode, body)
	}
	_, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	probes := make([]apiReconProbe, 101)
	for i := range probes {
		host := "h" + itoa(int64(i)) + ".acme.example"
		probes[i] = apiReconProbe{Line: "https://" + host + " [200]", URL: "https://" + host, Status: "200"}
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(claim.Job.ID)+"/complete", apiReconCompleteJSON{
		Worker: "wsl", OutputPath: "/out/1_program_subs.txt", ProbePath: "/out/1_program_subs_httpx.txt",
		Results: []string{"h0.acme.example"}, ProbeResults: probes})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	_, body = e.do(e.client(), http.MethodGet, "/recon/"+itoa(claim.Job.ID), nil, nil)
	if n := strings.Count(body, `class="mono probe-host"`); n != 100 {
		t.Errorf("first page has %d hosts, want 100", n)
	}
	if !strings.Contains(body, "hpage=2") {
		t.Error("first page has no Next link")
	}
	_, body = e.do(e.client(), http.MethodGet, "/recon/"+itoa(claim.Job.ID)+"?hpage=2", nil, nil)
	if n := strings.Count(body, `class="mono probe-host"`); n != 1 {
		t.Errorf("second page has %d hosts, want 1", n)
	}
	if !strings.Contains(body, "hpage=1") {
		t.Error("second page has no Previous link")
	}
}

// Every probe header sorts its column either way: status by default, hosts
// and text alphabetically, lengths and ports as numbers.
func TestReconProbeSorting(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("queue = %d: %s", res.StatusCode, body)
	}
	_, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+itoa(claim.Job.ID)+"/complete", apiReconCompleteJSON{
		Worker: "wsl", OutputPath: "/out/1_program_subs.txt", ProbePath: "/out/1_program_subs_httpx.txt",
		Results: []string{"a.acme.example"},
		ProbeResults: []apiReconProbe{
			{URL: "https://c.acme.example", Status: "500", Length: "10", Title: "c"},
			{URL: "http://a.acme.example:8080", Status: "200", Length: "300", Title: "a"},
			{URL: "https://b.acme.example", Status: "301", Length: "20", Title: "b"},
		}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}
	urls := map[string]string{
		"a": "http://a.acme.example:8080",
		"b": "https://b.acme.example",
		"c": "https://c.acme.example",
	}
	tests := []struct {
		query string
		want  []string
	}{
		{"", []string{"a", "b", "c"}}, // status, then httpx's order
		{"?sort=status&dir=desc", []string{"c", "b", "a"}},
		{"?sort=host&dir=asc", []string{"a", "b", "c"}},
		{"?sort=host&dir=desc", []string{"c", "b", "a"}},
		{"?sort=length&dir=desc", []string{"a", "b", "c"}},
		{"?sort=length", []string{"c", "b", "a"}},
		{"?sort=port", []string{"b", "c", "a"}},
	}
	for _, tt := range tests {
		_, body = e.do(c, http.MethodGet, "/recon/"+itoa(claim.Job.ID)+tt.query, nil, nil)
		last := -1
		for _, k := range tt.want {
			i := strings.Index(body, urls[k])
			if i < 0 {
				t.Fatalf("%s: %s is missing", tt.query, k)
			}
			if i < last {
				t.Errorf("%s: %s is out of order", tt.query, k)
			}
			last = i
		}
	}
}

// Turning a column around doesn't lift its blanks to the top: missing
// titles, lengths and CNAMEs stay at the bottom both ways.
func TestSortProbesBlanksLast(t *testing.T) {
	t.Parallel()
	base := []store.ReconProbe{
		{Seq: 0, URL: "https://a.example", Status: "200", Title: "b", Length: "30", CNAME: "a.cdn.example"},
		{Seq: 1, URL: "https://b.example", Status: "404", Title: "", Length: "", CNAME: ""},
		{Seq: 2, URL: "https://c.example", Status: "301", Title: "a", Length: "10", CNAME: "c.cdn.example"},
	}
	for _, key := range []string{"title", "length", "cname"} {
		for _, dir := range []string{"asc", "desc"} {
			ps := append([]store.ReconProbe(nil), base...)
			sortProbes(ps, key, dir)
			if last := ps[len(ps)-1]; last.Seq != 1 {
				t.Errorf("%s %s: blank row %d is last, want 1", key, dir, last.Seq)
			}
			if ps[0].Seq == ps[1].Seq || ps[1].Seq == ps[2].Seq {
				t.Errorf("%s %s: rows repeat: %v", key, dir, ps)
			}
		}
	}
}

// The slideshow's list covers the whole run, one entry per host, and the
// global Results page links a host to its stored response the same way the
// run page does.
func TestReconShotsListAndResultsLinks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "fake", "acme", "output")
	png := []byte("\x89PNG\r\n\x1a\nnot really")
	for _, host := range []string{"www.acme.example", "other.acme.example"} {
		if err := os.MkdirAll(filepath.Join(dir, "screenshot", host), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "screenshot", host, "x_1.png"), png, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "response", "www.acme.example"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "response", "www.acme.example", "x_1.txt"), []byte("HTTP/1.1 200 OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	e := newTestEnv(t, func(d *Deps) { d.ReconFiles = root })
	c := e.client()
	doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim=%d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	id := itoa(claim.Job.ID)
	// Two schemes of one host are one screenshot, not two.
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+id+"/complete", apiReconCompleteJSON{
		Worker: "wsl", OutputPath: "/out/1_program_subs.txt", ProbePath: "/out/1_program_subs_httpx.txt",
		Results: []string{"www.acme.example", "other.acme.example"},
		ProbeResults: []apiReconProbe{
			{URL: "https://www.acme.example", Status: "200", Screenshot: "output/screenshot/www.acme.example/x_1.png",
				Response: "output/response/www.acme.example/x_1.txt"},
			{URL: "http://www.acme.example", Status: "200"},
			{URL: "https://other.acme.example", Status: "200"},
		}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	res, body = e.do(c, http.MethodGet, "/recon/"+id+"/shots.json", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("shots.json = %d: %s", res.StatusCode, body)
	}
	var list []reconShotJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("shots.json = %s", body)
	}
	if len(list) != 2 {
		t.Fatalf("shots = %v; want one entry per host", list)
	}
	if list[0].Src != "/recon/"+id+"/probe/0/shot" || list[0].Label != "https://www.acme.example" {
		t.Errorf("first shot = %+v", list[0])
	}
	// The host filter narrows the list like the table.
	_, body = e.do(c, http.MethodGet, "/recon/"+id+"/shots.json?hq=other", nil, nil)
	list = nil
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 {
		t.Fatalf("filtered shots = %s", body)
	}

	// The Results page's host opens its response and previews its screenshot
	// from the other columns, exactly as the run page does.
	res, body = e.do(c, http.MethodGet, "/results?tab=probe", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("results = %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(body, `data-probe-response="/recon/`+id+`/probe/0/response"`) {
		t.Errorf("Results page host has no response link")
	}
	if !strings.Contains(body, `class="probe-thumb" href="/recon/`+id+`/probe/0/shot"`) {
		t.Errorf("Results page has no screenshot thumbnail link")
	}
	if strings.Contains(body, `class="mono probe-host" data-probe-shot`) {
		t.Error("the Results page host still carries the screenshot preview")
	}
	if !strings.Contains(body, `id="probe-response-note"`) || !strings.Contains(body, "Use ← and → for the HTTP responses on this page") {
		t.Errorf("Results page has no response keyboard hint")
	}
	if !strings.Contains(body, `id="probe-response-count"`) {
		t.Errorf("Results page has no response position count")
	}
	for _, want := range []string{`id="probe-response"`, `id="probe-slides"`, `id="probe-slides-zoom-in"`, `id="probe-shot-pop"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the Results page lacks %q", want)
		}
	}
	if res, body = e.do(c, http.MethodGet, "/recon/"+id+"/probe/0/response", nil, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("response = %d: %s", res.StatusCode, body)
	}
}

// A run's probe list narrows by status class (with counts) and to the hosts
// this run captured, and every row links to the live host.
func TestReconProbeClassAndCaptureFilters(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim=%d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	id := itoa(claim.Job.ID)
	res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+id+"/complete", apiReconCompleteJSON{
		Worker: "wsl", ProbeResults: []apiReconProbe{
			{URL: "https://ok.acme.example", Status: "200", Title: "ok", Screenshot: "output/screenshot/ok.acme.example/x.png"},
			{URL: "https://moved.acme.example", Status: "301", Title: "moved"},
			{URL: "https://gone.acme.example", Status: "404", Title: "gone"},
			{URL: "https://bare.acme.example", Status: "", Title: "bare"},
		}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	// The unfiltered page offers a chip per class with what it would leave.
	_, body = e.do(e.client(), http.MethodGet, "/recon/"+id, nil, nil)
	for _, want := range []string{"Captured", "2xx <span class=\"muted\">1</span>", "3xx <span class=\"muted\">1</span>",
		"4xx <span class=\"muted\">1</span>", "No answer <span class=\"muted\">1</span>",
		`class="icon-btn probe-visit" href="https://ok.acme.example"`} {
		if !strings.Contains(body, want) {
			t.Errorf("probe page lacks %q", want)
		}
	}

	cases := map[string]string{
		"class=2":    "https://ok.acme.example",
		"class=3":    "https://moved.acme.example",
		"class=4":    "https://gone.acme.example",
		"class=none": "https://bare.acme.example",
	}
	for q, host := range cases {
		_, body = e.do(e.client(), http.MethodGet, "/recon/"+id+"?"+q, nil, nil)
		if n := strings.Count(body, `class="mono probe-host"`); n != 1 {
			t.Errorf("%s: %d hosts, want 1", q, n)
			continue
		}
		if !strings.Contains(body, host) {
			t.Errorf("%s doesn't show %s", q, host)
		}
	}
	_, body = e.do(e.client(), http.MethodGet, "/recon/"+id+"?captured=1", nil, nil)
	if n := strings.Count(body, `class="mono probe-host"`); n != 1 || !strings.Contains(body, "https://ok.acme.example") {
		t.Errorf("captured filter shows %d rows, want the one capture", n)
	}
	// A filter with no hosts says so rather than showing the unfiltered list.
	_, body = e.do(e.client(), http.MethodGet, "/recon/"+id+"?class=5", nil, nil)
	if strings.Contains(body, `class="mono probe-host"`) {
		t.Error("a filter with no matches still shows hosts")
	}
}

// View all list puts every host of a run on one page instead of 100 per
// page, and goes back to paging on request.
func TestReconProbeViewAllList(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	program := filepath.Join(root, "fake", "acme")
	for _, dir := range []string{
		filepath.Join(program, "output", "screenshot", "h0.acme.example"),
		filepath.Join(program, "output", "response", "h0.acme.example"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(program, "output", "screenshot", "h0.acme.example", "one.png"),
		[]byte("\x89PNG\r\n\x1a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(program, "output", "response", "h0.acme.example", "one.txt"),
		[]byte("HTTP/1.1 200 OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The worker's indexes, which the all-hosts view reads once instead of
	// statting a file per row.
	if err := os.WriteFile(filepath.Join(program, "output", "screenshot", "index_screenshot.txt"),
		[]byte("h0.acme.example/one.png https://h0.acme.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(program, "output", "response", "index.txt"),
		[]byte("h0.acme.example/one.txt https://h0.acme.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, func(d *Deps) { d.ReconFiles = root })
	doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	res, body := doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "wsl"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("claim=%d: %s", res.StatusCode, body)
	}
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim = %s", body)
	}
	id := itoa(claim.Job.ID)
	probes := make([]apiReconProbe, 0, 105)
	for i := range 105 {
		probes = append(probes, apiReconProbe{URL: "https://h" + itoa(int64(i)) + ".acme.example", Status: "200"})
	}
	if res, body = doJSON(t, e, http.MethodPost, "/api/v1/recon/jobs/"+id+"/complete",
		apiReconCompleteJSON{Worker: "wsl", ProbeResults: probes}); res.StatusCode != http.StatusOK {
		t.Fatalf("complete = %d: %s", res.StatusCode, body)
	}

	_, body = e.do(e.client(), http.MethodGet, "/recon/"+id, nil, nil)
	if n := strings.Count(body, `class="mono probe-host"`); n != 100 {
		t.Errorf("the paged list shows %d hosts, want 100", n)
	}
	if !strings.Contains(body, `href="/recon/`+id+`?all=1"`) {
		t.Error("the paged list has no View all list button")
	}
	_, body = e.do(e.client(), http.MethodGet, "/recon/"+id+"?all=1", nil, nil)
	if n := strings.Count(body, `class="mono probe-host"`); n != 105 {
		t.Errorf("the all list shows %d hosts, want 105", n)
	}
	for _, want := range []string{"Showing all 105 hosts", "Show 100 per page", "/probe/0/shot", "/probe/0/response"} {
		if !strings.Contains(body, want) {
			t.Errorf("the all list lacks %q", want)
		}
	}
	if strings.Contains(body, "data-recon-collapse") {
		t.Error("the all list still hides rows behind Show all")
	}
}
