package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestDiagnosticsPageAPIAndMetrics(t *testing.T) {
	t.Parallel()
	reconDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(reconDir, "fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reconDir, "fake", "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, func(d *Deps) {
		d.DBPath = filepath.Join(t.TempDir(), "missing.db")
		d.ReconFiles = reconDir
	})
	e.addReports(t)
	c := e.client()

	res, body := e.do(c, "GET", "/diagnostics", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/diagnostics = %d", res.StatusCode)
	}
	for _, want := range []string{"Diagnostics", "Storage usage", `class="diagbar"`, "Custom source checks", "Export / import runs", "Recon workers", "/recon/cleanup"} {
		if !strings.Contains(body, want) {
			t.Errorf("diagnostics page lacks %q", want)
		}
	}

	res, body = e.do(c, "GET", "/api/v1/diagnostics", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/api/v1/diagnostics = %d: %s", res.StatusCode, body)
	}
	var d apiDiagnosticsJSON
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != "test" || d.SchemaVersion == 0 || d.Programs < 2 || d.Reports != 2 || d.ReconFilesBytes != 5 || d.At.IsZero() {
		t.Errorf("diagnostics = %+v", d)
	}
	if strings.Contains(body, "acme") || strings.Contains(body, "Acme") {
		t.Errorf("diagnostics API leaked program data: %s", body)
	}

	res, body = e.do(c, "GET", "/metrics", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("/metrics = %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	for _, want := range []string{"huntdeck_programs ", "huntdeck_reports 2", "huntdeck_schema_version ", "huntdeck_db_bytes ", "huntdeck_recon_files_bytes 5"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lacks %q:\n%s", want, body)
		}
	}
	for _, leak := range []string{"acme", "Acme", "secret", "password"} {
		if strings.Contains(body, leak) {
			t.Errorf("metrics leaked %q", leak)
		}
	}
}

func TestUniversalSearchAPIAndPage(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	e.addReports(t)
	c := e.client()

	// The old /search keeps redirecting programs and hosts.
	if res, _ := e.do(c, "GET", "/search?q=acme", nil, nil); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/programs?q=acme") {
		t.Errorf("/search?q=acme = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "GET", "/search?q=api.acme.example", nil, nil); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/match?q=") {
		t.Errorf("/search host = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "GET", "/search", nil, nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/programs" {
		t.Errorf("/search empty = %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	res, body := e.do(c, "GET", "/api/v1/search?q=acme", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("search API = %d", res.StatusCode)
	}
	var out apiSearchJSON
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.Query != "acme" || len(out.Hits) == 0 || !strings.HasPrefix(out.More, "/search/all?q=") {
		t.Fatalf("search = %+v", out)
	}
	var hasProgram bool
	for _, h := range out.Hits {
		if h.Kind == "program" && strings.Contains(h.URL, "/programs/fake/acme") {
			hasProgram = true
		}
	}
	if !hasProgram {
		t.Errorf("search hits = %+v; want the acme program", out.Hits)
	}
	res, body = e.do(c, "GET", "/api/v1/search?q=programs", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("page search = %d", res.StatusCode)
	}
	out = apiSearchJSON{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Hits) == 0 || out.Hits[0].Kind != "page" || out.Hits[0].URL != "/programs" {
		t.Errorf("page search hits = %+v", out.Hits)
	}

	res, body = e.do(c, "GET", "/api/v1/search?q=api.acme.example", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("host search = %d", res.StatusCode)
	}
	out = apiSearchJSON{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Hits) == 0 || out.Hits[0].Kind != "scope" || !strings.Contains(out.Hits[0].URL, "/match?q=api.acme.example") {
		t.Errorf("host search hits = %+v", out.Hits)
	}

	res, body = e.do(c, "GET", "/api/v1/search?q=redirect", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("report search = %d", res.StatusCode)
	}
	out = apiSearchJSON{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	var hasReport bool
	for _, h := range out.Hits {
		if h.Kind == "report" && h.URL == "/reports/2" {
			hasReport = true
		}
	}
	if !hasReport {
		t.Errorf("search hits = %+v; want the open-redirect report", out.Hits)
	}
	res, body = e.do(c, "GET", "/api/v1/search?q=", nil, nil)
	out = apiSearchJSON{}
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil || len(out.Hits) != 0 {
		t.Errorf("empty search = %d %s", res.StatusCode, body)
	}

	res, body = e.do(c, "GET", "/search/all?q=acme", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/search/all = %d", res.StatusCode)
	}
	for _, want := range []string{"Results for", "search-results", "/programs/fake/acme", "/match?q=acme"} {
		if !strings.Contains(body, want) {
			t.Errorf("search page lacks %q", want)
		}
	}
	res, body = e.do(c, "GET", "/search/all?q=nothing-matches-xyz", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Nothing matched") {
		t.Errorf("no-result search = %d", res.StatusCode)
	}
}

func TestSavedViewsPageAndAPI(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	res, body := e.do(c, "GET", "/views", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Saved views") || !strings.Contains(body, "No server-side views yet") {
		t.Fatalf("/views = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/views", url.Values{"name": {"Paid open"}, "page": {"/programs"}, "query": {"sort=paid90"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/views?msg=view-saved" {
		t.Fatalf("save view = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = e.do(c, "GET", "/views", nil, nil)
	if !strings.Contains(body, "Paid open") || !strings.Contains(body, "sort=paid90") {
		t.Errorf("saved view not listed: %s", body)
	}
	if res, _ := e.do(c, "POST", "/views", url.Values{"name": {""}, "page": {"bad"}, "query": {""}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid view save = %d", res.StatusCode)
	}

	res, body = e.do(c, "GET", "/api/v1/views?page=/programs", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("views API = %d", res.StatusCode)
	}
	var list apiSavedViewListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Views) != 1 || list.Views[0].Name != "Paid open" || list.Views[0].Query != "sort=paid90" {
		t.Fatalf("views = %+v", list.Views)
	}
	id := list.Views[0].ID

	res, body = e.do(c, "POST", "/api/v1/views", url.Values{"name": {"Second"}, "page": {"/stats"}, "query": {"sort=top"}}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("save API = %d: %s", res.StatusCode, body)
	}
	var saved apiSavedViewJSON
	if err := json.Unmarshal([]byte(body), &saved); err != nil || saved.ID == 0 || saved.Name != "Second" {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
	if res, _ := e.do(c, "POST", "/api/v1/views", url.Values{"name": {""}, "page": {"bad"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid API save = %d", res.StatusCode)
	}
	res, body = e.do(c, "POST", "/api/v1/views/"+strconv.FormatInt(id, 10)+"/delete", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"deleted"`) {
		t.Errorf("delete view = %d %s", res.StatusCode, body)
	}
	if res, _ := e.do(c, "POST", "/api/v1/views/"+strconv.FormatInt(id, 10)+"/delete", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("second delete = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/views/"+strconv.FormatInt(saved.ID, 10)+"/delete", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("page delete = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/views/999999/delete", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing page delete = %d", res.StatusCode)
	}
}

func TestPortabilityPageAndAPI(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	e.addReports(t)
	ctx := context.Background()
	reps, _ := e.store.MyReports(ctx, store.ReportFilter{})
	if err := e.store.SetMyReportTags(ctx, reps[0].ID, "portable"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AddMyReportNote(ctx, reps[0].ID, "note to move"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SaveSavedView(ctx, "Portable view", "/programs", "sort=scope"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetMailFlag(ctx, "mail1", true, "follow"); err != nil {
		t.Fatal(err)
	}
	c := e.client()

	res, body := e.do(c, "GET", "/settings/portability", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Export and import") {
		t.Fatalf("portability page = %d", res.StatusCode)
	}
	res, body = e.do(c, "POST", "/settings/portability/export", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Disposition"), "huntdeck-portable.json") {
		t.Fatalf("export = %d %q", res.StatusCode, res.Header.Get("Content-Disposition"))
	}
	var doc store.PortableData
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Format != store.PortableFormat || doc.Version != store.PortableVersion || len(doc.SavedViews) != 1 || len(doc.MailFlags) != 1 || len(doc.Reports) != 1 {
		t.Errorf("export = %+v", doc)
	}
	if strings.Contains(body, "https://") || strings.Contains(body, "password") || strings.Contains(body, "secret") {
		t.Errorf("export leaked sensitive data: %s", body)
	}

	res, body = e.do(c, "GET", "/api/v1/portability/export", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API export = %d", res.StatusCode)
	}
	doc = store.PortableData{}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.SavedViews) != 1 {
		t.Fatalf("API export = %+v, %v", doc, err)
	}
	// Merge import preserves the existing view instead of overwriting it.
	raw, _ := json.Marshal(doc)
	res, body = postRaw(t, e, "/api/v1/portability/import", string(raw))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API import = %d: %s", res.StatusCode, body)
	}
	var result apiPortableImportResultJSON
	if err := json.Unmarshal([]byte(body), &result); err != nil || result.Views != 0 || result.Skipped != 1 || result.Flags != 1 {
		t.Fatalf("API import result = %+v, %v", result, err)
	}
	res, body = postRaw(t, e, "/api/v1/portability/import", "not json")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "portable JSON") {
		t.Errorf("API bad import = %d %s", res.StatusCode, body)
	}
	res, body = postRaw(t, e, "/api/v1/portability/import", `{"format":"other","version":1}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("API wrong format = %d %s", res.StatusCode, body)
	}

	// Page import: invalid input renders the page with an error; a valid
	// document redirects and shows in the history.
	res, body = e.do(c, "POST", "/settings/portability/import", url.Values{"data": {"{"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Paste a file exported from HuntDeck") {
		t.Errorf("page bad import = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/settings/portability/import", url.Values{"data": {string(raw)}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings/portability?msg=portable-imported" {
		t.Fatalf("page import = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	_, body = e.do(c, "GET", "/settings/portability", nil, nil)
	for _, want := range []string{"import", "user metadata", "report"} {
		if !strings.Contains(body, want) {
			t.Errorf("history lacks %q", want)
		}
	}
	if res, _ := e.do(c, "POST", "/settings/portability/import", url.Values{"data": {"   "}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty page import = %d", res.StatusCode)
	}
}

func TestCustomSourcesPageAndAPI(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, func(d *Deps) {
		d.CustomSources = []CustomSource{
			{Name: "demo", Test: func(context.Context) (int, error) { return 3, nil }},
			{Name: "broken", Test: func(context.Context) (int, error) {
				return 0, fmt.Errorf("GET https://source.example/private?token=abc failed reading /home/user/source.json")
			}},
			{Name: "offline"},
		}
	})
	c := e.client()
	res, body := e.do(c, "GET", "/sources", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/sources = %d", res.StatusCode)
	}
	for _, want := range []string{"demo", "broken", "offline", "never tested"} {
		if !strings.Contains(body, want) {
			t.Errorf("sources page lacks %q", want)
		}
	}
	res, _ = e.do(c, "POST", "/sources/demo/test", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sources?msg=source-tested" {
		t.Fatalf("test good = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = e.do(c, "POST", "/sources/broken/test", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sources?err=source-test-failed" {
		t.Fatalf("test bad = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = e.do(c, "POST", "/sources/offline/test", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sources?err=source-test-failed" {
		t.Errorf("test offline = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "POST", "/sources/missing/test", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing source test = %d", res.StatusCode)
	}
	_, body = e.do(c, "GET", "/sources", nil, nil)
	for _, leak := range []string{"source.example", "token=abc", "/home/user", "source.json"} {
		if strings.Contains(body, leak) {
			t.Errorf("sources page leaked %q", leak)
		}
	}
	for _, want := range []string{"last read ok", "last read failed", "[address]", "[path]"} {
		if !strings.Contains(body, want) {
			t.Errorf("sources page lacks %q", want)
		}
	}

	res, body = e.do(c, "GET", "/api/v1/sources", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sources API = %d", res.StatusCode)
	}
	var list apiCustomSourceListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Sources) != 3 || list.Sources[0].Name != "demo" || list.Sources[0].LastCheck == nil || !list.Sources[0].LastCheck.OK ||
		list.Sources[0].LastCheck.Programs != 3 || list.Sources[2].Live || list.Sources[2].LastCheck == nil ||
		list.Sources[2].LastCheck.OK || !strings.Contains(list.Sources[2].LastCheck.Error, "isn't available") {
		t.Fatalf("sources = %+v", list.Sources)
	}
	if strings.Contains(body, "source.example") || strings.Contains(body, "/home/user") {
		t.Errorf("sources API leaked location: %s", body)
	}
	res, body = e.do(c, "POST", "/api/v1/sources/demo/test", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API test good = %d %s", res.StatusCode, body)
	}
	var check apiCustomSourceCheckJSON
	if err := json.Unmarshal([]byte(body), &check); err != nil || !check.OK || check.Programs != 3 {
		t.Errorf("check = %+v, %v", check, err)
	}
	res, body = e.do(c, "POST", "/api/v1/sources/broken/test", nil, nil)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("API test bad = %d %s", res.StatusCode, body)
	}
	check = apiCustomSourceCheckJSON{}
	if err := json.Unmarshal([]byte(body), &check); err != nil || check.OK || !strings.Contains(check.Error, "[address]") || strings.Contains(check.Error, "source.example") {
		t.Errorf("bad check = %+v, %v", check, err)
	}
	if res, _ := e.do(c, "POST", "/api/v1/sources/missing/test", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("API missing test = %d", res.StatusCode)
	}
	checks, err := e.store.CustomSourceChecks(context.Background(), "broken", 10)
	if err != nil || len(checks) != 2 {
		t.Fatalf("stored checks = %+v, %v", checks, err)
	}
	for _, c := range checks {
		if strings.Contains(c.Error, "source.example") || strings.Contains(c.Error, "/home/user") {
			t.Errorf("stored check leaked location: %+v", c)
		}
	}
}

func TestReportWorkflowPageAndAPI(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	rs := e.addReports(t)
	var open store.MyReport
	for _, r := range rs {
		if r.Key == "r2" {
			open = r
		}
	}
	id := strconv.FormatInt(open.ID, 10)
	c := e.client()

	// Notes.
	res, _ := e.do(c, "POST", "/reports/"+id+"/notes", url.Values{"body": {"ask the triager"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add note = %d", res.StatusCode)
	}
	_, body := e.do(c, "GET", "/reports/"+id, nil, nil)
	if !strings.Contains(body, "ask the triager") || !strings.Contains(body, "Workflow") {
		t.Errorf("report page lacks the note: %s", body)
	}
	notes, _ := e.store.MyReportNotes(context.Background(), open.ID)
	if len(notes) != 1 {
		t.Fatalf("notes = %+v", notes)
	}
	noteID := strconv.FormatInt(notes[0].ID, 10)
	res, _ = e.do(c, "POST", "/reports/"+id+"/notes/"+noteID+"/edit", url.Values{"body": {"edited note"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit note = %d", res.StatusCode)
	}
	_, body = e.do(c, "GET", "/reports/"+id, nil, nil)
	if !strings.Contains(body, "edited note") {
		t.Error("edited note not shown")
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/notes/9999/edit", url.Values{"body": {"x"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("edit missing note = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/notes", url.Values{"body": {"   "}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty note = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/reports/"+id+"/notes/"+noteID+"/delete", nil, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete note = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/notes/"+noteID+"/delete", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("second delete note = %d", res.StatusCode)
	}

	// Tags.
	res, _ = e.do(c, "POST", "/reports/"+id+"/tags", url.Values{"tags": {"xss, urgent"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("tags = %d", res.StatusCode)
	}
	if tags, _ := e.store.MyReportTags(context.Background(), open.ID); len(tags) != 2 {
		t.Errorf("tags = %v", tags)
	}
	_, body = e.do(c, "GET", "/reports/"+id, nil, nil)
	if !strings.Contains(body, `value="urgent, xss"`) && !strings.Contains(body, `value="xss, urgent"`) {
		t.Error("report page doesn't show tags")
	}

	// Workflow: follow-up and effort.
	res, _ = e.do(c, "POST", "/reports/"+id+"/workflow", url.Values{"follow_up": {"2026-12-20"}, "effort_minutes": {"45"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("workflow = %d", res.StatusCode)
	}
	r, _ := e.store.MyReportByID(context.Background(), open.ID)
	if r.FollowUpAt == nil || r.FollowUpAt.Format(time.DateOnly) != "2026-12-20" || r.EffortMinutes != 45 {
		t.Errorf("workflow = %+v", r)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/workflow", url.Values{"follow_up": {"not-a-date"}, "effort_minutes": {"10"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad follow-up = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/workflow", url.Values{"follow_up": {""}, "effort_minutes": {"-2"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad effort = %d", res.StatusCode)
	}

	// Reminders.
	res, _ = e.do(c, "POST", "/reports/"+id+"/reminders", url.Values{"due": {"2026-12-21"}, "note": {"ping triager"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reminder = %d", res.StatusCode)
	}
	rems, _ := e.store.MyReportReminders(context.Background(), open.ID)
	if len(rems) != 1 {
		t.Fatalf("reminders = %+v", rems)
	}
	rid := strconv.FormatInt(rems[0].ID, 10)
	res, _ = e.do(c, "POST", "/reports/"+id+"/reminders/"+rid+"/done", url.Values{"done": {"1"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reminder done = %d", res.StatusCode)
	}
	rems, _ = e.store.MyReportReminders(context.Background(), open.ID)
	if len(rems) != 1 || rems[0].DoneAt == nil {
		t.Errorf("reminder not done: %+v", rems)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/reminders/"+rid+"/delete", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("reminder delete = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/reminders", url.Values{"due": {"bad"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad reminder date = %d", res.StatusCode)
	}

	// Bulk edits.
	res, _ = e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"state"}, "state": {"triaged"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("bulk state = %d", res.StatusCode)
	}
	r, _ = e.store.MyReportByID(context.Background(), open.ID)
	if r.State != "triaged" {
		t.Errorf("bulk state = %q", r.State)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"tag-add"}, "tag": {"bulk"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("bulk tag add = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"tag-remove"}, "tag": {"bulk"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("bulk tag remove = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"follow-up"}, "follow_up": {"2026-12-25"}}, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("bulk follow-up = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"action": {"state"}, "state": {"triaged"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bulk without ids = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"state"}, "state": {"bogus"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bulk bogus state = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/bulk", url.Values{"id": {id}, "action": {"bogus"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bulk bogus action = %d", res.StatusCode)
	}

	// Export JSON.
	res, body = e.do(c, "GET", "/reports/export.json", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Disposition"), "huntdeck-reports.json") {
		t.Fatalf("export = %d %q", res.StatusCode, res.Header.Get("Content-Disposition"))
	}
	var exported reportExportJSON
	if err := json.Unmarshal([]byte(body), &exported); err != nil || len(exported.Reports) != 2 {
		t.Fatalf("export = %+v, %v", exported, err)
	}
	var found bool
	for _, row := range exported.Reports {
		if row.Key == "r2" {
			found = true
			if row.State != "triaged" || len(row.Tags) != 2 || row.FollowUpAt == nil || row.EffortMinutes != 45 {
				t.Errorf("exported row = %+v", row)
			}
		}
	}
	if !found {
		t.Error("exported report r2 missing")
	}

	// Manual import: CSV and JSON.
	res, body = e.do(c, "GET", "/reports/import", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Import reports") {
		t.Fatalf("import page = %d", res.StatusCode)
	}
	previewJSON := `[{"platform":"independent","program":"Imported Co","title":"Preview report","state":"accepted","severity":"medium","submitted":"2026-01-15"}]`
	res, body = e.do(c, "POST", "/reports/import", url.Values{"data": {previewJSON}, "preview": {"1"}}, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Preview report") || !strings.Contains(body, "Nothing saved") {
		t.Fatalf("preview import = %d %s", res.StatusCode, body)
	}
	if all, _ := e.store.MyReports(context.Background(), store.ReportFilter{}); len(all) != 2 {
		t.Fatalf("preview persisted reports: %d", len(all))
	}
	csv := "platform,program,title,state,submitted\nindependent,Imported Co,CSV report,new,2026-11-01\n"
	res, _ = e.do(c, "POST", "/reports/import", url.Values{"data": {csv}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "done=1") {
		t.Fatalf("CSV import = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body = e.do(c, "GET", "/reports/import?done=1&skipped=0", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Imported 1 report.") {
		t.Fatalf("import done page = %d %s", res.StatusCode, body)
	}
	jsonBody := `[{"platform":"independent","program":"Imported Co","title":"JSON report","state":"new","submitted_at":"2026-11-02","payments":[{"kind":"bounty","amount":500,"currency":"USD","awarded_at":"2026-11-03"}]}]`
	res, _ = e.do(c, "POST", "/reports/import", url.Values{"data": {jsonBody}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "done=1") {
		t.Fatalf("JSON import = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	wrapper := `{"reports":[{"platform":"independent","program":"Imported Co","title":"Wrapped report","state":"new","submitted_at":"2026-11-03"}]}`
	res, _ = e.do(c, "POST", "/reports/import", url.Values{"data": {wrapper}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "done=1") {
		t.Fatalf("wrapped import = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body = e.do(c, "POST", "/reports/import", url.Values{"data": {"not csv or json"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "header row") {
		t.Errorf("bad CSV import = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/reports/import", url.Values{"data": {"[]"}}, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty JSON import = %d", res.StatusCode)
	}
	all, _ := e.store.MyReports(context.Background(), store.ReportFilter{})
	if len(all) != 5 {
		t.Errorf("reports after import = %d, want 5", len(all))
	}
	if res, _ := e.do(c, "GET", "/reports/analytics", nil, nil); res.StatusCode != http.StatusOK {
		t.Errorf("/reports/analytics = %d", res.StatusCode)
	}
}

func TestMailFlagsAndLocalPaging(t *testing.T) {
	t.Parallel()
	mail := newFakeMail()
	at := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	for i := range 31 {
		mail.emails = append(mail.emails, huntmail.Email{ID: "s" + strconv.Itoa(i), ReceivedAt: at.Add(-time.Duration(i+2) * time.Hour),
			To: "me@example.com", From: "sender@example.com", Subject: "Starred " + strconv.Itoa(i)})
	}
	e := newTestEnv(t, func(d *Deps) { d.Mail = mail })
	c := e.client()
	ctx := context.Background()
	if err := e.store.SetMailFlag(ctx, "m1", true, "follow"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetMailFlag(ctx, "m2", false, "follow"); err != nil {
		t.Fatal(err)
	}
	for i := range 31 {
		if err := e.store.SetMailFlag(ctx, "s"+strconv.Itoa(i), true, ""); err != nil {
			t.Fatal(err)
		}
	}

	// Flag form: star, label and clear.
	res, _ := e.do(c, "POST", "/email/m2/flag", url.Values{"action": {"star"}, "value": {"1"}, "return": {"/email?label=follow"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/email?label=follow" {
		t.Fatalf("star = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	flags, _ := e.store.MailFlags(ctx, []string{"m2"})
	if !flags["m2"].Starred || flags["m2"].Label != "follow" {
		t.Errorf("flags after star = %+v", flags)
	}
	res, _ = e.do(c, "POST", "/email/m2/flag", url.Values{"action": {"label"}, "value": {"  new   label "}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/email?open=m2" {
		t.Errorf("label redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	flags, _ = e.store.MailFlags(ctx, []string{"m2"})
	if flags["m2"].Label != "new label" {
		t.Errorf("label = %q", flags["m2"].Label)
	}
	res, _ = e.do(c, "POST", "/email/m2/flag", url.Values{"action": {"label"}, "clear": {"1"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("clear label = %d", res.StatusCode)
	}
	flags, _ = e.store.MailFlags(ctx, []string{"m2"})
	if flags["m2"].Label != "" || !flags["m2"].Starred {
		t.Errorf("flags after clear = %+v", flags)
	}
	// An off-site return is ignored.
	res, _ = e.do(c, "POST", "/email/m2/flag", url.Values{"action": {"star"}, "value": {"0"}, "return": {"https://evil.example/"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/email?open=m2" {
		t.Errorf("off-site return = %q", res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "POST", "/email/m2/flag", url.Values{"action": {"bogus"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad action = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/email/bad.id/flag", url.Values{"action": {"star"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("bad id = %d", res.StatusCode)
	}

	// Local label and star filters: m2's label was cleared above, so only m1
	// matches the label; m1 and all 31 s* messages are starred.
	_, body := e.do(c, "GET", "/email?label=follow", nil, nil)
	if !strings.Contains(body, `href="/email/m1"`) || strings.Contains(body, `href="/email/m2"`) || strings.Contains(body, `href="/email/s0"`) {
		t.Errorf("label filter shows wrong rows")
	}
	_, body = e.do(c, "GET", "/email?star=1&n=30", nil, nil)
	if got := strings.Count(body, `data-mail="`); got != 30 {
		t.Errorf("starred page 1 has %d rows, want 30", got)
	}
	if !strings.Contains(body, "p=2") {
		t.Errorf("starred page 1 lacks a next link")
	}
	_, body = e.do(c, "GET", "/email?star=1&n=30&p=2", nil, nil)
	if !strings.Contains(body, "Starred 29") || !strings.Contains(body, "Starred 30") || strings.Contains(body, "Starred 0") {
		t.Errorf("starred page 2 has wrong rows")
	}

	// safeMailReturn only allows local Email paths.
	for _, tt := range []struct{ raw, id, want string }{
		{"/email?star=1", "m1", "/email?star=1"},
		{"/email/m1", "m1", "/email/m1"},
		{"https://evil.example/", "m1", "/email?open=m1"},
		{"//evil.example/email", "m1", "/email?open=m1"},
		{"/email\\bad", "m1", "/email?open=m1"},
	} {
		if got := safeMailReturn(tt.raw, tt.id); got != tt.want {
			t.Errorf("safeMailReturn(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestReconChangesCleanupSchedulesAndRetention(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, func(d *Deps) { d.ReconKeep = 5 })
	c := e.client()
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	// Record three finished whole-program runs.
	for i := range 3 {
		id, err := e.store.CreateReconJob(ctx, store.ReconJob{ProgramID: p.ID, Kind: store.ReconProgramJob,
			Targets: []string{"acme.example"}})
		if err != nil {
			t.Fatal(err)
		}
		results := []string{"api.acme.example", "www.acme.example"}
		if i == 2 {
			results = []string{"api.acme.example"}
		}
		probes := []store.ReconProbe{{URL: "https://api.acme.example", Status: "200", Title: fmt.Sprintf("API %d", i), Tech: "nginx"}}
		if _, err := e.store.CompleteReconJob(ctx, id, "w", "", "", "", results, probes); err != nil {
			t.Fatal(err)
		}
	}

	// Changes page and API.
	res, body := e.do(c, "GET", "/recon/changes?program="+strconv.FormatInt(p.ID, 10)+"&kind=gone", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Recon changes") {
		t.Fatalf("changes page = %d", res.StatusCode)
	}
	res, body = e.do(c, "GET", "/api/v1/recon/changes?program=fake/acme&kind=gone", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("changes API = %d: %s", res.StatusCode, body)
	}
	var changes apiReconChangeListJSON
	if err := json.Unmarshal([]byte(body), &changes); err != nil || changes.Total == 0 || len(changes.Changes) == 0 || changes.Changes[0].Kind != "gone" {
		t.Fatalf("changes = %+v, %v", changes, err)
	}
	if res, _ := e.do(c, "GET", "/api/v1/recon/changes?kind=bogus", nil, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad kind = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "GET", "/api/v1/recon/changes?program=acme", nil, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad program = %d", res.StatusCode)
	}
	if res, _ := e.do(c, "GET", "/api/v1/recon/changes?program=fake/missing", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing program = %d", res.StatusCode)
	}

	// Cleanup preview and run: keep=2 removes the oldest finished run.
	res, body = e.do(c, "GET", "/recon/cleanup?keep=2", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Cleanup preview") || !strings.Contains(body, "Prune") {
		t.Fatalf("cleanup page = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/recon/cleanup", url.Values{"keep": {"2"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=recon-pruned") {
		t.Fatalf("cleanup run = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	jobs, total, err := e.store.ReconJobs(ctx, store.ReconJobFilter{ProgramID: p.ID, Limit: 100})
	if err != nil || total != 2 || len(jobs) != 2 {
		t.Fatalf("jobs after cleanup = %d (%d), %v", total, len(jobs), err)
	}

	// Schedule page + API and retention page + API.
	res, _ = e.do(c, "POST", "/programs/fake/acme/recon/schedule", url.Values{"enabled": {"1"}, "interval_minutes": {"30"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=recon-schedule-saved") {
		t.Fatalf("page schedule = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "POST", "/programs/fake/acme/recon/schedule", url.Values{"enabled": {"1"}, "interval_minutes": {"1"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad page interval = %d", res.StatusCode)
	}
	res, _ = e.do(c, "POST", "/programs/fake/acme/recon/retention", url.Values{"keep_runs": {"3"}}, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "msg=recon-retention-saved") {
		t.Fatalf("page retention = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(c, "POST", "/programs/fake/acme/recon/retention", url.Values{"keep_runs": {"-1"}}, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad page retention = %d", res.StatusCode)
	}

	res, body = doJSON(t, e, "POST", "/api/v1/recon/programs/fake/acme/schedule", map[string]any{"enabled": true, "interval_minutes": 15})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API schedule = %d: %s", res.StatusCode, body)
	}
	var sc apiReconSchedule
	if err := json.Unmarshal([]byte(body), &sc); err != nil || !sc.Enabled || sc.IntervalMinutes != 15 || !sc.HasSchedule || !sc.Due {
		t.Errorf("schedule = %+v, %v", sc, err)
	}
	if res, _ := doJSON(t, e, "POST", "/api/v1/recon/programs/fake/acme/schedule", map[string]any{"interval_minutes": 5}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad API interval = %d", res.StatusCode)
	}
	if res, _ := doJSON(t, e, "POST", "/api/v1/recon/programs/fake/missing/schedule", map[string]any{"enabled": true}); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing schedule = %d", res.StatusCode)
	}
	res, body = doJSON(t, e, "POST", "/api/v1/recon/programs/fake/acme/retention", map[string]any{"keep_runs": 4})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API retention = %d: %s", res.StatusCode, body)
	}
	var ret apiReconRetentionJSON
	if err := json.Unmarshal([]byte(body), &ret); err != nil || ret.KeepRuns != 4 || ret.EffectiveKeepRuns != 4 || ret.GlobalDefault != 5 || !ret.Override {
		t.Errorf("retention = %+v, %v", ret, err)
	}
	if res, _ := doJSON(t, e, "POST", "/api/v1/recon/programs/fake/acme/retention", map[string]any{"keep_runs": -1}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad API retention = %d", res.StatusCode)
	}
	res, body = doJSON(t, e, "GET", "/api/v1/recon/schedules", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("schedules API = %d", res.StatusCode)
	}
	var list apiReconScheduleListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil || list.Total != 1 || len(list.Schedules) != 1 || list.Schedules[0].Program.Handle != "acme" {
		t.Errorf("schedules = %+v, %v", list, err)
	}
	res, body = doJSON(t, e, "GET", "/api/v1/recon/programs/fake/acme", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("recon program API = %d", res.StatusCode)
	}
	var prog apiReconProgramJSON
	if err := json.Unmarshal([]byte(body), &prog); err != nil || prog.Program.Handle != "acme" || len(prog.Hosts) == 0 ||
		len(prog.Changes) == 0 || prog.Retention.KeepRuns != 4 || !prog.Schedule.Enabled {
		t.Errorf("recon program = %+v, %v", prog, err)
	}
	if res, _ := doJSON(t, e, "GET", "/api/v1/recon/programs/fake/missing", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing recon program = %d", res.StatusCode)
	}
}

func TestReadOnlyNewEnhancementRoutes(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t, func(d *Deps) {
		d.ReadOnly = true
		d.CustomSources = []CustomSource{{Name: "demo", Test: func(context.Context) (int, error) { return 1, nil }}}
	})
	e.addReports(t)
	c := e.client()
	for _, path := range []string{
		"/views", "/settings/portability", "/sources", "/recon/changes", "/recon/cleanup",
		"/api/v1/views", "/api/v1/portability/export", "/api/v1/sources",
		"/api/v1/recon/changes", "/api/v1/recon/schedules", "/api/v1/recon/programs/fake/acme",
		"/reports/1", "/reports/import", "/reports/export.json", "/email/m1",
	} {
		if res, _ := e.do(c, "GET", path, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("read-only GET %s = %d, want 404", path, res.StatusCode)
		}
	}
	for _, path := range []string{
		"/views", "/views/1/delete", "/settings/portability/export", "/settings/portability/import",
		"/sources/demo/test", "/recon/cleanup",
		"/api/v1/views", "/api/v1/views/1/delete", "/api/v1/portability/import",
		"/api/v1/sources/demo/test", "/api/v1/recon/programs/fake/acme/schedule",
		"/reports/bulk", "/reports/1/notes", "/email/m1/flag",
	} {
		if res, _ := e.do(c, "POST", path, url.Values{"name": {"x"}, "page": {"/programs"}, "action": {"star"}}, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("read-only POST %s = %d, want 404", path, res.StatusCode)
		}
	}
	if res, _ := e.do(c, "POST", "/programs/fake/acme/recon/schedule", url.Values{"enabled": {"1"}}, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("read-only recon schedule = %d, want 403", res.StatusCode)
	}
	// The diagnostics page is public but hides user-only sections and links;
	// the sidebar hides the user-only pages.
	res, body := e.do(c, "GET", "/diagnostics", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("read-only /diagnostics = %d", res.StatusCode)
	}
	for _, want := range []string{"Storage usage", "diagbar"} {
		if !strings.Contains(body, want) {
			t.Errorf("read-only diagnostics lacks %q", want)
		}
	}
	for _, hidden := range []string{"/recon/cleanup", `id="workers"`, "Recon workers", `href="/views"`, `href="/settings/portability"`, `href="/sources"`} {
		if strings.Contains(body, hidden) {
			t.Errorf("read-only diagnostics/sidebar shows %q", hidden)
		}
	}
	for _, want := range []string{`href="/diagnostics"`} {
		if !strings.Contains(body, want) {
			t.Errorf("read-only sidebar lacks %q", want)
		}
	}
	// Search in a read-only copy hides user-only pages and own reports.
	decodeHits := func(path string) []searchHit {
		t.Helper()
		res, body := e.do(c, "GET", path, nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("search %s = %d", path, res.StatusCode)
		}
		var out apiSearchJSON
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out.Hits
	}
	for _, h := range decodeHits("/api/v1/search?q=views") {
		if h.URL == "/views" || h.Title == "Saved views" {
			t.Errorf("read-only search lists saved views: %+v", h)
		}
	}
	for _, h := range decodeHits("/api/v1/search?q=redirect") {
		if h.Kind == "report" {
			t.Errorf("read-only search leaked a report: %+v", h)
		}
	}
	// The tour pages stay listed as pages.
	var sawReports bool
	for _, h := range decodeHits("/api/v1/search?q=reports") {
		if h.URL == "/reports" {
			sawReports = true
		}
	}
	if !sawReports {
		t.Error("read-only search doesn't list the reports tour")
	}
	if res, _ := e.do(c, "GET", "/metrics", nil, nil); res.StatusCode != http.StatusOK {
		t.Errorf("read-only /metrics = %d", res.StatusCode)
	}
}

// postRaw posts a raw body as JSON without following redirects.
func postRaw(t *testing.T, e *testEnv, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}
