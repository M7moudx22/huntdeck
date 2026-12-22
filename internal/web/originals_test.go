package web

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// A duplicate's original shows in the reports API (flat fields), in the
// analytics API and its box, and on the report's page.
func TestDuplicateOriginals(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	mine := time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC)
	before := mine.AddDate(0, 0, -12)
	cvss := 9.8
	if _, err := e.store.SaveReports(ctx, "hackerone", []platform.Report{
		{Key: "7001", ProgramName: "Acme", Title: "Dup one", State: platform.ReportDuplicate, SubmittedSeverity: platform.SeverityHigh,
			Severity: platform.SeverityHigh, URL: "https://hackerone.com/reports/7001",
			SubmittedAt: mine, Detailed: true, Marker: "m", DuplicateOf: "6001", Original: &platform.ReportOriginal{Severity: platform.SeverityCritical,
				SeverityFrom: platform.OriginalFromPlatform, CVSS: &cvss, SubmittedAt: &before, State: platform.ReportResolved}},
		{Key: "7002", ProgramName: "Acme", Title: "Dup two", State: platform.ReportDuplicate, SubmittedSeverity: platform.SeverityHigh,
			SubmittedAt: mine, Detailed: true, Marker: "m", Original: &platform.ReportOriginal{SeverityFrom: platform.OriginalFromPlatform}},
		// A duplicate of the user's own 7001: its original is 7001 as it
		// stands, whatever the platform said.
		{Key: "7003", ProgramName: "Acme", Title: "Dup three", State: platform.ReportDuplicate, SubmittedSeverity: platform.SeverityMedium,
			SubmittedAt: mine.AddDate(0, 0, 3), Detailed: true, Marker: "m", DuplicateOf: "7001",
			Original: &platform.ReportOriginal{Severity: platform.SeverityLow, SeverityFrom: platform.OriginalFromPlatform}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SaveReports(ctx, "bugcrowd", []platform.Report{
		{Key: "bc-dup", ProgramName: "Acme", Title: "Dup four", State: platform.ReportDuplicate, SubmittedSeverity: platform.SeverityLow,
			SubmittedAt: mine, Detailed: true, Marker: "m",
			Original: &platform.ReportOriginal{Severity: platform.SeverityMedium, SeverityFrom: platform.OriginalFromBugType, SubmittedAt: &before,
				Title: "Session cookie sent over HTTP", VRT: "Over HTTP", Target: "Acme Web"},
			VRT: &platform.ReportVRT{Submitted: "Broken Authentication and Session Management > Authentication Bypass",
				SubmittedSeverity: platform.SeverityCritical, Now: "Broken Authentication and Session Management > Weak Login Function > Over HTTP",
				NowSeverity: platform.SeverityMedium}},
	}); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	_, body := e.do(c, "GET", "/api/v1/reports", nil, nil)
	var list struct {
		Reports []map[string]any `json:"reports"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	byKey := map[string]map[string]any{}
	for _, r := range list.Reports {
		byKey[r["key"].(string)] = r
	}
	one, two, three, four := byKey["7001"], byKey["7002"], byKey["7003"], byKey["bc-dup"]
	if one == nil || two == nil || three == nil || four == nil {
		t.Fatalf("reports %v", list.Reports)
	}
	for k, want := range map[string]any{"duplicate_of": "6001", "original_severity": "critical", "original_severity_source": "platform",
		"original_cvss": 9.8, "days_behind": 12.0, "original_state": "resolved", "original_versus": "higher",
		"duplicate_of_url": "https://hackerone.com/reports/6001", "duplicate_of_report_id": nil, "original_bounty": nil} {
		if one[k] != want {
			t.Errorf("7001 %s = %v, want %v", k, one[k], want)
		}
	}
	if two["original_versus"] != "na" || two["original_severity"] != "na" || two["days_behind"] != nil || two["duplicate_of_url"] != "" {
		t.Errorf("7002: versus %v severity %v days %v url %v, want na, na, null, empty", two["original_versus"], two["original_severity"],
			two["days_behind"], two["duplicate_of_url"])
	}
	for k, want := range map[string]any{"duplicate_of_report_id": one["id"], "duplicate_of_url": "https://hackerone.com/reports/7001",
		"original_severity": "high", "original_severity_source": "own_report", "original_state": "duplicate", "original_bounty": 0.0,
		"days_behind": 3.0, "original_versus": "higher"} {
		if three[k] != want {
			t.Errorf("7003 %s = %v, want %v", k, three[k], want)
		}
	}
	for k, want := range map[string]any{"original_title": "Session cookie sent over HTTP", "original_vrt": "Over HTTP",
		"original_target": "Acme Web", "original_severity": "medium", "original_severity_source": "bug_type",
		"submitted_vrt_severity": "critical", "vrt_severity": "medium", "vrt_change": "lowered",
		"vrt": "Broken Authentication and Session Management > Weak Login Function > Over HTTP",
		// Against the VRT submitted, not the severity entered.
		"original_versus": "lower", "duplicate_of_url": ""} {
		if four[k] != want {
			t.Errorf("bc-dup %s = %v, want %v", k, four[k], want)
		}
	}

	_, body = e.do(c, "GET", "/api/v1/reports/analytics?range=all", nil, nil)
	var an struct {
		Originals struct {
			All struct {
				Duplicates int
				Higher     int      `json:"original_higher"`
				None       int      `json:"original_none"`
				NA         int      `json:"original_na"`
				Median     *float64 `json:"days_behind_median"`
			} `json:"all"`
			Platforms  []map[string]any `json:"platforms"`
			Severities []map[string]any `json:"severities"`
		} `json:"duplicate_originals"`
	}
	if err := json.Unmarshal([]byte(body), &an); err != nil {
		t.Fatal(err)
	}
	if a := an.Originals.All; a.Duplicates != 4 || a.Higher != 2 || a.NA != 1 || a.None != 0 || a.Median == nil || *a.Median != 12 ||
		len(an.Originals.Platforms) != 2 || len(an.Originals.Severities) != 3 {
		t.Errorf("analytics originals: %+v", an.Originals)
	}

	_, body = e.do(c, "GET", "/reports/analytics?range=all", nil, nil)
	for _, want := range []string{"Duplicates and their originals", "All duplicates", "By what you submitted", ">None<", ">N/A<", "Per report", "per non-duplicate"} {
		if !strings.Contains(body, want) {
			t.Errorf("analytics page lacks %q", want)
		}
	}
	id := int64(one["id"].(float64))
	_, body = e.do(c, "GET", "/reports/"+strconv.FormatInt(id, 10), nil, nil)
	for _, want := range []string{"Duplicate of", "6001", "Original's severity", `<span class="sev critical">critical</span>`, "CVSS 9.8",
		"Original's state", "Resolved", "12 days before yours", `href="https://hackerone.com/reports/6001"`} {
		if !strings.Contains(body, want) {
			t.Errorf("report page lacks %q", want)
		}
	}
	_, body = e.do(c, "GET", "/reports/"+strconv.FormatInt(int64(four["id"].(float64)), 10), nil, nil)
	for _, want := range []string{"Original's title", "Session cookie sent over HTTP", "Over HTTP", "Acme Web",
		"VRT submitted", "Authentication Bypass", "lowered"} {
		if !strings.Contains(body, want) {
			t.Errorf("Bugcrowd report page lacks %q", want)
		}
	}
}
