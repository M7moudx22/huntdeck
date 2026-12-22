package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Update all on the Reports page checks the platforms of the reports in
// view (a reports run each), comes back to the same view, and says when
// there's nothing to check or every platform is mid-poll.
func TestUpdateAllReports(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for plat, rs := range map[string][]platform.Report{
		"hackerone": {{Key: "1", ProgramName: "Acme", Title: "Open one", State: platform.ReportTriaged, SubmittedAt: at}},
		"bugcrowd":  {{Key: "b1", ProgramName: "Globex", Title: "Closed one", State: platform.ReportResolved, SubmittedAt: at}},
	} {
		if _, err := e.store.SaveReports(ctx, plat, rs); err != nil {
			t.Fatal(err)
		}
	}
	c := e.client()
	_, body := e.do(c, "GET", "/reports", nil, nil)
	if !strings.Contains(body, `action="/reports/update"`) || !strings.Contains(body, "Update all") {
		t.Fatal("no Update all button")
	}

	// The default view (open): HackerOne only.
	res, _ := e.do(c, "POST", "/reports/update", url.Values{}, nil)
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || loc != "/reports?msg=reports-updating" {
		t.Errorf("open view: %d → %s", res.StatusCode, loc)
	}
	if !slices.Equal(e.poller.calls, []string{"hackerone/reports"}) {
		t.Errorf("polls %v, want HackerOne's reports", e.poller.calls)
	}

	// All reports, filters kept: both platforms.
	e.poller.calls = nil
	res, _ = e.do(c, "POST", "/reports/update", url.Values{"status": {"all"}, "sort": {"submitted"}}, nil)
	if loc := res.Header.Get("Location"); loc != "/reports?sort=submitted&status=all&msg=reports-updating" {
		t.Errorf("all view → %s", loc)
	}
	if !slices.Equal(e.poller.calls, []string{"bugcrowd/reports", "hackerone/reports"}) {
		t.Errorf("polls %v, want both platforms", e.poller.calls)
	}

	// Nothing in view; every platform mid-poll.
	res, _ = e.do(c, "POST", "/reports/update", url.Values{"q": {"no such report"}}, nil)
	if loc := res.Header.Get("Location"); !strings.HasSuffix(loc, "err=reports-none") {
		t.Errorf("empty view → %s", loc)
	}
	e.poller.err = store.ErrRunInProgress
	res, _ = e.do(c, "POST", "/reports/update", url.Values{}, nil)
	if loc := res.Header.Get("Location"); loc != "/reports?err=reports-busy" {
		t.Errorf("busy → %s", loc)
	}
	_, body = e.do(c, "GET", "/reports?msg=reports-updating", nil, nil)
	if !strings.Contains(body, "Checking these reports for updates") {
		t.Error("the flash message doesn't show on the Reports page")
	}
}
