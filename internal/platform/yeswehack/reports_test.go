package yeswehack

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func fetchYWHReports(t *testing.T, c *Client, known map[string]string, maxDetails int) ([]platform.Report, bool, error) {
	t.Helper()
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), known, maxDetails, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	return got, complete, err
}

func ywhHits(f *fakeYWH) map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]int, len(f.hits))
	for k, v := range f.hits {
		out[k] = v
	}
	return out
}

// Reports come from the hunter listing, newest first; details add state
// timeline and bounty payments; a reward without a log still becomes a
// payment; private logs and all free text are ignored.
func TestFetchReports(t *testing.T) {
	f := newFake(t)
	f.requireTok = true
	c := f.client(t, Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret})
	got, complete, err := fetchYWHReports(t, c, nil, 10)
	if err != nil || !complete {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	if len(got) != 3 || got[0].Key != "ACME-BBBB2222" || got[1].Key != "ACME-AAAA1111" || got[2].Key != "GLOB-CCCC3333" {
		t.Fatalf("got %d reports %v, want 3 newest first", len(got), reportKeys(got))
	}
	idor, xss, redirect := got[0], got[1], got[2]
	if idor.State != platform.ReportTriaged || idor.ProgramHandle != "acme-bug-bounty" || idor.ProgramName != "Acme Bug Bounty" ||
		idor.Severity != platform.SeverityMedium || idor.URL != "https://yeswehack.com/reports/ACME-BBBB2222" {
		t.Errorf("idor: %+v", idor)
	}
	if len(idor.Payments) != 1 || idor.Payments[0].Kind != "bounty" || idor.Payments[0].Amount != 120 ||
		idor.Payments[0].Currency != "EUR" || !idor.PaymentsKnown || !idor.Detailed {
		t.Errorf("idor payments %+v known=%v detailed=%v, want the 120 EUR reward", idor.Payments, idor.PaymentsKnown, idor.Detailed)
	}
	if xss.State != platform.ReportResolved || xss.RawState != "resolved" || xss.Severity != platform.SeverityHigh ||
		xss.SeverityLabel != "H" || xss.CVSS == nil || *xss.CVSS != 7.5 {
		t.Errorf("xss: %+v", xss)
	}
	if xss.TriagedAt == nil || xss.TriagedAt.Format("01-02 15") != "10-02 10" ||
		xss.ClosedAt == nil || xss.ClosedAt.Format("01-02 15") != "10-10 12" {
		t.Errorf("xss triaged %v closed %v", xss.TriagedAt, xss.ClosedAt)
	}
	if len(xss.Payments) != 1 || xss.Payments[0].Kind != "bounty" || xss.Payments[0].Amount != 500 || xss.Payments[0].Currency != "EUR" ||
		xss.Payments[0].AwardedAt.Format("01-02 15") != "10-05 10" {
		t.Errorf("xss payments %+v", xss.Payments)
	}
	if len(xss.Events) < 3 {
		t.Errorf("xss events %+v, want status changes and a bounty", xss.Events)
	}
	for _, ev := range xss.Events {
		if ev.To == "spam" {
			t.Errorf("xss kept a private log event: %+v", ev)
		}
	}
	if redirect.State != platform.ReportNew || redirect.WaitingOn != "you" || redirect.ProgramHandle != "globex" {
		t.Errorf("redirect: %+v", redirect)
	}
	if len(redirect.Payments) != 1 || redirect.Payments[0].Kind != "bonus" || redirect.Payments[0].Amount != 25 || redirect.Payments[0].Currency != "USD" {
		t.Errorf("redirect payments %+v", redirect.Payments)
	}
	for _, r := range got {
		b, _ := json.Marshal(r)
		if s := string(b); strings.Contains(s, "NEVER") || strings.Contains(s, "triager") {
			t.Errorf("%s keeps text it mustn't: %s", r.Key, s)
		}
	}

	// Unchanged markers skip details and logs.
	known := map[string]string{}
	for _, r := range got {
		known[r.Key] = r.Marker
	}
	f.mu.Lock()
	f.hits = map[string]int{}
	f.mu.Unlock()
	if _, _, err := fetchYWHReports(t, c, known, 10); err != nil {
		t.Fatal(err)
	}
	for k, n := range ywhHits(f) {
		if k != "/v2/hunter/reports" && n > 0 {
			t.Errorf("unchanged run asked %s %d times", k, n)
		}
	}

	// Details are capped, newest first.
	f.mu.Lock()
	f.hits = map[string]int{}
	f.mu.Unlock()
	capped, _, err := fetchYWHReports(t, c, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := ywhHits(f)
	if h["/reports/9002"] != 1 || h["/reports/9001"]+h["/reports/9003"] != 0 || capped[0].Detailed == false || capped[1].Detailed {
		t.Errorf("capped run read %v, reports %+v", h, capped)
	}
}

func reportKeys(rs []platform.Report) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Key
	}
	return out
}

// Without credentials there are no reports to read.
func TestFetchReportsPublicOnly(t *testing.T) {
	f := newFake(t)
	c := f.client(t, Options{})
	if c.ReportsConfigured() {
		t.Error("configured in public-only mode")
	}
	if _, _, err := fetchYWHReports(t, c, nil, 10); err == nil {
		t.Error("no error in public-only mode")
	}
}

// A report whose details fail is still listed (not detailed); a short or
// failed listing is reported incomplete/error without losing what was read.
func TestFetchReportsPartialPaths(t *testing.T) {
	f := newFake(t)
	f.requireTok = true
	f.failReport = "9002"
	c := f.client(t, Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret})
	got, complete, err := fetchYWHReports(t, c, nil, 10)
	if err == nil || !complete || len(got) != 3 {
		t.Fatalf("detail failure: complete=%v len=%d err=%v", complete, len(got), err)
	}
	for _, r := range got {
		if r.Key == "ACME-BBBB2222" && (r.Detailed || len(r.Payments) != 0) {
			t.Errorf("failed detail was marked detailed: %+v", r)
		}
	}

	f2 := newFake(t)
	f2.requireTok = true
	f2.reportTotal = 99
	c2 := f2.client(t, Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret})
	got, complete, err = fetchYWHReports(t, c2, nil, 10)
	if err == nil || complete || len(got) != 3 {
		t.Fatalf("incomplete listing: complete=%v len=%d err=%v", complete, len(got), err)
	}

	f3 := newFake(t)
	f3.requireTok = true
	f3.failReportPage = "2"
	c3 := f3.client(t, Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret})
	got, complete, err = fetchYWHReports(t, c3, nil, 10)
	if err == nil || complete || len(got) != 0 {
		t.Fatalf("failed page: complete=%v len=%d err=%v", complete, len(got), err)
	}
}
