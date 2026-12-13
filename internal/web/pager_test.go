package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A second list on a page keeps its own page parameter, so its links don't
// move the first list, and it keeps the filters.
func TestPagerNamedParam(t *testing.T) {
	t.Parallel()
	p := newPagerParam(httptest.NewRequest(http.MethodGet, "/recon?pq=acme&page=3&pp=2", nil), "pp", 100, 1556)
	if p.Page != 2 || p.Pages() != 16 || p.First() != 101 || p.Last() != 200 {
		t.Fatalf("pager = page %d of %d, rows %d-%d", p.Page, p.Pages(), p.First(), p.Last())
	}
	if got := p.PrevURL(); got != "/recon?page=3&pp=1&pq=acme" {
		t.Errorf("previous = %q", got)
	}
	if got := p.NextURL(); got != "/recon?page=3&pp=3&pq=acme" {
		t.Errorf("next = %q", got)
	}
	if got := p.LastURL(); got != "/recon?page=3&pp=16&pq=acme" {
		t.Errorf("last = %q", got)
	}
}

// A page past the end of a list says so and links to the last page,
// rather than claiming nothing matches.
func TestPastTheEnd(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	for _, path := range []string{"/programs?q=acme&page=9", "/targets?kind=all&page=9", "/changes?since=30d&page=9", "/disclosed?page=9", "/stats/fake?page=9"} {
		res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "No more results: this list ends on page 1.") ||
			!strings.Contains(body, "page=1") || strings.Contains(body, "match this search") || strings.Contains(body, "match these filters") {
			t.Errorf("%s = %d without the past-the-end note", path, res.StatusCode)
		}
	}
	if _, body := e.do(e.client(), http.MethodGet, "/programs?q=nothing-like-this", nil, nil); !strings.Contains(body, "No programs match this search.") {
		t.Error("an empty search no longer says nothing matches")
	}
	// The Recon page's program picker pages with pp, so its links say pp.
	if _, body := e.do(e.client(), http.MethodGet, "/recon?pp=9", nil, nil); !strings.Contains(body, "No more results: this list ends on page 1.") ||
		!strings.Contains(body, "/recon?pp=1") {
		t.Error("the program picker doesn't say when it's past its end")
	}
}
