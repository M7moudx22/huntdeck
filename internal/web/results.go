package web

import (
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/store"
)

// resultsData is the global Results page: every program's subdomains and
// the hosts its newest HTTP probe answered, with the programs to narrow
// them by and links to the raw lists.
type resultsData struct {
	Programs      []store.ReconResultProgram
	Selected      map[int64]bool
	Tab           string // subdomains or probe
	Query         string
	Findings      []store.ReconFindingRow
	Probes        []resultsProbeView
	Total         int // matching the current tab
	FindingsTotal int
	ProbesTotal   int
	Pager         pager
	SubdomainURL  string
	ProbeURL      string
	Class         string         // the probe status filter: "", a digit or "none"
	ClassCounts   map[string]int // matching hosts per status class
	ProbeAllTotal int            // matching hosts before the class filter
	SortKey       string         // the column the current tab is ordered by
	SortDir       string         // asc or desc
	filter        neturl.Values  // tab, programs and q, without the page
}

// resultsProbeView is a probed host with the status chip's colour and the
// links to what its run captured for it.
type resultsProbeView struct {
	store.ReconProbeRow
	Class   string
	ShotURL string // the screenshot httpx took of this host
	RespURL string // the response httpx stored for this host
}

// results shows every program's reconnaissance results in one place, so a
// whole-programs queue can be checked from a single list.
func (s *server) results(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusNotFound, "Results are only on your own HuntDeck.")
		return
	}
	ctx := r.Context()
	tab := r.URL.Query().Get("tab")
	if tab != "probe" {
		tab = "subdomains"
	}
	var selected []int64
	chosen := map[int64]bool{}
	for _, v := range r.URL.Query()["programs"] {
		if id, ok := parseID(strings.TrimSpace(v)); ok && !chosen[id] {
			chosen[id] = true
			selected = append(selected, id)
		}
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	programs, err := s.Store.ReconResultPrograms(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	const perPage = 100
	// The order and the status filter belong to one tab: switching tabs
	// starts that list at its own order.
	sortKey := r.URL.Query().Get("sort")
	if (tab == "probe" && !resultsProbeSortKey(sortKey)) || (tab != "probe" && !resultsFindingSortKey(sortKey)) {
		sortKey = ""
	}
	sortDir := "asc"
	if r.URL.Query().Get("dir") == "desc" {
		sortDir = "desc"
	}
	class := r.URL.Query().Get("class")
	if !resultsClassKey(class) {
		class = ""
	}
	f := store.ReconResultsFilter{Programs: selected, Query: q, Class: class, Sort: sortKey, Dir: sortDir,
		Limit: perPage, Offset: (pageFrom(r) - 1) * perPage}
	data := resultsData{Programs: programs, Selected: chosen, Tab: tab, Query: q, Class: class,
		SortKey: sortKey, SortDir: sortDir}
	filter := neturl.Values{}
	filter.Set("tab", tab)
	for _, id := range selected {
		filter.Add("programs", strconv.FormatInt(id, 10))
	}
	if q != "" {
		filter.Set("q", q)
	}
	if class != "" {
		filter.Set("class", class)
	}
	if sortKey != "" {
		filter.Set("sort", sortKey)
		filter.Set("dir", sortDir)
	}
	data.filter = filter
	if tab == "probe" {
		probes, total, err := s.Store.ReconAllProbes(ctx, f)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, p := range probes {
			v := resultsProbeView{ReconProbeRow: p, Class: probeStatusClass(p.Status)}
			if s.ReconFiles != "" {
				// The row belongs to a run; its files live under that run's
				// program directory, which the probe's program names.
				job := &store.ReconJob{ID: p.JobID, Program: p.Program}
				base := "/recon/" + strconv.FormatInt(p.JobID, 10) + "/probe/" + strconv.Itoa(p.Seq)
				if _, ok := s.probeShotPath(job, p.ReconProbe); ok {
					v.ShotURL = base + "/shot"
				}
				if _, ok := s.probeResponsePath(job, p.ReconProbe); ok {
					v.RespURL = base + "/response"
				}
			}
			data.Probes = append(data.Probes, v)
		}
		data.Total = total
		counts, err := s.Store.ReconAllProbeClasses(ctx, f)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data.ClassCounts = counts
		for _, n := range counts {
			data.ProbeAllTotal += n
		}
		if _, n, err := s.Store.ReconAllFindings(ctx, store.ReconResultsFilter{Programs: selected, Query: q, Limit: 1}); err != nil {
			s.serverError(w, r, err)
			return
		} else {
			data.FindingsTotal = n
		}
	} else {
		findings, total, err := s.Store.ReconAllFindings(ctx, f)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data.Findings, data.Total = findings, total
		if _, n, err := s.Store.ReconAllProbes(ctx, store.ReconResultsFilter{Programs: selected, Query: q, Limit: 1}); err != nil {
			s.serverError(w, r, err)
			return
		} else {
			data.ProbesTotal = n
		}
	}
	if tab == "probe" {
		data.ProbesTotal = data.Total
	} else {
		data.FindingsTotal = data.Total
	}
	data.Pager = newPager(r, perPage, data.Total)
	data.SubdomainURL = "/results?" + resultFilterQuery(r, "subdomains")
	data.ProbeURL = "/results?" + resultFilterQuery(r, "probe")
	s.render(w, r, http.StatusOK, "results", pageData{Title: "Results", Nav: "results", Data: data})
}

// resultFilterQuery is the Results page's program filter without its page,
// order or status filter, for the tab links: each tab starts at its own
// order.
func resultFilterQuery(r *http.Request, tab string) string {
	q := r.URL.Query()
	q.Set("tab", tab)
	for _, k := range []string{"page", "sort", "dir", "class"} {
		q.Del(k)
	}
	return q.Encode()
}

// resultsProbeSortKey says which probe columns the Results page can order
// by.
func resultsProbeSortKey(key string) bool {
	switch key {
	case "host", "program", "status", "title", "tech", "ip":
		return true
	}
	return false
}

// resultsFindingSortKey says which subdomain columns the Results page can
// order by.
func resultsFindingSortKey(key string) bool {
	switch key {
	case "subdomain", "first", "last":
		return true
	}
	return false
}

// resultsClassKey allows the probe status filters: a status's first digit,
// or "none" for a host without one.
func resultsClassKey(class string) bool {
	switch class {
	case "", "1", "2", "3", "4", "5", "none":
		return true
	}
	return false
}

// FilterURL is a chip's link: the same list with one query value set, or
// dropped when value is empty, back on its first page.
func (d resultsData) FilterURL(key, value string) string {
	q := neturl.Values{}
	for k, v := range d.filter {
		q[k] = append([]string(nil), v...)
	}
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	return "/results?" + q.Encode()
}

// SortURL is a header's link: the same list sorted by key, the other way if
// it is already the order, back on its first page.
func (d resultsData) SortURL(key string) string {
	dir := "asc"
	if d.SortKey == key && d.SortDir == "asc" {
		dir = "desc"
	}
	q := neturl.Values{}
	for k, v := range d.filter {
		q[k] = append([]string(nil), v...)
	}
	q.Set("sort", key)
	q.Set("dir", dir)
	return "/results?" + q.Encode()
}

// SortAria is a header's aria-sort state for screen readers.
func (d resultsData) SortAria(key string) string {
	if d.SortKey != key {
		return "none"
	}
	if d.SortDir == "desc" {
		return "descending"
	}
	return "ascending"
}

// SortMark is the arrow beside the column the list is sorted by.
func (d resultsData) SortMark(key string) string {
	if d.SortKey != key {
		return ""
	}
	if d.SortDir == "desc" {
		return " ▼"
	}
	return " ▲"
}
