package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

// searchHit is one suggestion from the universal search: a program, one
// of the user's reports, a mail message, a page or the scope check.
type searchHit struct {
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	URL      string `json:"url"`
}

type searchResult struct {
	Query string      `json:"query"`
	Hits  []searchHit `json:"hits,omitempty"`
	More  string      `json:"more,omitempty"`
}

var searchPages = []struct {
	Title string
	Path  string
	Hint  string
}{
	{"Hunt board", "/", "Today's board"},
	{"Programs", "/programs", "All programs and filters"},
	{"Invites", "/invites", "Pending invitations"},
	{"Your reports", "/reports", "Reports you submitted"},
	{"Reports analytics", "/reports/analytics", "States, earnings and effort"},
	{"Email", "/email", "HuntMail inbox"},
	{"Stats", "/stats", "Platform statistics"},
	{"Targets", "/targets", "In-scope assets across programs"},
	{"Recon", "/recon", "Subdomain reconnaissance"},
	{"Recon changes", "/recon/changes", "New, changed and gone hosts"},
	{"Recon cleanup", "/recon/cleanup", "Retention dry run"},
	{"Results", "/results", "Every recon host found"},
	{"Changes", "/changes", "Program and scope changes"},
	{"Disclosed", "/disclosed", "Disclosed reports"},
	{"Paid", "/paid", "Bounties paid"},
	{"Scope check", "/match", "Check a host or URL"},
	{"Methodology", "/methodology", "How numbers are worked out"},
	{"Notifications", "/settings/notifications", "Channels, rules and quiet hours"},
	{"Saved views", "/views", "Server-side saved views"},
	{"Diagnostics", "/diagnostics", "Counts, sizes and workers"},
	{"Custom sources", "/sources", "Test configured custom sources"},
	{"Export and import", "/settings/portability", "Move your metadata"},
	{"Settings", "/settings", "Polling, accounts, browser and display"},
	{"API", "/api", "REST API documentation"},
}

// runSearch searches programs, the user's own reports, mail and pages.
// It never returns scope text, mail bodies, credentials or private data
// beyond names, titles and links the pages themselves show.
func (s *server) runSearch(ctx context.Context, q string, limit int) searchResult {
	q = strings.TrimSpace(q)
	res := searchResult{Query: q}
	if q == "" {
		return res
	}
	if limit <= 0 || limit > 20 {
		limit = 8
	}
	// Enforce one total budget across categories, not a budget per source.
	lq := strings.ToLower(q)

	more := "/search/all?" + url.Values{"q": {q}}.Encode()
	// Pages and tools: name matches first.
	for _, p := range searchPages {
		if s.ReadOnly && searchPageHiddenInReadOnly(p.Path) {
			continue
		}
		if strings.Contains(strings.ToLower(p.Title), lq) || strings.Contains(strings.ToLower(p.Hint), lq) {
			res.Hits = append(res.Hits, searchHit{Kind: "page", Title: p.Title, Subtitle: p.Hint, URL: p.Path})
			if len(res.Hits) >= limit {
				res.More = more
				return res
			}
		}
	}

	// Hosts and URLs: offer the scope check straight away.
	if looksLikeHost(q) {
		res.Hits = append([]searchHit{{Kind: "scope", Title: "Check scope for " + q, Subtitle: "Which programs cover it", URL: "/match?" + url.Values{"q": {q}}.Encode()}}, res.Hits...)
	}
	if len(res.Hits) >= limit {
		res.Hits = res.Hits[:limit]
		res.More = more
		return res
	}

	// Programs.
	if items, _, err := s.Store.Programs(ctx, store.ProgramFilter{Query: q, State: "all", Ignored: "include", Limit: limit}); err == nil {
		for _, p := range items {
			sub := p.Platform + " · " + p.Handle
			if p.Private {
				sub += " · private"
			}
			res.Hits = append(res.Hits, searchHit{Kind: "program", Title: p.Name, Subtitle: sub,
				URL: "/programs/" + url.PathEscape(p.Platform) + "/" + url.PathEscape(p.Handle)})
			if len(res.Hits) >= limit {
				res.More = "/search/all?" + url.Values{"q": {q}}.Encode()
				return res
			}
		}
	}

	// The user's own reports and mail are never searched in a read-only
	// copy: those pages are tours there and nothing behind them is read.
	if !s.ReadOnly {
		if reports, err := s.Store.SearchMyReports(ctx, q, min(limit, 5)); err == nil {
			for _, r := range reports {
				sub := r.ProgramName
				if sub == "" {
					sub = r.ProgramHandle
				}
				if sub != "" {
					sub += " · "
				}
				sub += r.Platform
				res.Hits = append(res.Hits, searchHit{Kind: "report", Title: r.Title, Subtitle: sub, URL: "/reports/" + itoa64(r.ID)})
				if len(res.Hits) >= limit {
					res.More = "/search/all?" + url.Values{"q": {q}}.Encode()
					return res
				}
			}
		}

		// HuntMail messages, if configured.
		if s.Mail != nil {
			mctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			page, err := s.Mail.List(mctx, huntmail.Filter{Q: q, NoText: true, Limit: 5})
			cancel()
			if err == nil {
				for _, e := range page.Emails {
					title := strings.TrimSpace(e.Subject)
					if title == "" {
						title = "(no subject)"
					}
					res.Hits = append(res.Hits, searchHit{Kind: "mail", Title: title, Subtitle: firstNonEmpty(e.HeaderFrom, e.From) + " · " + e.To,
						URL: "/email/" + url.PathEscape(e.ID)})
					if len(res.Hits) >= limit {
						res.More = "/search/all?" + url.Values{"q": {q}}.Encode()
						return res
					}
				}
			}
		}
	}

	res.More = "/search/all?" + url.Values{"q": {q}}.Encode()
	return res
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

type apiSearchJSON struct {
	Query string      `json:"query"`
	Hits  []searchHit `json:"hits"`
	More  string      `json:"more,omitempty"`
}

func (s *server) apiSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	res := s.runSearch(r.Context(), q, 8)
	out := apiSearchJSON(res)
	if out.Hits == nil {
		out.Hits = []searchHit{}
	}
	writeJSON(w, http.StatusOK, out)
}

type searchPageData struct {
	Query    string
	ScopeURL string
	Res      searchResult
}

// searchAll is a full-page search across programs, reports, mail and
// pages. The top bar's plain /search keeps its direct routing.
func (s *server) searchAll(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	res := s.runSearch(r.Context(), q, 20)
	s.render(w, r, http.StatusOK, "search", pageData{Title: "Search", Nav: "search",
		Data: searchPageData{Query: q, ScopeURL: "/match?" + url.Values{"q": {q}}.Encode(), Res: res}})
}

// searchPageHiddenInReadOnly reports whether a page in the universal
// search isn't served by a read-only copy. The ownTours pages are served
// there as pictures, so they stay listed.
func searchPageHiddenInReadOnly(path string) bool {
	switch path {
	case "/reports", "/reports/analytics", "/email":
		return false
	}
	for _, p := range readOnlyHidden {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}
