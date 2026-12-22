package web

import (
	"context"
	"net/http"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform/custom"
	"github.com/mdpsec/huntdeck/internal/store"
)

// CustomSource is a configured custom source, with a safe test function
// that reads it and returns how many programs it lists. Its location is
// never exposed in pages, APIs or errors.
type CustomSource struct {
	Name string
	Test func(context.Context) (int, error)
}

type sourceView struct {
	Name   string
	Checks []store.CustomSourceCheck
	Tested bool
	LastOK bool
	Live   bool // Test is available in this process
}

type sourcesData struct {
	Sources []sourceView
}

func (s *server) sourceByName(name string) (CustomSource, bool) {
	for _, src := range s.CustomSources {
		if src.Name == name {
			return src, true
		}
	}
	return CustomSource{}, false
}

func (s *server) sourcesPage(w http.ResponseWriter, r *http.Request) {
	data := sourcesData{}
	for _, src := range s.CustomSources {
		v := sourceView{Name: src.Name, Live: src.Test != nil}
		checks, err := s.Store.CustomSourceChecks(r.Context(), src.Name, 20)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		v.Checks = checks
		if len(checks) > 0 {
			v.Tested, v.LastOK = true, checks[0].OK
		}
		data.Sources = append(data.Sources, v)
	}
	s.render(w, r, http.StatusOK, "sources", pageData{Title: "Custom sources", Nav: "sources", Data: data})
}

// sourceTest reads one configured source with a bounded timeout, records
// the outcome and redirects back to the sources page.
func (s *server) sourceTest(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		s.renderError(w, r, http.StatusForbidden, "Custom sources can't be tested in a read-only copy.")
		return
	}
	src, ok := s.sourceByName(r.PathValue("name"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such custom source.")
		return
	}
	okRun, programs, errText := s.runSourceTest(r.Context(), src)
	if err := s.Store.RecordCustomSourceCheck(r.Context(), src.Name, okRun, programs, errText); err != nil {
		s.serverError(w, r, err)
		return
	}
	if okRun {
		http.Redirect(w, r, "/sources?msg=source-tested", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/sources?err=source-test-failed", http.StatusSeeOther)
}

func (s *server) runSourceTest(ctx context.Context, src CustomSource) (ok bool, programs int, errText string) {
	if src.Test == nil {
		return false, 0, "testing isn't available in this process"
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	programs, err := src.Test(cctx)
	if err != nil {
		return false, 0, custom.SafeError(err)
	}
	return true, programs, ""
}

type apiCustomSourceJSON struct {
	Name      string                     `json:"name"`
	Live      bool                       `json:"live"`
	LastCheck *apiCustomSourceCheckJSON  `json:"last_check,omitempty"`
	Checks    []apiCustomSourceCheckJSON `json:"checks"`
}

type apiCustomSourceCheckJSON struct {
	OK        bool      `json:"ok"`
	Programs  int       `json:"programs"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type apiCustomSourceListJSON struct {
	Sources []apiCustomSourceJSON `json:"sources"`
}

func sourceCheckJSON(c store.CustomSourceCheck) apiCustomSourceCheckJSON {
	return apiCustomSourceCheckJSON{OK: c.OK, Programs: c.Programs, Error: c.Error, CheckedAt: c.CheckedAt}
}

func (s *server) apiCustomSources(w http.ResponseWriter, r *http.Request) {
	out := apiCustomSourceListJSON{Sources: []apiCustomSourceJSON{}}
	for _, src := range s.CustomSources {
		checks, err := s.Store.CustomSourceChecks(r.Context(), src.Name, 20)
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		item := apiCustomSourceJSON{Name: src.Name, Live: src.Test != nil, Checks: []apiCustomSourceCheckJSON{}}
		for _, c := range checks {
			item.Checks = append(item.Checks, sourceCheckJSON(c))
		}
		if len(item.Checks) > 0 {
			last := item.Checks[0]
			item.LastCheck = &last
		}
		out.Sources = append(out.Sources, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiCustomSourceTest(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		writeJSONError(w, http.StatusForbidden, "Custom sources can't be tested in a read-only copy.")
		return
	}
	src, ok := s.sourceByName(r.PathValue("name"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such custom source.")
		return
	}
	okRun, programs, errText := s.runSourceTest(r.Context(), src)
	if err := s.Store.RecordCustomSourceCheck(r.Context(), src.Name, okRun, programs, errText); err != nil {
		s.apiServerError(w, r, err)
		return
	}
	res := apiCustomSourceCheckJSON{OK: okRun, Programs: programs, Error: errText, CheckedAt: time.Now().UTC()}
	if !okRun {
		writeJSON(w, http.StatusUnprocessableEntity, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
