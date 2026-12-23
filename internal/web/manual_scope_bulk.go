package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/independent"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

type scopeImportRow struct {
	Identifier, Type string
	Conflict         bool
}
type scopeImportData struct {
	Program   *store.ProgramDetail
	Rows      []scopeImportRow
	Raw, Side string
}

func (s *server) manualScopeBulk(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, 400, "Bad form.")
		return
	}
	side := r.PostForm.Get("side")
	if side != "in" && side != "out" {
		s.renderError(w, r, 400, "Choose in scope or out of scope.")
		return
	}
	data := scopeImportData{Program: p, Side: side}
	seen := map[string]bool{}
	var entries []platform.ScopeEntry
	var exclusions []scope.Rule
	for _, e := range p.Entries {
		if e.InScope || e.RemovedAt != nil {
			continue
		}
		for _, t := range e.Targets {
			exclusions = append(exclusions, scope.Rule{ProgramID: p.ID, Target: t})
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(r.PostForm.Get("identifiers"), "\r\n", "\n"), "\n") {
		ident := strings.TrimSpace(line)
		key := strings.ToLower(ident)
		if ident == "" || seen[key] {
			continue
		}
		seen[key] = true
		if len(ident) > 500 || strings.ContainsAny(ident, "\r\x00") || len(entries) >= 500 {
			s.renderError(w, r, 400, "Use at most 500 assets, one per line, up to 500 characters each.")
			return
		}
		kind := independent.AssetType(ident)
		entries = append(entries, platform.ScopeEntry{Identifier: ident, AssetType: kind, PlatformAssetType: "local", InScope: side == "in"})
		data.Rows = append(data.Rows, scopeImportRow{Identifier: ident, Type: kind, Conflict: side == "in" && len(scope.Match(exclusions, ident)) > 0})
		data.Raw += ident + "\n"
	}
	if len(entries) == 0 {
		s.renderError(w, r, 400, "Enter at least one asset.")
		return
	}
	if r.PostForm.Get("apply") != "1" {
		s.render(w, r, 200, "scopeimport", pageData{Title: "Custom scope preview", Nav: "programs", Data: data})
		return
	}
	if err := s.Store.AddManualScopes(r.Context(), p.ID, entries); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/programs/"+url.PathEscape(p.Platform)+"/"+url.PathEscape(p.Handle)+"?tab=scope&show="+side, http.StatusSeeOther) //nolint:gosec // fixed same-origin prefix and escaped segments
}
