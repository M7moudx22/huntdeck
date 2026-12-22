package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/independent"
)

func (s *server) addManualScope(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	ident := strings.TrimSpace(r.PostForm.Get("identifier"))
	side := r.PostForm.Get("side")
	if ident == "" || len(ident) > 500 || strings.ContainsAny(ident, "\r\n\x00") || side != "in" && side != "out" || len(r.PostForm.Get("instruction")) > 8000 {
		s.renderError(w, r, http.StatusBadRequest, "Enter one asset (up to 500 characters), notes up to 8,000 characters, and choose in scope or out of scope.")
		return
	}
	kind := independent.AssetType(ident)
	e := platform.ScopeEntry{Identifier: ident, AssetType: kind, PlatformAssetType: "local", InScope: side == "in", Instruction: r.PostForm.Get("instruction")}
	if err := s.Store.AddManualScope(r.Context(), p.ID, e); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/programs/"+url.PathEscape(p.Platform)+"/"+url.PathEscape(p.Handle)+"?tab=scope&show="+side, http.StatusSeeOther)
}
