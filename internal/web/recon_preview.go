package web

import (
	"net/http"

	"github.com/mdpsec/huntdeck/internal/store"
)

type reconPreviewData struct {
	Program        *store.ProgramDetail
	Plan           reconPlan
	Exclusions     int
	Blocked        bool
	HeaderRequired bool
	Rate           float64
}

// Read-only preview: no job, outbound request or authorization is created.
func (s *server) reconPreview(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	p, ok := s.reconProgram(w, r)
	if !ok {
		return
	}
	d := reconPreviewData{Program: p, Plan: programReconPlan(p), Blocked: !reconAutomationAllowed(p)}
	for _, e := range p.Entries {
		if !e.InScope && e.RemovedAt == nil {
			d.Exclusions++
		}
	}
	if p.Testing != nil {
		d.Blocked = d.Blocked || p.Testing.NoAutomation
		d.HeaderRequired = p.Testing.Header != "" || p.Testing.UserAgent != ""
		d.Rate = p.Testing.RateLimit
	}
	s.render(w, r, 200, "reconpreview", pageData{Title: "Recon preview", Nav: "recon", Data: d})
}
