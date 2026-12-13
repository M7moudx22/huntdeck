package web

import (
	"bufio"
	"net/http"
	"strings"
)

// The results API: every program's subdomains, or every host its newest
// HTTP probe answered, as plain text ready to pipe. They are what the
// Results page's raw-list buttons open.

// apiResults streams every program's subdomains, one per line.
func (s *server) apiResults(w http.ResponseWriter, r *http.Request) {
	s.reconResultsText(w, r, false)
}

// apiResultsProbe streams every program's newest probed hosts, one httpx
// line per URL.
func (s *server) apiResultsProbe(w http.ResponseWriter, r *http.Request) {
	s.reconResultsText(w, r, true)
}

func (s *server) reconResultsText(w http.ResponseWriter, r *http.Request, probe bool) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	name := "subdomains"
	if probe {
		name = "httprobe"
	}
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.txt"`)
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	each := s.Store.EachReconFindingAll
	if probe {
		each = s.Store.EachReconProbeAll
	}
	bw := bufio.NewWriterSize(w, 32<<10)
	_, _ = bw.WriteString(textComment(w, r)) // buffered: the status isn't out yet
	started := false
	err := each(r.Context(), q, func(v string) error {
		started = true
		_, err := bw.WriteString(v + "\n")
		return err
	})
	switch {
	case err == nil:
		_ = bw.Flush()
	case !started:
		s.apiServerError(w, r, err)
	case r.Context().Err() == nil:
		// Streaming has begun; the client sees a cut-off body.
		s.Log.Warn("recon results export stopped", "err", err)
	}
}
