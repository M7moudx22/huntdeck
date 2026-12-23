package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/store"
)

// portabilityData is the Export and import page's data.
type portabilityData struct {
	Runs     []store.PortabilityRun
	Error    string
	Preview  *store.PortableImportResult
	Raw      string
	Conflict string
}

func (s *server) portabilityPage(w http.ResponseWriter, r *http.Request) {
	d := portabilityData{}
	runs, err := s.Store.PortabilityRuns(r.Context(), 50)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Runs = runs
	s.render(w, r, http.StatusOK, "portability", pageData{Title: "Export and import", Nav: "portability", Data: d})
}

func (s *server) portabilityExport(w http.ResponseWriter, r *http.Request) {
	doc, err := s.Store.ExportPortable(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = s.Store.RecordPortabilityRun(r.Context(), "export", "user metadata", portableSummary(doc), "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-portable.json"`)
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

func portableSummary(d store.PortableData) string {
	return pluralCount(len(d.SavedViews), "saved view", "saved views") + ", " + pluralCount(len(d.ProgramTags), "tagged program", "tagged programs") +
		", " + pluralCount(len(d.Reports), "report", "reports") + ", " + pluralCount(len(d.NotifyPresets), "notification preset", "notification presets")
}

func pluralCount(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func (s *server) portabilityImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var raw string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			s.renderPortabilityError(w, r, "That form couldn't be read.")
			return
		}
		defer func() { _ = r.MultipartForm.RemoveAll() }()
		if f, _, err := r.FormFile("file"); err == nil {
			defer func() { _ = f.Close() }()
			b, _ := io.ReadAll(io.LimitReader(f, 4<<20))
			raw = string(b)
		}
		if raw == "" {
			raw = r.FormValue("data")
		}
	} else {
		if err := r.ParseForm(); err != nil {
			s.renderPortabilityError(w, r, "That form couldn't be read.")
			return
		}
		raw = r.PostFormValue("data")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		s.renderPortabilityError(w, r, "Paste an export or choose its JSON file.")
		return
	}
	var doc store.PortableData
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		s.renderPortabilityError(w, r, "That JSON couldn't be read. Paste a file exported from HuntDeck.")
		return
	}
	opt := store.PortableImportOptions{DryRun: r.FormValue("preview") == "1", Conflict: r.FormValue("conflict")}
	res, err := s.Store.ImportPortable(r.Context(), doc, opt)
	if err != nil {
		_ = s.Store.RecordPortabilityRun(r.Context(), "import", "user metadata", "", err.Error())
		s.renderPortabilityError(w, r, "Import failed and was rolled back. Check the JSON values and references; no partial changes were kept.")
		return
	}
	if opt.DryRun {
		s.render(w, r, http.StatusOK, "portability", pageData{Title: "Import preview", Nav: "portability", Data: portabilityData{Preview: &res, Raw: raw, Conflict: opt.Conflict}})
		return
	}
	detail := strconv.Itoa(res.Views) + " views, " + strconv.Itoa(res.Tags) + " program tags, " + strconv.Itoa(res.ReportTags) +
		" report tags, " + strconv.Itoa(res.Reports) + " reports, " + strconv.Itoa(res.Notes) +
		" notes, " + strconv.Itoa(res.Reminders) + " reminders" + func() string {
		if res.Skipped > 0 {
			return ", " + strconv.Itoa(res.Skipped) + " skipped"
		}
		return ""
	}()
	_ = s.Store.RecordPortabilityRun(r.Context(), "import", "user metadata", detail, "")
	http.Redirect(w, r, "/settings/portability?msg=portable-imported", http.StatusSeeOther)
}

func (s *server) renderPortabilityError(w http.ResponseWriter, r *http.Request, msg string) {
	runs, err := s.Store.PortabilityRuns(r.Context(), 50)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusBadRequest, "portability", pageData{Title: "Export and import", Nav: "portability",
		Data: portabilityData{Runs: runs, Error: msg}})
}

// API portability: export and import the same JSON document.

func (s *server) apiPortableExport(w http.ResponseWriter, r *http.Request) {
	doc, err := s.Store.ExportPortable(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *server) apiPortableImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "The request body couldn't be read.")
		return
	}
	var doc store.PortableData
	if err := json.Unmarshal(b, &doc); err != nil {
		writeJSONError(w, http.StatusBadRequest, "The body must be a HuntDeck portable JSON export.")
		return
	}
	res, err := s.Store.ImportPortable(r.Context(), doc, store.PortableImportOptions{DryRun: r.URL.Query().Get("dry_run") == "1", Conflict: r.URL.Query().Get("conflict")})
	if err != nil {
		if strings.Contains(err.Error(), "format/version") || strings.Contains(err.Error(), "too many entries") || strings.Contains(err.Error(), "invalid") {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	if !res.DryRun {
		_ = s.Store.RecordPortabilityRun(r.Context(), "import", "api", portableImportSummary(res), "")
	}
	writeJSON(w, http.StatusOK, apiPortableImportResultJSON(res))
}

type apiPortableImportResultJSON store.PortableImportResult

func portableImportSummary(r store.PortableImportResult) string {
	return strconv.Itoa(r.Views) + " views, " + strconv.Itoa(r.Tags) + " program tags, " + strconv.Itoa(r.ReportTags) + " report tags, " + strconv.Itoa(r.Reports) + " reports"
}
