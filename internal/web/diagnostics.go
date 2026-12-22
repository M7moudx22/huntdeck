package web

import (
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Diagnostics: a read-only snapshot of what's stored, for the page, the
// CLI doctor and the API. It never reads credentials, settings values,
// program or report contents.

// diagnosticsData is the diagnostics page's data.
type diagUsage struct {
	Label   string
	Count   int
	Pct     int
	Display string
}

type diagnosticsData struct {
	store.Diagnostics
	Version         string
	ReconFilesBytes int64
	Uptime          time.Duration
	Workers         []store.ReconWorker
	WorkersOn       bool
	Usage           []diagUsage
}

// diagnosticsStatus builds the snapshot shared by the page and API.
func (s *server) diagnosticsStatus(r *http.Request) (store.Diagnostics, error) {
	d, err := s.Store.Diagnostics(r.Context())
	if err != nil {
		return d, err
	}
	d.DBBytes = store.FileSize(s.DBPath)
	return d, nil
}

// dirBytes sums file sizes under path, stopping at a generous entry cap
// so diagnostics can never hang on a huge recon directory. It returns 0
// when the path isn't mounted or can't be read.
func dirBytes(path string) int64 {
	if path == "" {
		return 0
	}
	var total int64
	entries := 0
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		entries++
		if entries > 400000 {
			return fs.SkipAll
		}
		if d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func buildUsage(d store.Diagnostics) []diagUsage {
	rows := []diagUsage{
		{"Programs", d.Programs, 0, fmt.Sprintf("%d programs (%d private)", d.Programs, d.ProgramsPrivate)},
		{"Scope entries", d.ScopeEntries, 0, fmt.Sprintf("%d scope entries", d.ScopeEntries)},
		{"Changes", d.Changes, 0, fmt.Sprintf("%d recorded changes", d.Changes)},
		{"Poll runs", d.Runs, 0, fmt.Sprintf("%d poll runs", d.Runs)},
		{"Your reports", d.Reports, 0, fmt.Sprintf("%d reports", d.Reports)},
		{"Recon jobs", d.ReconJobs, 0, fmt.Sprintf("%d jobs (%d pending)", d.ReconJobs, d.ReconPending)},
		{"Recon hosts", d.ReconFindings, 0, fmt.Sprintf("%d hosts", d.ReconFindings)},
		{"Probe lines", d.ReconProbes, 0, fmt.Sprintf("%d probe lines", d.ReconProbes)},
		{"Notifications", d.OutboxPending + d.OutboxFailed, 0, fmt.Sprintf("%d pending · %d failed", d.OutboxPending, d.OutboxFailed)},
		{"Saved views", d.SavedViews, 0, fmt.Sprintf("%d saved views", d.SavedViews)},
	}
	maxN := 1
	for _, r := range rows {
		if r.Count > maxN {
			maxN = r.Count
		}
	}
	for i := range rows {
		if rows[i].Count > 0 {
			rows[i].Pct = max(3, rows[i].Count*100/maxN)
		}
	}
	return rows
}

func (s *server) diagnostics(w http.ResponseWriter, r *http.Request) {
	d, err := s.diagnosticsStatus(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data := diagnosticsData{Diagnostics: d, Version: s.Version,
		ReconFilesBytes: dirBytes(s.ReconFiles), Usage: buildUsage(d)}
	if !s.started.IsZero() {
		data.Uptime = time.Since(s.started).Round(time.Second)
	}
	if !s.ReadOnly {
		if workers, err := s.Store.ReconWorkers(r.Context()); err == nil {
			data.Workers = workers
			for _, wk := range workers {
				if time.Since(wk.LastSeenAt) < 5*time.Minute {
					data.WorkersOn = true
				}
			}
		}
	}
	s.render(w, r, http.StatusOK, "diagnostics", pageData{Title: "Diagnostics", Nav: "diagnostics", Data: data})
}

// metrics serves a small Prometheus text exposition of the same counts.
// No labels carry programs, users or secrets.
func (s *server) metrics(w http.ResponseWriter, r *http.Request) {
	d, err := s.diagnosticsStatus(r)
	if err != nil {
		http.Error(w, "diagnostics unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	var b strings.Builder
	g := func(name, help string, v int64) {
		fmt.Fprintf(&b, "# HELP huntdeck_%s %s\n# TYPE huntdeck_%s gauge\nhuntdeck_%s %d\n", name, help, name, name, v)
	}
	g("programs", "Stored programs.", int64(d.Programs))
	g("programs_private", "Stored private programs.", int64(d.ProgramsPrivate))
	g("scope_entries", "Stored scope entries.", int64(d.ScopeEntries))
	g("changes", "Recorded program changes.", int64(d.Changes))
	g("poll_runs", "Recorded poll runs.", int64(d.Runs))
	g("reports", "Stored reports of your own.", int64(d.Reports))
	g("recon_jobs", "Stored reconnaissance jobs.", int64(d.ReconJobs))
	g("recon_jobs_pending", "Queued or running reconnaissance jobs.", int64(d.ReconPending))
	g("recon_findings", "Stored reconnaissance hosts.", int64(d.ReconFindings))
	g("recon_probes", "Stored reconnaissance probe lines.", int64(d.ReconProbes))
	g("notify_outbox_pending", "Notification messages not yet sent.", int64(d.OutboxPending))
	g("notify_outbox_failed", "Notification messages that gave up.", int64(d.OutboxFailed))
	g("notify_channels_enabled", "Enabled notification channels.", int64(d.NotifyChannels))
	g("saved_views", "Server-side saved views.", int64(d.SavedViews))
	g("custom_source_checks", "Stored custom source checks.", int64(d.CustomChecks))
	g("portability_runs", "Stored export/import runs.", int64(d.PortabilityRuns))
	g("schema_version", "Applied database schema version.", int64(d.SchemaVersion))
	fmt.Fprintf(&b, "# HELP huntdeck_db_bytes Database file size in bytes.\n# TYPE huntdeck_db_bytes gauge\nhuntdeck_db_bytes %d\n", d.DBBytes)
	fmt.Fprintf(&b, "# HELP huntdeck_recon_files_bytes Recon output files size in bytes.\n# TYPE huntdeck_recon_files_bytes gauge\nhuntdeck_recon_files_bytes %d\n", dirBytes(s.ReconFiles))
	_, _ = w.Write([]byte(b.String()))
}

// apiDiagnosticsJSON is a read-only snapshot of stored counts (no secrets
// or private values).
type apiDiagnosticsJSON struct {
	Version         string    `json:"version"`
	At              time.Time `json:"at"`
	DBBytes         int64     `json:"db_bytes"`
	ReconFilesBytes int64     `json:"recon_files_bytes"`
	SchemaVersion   int       `json:"schema_version"`
	Programs        int       `json:"programs"`
	ProgramsPrivate int       `json:"programs_private"`
	ScopeEntries    int       `json:"scope_entries"`
	Changes         int       `json:"changes"`
	Runs            int       `json:"runs"`
	Reports         int       `json:"reports"`
	ReconJobs       int       `json:"recon_jobs"`
	ReconPending    int       `json:"recon_pending"`
	ReconFindings   int       `json:"recon_findings"`
	ReconProbes     int       `json:"recon_probes"`
	OutboxPending   int       `json:"outbox_pending"`
	OutboxFailed    int       `json:"outbox_failed"`
	NotifyChannels  int       `json:"notify_channels"`
	SavedViews      int       `json:"saved_views"`
	CustomChecks    int       `json:"custom_source_checks"`
	PortabilityRuns int       `json:"portability_runs"`
}

func (s *server) apiDiagnostics(w http.ResponseWriter, r *http.Request) {
	d, err := s.diagnosticsStatus(r)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiDiagnosticsJSON{Version: s.Version, At: d.At, DBBytes: d.DBBytes, ReconFilesBytes: dirBytes(s.ReconFiles), SchemaVersion: d.SchemaVersion,
		Programs: d.Programs, ProgramsPrivate: d.ProgramsPrivate, ScopeEntries: d.ScopeEntries, Changes: d.Changes, Runs: d.Runs,
		Reports: d.Reports, ReconJobs: d.ReconJobs, ReconPending: d.ReconPending, ReconFindings: d.ReconFindings, ReconProbes: d.ReconProbes,
		OutboxPending: d.OutboxPending, OutboxFailed: d.OutboxFailed, NotifyChannels: d.NotifyChannels, SavedViews: d.SavedViews,
		CustomChecks: d.CustomChecks, PortabilityRuns: d.PortabilityRuns})
}
