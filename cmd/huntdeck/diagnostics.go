package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform/custom"
	"github.com/mdpsec/huntdeck/internal/version"
)

// doctorCmd prints a read-only health snapshot: version, storage,
// counts, configured platforms by name and recon workers. It never
// prints credentials, settings values or private data.
func doctorCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the snapshot as JSON")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "doctor: unexpected arguments: %v\n", pos)
		return 2
	}
	ctx, stop := signalContext()
	defer stop()
	app, ok := openApp(ctx, stderr, true)
	if !ok {
		return 1
	}
	defer app.close()

	d, err := app.store.Diagnostics(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: %v\n", err)
		return 1
	}
	var dbBytes int64
	if fi, err := os.Stat(app.cfg.DBPath()); err == nil {
		dbBytes = fi.Size()
	}
	type workerOut struct {
		Name       string    `json:"name"`
		Version    string    `json:"version"`
		Subfinder  string    `json:"subfinder,omitempty"`
		LastSeenAt time.Time `json:"last_seen_at"`
		Online     bool      `json:"online"`
	}
	var workers []workerOut
	if ws, err := app.store.ReconWorkers(ctx); err == nil {
		for _, w := range ws {
			workers = append(workers, workerOut{Name: w.Name, Version: w.Version, Subfinder: w.Subfinder, LastSeenAt: w.LastSeenAt,
				Online: time.Since(w.LastSeenAt) < 5*time.Minute})
		}
	}
	var platforms, sources []string
	for _, src := range app.cfg.Sources.List {
		sources = append(sources, src.Name)
	}
	for _, name := range configuredPlatformNames(app.cfg) {
		platforms = append(platforms, name)
	}
	dataDirOK := true
	if f, err := os.CreateTemp(app.cfg.DataDir, ".doctor-*"); err != nil {
		dataDirOK = false
	} else {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	out := struct {
		Version       string      `json:"version"`
		OK            bool        `json:"ok"`
		DBPath        string      `json:"db_path"`
		DBBytes       int64       `json:"db_bytes"`
		Schema        int         `json:"schema_version"`
		DataDirOK     bool        `json:"data_dir_writable"`
		Platforms     []string    `json:"platforms"`
		CustomSources []string    `json:"custom_sources"`
		Workers       []workerOut `json:"recon_workers"`
		Counts        struct {
			Programs        int `json:"programs"`
			PrivatePrograms int `json:"private_programs"`
			ScopeEntries    int `json:"scope_entries"`
			Changes         int `json:"changes"`
			PollRuns        int `json:"poll_runs"`
			Reports         int `json:"reports"`
			ReconJobs       int `json:"recon_jobs"`
			ReconPending    int `json:"recon_pending"`
			OutboxPending   int `json:"outbox_pending"`
			OutboxFailed    int `json:"outbox_failed"`
			NotifyChannels  int `json:"notify_channels"`
		} `json:"counts"`
	}{
		Version: version.String(), OK: dataDirOK, DBPath: app.cfg.DBPath(), DBBytes: dbBytes, Schema: d.SchemaVersion,
		DataDirOK: dataDirOK, Platforms: platforms, CustomSources: sources, Workers: workers,
	}
	if out.Platforms == nil {
		out.Platforms = []string{}
	}
	if out.CustomSources == nil {
		out.CustomSources = []string{}
	}
	if out.Workers == nil {
		out.Workers = []workerOut{}
	}
	out.Counts.Programs, out.Counts.PrivatePrograms, out.Counts.ScopeEntries = d.Programs, d.ProgramsPrivate, d.ScopeEntries
	out.Counts.Changes, out.Counts.PollRuns, out.Counts.Reports = d.Changes, d.Runs, d.Reports
	out.Counts.ReconJobs, out.Counts.ReconPending = d.ReconJobs, d.ReconPending
	out.Counts.OutboxPending, out.Counts.OutboxFailed, out.Counts.NotifyChannels = d.OutboxPending, d.OutboxFailed, d.NotifyChannels
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		fmt.Fprintf(stdout, "HuntDeck %s\n", out.Version)
		fmt.Fprintf(stdout, "database: %s (%s, schema %d)\n", out.DBPath, humanBytes(out.DBBytes), out.Schema)
		fmt.Fprintf(stdout, "data directory writable: %v\n", out.DataDirOK)
		fmt.Fprintf(stdout, "platforms configured: %s\n", orDash(strings.Join(out.Platforms, ", ")))
		fmt.Fprintf(stdout, "custom sources: %s\n", orDash(strings.Join(out.CustomSources, ", ")))
		fmt.Fprintf(stdout, "programs: %d (%d private), scope entries: %d, changes: %d, polls: %d\n",
			out.Counts.Programs, out.Counts.PrivatePrograms, out.Counts.ScopeEntries, out.Counts.Changes, out.Counts.PollRuns)
		fmt.Fprintf(stdout, "your reports: %d, recon jobs: %d (%d pending), notification outbox: %d pending, %d failed\n",
			out.Counts.Reports, out.Counts.ReconJobs, out.Counts.ReconPending, out.Counts.OutboxPending, out.Counts.OutboxFailed)
		if len(out.Workers) == 0 {
			fmt.Fprintln(stdout, "recon workers: none")
		} else {
			for _, w := range out.Workers {
				state := "offline"
				if w.Online {
					state = "online"
				}
				fmt.Fprintf(stdout, "recon worker %s: %s, version %s, subfinder %s, seen %s ago\n", w.Name, state, w.Version,
					orDash(w.Subfinder), time.Since(w.LastSeenAt).Round(time.Second))
			}
		}
	}
	if !out.OK {
		return 1
	}
	return 0
}

func humanBytes(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1000*1000:
		return fmt.Sprintf("%.1f KB", float64(n)/1e3)
	case n < 1000*1000*1000:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%.1f GB", float64(n)/1e9)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func configuredPlatformNames(cfg config.Config) []string {
	var out []string
	if cfg.HackerOne.Enabled() {
		out = append(out, "hackerone")
	}
	if cfg.Bugcrowd.Enabled() {
		out = append(out, "bugcrowd")
	}
	if cfg.Intigriti.Enabled() {
		out = append(out, "intigriti")
	}
	if cfg.YesWeHack.Enabled() {
		out = append(out, "yeswehack")
	}
	return out
}

// sourcesCmd tests custom source documents (HUNTDECK_SOURCES) without
// polling: each is read and validated, the result saved to its check
// history.
func sourcesCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sources", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 30*time.Second, "how long one source may take")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) < 1 || pos[0] != "test" || len(pos) > 2 {
		fmt.Fprintln(stderr, "usage: huntdeck sources test [NAME] [--timeout 30s]")
		return 2
	}
	ctx, stop := signalContext()
	defer stop()
	app, ok := openApp(ctx, stderr, true)
	if !ok {
		return 1
	}
	defer app.close()
	all := app.cfg.Sources.List
	if len(pos) == 2 {
		var picked []config.CustomSource
		for _, src := range all {
			if src.Name == pos[1] {
				picked = append(picked, src)
			}
		}
		if len(picked) == 0 {
			fmt.Fprintf(stderr, "sources: no custom source named %q in HUNTDECK_SOURCES\n", pos[1])
			return 2
		}
		all = picked
	}
	if len(all) == 0 {
		fmt.Fprintln(stderr, "sources: no custom sources configured (HUNTDECK_SOURCES)")
		return 1
	}
	exit := 0
	for _, src := range all {
		var client *httpclient.Client
		if !filepath.IsAbs(src.Location) {
			client = httpclient.New(httpclient.Options{RatePerSecond: 1, Burst: 1, Proxy: app.cfg.Proxy})
		}
		s, err := custom.New(custom.Options{Name: src.Name, Location: src.Location, HTTP: client})
		var listing int
		if err == nil {
			cctx, cancel := context.WithTimeout(ctx, *timeout)
			lst, lerr := s.ListPrograms(cctx)
			cancel()
			if lerr != nil {
				err = lerr
			} else {
				listing = len(lst.Programs)
			}
		}
		msg := custom.SafeError(err)
		if recErr := app.store.RecordCustomSourceCheck(ctx, src.Name, err == nil, listing, msg); recErr != nil {
			fmt.Fprintf(stderr, "sources: saving check for %s: %v\n", src.Name, recErr)
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s: failed: %s\n", src.Name, msg)
			exit = 1
		} else {
			fmt.Fprintf(stdout, "%s: ok, %d programs\n", src.Name, listing)
		}
	}
	return exit
}
