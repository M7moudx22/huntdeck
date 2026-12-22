package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func doctorEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HUNTDECK_DATA_DIR", dir)
	t.Setenv("HUNTDECK_SEED_URL", "off")
	t.Setenv("HUNTDECK_SOURCES", "")
	return dir
}

func TestDoctorCommand(t *testing.T) {
	dir := doctorEnv(t)
	var out, errOut bytes.Buffer
	if code := doctorCmd([]string{"--json"}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --json = %d: %s", code, errOut.String())
	}
	var got struct {
		Version       string   `json:"version"`
		OK            bool     `json:"ok"`
		DBPath        string   `json:"db_path"`
		Schema        int      `json:"schema_version"`
		DataDirOK     bool     `json:"data_dir_writable"`
		Platforms     []string `json:"platforms"`
		CustomSources []string `json:"custom_sources"`
		Counts        struct {
			Programs int `json:"programs"`
		} `json:"counts"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("doctor JSON: %v\n%s", err, out.String())
	}
	if !got.OK || !got.DataDirOK || got.Schema == 0 || got.Version == "" {
		t.Errorf("doctor snapshot = %+v", got)
	}
	if got.DBPath != filepath.Join(dir, "huntdeck.db") {
		t.Errorf("db_path = %q", got.DBPath)
	}
	if got.Platforms == nil || got.CustomSources == nil || got.Counts.Programs != 0 {
		t.Errorf("doctor lists/counts = %+v", got)
	}

	out.Reset()
	errOut.Reset()
	if code := doctorCmd(nil, &out, &errOut); code != 0 {
		t.Fatalf("doctor = %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "data directory writable: true") || !strings.Contains(out.String(), "programs: 0") {
		t.Errorf("doctor text = %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := doctorCmd([]string{"extra"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unexpected arguments") {
		t.Errorf("doctor extra = %d, %q", code, errOut.String())
	}
}

func TestSourcesTestCommand(t *testing.T) {
	dir := doctorEnv(t)
	doc := `{"version":1,"programs":[{"handle":"acme","name":"Acme","url":"https://platform.example.com/acme","scope":[{"identifier":"*.acme.example.com"}]}]}`
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HUNTDECK_SOURCES", "acme="+good)

	var out, errOut bytes.Buffer
	if code := sourcesCmd([]string{"test"}, &out, &errOut); code != 0 {
		t.Fatalf("sources test = %d, out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "acme: ok, 1 programs") {
		t.Errorf("sources test output = %q", out.String())
	}
	// The result is saved in the source's check history.
	st := testStore(t, dir)
	checks, err := st.CustomSourceChecks(t.Context(), "acme", 10)
	if err != nil || len(checks) != 1 || !checks[0].OK || checks[0].Programs != 1 {
		t.Fatalf("saved checks = %+v, %v", checks, err)
	}

	// Naming one source that isn't configured is a usage error.
	out.Reset()
	errOut.Reset()
	if code := sourcesCmd([]string{"test", "other"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), `no custom source named "other"`) {
		t.Errorf("unknown source = %d, %q", code, errOut.String())
	}

	// A missing document fails, records the failure, and the stored error
	// hides the file's location.
	missing := filepath.Join(dir, "secret", "missing.json")
	t.Setenv("HUNTDECK_SOURCES", "acme="+missing)
	out.Reset()
	errOut.Reset()
	if code := sourcesCmd([]string{"test", "acme"}, &out, &errOut); code != 1 {
		t.Fatalf("missing source = %d, out=%q err=%q", code, out.String(), errOut.String())
	}
	if strings.Contains(errOut.String(), missing) || !strings.Contains(errOut.String(), "[path]") {
		t.Errorf("missing source error leaks or lacks sanitized path: %q", errOut.String())
	}
	checks, err = st.CustomSourceChecks(t.Context(), "acme", 10)
	if err != nil || len(checks) != 2 || checks[0].OK || checks[0].Error == "" || strings.Contains(checks[0].Error, missing) {
		t.Fatalf("checks after failure = %+v, %v", checks, err)
	}

	// With no sources configured it explains what's missing.
	t.Setenv("HUNTDECK_SOURCES", "")
	out.Reset()
	errOut.Reset()
	if code := sourcesCmd([]string{"test"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "HUNTDECK_SOURCES") {
		t.Errorf("no sources = %d, %q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := sourcesCmd([]string{"bad"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage:") {
		t.Errorf("bad usage = %d, %q", code, errOut.String())
	}
}
