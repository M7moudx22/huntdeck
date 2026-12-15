package recon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The worker script's terminal log sink posts cleaned lines for the jobs a
// shared or single run names, reports exact shell-quoted commands, and reads
// subprocess stderr live. Python 3 is skipped when it isn't installed.
func TestWorkerTerminalLogging(t *testing.T) {
	t.Parallel()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 isn't installed")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "subfinder-worker.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatal(err)
	}

	type entry struct {
		At     string  `json:"at"`
		Source string  `json:"source"`
		Kind   string  `json:"kind"`
		Text   string  `json:"text"`
		JobIDs []int64 `json:"job_ids"`
	}
	type batch struct {
		Worker  string  `json:"worker"`
		Entries []entry `json:"entries"`
	}
	var mu sync.Mutex
	var entries []entry
	bad := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/recon/logs" {
			mu.Lock()
			bad = fmt.Sprintf("unexpected %s %s", r.Method, r.URL.Path)
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		var in batch
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			mu.Lock()
			bad = "decode: " + err.Error()
			mu.Unlock()
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		mu.Lock()
		if in.Worker != "wsl-test" {
			bad = "worker = " + in.Worker
		}
		entries = append(entries, in.Entries...)
		n := len(in.Entries)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"stored": n})
	}))
	defer srv.Close()

	const harness = `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("worker", os.environ["WORKER_SCRIPT"])
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
assert w.VERSION == "13", w.VERSION
args = w.verbose_cli_args(["-silent", "-all", "-v", "-nc", "-no-color", "-t", "50"])
assert args == ["-all", "-t", "50", "-v", "-nc"], args
assert w.job_log_ids({"id": 7, "_log_job_ids": [7, 8]}) == [7, 8]
assert w.job_log_ids({"id": 7}) == [7]
assert w.clean_log_text(" \x00\r\n") == ""
long = w.clean_log_text("x" * (w.LOG_MAX_TEXT + 50))
assert len(long) == w.LOG_MAX_TEXT and long.endswith("…"), len(long)
w.emit_job_log([7, 8, 7], "subfinder", "stderr", "\x1b[92m[DBG]\x1b[0m found\x00 one\nnext")
w.emit_command({"id": 7, "_log_job_ids": [7, 8]}, "httpx", ["httpx", "-v", "-nc", "-l", "a b.txt"])
proc, reader, recent = w.start_logged_process(
    [sys.executable, "-c", "import sys; print('hello live', file=sys.stderr)"],
    {"id": 9}, "httpx")
proc.wait(timeout=10)
reader.join(5)
assert not reader.is_alive(), "stderr reader didn't stop"
assert list(recent)[-1] == "hello live", list(recent)
w.flush_logs(10)
`
	cmd := exec.Command(python, "-c", harness)
	env := make([]string, 0, len(os.Environ())+5)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HUNTDECK_URL=") || strings.HasPrefix(kv, "HUNTDECK_WORKER_NAME=") ||
			strings.HasPrefix(kv, "WORKER_SCRIPT=") || strings.HasPrefix(kv, "NO_PROXY=") ||
			strings.HasPrefix(kv, "no_proxy=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HUNTDECK_URL="+srv.URL,
		"HUNTDECK_WORKER_NAME=wsl-test",
		"WORKER_SCRIPT="+script,
		"NO_PROXY=127.0.0.1,localhost",
		"no_proxy=127.0.0.1,localhost",
	)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worker log harness: %v\n%s", err, out)
	}

	mu.Lock()
	got := append([]entry(nil), entries...)
	problem := bad
	mu.Unlock()
	if problem != "" {
		t.Fatalf("log server: %s", problem)
	}
	find := func(source, kind, text string, jobIDs []int64) bool {
		for _, e := range got {
			if e.Source != source || e.Kind != kind || e.Text != text || len(e.JobIDs) != len(jobIDs) {
				continue
			}
			same := true
			for i := range jobIDs {
				if e.JobIDs[i] != jobIDs[i] {
					same = false
					break
				}
			}
			if same {
				return true
			}
		}
		return false
	}
	if !find("subfinder", "stderr", "[DBG] found one next", []int64{7, 8}) {
		t.Errorf("shared cleaned line missing from %+v", got)
	}
	if !find("httpx", "command", "httpx -v -nc -l 'a b.txt'", []int64{7, 8}) {
		t.Errorf("exact quoted command missing from %+v", got)
	}
	if !find("httpx", "stderr", "hello live", []int64{9}) {
		t.Errorf("live subprocess stderr missing from %+v", got)
	}
	commands := 0
	for _, e := range got {
		if e.At == "" {
			t.Errorf("entry has no timestamp: %+v", e)
		}
		if strings.TrimSpace(e.Text) == "" || strings.ContainsAny(e.Text, "\x1b\x00\r\n") {
			t.Errorf("unclean terminal text: %q", e.Text)
		}
		if e.Source == "httpx" && e.Kind == "command" {
			commands++
		}
	}
	if commands != 2 {
		t.Errorf("httpx command entries = %d, want 2 (staged httpx and live helper)", commands)
	}
}
