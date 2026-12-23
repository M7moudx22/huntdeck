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
import importlib.util, json, os, pathlib, sys, tempfile
spec = importlib.util.spec_from_file_location("worker", os.environ["WORKER_SCRIPT"])
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
assert w.VERSION == "17", w.VERSION
args = w.verbose_cli_args(["-silent", "-all", "-v", "-nc", "-no-color", "-t", "50"])
assert args == ["-all", "-t", "50", "-v", "-nc"], args
assert "-probe" in w.HTTPX_ARGS, w.HTTPX_ARGS
assert "-sr" in w.HTTPX_ARGS, w.HTTPX_ARGS
probe_args = w.probe_cli_args(["-silent", "-v", "-nc", "-t", "1"])
assert probe_args == ["-t", "1", "-v", "-nc", "-probe", "-sr"], probe_args
once = w.probe_cli_args(["-probe", "-sr", "-t", "1"])
assert once.count("-probe") == 1 and once.count("-sr") == 1, once
long_sr = w.probe_cli_args(["-store-response", "-t", "1"])
assert "-store-response" in long_sr and "-sr" not in long_sr, long_sr
assert w.worth_screenshot("FAILED") is False
assert w.worth_screenshot("") is False
assert w.worth_screenshot("200") is True
assert w.text_status("http://host.example [SUCCESS] [200] [Title]") == "200"
assert w.text_status("https://host.example [SUCCESS] [301,404] [Title]") == "301,404"
assert w.text_status("https://host.example [FAILED]") == ""
assert w.text_status("https://[2001:db8::1]:443 [SUCCESS] [403] [Attention Required! | Cloudflare]") == "403"
assert w.worth_screenshot(w.text_status("https://host.example [SUCCESS] [403] [Attention Required! | Cloudflare]")) is True
assert w.worth_screenshot(w.text_status("https://host.example [FAILED]")) is False
assert w.probe_status("https://host.example [SUCCESS] [403] [Attention Required! | Cloudflare]") == "403"
assert w.probe_status("https://host.example [FAILED]") == "FAILED"
assert w.probe_failed("https://host.example [SUCCESS] [200] [FAILED]") is False
assert w.probe_failed("https://host.example [FAILED]") is True
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    out = root / "probe.txt"
    out_json = pathlib.Path(str(out) + ".json")
    out.write_text(
        "http://dead.example [FAILED]\n"
        "https://dead.example [FAILED]\n"
        "https://live.example [200] [FAILED] [nginx]\n"
        "https://current.example [SUCCESS] [403] [Attention Required! | Cloudflare] "
        "[5658] [Attention Required! | Cloudflare] [cloudflare] [current.example] [Cloudflare]\n"
        "https://dead-current.example [FAILED]\n", encoding="utf-8")
    out_json.write_text("\n".join([
        json.dumps({"url": "http://dead.example", "input": "http://dead.example", "failed": True, "status_code": 0}),
        json.dumps({"url": "https://dead.example", "input": "http://dead.example", "failed": True, "status_code": 0}),
        json.dumps({"url": "https://live.example", "input": "https://live.example", "failed": False,
                    "status_code": 200, "title": "FAILED", "webserver": "nginx"}),
        json.dumps({"url": "https://current.example", "input": "https://current.example", "failed": False,
                    "status_code": 403, "title": "Attention Required! | Cloudflare", "webserver": "cloudflare"}),
        json.dumps({"url": "https://dead-current.example", "input": "https://dead-current.example",
                    "failed": True, "status_code": 0}),
    ]) + "\n", encoding="utf-8")
    rows = w.read_probe_results(out)
    assert [r["status"] for r in rows] == ["FAILED", "FAILED", "200", "403", "FAILED"], rows
    assert rows[0]["line"] == "http://dead.example [FAILED]", rows[0]
    assert rows[2]["title"] == "FAILED" and rows[2]["server"] == "nginx", rows[2]
    assert rows[3]["title"] == "Attention Required! | Cloudflare" and rows[3]["server"] == "cloudflare", rows[3]
    assert w.text_status("http://[::1]:8080 [200] [Local]") == "200"
    hosts, pairs = w.probe_coverage(out, out_json)
    assert w.probe_input_covered("dead.example", hosts, pairs)
    assert w.probe_input_covered("live.example", hosts, pairs)
    assert w.probe_input_covered("current.example", hosts, pairs)
    assert w.probe_input_covered("dead-current.example", hosts, pairs)
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    w.OUT_DIR = root
    now = 1_700_000_000.0
    old = now - 31 * 86400
    recent = now - 29 * 86400
    prog = root / "hackerone" / "acme"
    for sub, name in (("screenshot", "shot.png"), ("response", "resp.txt")):
        d = prog / "output" / sub / "host.example"
        d.mkdir(parents=True)
        oldf = d / ("old_" + name)
        oldf.write_bytes(b"x" * 100)
        os.utime(oldf, (old, old))
        newf = d / ("new_" + name)
        newf.write_bytes(b"y" * 50)
        os.utime(newf, (recent, recent))
    zero = prog / "output" / "screenshot" / "host.example" / "zero.png"
    zero.write_bytes(b"")
    os.utime(zero, (now - 7200, now - 7200))
    emptyhost = prog / "output" / "response" / "empty.example"
    emptyhost.mkdir(parents=True)
    result = prog / "12_program_subs.txt"
    result.write_text("a.example\n", encoding="utf-8")
    os.utime(result, (old, old))
    batch = root / ".batch-dead"
    batch.mkdir()
    (batch / "scratch.txt").write_text("x", encoding="utf-8")
    os.utime(batch, (now - 7 * 3600, now - 7 * 3600))
    fresh = root / ".batch-live"
    fresh.mkdir()
    removed, folders = w.cleanup_outputs(max_age_days=30, now=now)
    assert removed == 3, removed
    assert folders == 1, folders
    assert not (prog / "output" / "screenshot" / "host.example" / "old_shot.png").exists()
    assert (prog / "output" / "screenshot" / "host.example" / "new_shot.png").exists()
    assert not (prog / "output" / "response" / "host.example" / "old_resp.txt").exists()
    assert (prog / "output" / "response" / "host.example" / "new_resp.txt").exists()
    assert not zero.exists()
    assert not emptyhost.exists()
    assert result.exists()
    assert w.clean_stale_batches(now=now) == 1
    assert not batch.exists() and fresh.exists()
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    work = root / "work"
    job = root / "job"
    (work / "output" / "screenshot" / "host.example").mkdir(parents=True)
    (work / "output" / "response" / "host.example").mkdir(parents=True)
    (work / "output" / "screenshot" / "host.example" / "shot.png").write_bytes(b"\x89PNG\r\n")
    (work / "output" / "screenshot" / "host.example" / "zero.png").write_bytes(b"")
    (work / "output" / "response" / "host.example" / "resp.txt").write_text("HTTP/1.1 200 OK\n")
    (work / "output" / "response" / "host.example" / "zero.txt").write_bytes(b"")
    assert w.merge_probe_files(work, job) is True
    assert not (job / "output" / "screenshot" / "host.example" / "zero.png").exists()
    assert not (job / "output" / "response" / "host.example" / "zero.txt").exists()
    w.record_shots(job)
    w.record_responses(job)
    shots = w.read_httpx_index(job / "output" / "screenshot" / "index_screenshot.txt",
                               "output/screenshot", job)
    resps = w.read_httpx_index(job / "output" / "response" / "index.txt",
                               "output/response", job)
    assert shots.get("https://host.example") == "output/screenshot/host.example/shot.png", shots
    assert resps.get("https://host.example") == "output/response/host.example/resp.txt", resps
    batch = root / "batch"
    (batch / "output" / "screenshot" / "batch.example").mkdir(parents=True)
    (batch / "output" / "response" / "batch.example").mkdir(parents=True)
    (batch / "output" / "screenshot" / "batch.example" / "b.png").write_bytes(b"\x89PNG\r\n")
    (batch / "output" / "response" / "batch.example" / "b.txt").write_text("HTTP/1.1 204 No Content\n")
    other = root / "other"
    other.mkdir()
    w.copy_screenshots(other, batch, ["https://batch.example"])
    w.copy_responses(other, batch, ["https://batch.example"])
    assert (other / "output" / "screenshot" / "batch.example" / "b.png").is_file()
    assert (other / "output" / "response" / "batch.example" / "b.txt").is_file()
    oshots = w.read_httpx_index(other / "output" / "screenshot" / "index_screenshot.txt",
                                "output/screenshot", other)
    oresps = w.read_httpx_index(other / "output" / "response" / "index.txt",
                                "output/response", other)
    assert oshots.get("https://batch.example") == "output/screenshot/batch.example/b.png", oshots
    assert oresps.get("https://batch.example") == "output/response/batch.example/b.txt", oresps
    for sub in ("screenshot", "response"):
        for option in (other / "output" / sub).rglob("*"):
            if option.is_file() and option.name != "index.txt" and option.name != "index_screenshot.txt":
                option.unlink()
    w.record_shots(other)
    w.record_responses(other)
    assert (other / "output" / "screenshot" / "index_screenshot.txt").read_text() == ""
    assert (other / "output" / "response" / "index.txt").read_text() == ""
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    class FakeProc:
        returncode = 0
        def poll(self): return 0
        def wait(self, timeout=None): return 0
    class FakeReader:
        def join(self, timeout=None): pass
    def host_of(value):
        return value.split("://", 1)[-1].split("/", 1)[0]
    def fake_capture(cwd, names):
        for name in names:
            host = host_of(name)
            (cwd / "output" / "screenshot" / host).mkdir(parents=True, exist_ok=True)
            (cwd / "output" / "screenshot" / host / "shot.png").write_bytes(b"\x89PNG\r\n")
            (cwd / "output" / "response" / host).mkdir(parents=True, exist_ok=True)
            (cwd / "output" / "response" / host / "resp.txt").write_text("HTTP/1.1 200 OK\n")
    program = root / "program"
    w.OUT_DIR = root
    program.mkdir()
    subs = program / "run_subs.txt"
    subs.write_text("host.example\n")
    probe_dirs = []
    old_start = w.start_logged_process
    def fake_probe(cmd, job, source, cwd=None):
        cwd = pathlib.Path(cwd)
        probe_dirs.append(cwd)
        assert cwd != program and cwd.parent == program, cwd
        assert "-probe" in cmd and "-sr" in cmd, cmd
        out = pathlib.Path(cmd[cmd.index("-o") + 1])
        out.write_text("https://host.example [200] [Title]\n")
        if "-oa" in cmd:
            pathlib.Path(str(out) + ".json").write_text(
                json.dumps({"url": "https://host.example", "status_code": 200}) + "\n")
        fake_capture(cwd, ["https://host.example"])
        return FakeProc(), FakeReader(), []
    w.start_logged_process = fake_probe
    try:
        out = program / "run_subs_httpx.txt"
        err, timed_out = w.run_httpx_chunk(
            {"id": 1}, subs, out, program / ".inputs.txt", ["host.example"], lambda: False)
        assert err == "" and timed_out is False, (err, timed_out)
        assert (program / "output" / "response" / "host.example" / "resp.txt").is_file()
        assert (program / "output" / "screenshot" / "host.example" / "shot.png").is_file()
        assert not probe_dirs[-1].exists(), probe_dirs[-1]
        w.record_responses(program)
        resps = w.read_httpx_index(program / "output" / "response" / "index.txt",
                                   "output/response", program)
        assert resps.get("https://host.example") == "output/response/host.example/resp.txt", resps
    finally:
        w.start_logged_process = old_start
    shots_program = root / "shots"
    shots_program.mkdir()
    shot_dirs = []
    def fake_shots(cmd, job, source, cwd=None):
        cwd = pathlib.Path(cwd)
        shot_dirs.append(cwd)
        assert cwd != shots_program and cwd.parent == shots_program, cwd
        names = pathlib.Path(cmd[cmd.index("-l") + 1]).read_text().split()
        fake_capture(cwd, names)
        return FakeProc(), FakeReader(), []
    w.start_logged_process = fake_shots
    try:
        why = w.run_screenshots({"id": 2}, shots_program,
                                ["https://a.example", "https://b.example"], lambda: False)
        assert why == "", why
    finally:
        w.start_logged_process = old_start
    assert len(shot_dirs) >= 2 and len(set(shot_dirs)) == len(shot_dirs), shot_dirs
    assert all(not d.exists() for d in shot_dirs), shot_dirs
    shots = w.read_httpx_index(shots_program / "output" / "screenshot" / "index_screenshot.txt",
                               "output/screenshot", shots_program)
    resps = w.read_httpx_index(shots_program / "output" / "response" / "index.txt",
                               "output/response", shots_program)
    assert shots.get("https://a.example") == "output/screenshot/a.example/shot.png", shots
    assert resps.get("https://a.example") == "output/response/a.example/resp.txt", resps
    assert "https://b.example" in shots and "https://b.example" in resps, (shots, resps)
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
			strings.HasPrefix(kv, "HUNTDECK_HTTPX_ARGS=") || strings.HasPrefix(kv, "WORKER_SCRIPT=") ||
			strings.HasPrefix(kv, "NO_PROXY=") || strings.HasPrefix(kv, "no_proxy=") {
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
