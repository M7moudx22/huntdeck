#!/usr/bin/env python3
"""Run HuntDeck's subdomain reconnaissance on the machine that has subfinder.

HuntDeck runs in Docker; subfinder and httpx are on your host (WSL, macOS or
Linux). This worker asks the HuntDeck API for queued jobs, runs subfinder on
the wildcard and root-domain targets, runs httpx on what it found plus the
URLs, subdomains, domains and IPs the job lists directly (technologies, titles, status codes, screenshots
and more), saves both under an output directory on this machine, and uploads
the subdomains so the dashboard can show them. It uses only the Python
standard library.

Typical use, beside the HuntDeck checkout:

    HUNTDECK_URL=http://127.0.0.1:8080 python3 scripts/subfinder-worker.py

Settings (environment variables):

    HUNTDECK_URL              HuntDeck's address (default http://127.0.0.1:8080)
    HUNTDECK_WORKER_NAME      the name shown on the Recon page (default: the hostname)
    HUNTDECK_SUBFINDER        subfinder's path (default: subfinder on PATH)
    HUNTDECK_HTTPX            httpx's path (default: httpx on PATH; "off" skips
                              the HTTP probe)
    HUNTDECK_SUBDOMAIN_DIR    where results are saved
                              (default: ~/huntdeck-subdomains)
    HUNTDECK_WORKER_INTERVAL  seconds to wait when the queue is empty (default 3)
    HUNTDECK_SUBFINDER_ARGS   extra arguments (default: -silent -all -nW -t 50
                              -timeout 10)
    HUNTDECK_SUBFINDER_TIMEOUT  seconds before a run is killed (default 3600)
    HUNTDECK_SUBFINDER_CHUNK  domains per subfinder run; a program with more
                              is split into chunks that each get the timeout
                              (default 50; 0 = never split)
    HUNTDECK_SUBFINDER_CHUNK_JOBS  subfinder chunks running at once (default 4)
    HUNTDECK_SUBFINDER_ATTEMPTS  tries per subfinder chunk after a failure or
                              timeout (default 2)
    HUNTDECK_HTTPX_ARGS       extra arguments (default: -td -fr -title -nf -cl
                              -server -cname -ip -sc -t 200 -rl 200 -location
                              -probe -sr)
    HUNTDECK_HTTPX_TIMEOUT    seconds before a probe chunk is killed (default 3600)
    HUNTDECK_HTTPX_CHUNK      hosts per httpx run; a longer list is split into
                              chunks that each get the timeout (default 50;
                              0 = never split)
    HUNTDECK_HTTPX_CHUNK_JOBS httpx chunks running at once (default 4)
    HUNTDECK_HTTPX_ATTEMPTS   rounds probing hosts a timed-out or failed chunk
                              left without an answer (default 2)
    HUNTDECK_HTTPX_SHOT_ARGS  arguments for the screenshot pass that follows a
                              probe (default: -ss -fr -st 12 -sid 2 -t 1 -rl 5
                              -ho --ignore-certificate-errors)
    HUNTDECK_HTTPX_SHOT_JOBS  serial screenshot runs for one program at once
                              (default 4; each needs its own Chrome)
    HUNTDECK_HTTPX_SHOT_TIMEOUT  seconds before the screenshot pass is stopped
                              (default 0 = capture every host, however long it
                              takes; a number time-boxes the pass)
    HUNTDECK_HTTPX_SHOT_ATTEMPTS  rounds of the screenshot pass: a host still
                              without a capture is tried again (default 2)
    HUNTDECK_HTTPX_SHOT_CODES which hosts get a capture: "all" (default) or
                              "answered" to skip 404, 410 and 5xx pages
    HUNTDECK_KEEP_RUNS        how many of a program's latest runs to keep on
                              this disk (default 2; 0 keeps every run)
    HUNTDECK_KEEP_CAPTURE_DAYS  days to keep screenshots and stored responses
                              before the worker's daily cleanup removes them
                              (default 30; 0 keeps every capture)
    HUNTDECK_RECON_BATCH_JOBS how many queued jobs one subfinder and httpx run
                              covers (default 25; 1 or 0 turns batching off)
    HUNTDECK_RECON_BATCH_DOMAINS  the batch's domain budget: stop claiming
                              once it is reached (default 100; 0 = no cap)
    HUNTDECK_RECON_BATCH_CIDR_HOSTS  the batch's IP-range budget: stop
                              claiming once the ranges reach it (default 65536)
    HUNTDECK_RECON_CIDR_HOSTS how many addresses one job expands from its IP
                              ranges before it stops (default 65536)

Nothing here carries a token: HuntDeck has no login, so keep it on localhost
or a private network. The worker writes every run under

    <HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/<job-id>_<what>_subs.txt
    <HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/<job-id>_<what>_subs_httpx.txt

and also uploads the subdomain lines to HuntDeck, which is what the UI shows.
httpx writes its screenshots under
<HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/output/screenshot/.
"""

import concurrent.futures
import ipaddress
import json
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import recon_safety as safety

URL = os.environ.get("HUNTDECK_URL", "http://127.0.0.1:8080").rstrip("/")
NAME = os.environ.get("HUNTDECK_WORKER_NAME") or os.uname().nodename
SUBFINDER = os.environ.get("HUNTDECK_SUBFINDER", "subfinder")
HTTPX = os.environ.get("HUNTDECK_HTTPX", "httpx")
OUT_DIR = Path(os.environ.get("HUNTDECK_SUBDOMAIN_DIR", Path.home() / "huntdeck-subdomains")).expanduser()
INTERVAL = float(os.environ.get("HUNTDECK_WORKER_INTERVAL", "3"))
# -t raises how many domains (and active DNS lookups) run at once: the default
# 10 makes a batch of 40+ domains take four or five waves, each up to
# -max-time (10 minutes). -timeout cuts how long one slow source can hold.
ARGS = shlex.split(os.environ.get("HUNTDECK_SUBFINDER_ARGS", "-silent -all -nW -t 50 -timeout 10"))
TIMEOUT = float(os.environ.get("HUNTDECK_SUBFINDER_TIMEOUT", "3600"))
# One program can list hundreds of domains, more than one -dL run covers inside
# the timeout; each invocation gets at most this many and appends to the run's
# file, so a large program can't fail its batch on the timeout.
SUBFINDER_CHUNK = int(os.environ.get("HUNTDECK_SUBFINDER_CHUNK", "50"))
# Chunks are independent, so several can run at once instead of waiting in a
# line; -t inside each process already bounds the work per process.
SUBFINDER_CHUNK_JOBS = max(1, int(os.environ.get("HUNTDECK_SUBFINDER_CHUNK_JOBS", "4")))
# A chunk that failed or timed out is tried again (another subfinder round),
# so one transient source error or timeout doesn't fail the whole batch.
SUBFINDER_ATTEMPTS = max(1, int(os.environ.get("HUNTDECK_SUBFINDER_ATTEMPTS", "2")))
# -probe makes httpx print a [FAILED] line for every host and scheme it tried
# but could not answer, so the dashboard counts every host it probed instead
# of only the live ones.
HTTPX_ARGS = shlex.split(os.environ.get(
    "HUNTDECK_HTTPX_ARGS", "-td -fr -title -nf -cl -server -cname -ip -sc -t 200 -rl 200 -location -probe -sr"))
HTTPX_TIMEOUT = float(os.environ.get("HUNTDECK_HTTPX_TIMEOUT", "3600"))
# A large host list is split into chunks so one run doesn't reach its timeout
# with nothing to show; each chunk gets its own run and its own timeout, and
# their outputs are merged into the run's probe file.
HTTPX_CHUNK = int(os.environ.get("HUNTDECK_HTTPX_CHUNK", "50"))
# Probe chunks are independent and write their own part files, so several
# run at once; each keeps its own timeout and output.
HTTPX_CHUNK_JOBS = max(1, int(os.environ.get("HUNTDECK_HTTPX_CHUNK_JOBS", "4")))
# Hosts a timed-out or failed chunk left without a probe line are retried in
# later rounds, so a large run doesn't silently miss the tail of a chunk.
HTTPX_ATTEMPTS = max(1, int(os.environ.get("HUNTDECK_HTTPX_ATTEMPTS", "2")))
# Screenshots are taken in a second pass. Inside one httpx, threads ruin it:
# headless Chrome drops most pages when several capture at once (6 threads
# left 2 of 24 pages captured; one at a time got 22), so each run is serial
# (-t 1). Separate serial runs don't interfere, so the host list is split
# between SHOT_JOBS processes: four captured 20 of 20 in 126s instead of 500s.
# -st 12 stops a slow page after 12 seconds, -sid 2 lets it settle for 2
# before the capture, and --ignore-certificate-errors is needed for the many
# wildcard hosts whose certificate doesn't match their name.
HTTPX_SHOT_ARGS = shlex.split(os.environ.get(
    "HUNTDECK_HTTPX_SHOT_ARGS", "-ss -fr -st 12 -sid 2 -t 1 -rl 5 -ho --ignore-certificate-errors"))
# How many serial screenshot runs work through one program's hosts at once.
# Each run needs its own headless Chrome (about 300-500 MB), so more is not
# faster: eight runs on a 7 GB machine left half the pages uncaptured.
HTTPX_SHOT_JOBS = max(1, int(os.environ.get("HUNTDECK_HTTPX_SHOT_JOBS", "4")))
# 0 means capture every host, however long it takes; a number stops that
# run's pass after that many seconds and keeps what it captured.
HTTPX_SHOT_TIMEOUT = float(os.environ.get("HUNTDECK_HTTPX_SHOT_TIMEOUT", "0"))
# A page Chrome fails to load leaves a 0-byte capture; the hosts still missing
# one at the end of a round are tried again this many rounds in total.
HTTPX_SHOT_ATTEMPTS = max(1, int(os.environ.get("HUNTDECK_HTTPX_SHOT_ATTEMPTS", "2")))
# Which probed hosts get a capture: "all", or "answered" to skip 404, 410
# and 5xx pages (most of a run, and rarely worth a screenshot) and take
# only pages that answered plus the 401/403 auth walls.
HTTPX_SHOT_CODES = os.environ.get("HUNTDECK_HTTPX_SHOT_CODES", "all").strip().lower()
# How many runs of a program to leave on disk. A run's numbered files are
# kept for the newest KEEP_RUNS job IDs; older ones are removed after a
# successful upload. 0 keeps everything.
KEEP_RUNS = int(os.environ.get("HUNTDECK_KEEP_RUNS", "2"))
# The daily cleanup removes screenshots and stored responses older than this;
# subdomain and httpx result files stay. 0 keeps every capture.
KEEP_CAPTURE_DAYS = float(os.environ.get("HUNTDECK_KEEP_CAPTURE_DAYS", "30"))
CLEANUP_EVERY = 24 * 3600  # seconds between automatic output cleanups
# Several queued programs share one subfinder (-dL) and one httpx (-l) run:
# the batch claims until it has this many jobs or domains, then splits the
# found hosts back to the job (program) each belongs to. 0 or 1 jobs turns
# batching off; 0 domains means no domain cap. subfinder's timeout applies
# to the whole batch, so keep the domain budget well inside it (its default
# of an hour is about a minute per domain).
BATCH_JOBS = int(os.environ.get("HUNTDECK_RECON_BATCH_JOBS", "25"))
BATCH_DOMAINS = int(os.environ.get("HUNTDECK_RECON_BATCH_DOMAINS", "100"))
# IP ranges count against a batch too: 20 jobs of a /16 each would put over a
# million addresses in one httpx run, past its timeout and the machine's
# memory. A batch stops claiming once its ranges reach this many addresses.
BATCH_CIDR_HOSTS = max(0, int(os.environ.get("HUNTDECK_RECON_BATCH_CIDR_HOSTS", "65536")))
# A program can list IP ranges to probe. Each is expanded into addresses
# before httpx; this bounds the addresses one job expands, so a /8 (or an
# enormous IPv6 range) can't turn a job into millions of probes.
CIDR_HOSTS = max(0, int(os.environ.get("HUNTDECK_RECON_CIDR_HOSTS", "65536")))
# An IPv6 range with more addresses than this isn't expanded: the first
# addresses of a large range say nothing (they're mostly the network's own
# reserved space), so probing them would be noise, not coverage.
IPV6_MAX_ADDRESSES = 4096
VERSION = "17"
MAX_RESULTS = 1000000
MAX_PROBE_LINES = 200000
HEARTBEAT_EVERY = 10  # seconds while a run is going; also how soon a stop reaches it
LOG_MAX_TEXT = 2000  # characters kept per terminal line
LOG_BATCH_LINES = 100  # lines posted to HuntDeck in one request
LOG_QUEUE_SIZE = 20000  # bound on lines waiting for the log sink
MAX_STORAGE_BYTES = max(0, int(os.environ.get("HUNTDECK_RECON_MAX_BYTES", "0")))
MIN_FREE_BYTES = max(0, int(os.environ.get("HUNTDECK_RECON_MIN_FREE_BYTES", "268435456")))

_stop = False      # the process is ending (a signal)
_pause = False     # the queue is stopped: finish this request, then wait
_purge = ""        # a request to delete the saved output, from HuntDeck
_last_purge = ""   # the purge request already carried out
_paused_jobs = set()  # jobs paused individually, from the last heartbeat
_state_lock = threading.RLock()  # chunk threads share one heartbeat/state
_cleanup_lock = threading.Lock()  # one automatic output cleanup at a time
_merge_lock = threading.Lock()  # chunks finish together and copy into one program


def stopping():
    """Whether the current run should end: the process is stopping, or the
    queue was stopped from the Recon page."""
    return _stop or _pause


def job_paused(job_ids):
    """Whether any of these claimed jobs was paused individually on the Recon
    page since the last heartbeat."""
    if not isinstance(job_ids, (list, tuple, set)):
        job_ids = [job_ids]
    with _state_lock:
        paused = set(_paused_jobs)
    return any(job_id in paused for job_id in job_ids)


def job_log_ids(job):
    """The jobs a terminal line belongs to. A batch's shared subfinder/httpx
    run carries _log_job_ids so its output appears on every job's page."""
    if isinstance(job, dict):
        ids = job.get("_log_job_ids")
        if isinstance(ids, (list, tuple, set)) and ids:
            return [int(i) for i in ids if int(i) > 0]
        jid = job.get("id")
        return [int(jid)] if jid is not None and int(jid) > 0 else []
    if isinstance(job, (list, tuple, set)):
        return [int(i) for i in job if int(i) > 0]
    if isinstance(job, int):
        return [job] if job > 0 else []
    return []


def clean_log_text(text):
    """One terminal line: no ANSI colours, control characters or newlines,
    bounded in length."""
    text = str(text)
    out = []
    i = 0
    while i < len(text):
        ch = text[i]
        # Drop ANSI CSI escape sequences: subfinder and httpx can still
        # colour their banners with -nc.
        if ch == "\x1b" and i + 1 < len(text) and text[i + 1] == "[":
            i += 2
            while i < len(text) and not ("@" <= text[i] <= "~"):
                i += 1
            i += 1
            continue
        code = ord(ch)
        if ch in "\r\n":
            ch = " "
        elif ch == "\t":
            pass
        elif code < 0x20 or code == 0x7f or (0x80 <= code < 0xa0):
            i += 1
            continue
        out.append(ch)
        if len(out) >= LOG_MAX_TEXT + 1:
            break
        i += 1
    s = "".join(out)
    if len(s) > LOG_MAX_TEXT:
        s = s[:LOG_MAX_TEXT - 1] + "…"
    return s if s.strip() else ""


def utc_stamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_log_queue = queue.Queue(maxsize=LOG_QUEUE_SIZE)
_log_started = False
_log_start_lock = threading.Lock()


def start_log_sink():
    """Start the background thread that posts queued terminal lines."""
    global _log_started
    with _log_start_lock:
        if _log_started:
            return
        _log_started = True
        threading.Thread(target=log_sink_loop, name="huntdeck-log-sink", daemon=True).start()


def post_log_batch(batch):
    """Send one batch of terminal lines as the worker; never recurse through
    api()/log() here, so an unreachable HuntDeck can't wedge the sink."""
    body = {"worker": NAME, "entries": batch}
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        URL + "/api/v1/recon/logs",
        data=data,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as res:
            res.read()
    except Exception:
        pass


def log_sink_loop():
    while True:
        try:
            first = _log_queue.get(timeout=0.5)
        except queue.Empty:
            continue
        batch = [first]
        try:
            while len(batch) < LOG_BATCH_LINES:
                try:
                    batch.append(_log_queue.get_nowait())
                except queue.Empty:
                    break
            post_log_batch(batch)
        finally:
            for _ in batch:
                try:
                    _log_queue.task_done()
                except ValueError:
                    pass


def flush_logs(timeout=10.0):
    """Wait until queued terminal lines have been posted (bounded so an
    unreachable server can't hold up completion or shutdown)."""
    if not _log_started:
        return
    deadline = time.monotonic() + timeout
    while _log_queue.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.02)


def emit_job_log(job_ids, source, kind, text):
    """Queue one terminal line for the given job ids."""
    ids = list(dict.fromkeys(i for i in job_log_ids(job_ids) if i > 0))
    if not ids:
        return
    text = clean_log_text(text)
    if not text:
        return
    start_log_sink()
    entry = {"at": utc_stamp(), "source": source, "kind": kind, "text": text, "job_ids": ids}
    try:
        _log_queue.put_nowait(entry)
    except queue.Full:
        # Keep the run moving if the dashboard is unreachable and the queue
        # is full: drop the oldest waiting line rather than blocking recon.
        try:
            _log_queue.get_nowait()
            _log_queue.task_done()
        except (queue.Empty, ValueError):
            pass
        try:
            _log_queue.put_nowait(entry)
        except queue.Full:
            pass


def emit_command(job, source, cmd):
    """Report the exact command line a subprocess is about to run."""
    ids = job_log_ids(job)
    if not ids:
        return
    try:
        safe = [safety.redact(str(c), job) if isinstance(job, dict) else str(c) for c in cmd]
        for i, arg in enumerate(safe):
            if arg in ("-H", "-header") and i + 1 < len(safe):
                safe[i + 1] = "[redacted header]"
        text = shlex.join(safe)
    except (TypeError, ValueError):
        text = " ".join(str(c) for c in cmd)
    if isinstance(job, dict):
        text = safety.redact(text, job)
    emit_job_log(ids, source, "command", text)


def log(msg, job=None, job_ids=None, source="worker", kind="log"):
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}", flush=True)
    ids = job_log_ids(job) if job is not None else job_log_ids(job_ids or [])
    if ids:
        emit_job_log(ids, source, kind, msg)


def verbose_cli_args(args):
    """Turn on live verbose output without combining -v with -silent, which
    both tools reject. Color is turned off so escape codes stay out of the
    dashboard terminal. Screenshot runs keep their own -silent args."""
    out = []
    for a in args:
        if a in ("-silent", "--silent", "-v", "--verbose", "-nc", "-no-color"):
            continue
        out.append(a)
    out.extend(["-v", "-nc"])
    return out


def probe_cli_args(args):
    """Verbose httpx arguments that report failed probes and store responses.

    -probe writes a [FAILED] line for every host and scheme httpx tried but
    could not answer. Without it a dead subdomain leaves no row at all, so a
    run's probed count looks far lower than the number of hosts it actually
    probed. -sr stores each answered response under output/response so the
    probe table can open it. Both are added even when HUNTDECK_HTTPX_ARGS
    replaces the defaults, and only once if the user's flags already have them.
    """
    out = verbose_cli_args(args)
    if not any(a == "-probe" or a.startswith("-probe=") for a in out):
        out.append("-probe")
    if not any(a in ("-sr", "-store-response") or a.startswith("-sr=")
               or a.startswith("-store-response=") for a in out):
        out.append("-sr")
    return out


def start_logged_process(cmd, job, source, cwd=None):
    """Report a command and start it with stderr read live line by line,
    sending every line to the job's terminal. Returns (proc, reader thread,
    recent stderr lines); stdout stays discarded because subfinder writes its
    results with -o and httpx with -o/-oa files."""
    emit_command(job, source, cmd)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        bufsize=1,
        cwd=str(cwd) if cwd is not None else None,
    )
    recent = deque(maxlen=200)
    ids = job_log_ids(job)

    def read_stderr():
        try:
            if proc.stderr is None:
                return
            for raw in proc.stderr:
                line = safety.redact(raw.rstrip("\r\n"), job) if isinstance(job, dict) else raw.rstrip("\r\n")
                if not line:
                    continue
                recent.append(line)
                if ids:
                    emit_job_log(ids, source, "stderr", line)
        except Exception:
            pass
        finally:
            try:
                proc.stderr.close()
            except Exception:
                pass

    reader = threading.Thread(target=read_stderr, name=f"huntdeck-{source}-stderr", daemon=True)
    reader.start()
    return proc, reader, recent


def api(method, path, body=None, timeout=30):
    """Call HuntDeck; returns (status, JSON or None)."""
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            raw = res.read()
            return res.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, (json.loads(raw) if raw else None)
    except urllib.error.URLError as e:
        log(f"HuntDeck is unreachable at {URL}: {e.reason}")
        return 0, None


_last_beat = 0.0


def heartbeat(current_job=None, force=False, restarted=False, purged=None):
    """Record this worker and learn what HuntDeck wants it to do: pause
    while the queue is stopped, end any job paused individually, and delete
    the saved output when asked."""
    global _last_beat, _pause, _purge, _paused_jobs
    now = time.monotonic()
    with _state_lock:
        if not force and now - _last_beat < HEARTBEAT_EVERY:
            return
        _last_beat = now
        body = {
            "name": NAME,
            "version": VERSION,
            "output_dir": str(OUT_DIR),
            "subfinder": SUBFINDER,
            "current_job": current_job,
        }
        if restarted:
            # Ask HuntDeck to queue again any job our previous process was
            # running: a killed worker's job would otherwise look alive with
            # this one's heartbeats and never be retried.
            body["restarted"] = True
        if purged:
            # The purge request this process has just carried out; HuntDeck
            # clears it unless a newer one has replaced it.
            body["purged"] = purged
        status, resp = api("POST", "/api/v1/recon/worker", body)
        if status != 200 or not isinstance(resp, dict):
            return  # unreachable: keep the state we had and try again later
        stop = bool(resp.get("stop"))
        paused = resp.get("paused_jobs") or []
        paused_jobs = {int(j) for j in paused if isinstance(j, int) or (isinstance(j, str) and j.isdigit())}
        for job_id in sorted(paused_jobs - _paused_jobs):
            log(f"job #{job_id} paused: ending the work on it", job_ids=[job_id])
        _paused_jobs = paused_jobs
        if stop and not _pause:
            log("queue stopped: pausing after the current request")
        elif not stop and _pause:
            log("queue resumed: carrying on")
        _pause = stop
        _purge = resp.get("purge") or ""


def safe_name(s):
    out, dash = [], False
    for c in s.lower():
        if c.isalnum() or c in "._-":
            out.append(c)
            dash = False
        elif not dash:
            out.append("-")
            dash = True
    return "".join(out).strip(".-") or "recon"


def job_dir(job):
    p = job.get("program") or {}
    return OUT_DIR / safe_name(p.get("platform", "program")) / safe_name(p.get("handle", str(job["id"])))


def job_filename(job):
    kind = job.get("kind", "target")
    if kind == "program":
        what = "program"
    elif len(job.get("targets") or []) > 1:
        what = "targets"
    else:
        what = safe_name(job.get("target") or "target")
    return f"{job['id']}_{what}_subs.txt"


def owns_target(host, targets):
    """Whether a found host belongs to a job: it is one of the job's
    targets or a subdomain of one (subfinder's result for a parent)."""
    return any(host == t or host.endswith("." + t) for t in targets)


def probe_parts(value):
    """(host, path) of a probe input or httpx line. A value without a scheme
    is read as //value, so "api.example.com/v1" keeps its path."""
    value = (value or "").strip()
    if not value:
        return "", ""
    if "://" not in value:
        value = "//" + value
    try:
        u = urlsplit(value)
        return (u.hostname or "").lower(), (u.path or "").rstrip("/")
    except ValueError:
        return "", ""


def owns_probe(url, job, found):
    """Whether an httpx line belongs to a job: its host is one of the job's
    direct probe entries (same path when the entry names one), one of its
    found subdomains, under one of its wildcard targets, or inside one of
    the IP ranges it lists."""
    host, path = probe_parts(url)
    if not host:
        return False
    for entry in job.get("probes") or []:
        ehost, epath = probe_parts(entry)
        if host == ehost and (not epath or epath == path):
            return True
    if host in found or owns_target(host, job.get("targets") or []):
        return True
    return in_cidrs(host, job.get("cidrs") or [])


def in_cidrs(host, ranges):
    """Whether a probed host is an address inside one of a job's IP ranges."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    for raw in ranges:
        try:
            if addr in ipaddress.ip_network(str(raw).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def cidr_hosts(job):
    """The addresses a job's IP ranges name, in order, up to CIDR_HOSTS for
    the job. IPv4 ranges are expanded in full while the budget lasts; an
    IPv6 range larger than IPV6_MAX_ADDRESSES is logged and skipped."""
    out = []
    for raw in job.get("cidrs") or []:
        if len(out) >= CIDR_HOSTS:
            job["_coverage_limited"] = True
            log(f"job #{job['id']}: not expanding more IP ranges: "
                f"{CIDR_HOSTS} addresses is this job's limit "
                f"(HUNTDECK_RECON_CIDR_HOSTS)", job=job)
            break
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            job["_coverage_limited"] = True
            log(f"job #{job['id']}: skipping IP range {raw!r}: not a range", job=job)
            continue
        if net.version == 6 and net.num_addresses > IPV6_MAX_ADDRESSES:
            job["_coverage_limited"] = True
            log(f"job #{job['id']}: skipping IPv6 range {raw} "
                f"({net.num_addresses} addresses; more than {IPV6_MAX_ADDRESSES})", job=job)
            continue
        addrs = net.hosts() if net.num_addresses > 2 else net
        for addr in addrs:
            if len(out) >= CIDR_HOSTS:
                job["_coverage_limited"] = True
                log(f"job #{job['id']}: stopping {raw} at {CIDR_HOSTS} "
                    f"addresses for this job (HUNTDECK_RECON_CIDR_HOSTS)", job=job)
                break
            out.append(str(addr))
    return out


def host_matches(host, pattern):
    """Whether a found host matches a scope host pattern: "*" stands for any
    characters, so "*.example.com" matches every subdomain and
    "us*.admin.example.com" only the labels that start with "us". A pattern
    with no "*" must match exactly."""
    pattern = (pattern or "").strip().lower().rstrip(".")
    if not pattern:
        return False
    if "*" not in pattern:
        return host == pattern
    return re.match("^" + re.escape(pattern).replace(r"\*", ".*") + "$", host) is not None


def cidr_count(job):
    """How many addresses cidr_hosts would return for a job, without
    building them: the batch's claim uses it as a budget."""
    n = 0
    for raw in job.get("cidrs") or []:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 6 and net.num_addresses > IPV6_MAX_ADDRESSES:
            continue
        usable = net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses
        n = min(CIDR_HOSTS, n + usable)
    return n


def pattern_urls(job, found):
    """URLs a job's wildcard-host scope URLs name, on the hosts it found that
    match each pattern's host: "https://*.example.com/app/*" probes
    "https://<found host>/app/". An entry without a scheme is tried over both
    https and http."""
    urls = []
    for p in job.get("patterns") or []:
        host_pattern = (p.get("host") or "").strip().lower()
        path = p.get("path") or ""
        scheme = (p.get("scheme") or "").strip().lower()
        if not host_pattern:
            continue
        for host in found:
            if host_matches(host, host_pattern):
                if scheme:
                    urls.append(f"{scheme}://{host}{path}")
                else:
                    urls.append(f"https://{host}{path}")
                    urls.append(f"http://{host}{path}")
    return urls


def write_lines(path, lines):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


# A run's numbered files: 12_program_subs.txt, 12_program_subs_httpx.txt and
# httpx's JSON copy (....txt.json; older runs also have .csv and .md copies).
# The stable latest_subs*.txt copies have no numeric prefix and never match.
RUN_FILE_RE = re.compile(r"^(\d+)_.+_subs(?:\.txt|_httpx\.txt(?:\.[A-Za-z0-9]+)?)$")


def drop_probe_extras(out_path):
    """Remove httpx's CSV, Markdown and JSON copies of a probe.

    The dashboard reads the text file and, while uploading, the JSON; after
    that only the text file is needed, and the Markdown table can be tens of
    megabytes."""
    for suffix in (".csv", ".md", ".json"):
        try:
            os.unlink(str(out_path) + suffix)
        except FileNotFoundError:
            pass
        except OSError as e:
            log(f"couldn't remove {out_path}{suffix}: {e}")


def prune_old_runs(program_dir, keep):
    """Leave only a program's newest `keep` runs on disk.

    Each run writes <job-id>_<what>_subs.txt and its httpx text file; older
    runs' files are removed once a newer run has finished. latest_subs*.txt
    and output/ (screenshots and responses) are left alone. keep <= 0 keeps
    every run."""
    if keep <= 0:
        return
    try:
        names = os.listdir(program_dir)
    except OSError as e:
        log(f"couldn't read {program_dir} to prune old runs: {e}")
        return
    runs = {}
    for name in names:
        m = RUN_FILE_RE.match(name)
        if m:
            runs.setdefault(int(m.group(1)), []).append(name)
    removed = 0
    for job_id in sorted(runs)[:-keep]:
        for name in runs[job_id]:
            try:
                os.unlink(os.path.join(program_dir, name))
                removed += 1
            except OSError as e:
                log(f"couldn't remove the old run file {name}: {e}")
    if removed:
        log(f"kept the latest {keep} run(s); removed {removed} older file(s) from {program_dir}")


def prune_outputs(program_dir, keep=2):
    """Leave the newest `keep` captures and stored responses per host.

    Each scan writes new files (httpx names a capture by URL hash, adding _1,
    _2 when a name is taken), so without this a monthly rescan grows every
    host's directory for ever. Zero-byte captures are removed: they are a page
    Chrome could not load, never a preview, and their name would otherwise
    push the next capture to a _1 suffix. keep <= 0 keeps every file."""
    for sub, exts in (("screenshot", (".png",)), ("response", None)):
        root = Path(program_dir) / "output" / sub
        try:
            hosts = os.listdir(root)
        except OSError:
            continue
        for host in hosts:
            d = root / host
            if not d.is_dir():
                continue
            files = []
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for name in names:
                if exts and not name.lower().endswith(exts):
                    continue
                p = d / name
                try:
                    st = p.stat()
                except OSError:
                    continue
                if st.st_size == 0:
                    try:
                        p.unlink()
                    except OSError:
                        pass
                    continue
                files.append((st.st_mtime, p))
            if keep <= 0:
                continue
            files.sort(key=lambda x: x[0], reverse=True)
            for _, p in files[keep:]:
                try:
                    p.unlink()
                except OSError:
                    pass


def human_size(n):
    """A byte count as a short human-readable string."""
    n = float(n)
    if n >= 1024 ** 3:
        return f"{n / 1024 ** 3:.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / 1024 ** 2:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{int(n)} B"


def cleanup_outputs(max_age_days=None, now=None):
    """Remove old screenshots and stored responses, zero-byte captures and
    empty host folders from the output directory.

    The daily cleanup keeps subdomain and httpx result files; it only prunes
    the captures and responses that older job pages point at. A file older
    than max_age_days is removed; zero-byte captures are removed once they
    are an hour old so a capture still being written isn't touched. Returns
    (files removed, folders removed)."""
    if max_age_days is None:
        max_age_days = KEEP_CAPTURE_DAYS
    if now is None:
        now = time.time()
    cutoff = now - max_age_days * 86400 if max_age_days > 0 else None
    removed = 0
    freed = 0
    folders = 0
    try:
        outputs = list(OUT_DIR.glob("*/*/output"))
    except OSError as e:
        log(f"cleanup: couldn't read {OUT_DIR}: {e}")
        return 0, 0
    for output in outputs:
        for sub, exts in (("screenshot", (".png",)), ("response", None)):
            root = output / sub
            try:
                hosts = list(os.scandir(root))
            except OSError:
                continue
            for host in hosts:
                try:
                    if not host.is_dir(follow_symlinks=False):
                        continue
                    entries = list(os.scandir(host.path))
                except OSError:
                    continue
                kept = 0
                for entry in entries:
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            kept += 1
                            continue
                        if exts and not entry.name.lower().endswith(exts):
                            kept += 1
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    age = now - st.st_mtime
                    remove = (st.st_size == 0 and age > 3600) or \
                        (cutoff is not None and st.st_mtime < cutoff)
                    if remove:
                        try:
                            os.unlink(entry.path)
                            removed += 1
                            freed += st.st_size
                            continue
                        except OSError:
                            pass
                    kept += 1
                if kept == 0:
                    try:
                        os.rmdir(host.path)
                        folders += 1
                    except OSError:
                        pass
    if removed or folders:
        log(f"cleanup: removed {removed} old capture/response file(s) and "
            f"{folders} empty folder(s), freeing {human_size(freed)}")
    return removed, folders


def run_subfinder(job, out_path, targets, stop):
    """Run subfinder over a run's targets, heartbeating while it goes, and
    return (returncode, stderr).

    A single program can list hundreds of domains, more than one -dL run
    covers inside the timeout, so the list is split into chunks of
    HUNTDECK_SUBFINDER_CHUNK (default 50) and each chunk gets its own run and
    its own timeout; up to HUNTDECK_SUBFINDER_CHUNK_JOBS chunks run at once.
    A failed or timed-out chunk is retried HUNTDECK_SUBFINDER_ATTEMPTS times.
    Every chunk's output (even a failed chunk's partial output) is appended
    to the run's file so no completed work is thrown away."""
    chunk = SUBFINDER_CHUNK
    if chunk <= 0 or len(targets) <= chunk:
        log(f"job #{job['id']}: {len(targets)} target(s), saving {out_path}", job=job)
        return run_subfinder_once(job, out_path, targets, stop)
    try:
        out_path.unlink()
    except OSError:
        pass
    parts = []
    for idx, start in enumerate(range(0, len(targets), chunk), 1):
        part_targets = targets[start:start + chunk]
        parts.append((idx, start, part_targets))
        log(f"job #{job['id']}: targets {start + 1}-{start + len(part_targets)} of "
            f"{len(targets)}, appending to {out_path}", job=job)

    def run_chunk(item):
        idx, _start, part_targets = item
        outputs, code, err = [], 0, ""
        for attempt in range(1, SUBFINDER_ATTEMPTS + 1):
            if stop():
                return idx, 130, "stopped", outputs
            part = out_path.with_name(f"{out_path.name}.part-{idx}-{attempt}")
            outputs.append(part)
            code, err = run_subfinder_once(job, part, part_targets, stop)
            if code == 0 or stop():
                break
            if attempt < SUBFINDER_ATTEMPTS:
                log(f"job #{job['id']}: subfinder chunk {idx}/{len(parts)} failed "
                    f"(attempt {attempt}/{SUBFINDER_ATTEMPTS}); trying again", job=job)
        return idx, code, err, outputs

    workers = max(1, min(SUBFINDER_CHUNK_JOBS, len(parts)))
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(run_chunk, p) for p in parts]
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda x: x[0])
    failed = None
    try:
        with open(out_path, "ab") as dst:
            for idx, code, err, outputs in results:
                for part in outputs:
                    try:
                        if part.exists() and part.stat().st_size:
                            with open(part, "rb") as src:
                                shutil.copyfileobj(src, dst)
                    except OSError as e:
                        if failed is None:
                            failed = (1, f"could not append subfinder's output: {e}")
                    finally:
                        try:
                            part.unlink()
                        except OSError:
                            pass
                if code != 0 and failed is None:
                    failed = (code, err)
    except OSError as e:
        return 1, f"could not append subfinder's output: {e}"
    if stop():
        return 130, "stopped"
    if failed is not None:
        return failed
    return 0, ""


def run_subfinder_once(job, out_path, targets, stop):
    """One subfinder invocation for one chunk of a run's targets."""
    if stop():
        return 130, "stopped"
    try:
        safety.check_storage(OUT_DIR, MAX_STORAGE_BYTES, MIN_FREE_BYTES)
    except safety.PolicyError as e:
        return 1, str(e)
    dir_ = out_path.parent
    dir_.mkdir(parents=True, exist_ok=True)
    checkpoint = safety.checkpoint_path(OUT_DIR, job, "enumeration", targets)
    cached = safety.load_checkpoint(checkpoint)
    if cached is not None:
        job["_coverage_limited"] = True
        write_lines(out_path, cached)
        return 0, ""
    cmd = [SUBFINDER, *verbose_cli_args(ARGS)]
    if len(targets) == 1:
        cmd += ["-d", targets[0]]
    else:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", prefix="targets-", dir=dir_, delete=False) as f:
            f.write("\n".join(targets) + "\n")
            target_file = f.name
        cmd += ["-dL", target_file]
    cmd += ["-o", str(out_path)]
    try:
        proc, reader, recent = start_logged_process(cmd, job, "subfinder")
    except OSError as e:
        if len(targets) > 1:
            try:
                os.unlink(target_file)
            except OSError:
                pass
        return 127, f"subfinder could not start: {e}"
    deadline = time.monotonic() + TIMEOUT
    try:
        while proc.poll() is None:
            if stop():
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                return 130, "stopped"
            if time.monotonic() > deadline:
                proc.kill()
                proc.wait()
                return 124, f"subfinder timed out after {int(TIMEOUT)}s"
            heartbeat(job["id"])
            time.sleep(0.25)
        proc.wait()
        reader.join(timeout=2)
        if proc.returncode == 0:
            safety.private_json(checkpoint, read_results(out_path))
        return proc.returncode, "\n".join(recent).strip()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        reader.join(timeout=1)
        if len(targets) > 1:
            try:
                os.unlink(target_file)
            except OSError:
                pass


def read_results(path):
    lines, seen = [], set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and line not in seen:
                    seen.add(line)
                    lines.append(line)
                    if len(lines) >= MAX_RESULTS:
                        break
    except FileNotFoundError:
        return []
    return lines


def probe_path_for(subs_path):
    """The probe's file beside a run's: 1_mint.com_subs_httpx.txt."""
    return subs_path.with_name(subs_path.stem + "_httpx.txt")


def read_httpx_index(path, prefix, base):
    """Map a URL httpx has files for to the file's path under base: screenshot
    indexes list paths relative to their own directory, response indexes
    absolute ones. Only files that are there and not empty are kept (a page
    Chrome can't load leaves a 0-byte screenshot), so the dashboard doesn't
    link to nothing.

    Both sides are compared through their real path: the output directory is
    often a symlink (a Windows drive, say), and a plain relpath would turn a
    file's own path into a crawl through '..' to the drive's mount. A path
    that lands outside base is skipped, never followed."""
    out = {}
    base = Path(base)
    real_base = Path(os.path.realpath(base))
    try:
        f = open(path, "r", encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return out
    with f:
        for line in f:
            parts = line.rstrip("\n").split(" ", 2)
            if len(parts) < 2 or not parts[1]:
                continue
            where, url = parts[0], parts[1]
            p = Path(where)
            if not p.is_absolute():
                p = base / prefix / p if prefix else base / p
            try:
                rel = os.path.relpath(os.path.realpath(p), real_base)
                st = (real_base / rel).stat()
            except OSError:
                continue
            if rel == "." or rel.startswith(".."):
                continue
            if st.st_size == 0:
                continue
            out[url] = rel
    return out


def text_status(line):
    """The status httpx printed in a line: the numeric bracket after the URL
    ('200' or '301,404'). httpx -probe also prints a [SUCCESS] or [FAILED]
    marker before the status; skip that marker when present."""
    try:
        rest = line.split(" ", 1)[1]
    except IndexError:
        return ""
    for part in rest.split("[")[1:]:
        code, sep, _ = part.partition("]")
        if not sep:
            return ""
        code = code.strip()
        if code in ("SUCCESS", "FAILED"):
            continue
        return code if code and all(c.isdigit() or c == "," for c in code) else ""
    return ""


def worth_screenshot(status):
    """Whether a probed host gets a capture. A host with no numeric status
    (a failed probe) is never captured. "all" captures every host that
    answered; HUNTDECK_HTTPX_SHOT_CODES=answered skips 404, 410 and 5xx pages
    (most of a run, and rarely worth a screenshot), keeping the pages that
    answered plus the 401/403 auth walls."""
    codes = [int(c) for c in str(status).split(",") if c.strip().isdigit()]
    if not codes:
        return False
    if HTTPX_SHOT_CODES != "answered":
        return True
    return any(c < 400 or c in (401, 403) for c in codes)


def probe_field(d, key):
    v = d.get(key)
    return "" if v is None else str(v)


def probe_failed(line, data=None):
    """Whether an httpx line or JSON record says the probe failed."""
    if data is not None:
        if data.get("failed") is True:
            return True
        if "failed" in data:
            return False
    line = (line or "").strip()
    if text_status(line):
        return False
    try:
        rest = line.split(" ", 1)[1].lstrip()
    except IndexError:
        return False
    # Current httpx -probe lines say "[FAILED]" right after the URL; older
    # lines ended in "[FAILED]" too.
    return rest.startswith("[FAILED]") or line.endswith("[FAILED]")


def probe_status(line, data=None):
    """The status to show for an httpx line: its codes, FAILED for a failed
    attempt, or the JSON status code when the text line has no status."""
    if probe_failed(line, data):
        return "FAILED"
    status = text_status(line)
    if status:
        return status
    if data is not None:
        status = probe_field(data, "status_code")
        if status and status != "0":
            return status
    return ""


def widen_probe_files(program_dir):
    """Let HuntDeck's container read what httpx wrote.

    httpx saves its screenshots and responses in directories only its own user
    can read (0700), and the container runs as another user. The container
    joins the worker user's group (HUNTDECK_RECON_GID in the compose file), so
    only those two directories are widened to 0750/0640; nothing else under
    the program's directory changes."""
    for sub in ("output/screenshot", "output/response"):
        root = Path(program_dir) / sub
        if not root.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            try:
                os.chmod(dirpath, 0o750)
            except OSError as e:
                log(f"couldn't widen {dirpath}: {e}")
            for name in filenames:
                try:
                    os.chmod(os.path.join(dirpath, name), 0o640)
                except OSError as e:
                    log(f"couldn't widen {os.path.join(dirpath, name)}: {e}")


def read_probe_results(out_path, program_dir=None, json_path=None):
    """The dashboard's copy of a run's probe: httpx's fields per host, the
    status it printed, and the screenshot and response it saved.

    A batched run keeps one httpx output for several jobs; program_dir is
    then the job's own directory (where its screenshots and responses are)
    and json_path the batch's JSON, while out_path is the job's slice. Only
    URLs in that slice are returned, so every job gets its own rows."""
    out_path = Path(out_path)
    results = read_results(out_path)
    lines = {line.split(" ", 1)[0]: line for line in results}
    program_dir = Path(program_dir) if program_dir else out_path.parent
    shots = read_httpx_index(program_dir / "output/screenshot/index_screenshot.txt",
                             "output/screenshot", program_dir)
    # The worker rewrites this index with paths relative to output/response,
    # while httpx's own index holds absolute ones; the prefix serves the
    # first and both forms are safe for the second.
    responses = read_httpx_index(program_dir / "output/response/index.txt", "output/response", program_dir)
    out, seen = [], set()
    json_path = Path(json_path) if json_path else Path(str(out_path) + ".json")
    try:
        f = open(json_path, "r", encoding="utf-8", errors="replace")
    except FileNotFoundError:
        f = None
    if f is not None:
        with f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    d = json.loads(raw)
                except ValueError:
                    continue
                url = str(d.get("url") or d.get("input") or "").strip()
                if not url or url in seen or (lines and url not in lines):
                    continue
                seen.add(url)
                line = lines.get(url, "")
                out.append({
                    "line": line,
                    "url": url,
                    "status": probe_status(line, d),
                    "title": probe_field(d, "title"),
                    "length": probe_field(d, "content_length"),
                    "server": probe_field(d, "webserver"),
                    "ip": probe_field(d, "host_ip"),
                    "cname": ", ".join(d.get("cname") or []),
                    "tech": ", ".join(d.get("tech") or []),
                    "location": probe_field(d, "location"),
                    "screenshot": shots.get(url, ""),
                    "response": responses.get(url, ""),
                })
                if len(out) >= MAX_PROBE_LINES:
                    break
        if out:
            return out
    # No JSON copy (older httpx, or flags that skip it): keep the lines.
    for line in results[:MAX_PROBE_LINES]:
        url = line.split(" ", 1)[0]
        out.append({"line": line, "url": url, "status": probe_status(line),
                    "screenshot": shots.get(url, ""), "response": responses.get(url, "")})
    return out


def merge_probe_files(work_dir, program_dir):
    """Copy the non-empty captures and stored responses from one isolated
    httpx working directory into the program's output directory.

    Parallel httpx runs get their own cwd because httpx's output/response and
    output/screenshot indexes are plain files in the working directory: runs
    sharing one race to create and rewrite them, and a run can exit with
    `[FTL] Could not open/create index file ... output/response/index.txt`
    after another run cleared or never made the directory. Copying only the
    per-host files and rewriting the indexes afterwards avoids that entirely.
    Zero-byte captures (a page Chrome could not load) are skipped."""
    src = Path(work_dir) / "output"
    dst = Path(program_dir) / "output"
    copied = False
    with _merge_lock:
        for sub, ext in (("screenshot", ".png"), ("response", ".txt")):
            root = src / sub
            try:
                hosts = list(os.scandir(root))
            except OSError:
                continue
            for host in hosts:
                try:
                    if not host.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                name = host.name
                if not name or name in (".", "..") or "/" in name or "\\" in name:
                    continue
                target = dst / sub / name
                try:
                    entries = list(os.scandir(host.path))
                except OSError:
                    continue
                for entry in entries:
                    try:
                        if not entry.is_file(follow_symlinks=False) or not entry.name.lower().endswith(ext):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_size == 0:
                            continue
                        target.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(entry.path, target / entry.name)
                        copied = True
                    except OSError as e:
                        log(f"couldn't copy the {sub} for {name}: {e}")
    return copied


def copy_responses(program_dir, batch_dir, urls):
    """Copy the stored responses a batch probe made into the job's own
    output directory, so its page still opens them once the batch is removed.

    The batch's files are scanned rather than read from httpx's index: its
    parallel runs overwrite that file for each other, and copying only what
    the last run happened to record left most hosts without a response."""
    if not urls:
        return
    batch_root = Path(batch_dir) / "output" / "response"
    program_dir = Path(program_dir)
    for host in host_urls(urls):
        src = batch_root / host
        if not src.is_dir():
            continue
        for txt in src.glob("*.txt"):
            try:
                if txt.stat().st_size == 0:
                    continue
                dst = program_dir / "output" / "response" / host / txt.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                # Overwrite: the page shown must be this run's response, not
                # the one left by an earlier scan of the same host.
                shutil.copy2(txt, dst)
            except OSError as e:
                log(f"couldn't copy the stored response for {host}: {e}")
    record_responses(program_dir)


def record_responses(program_dir):
    """Rewrite the stored-response index from the files on disk.

    httpx writes that index itself, but its parallel runs overwrite it, so
    most hosts end up unrecorded. The page also looks in the host's own
    directory, so an index pointing at the newest non-empty stored response
    is enough to map each host's schemes to it. An existing output directory
    with no responses left gets an empty index so stale links disappear."""
    root = Path(program_dir) / "output" / "response"
    try:
        hosts = os.listdir(root)
    except OSError:
        return
    lines = []
    for host in hosts:
        d = root / host
        if not d.is_dir():
            continue
        try:
            files = [(p.stat().st_mtime, p.name) for p in d.glob("*.txt")
                     if p.stat().st_size > 0]
        except OSError:
            continue
        if not files:
            continue
        files.sort(reverse=True)
        rel = f"{host}/{files[0][1]}"
        lines.append(f"{rel} http://{host}\n")
        lines.append(f"{rel} https://{host}\n")
    tmp = root / "index.txt.tmp"
    try:
        tmp.write_text("".join(lines), encoding="utf-8")
        os.replace(tmp, root / "index.txt")
    except OSError as e:
        log(f"couldn't record the stored responses: {e}")
        try:
            tmp.unlink()
        except OSError:
            pass


def record_shots(program_dir):
    """Rewrite the screenshot index from the files on disk.

    httpx keeps that index itself, but its runs share one directory when the
    pass is parallel and overwrite each other's entries (the file even comes
    out torn), so the worker writes it instead: one line per host and scheme,
    pointing at the host's newest non-empty capture. read_httpx_index then
    knows every host's file instead of falling back to a directory scan. An
    existing output directory with no captures left gets an empty index so
    stale previews disappear."""
    root = Path(program_dir) / "output" / "screenshot"
    try:
        hosts = os.listdir(root)
    except OSError:
        return
    lines = []
    for host in hosts:
        d = root / host
        if not d.is_dir():
            continue
        try:
            pngs = [(p.stat().st_mtime, p.name) for p in d.glob("*.png")
                    if p.stat().st_size > 0]
        except OSError:
            continue
        if not pngs:
            continue
        pngs.sort(reverse=True)
        rel = f"{host}/{pngs[0][1]}"
        lines.append(f"{rel} http://{host}\n")
        lines.append(f"{rel} https://{host}\n")
    tmp = root / "index_screenshot.txt.tmp"
    try:
        tmp.write_text("".join(lines), encoding="utf-8")
        os.replace(tmp, root / "index_screenshot.txt")
    except OSError as e:
        log(f"couldn't record the screenshots: {e}")
        try:
            tmp.unlink()
        except OSError:
            pass


def host_urls(urls):
    """One URL per host, https when the probe found it."""
    best = {}
    for url in urls:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            continue
        if host not in best or url.lower().startswith("https://"):
            best[host] = url
    return best


def copy_screenshots(program_dir, batch_dir, urls):
    """Copy a batch's captures into the job's own output directory, so its page
    still shows them once the batch is removed.

    The batch's files are scanned rather than read from httpx's index, which
    its parallel runs overwrite for each other, and the job's index is written
    here for the same reason."""
    if not urls:
        return
    batch_root = Path(batch_dir) / "output" / "screenshot"
    program_dir = Path(program_dir)
    wanted = host_urls(urls)
    for host in wanted:
        src = batch_root / host
        if not src.is_dir():
            continue
        for png in src.glob("*.png"):
            try:
                # A 0-byte capture means the page did not load: it must not
                # replace a good older one.
                if png.stat().st_size == 0:
                    continue
                dst = program_dir / "output" / "screenshot" / host / png.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(png, dst)
            except OSError as e:
                log(f"couldn't copy the screenshot for {host}: {e}")
    record_shots(program_dir)


def dedupe_hosts(hosts):
    """Drop blank and repeated probe inputs, keeping their order."""
    seen, out = set(), []
    for h in hosts:
        h = (h or "").strip()
        if not h or h in seen:
            continue
        seen.add(h)
        out.append(h)
    return out


def append_probe_output(dst, src):
    """Append one httpx chunk's text (or JSON-lines) output to a merged file."""
    try:
        if not src.exists() or src.stat().st_size == 0:
            return
        data = src.read_bytes()
    except OSError:
        return
    if data and not data.endswith(b"\n"):
        data += b"\n"
    try:
        with open(dst, "ab") as out:
            out.write(data)
    except OSError as e:
        log(f"couldn't append httpx output from {src}: {e}")


def probe_has_output(path):
    """Whether a probe file has a useful line to keep, not just an empty
    file httpx made before it was stopped or timed out."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    return True
    except OSError:
        return False
    return False


def probe_key(value):
    """(host, port, path) for comparing a probe input with httpx output."""
    value = (value or "").strip()
    if not value:
        return None
    if "://" not in value:
        value = "//" + value
    try:
        u = urlsplit(value)
        host = (u.hostname or "").lower()
        if not host:
            return None
        port = u.port
    except ValueError:
        return None
    scheme = (u.scheme or "").lower()
    # A default port shown or left out is the same probe target: httpx may
    # print https://example.com:443/ for input https://example.com/.
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    return host, "" if port is None else str(port), (u.path or "").rstrip("/")


def probe_coverage(part_out, part_json):
    """The hosts and (host, port, path) probes a chunk wrote answers for."""
    hosts, pairs = set(), set()

    def add(raw):
        k = probe_key(raw)
        if k:
            hosts.add(k[:2])
            pairs.add(k)

    for line in read_results(part_out):
        add(line.split(" ", 1)[0])
    try:
        with open(part_json, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    d = json.loads(raw)
                except ValueError:
                    continue
                add(str(d.get("url") or ""))
                add(str(d.get("input") or ""))
    except FileNotFoundError:
        pass
    return hosts, pairs


def probe_input_covered(value, hosts, pairs):
    """Whether a probe input has an answer line in a chunk's output."""
    k = probe_key(value)
    if not k:
        return False
    if k[2]:
        return k in pairs
    return k[:2] in hosts


def run_httpx_chunk(job, subs_path, part_out, list_path, hosts, stop):
    """Run one httpx chunk; return (error, timed_out). Part files stay in
    place for the caller to merge and remove, while the chunk's saved
    responses are copied into the program's output directory from its own
    isolated working directory."""
    if stop():
        return "stopped", False
    try:
        safety.check_storage(OUT_DIR, MAX_STORAGE_BYTES, MIN_FREE_BYTES)
        hosts = safety.filter_candidates(job, hosts, api, NAME)
        args = safety.policy_args(job, probe_cli_args(HTTPX_ARGS))
    except safety.PolicyError as e:
        return str(e), False
    if not hosts:
        return "", False
    checkpoint = safety.checkpoint_path(OUT_DIR, job, "probe", hosts)
    cached = safety.load_checkpoint(checkpoint)
    if cached is not None:
        job["_coverage_limited"] = True
        part_out.write_text(cached["text"], encoding="utf-8")
        Path(str(part_out) + ".json").write_text(cached["json"], encoding="utf-8")
        return "", False
    try:
        write_lines(list_path, hosts)
    except OSError as e:
        return f"could not write the probe list: {e}", False
    program_dir = Path(subs_path).parent
    try:
        work_dir = Path(tempfile.mkdtemp(prefix=f".{part_out.name}.work-", dir=program_dir))
    except OSError as e:
        return f"could not create the probe work directory: {e}", False
    cmd = [HTTPX, *args, "-l", str(list_path), "-o", str(part_out), "-oa"]
    try:
        try:
            proc, reader, recent = start_logged_process(cmd, job, "httpx", cwd=work_dir)
        except OSError as e:
            return f"httpx could not start: {e}", False
        deadline = time.monotonic() + HTTPX_TIMEOUT
        err, timed_out = "", False
        try:
            while proc.poll() is None:
                if stop():
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    err = "stopped"
                    break
                if time.monotonic() > deadline:
                    proc.kill()
                    proc.wait()
                    err = f"httpx timed out after {int(HTTPX_TIMEOUT)}s"
                    timed_out = True
                    break
                time.sleep(0.25)
            if not err:
                proc.wait()
                reader.join(timeout=2)
                if proc.returncode != 0:
                    err = ("\n".join(recent).strip()[-1000:]
                           or f"httpx exited with status {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            reader.join(timeout=1)
        if not err and part_out.is_file():
            json_path = Path(str(part_out) + ".json")
            safety.private_json(checkpoint, {"text": part_out.read_text(encoding="utf-8", errors="replace"),
                                           "json": json_path.read_text(encoding="utf-8", errors="replace") if json_path.is_file() else ""})
        return err, timed_out
    finally:
        merge_probe_files(work_dir, program_dir)
        shutil.rmtree(work_dir, ignore_errors=True)


def run_httpx(job, subs_path, hosts, stop):
    """Probe the run's hosts with httpx; returns (path, error).

    Each httpx chunk runs in its own scratch working directory and its
    non-empty saved captures and stored responses are merged into the
    program's output directory before the chunk returns, so parallel chunks
    never race on httpx's index files. The list is the run's found
    subdomains plus the scope entries the server asked to probe directly
    (URLs, domains, IPs), so it gets its own file rather than the subfinder
    output. -oa also writes a JSON copy beside the text file, which carries
    the fields the dashboard shows (title, technologies, IP, CNAME) and the
    response index maps each host to its saved file; the CSV, Markdown and
    JSON copies are removed once the run is uploaded.

    The host list is split into chunks of HUNTDECK_HTTPX_CHUNK (default 50),
    each with its own run and its own timeout, and up to
    HUNTDECK_HTTPX_CHUNK_JOBS chunks run at once. Their outputs are merged.
    If a chunk times out or fails, its useful partial output is kept and the
    hosts it left without an answer are retried in later rounds up to
    HUNTDECK_HTTPX_ATTEMPTS, so remaining chunks are never skipped and no
    host is silently dropped by a timeout."""
    out_path = probe_path_for(subs_path)
    if HTTPX.strip().lower() in ("", "off"):
        return "", ""
    hosts = dedupe_hosts(hosts)
    if job.get("policy"):
        hosts = safety.expand_probes(hosts)
    if not hosts:
        return "", ""
    json_path = Path(str(out_path) + ".json")
    drop_probe_extras(out_path)
    for stale in (out_path, json_path):
        try:
            stale.unlink()
        except OSError:
            pass
    pending = list(hosts)
    chunk = HTTPX_CHUNK if HTTPX_CHUNK > 0 else len(pending)
    initial_runs = (len(pending) + chunk - 1) // chunk
    log(f"job #{job['id']}: probing {len(pending)} host(s) in {initial_runs} run(s), saving {out_path}", job=job)
    err, stopped = "", False
    leftover = []
    try:
        for attempt in range(1, HTTPX_ATTEMPTS + 1):
            if stop():
                stopped = True
                err = "stopped"
                break
            parts = [pending[i:i + chunk] for i in range(0, len(pending), chunk)]
            if attempt > 1:
                log(f"job #{job['id']}: probing {len(pending)} unprobed host(s), "
                    f"attempt {attempt}/{HTTPX_ATTEMPTS}", job=job)
            tasks = []
            for i, part in enumerate(parts, 1):
                tag = f"a{attempt}-{i}"
                part_out = out_path.with_name(f".{out_path.name}.{tag}")
                part_list = out_path.with_name(f".{out_path.name}.{tag}.inputs.txt")
                leftover.append(part_out)
                leftover.append(part_list)
                leftover.extend(Path(str(part_out) + suffix) for suffix in (".json", ".csv", ".md"))
                tasks.append((i, part, part_out, part_list))
            workers = max(1, min(HTTPX_CHUNK_JOBS, len(tasks)))
            if (job.get("policy") or {}).get("rate_limit"):
                workers = 1  # the limit is per program, not per subprocess
            results = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futures = {
                    ex.submit(run_httpx_chunk, job, subs_path, part_out, part_list, part, stop):
                        (i, part, part_out, part_list)
                    for i, part, part_out, part_list in tasks
                }
                waiting = set(futures)
                while waiting:
                    done, waiting = concurrent.futures.wait(
                        waiting, timeout=2, return_when=concurrent.futures.FIRST_COMPLETED)
                    heartbeat(job["id"])
                    for fut in done:
                        info = futures[fut]
                        try:
                            chunk_err, timed_out = fut.result()
                        except Exception as e:  # keep other chunks' work
                            chunk_err, timed_out = f"httpx chunk failed: {e}", False
                        results.append((info, chunk_err, timed_out))
            results.sort(key=lambda r: r[0][0])
            next_pending = []
            attempt_err = ""
            for (i, part, part_out, part_list), chunk_err, timed_out in results:
                part_json = Path(str(part_out) + ".json")
                append_probe_output(out_path, part_out)
                append_probe_output(json_path, part_json)
                if not chunk_err:
                    seen_hosts, seen_pairs = probe_coverage(part_out, part_json)
                    missing = [h for h in part if not probe_input_covered(h, seen_hosts, seen_pairs)]
                    if missing:
                        chunk_err = "httpx did not report every input"
                if chunk_err:
                    if chunk_err == "stopped" or stop():
                        stopped = True
                    else:
                        seen_hosts, seen_pairs = probe_coverage(part_out, part_json)
                        missing = [h for h in part
                                   if not probe_input_covered(h, seen_hosts, seen_pairs)]
                        if missing:
                            next_pending.extend(missing)
                            if not attempt_err:
                                attempt_err = chunk_err
                        if timed_out and probe_has_output(part_out):
                            log(f"job #{job['id']}: {chunk_err} on chunk {i}/{len(parts)}; "
                                f"kept partial output, {len(missing)} host(s) unprobed", job=job)
                        else:
                            tail = f" ({len(missing)} host(s) unprobed)" if missing else ""
                            log(f"job #{job['id']}: probe chunk {i}/{len(parts)}: {chunk_err}{tail}", job=job)
                for p in (part_out, part_list, part_json,
                          Path(str(part_out) + ".csv"), Path(str(part_out) + ".md")):
                    try:
                        p.unlink()
                    except OSError:
                        pass
            if stopped:
                err = "stopped"
                break
            if not next_pending:
                err = ""
                break
            pending = dedupe_hosts(next_pending)
            if attempt < HTTPX_ATTEMPTS:
                log(f"job #{job['id']}: {len(pending)} host(s) still unprobed after "
                    f"attempt {attempt}/{HTTPX_ATTEMPTS}; trying them again", job=job)
                continue
            if attempt_err:
                err = f"{attempt_err}; {len(pending)} host(s) unprobed after {attempt} attempt(s)"
            else:
                err = f"{len(pending)} host(s) unprobed after {attempt} attempt(s)"
    finally:
        for p in leftover:
            try:
                p.unlink()
            except OSError:
                pass
    record_responses(Path(subs_path).parent)
    return (str(out_path) if out_path.exists() else ""), err


def captured_hosts(program_dir, since):
    """The hosts that got a non-empty capture at or after `since` (a Unix
    time), read from output/screenshot/<host>/*.png.

    httpx names a capture by URL hash, so its file name can't be predicted;
    one good capture in the host's directory is enough, because the dashboard
    falls back to it for the host's other scheme or port."""
    root = Path(program_dir) / "output" / "screenshot"
    try:
        hosts = os.listdir(root)
    except OSError:
        return set()
    done = set()
    for host in hosts:
        d = root / host
        if not d.is_dir():
            continue
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if not name.lower().endswith(".png"):
                continue
            try:
                st = os.stat(d / name)
            except OSError:
                continue
            if st.st_size > 0 and st.st_mtime >= since:
                done.add(host)
                break
    return done


def run_screenshots(job, directory, urls, stop):
    """Capture every prober host that has no fresh capture, in parallel runs.

    Inside one httpx, threads ruin captures: its headless Chrome leaves most
    pages empty when several capture at once (2 of 24 pages against 22 one at
    a time). Separate serial runs (`-t 1`) don't interfere, so the host list
    is split between HUNTDECK_HTTPX_SHOT_JOBS processes: four captured 20 of
    20 in 126s where one took about 500s. Pages on wildcard certificates need
    --ignore-certificate-errors. Whatever is still missing when a round ends
    is tried once more, because a page Chrome fails to load leaves a 0-byte
    file behind and a second attempt often gets it. Returns why it stopped
    early, if it did.
    """
    if not urls or not HTTPX_SHOT_ARGS:
        return ""
    if (job.get("policy") or {}).get("capture_allowed") is False:
        job["_capture_status"] = "skipped"
        return ""  # headless subresources cannot enforce these program restrictions
    try:
        safety.check_storage(OUT_DIR, MAX_STORAGE_BYTES, MIN_FREE_BYTES)
        urls = safety.filter_candidates(job, urls, api, NAME)
    except safety.PolicyError as e:
        job["_capture_status"] = "failed"
        return str(e)
    program_dir = Path(directory)
    # One capture per host: httpx probed both schemes, and the dashboard falls
    # back to the host's directory for the other, so capturing both only
    # doubles the pass.
    todo = list(host_urls(urls).values())
    captured, why = set(), ""
    for attempt in range(1, HTTPX_SHOT_ATTEMPTS + 1):
        if not todo:
            break
        if stop():
            why = "stopped"
            break
        started = time.time() - 2
        why = screenshot_round(job, program_dir, todo, stop)
        got = captured_hosts(program_dir, started)
        captured |= got
        todo = [u for u in todo if (urlsplit(u).hostname or "").lower() not in got]
        if why:
            break
        if todo and attempt < HTTPX_SHOT_ATTEMPTS:
            log(f"job #{job['id']}: {len(todo)} host(s) without a capture, trying again", job=job)
    if captured:
        record_shots(program_dir)
    record_responses(program_dir)
    if todo and not why:
        log(f"job #{job['id']}: {len(todo)} host(s) had no capture "
            f"(the page did not load in a headless browser)", job=job)
    job["_capture_status"] = "partial" if todo or why else "complete"
    return why


def screenshot_round(job, program_dir, urls, stop):
    """One round of the screenshot pass: every URL split between serial runs."""
    runs = max(1, min(HTTPX_SHOT_JOBS, len(urls)))
    procs = []
    for i in range(runs):
        # Interleave, so one run isn't handed all the slow hosts.
        part = urls[i::runs]
        list_path = program_dir / f".{job['id']}_shots_{i}.txt"
        out_path = program_dir / f".{job['id']}_shots_{i}_out.txt"
        try:
            list_path.write_text("\n".join(part) + "\n", encoding="utf-8")
        except OSError as e:
            done = []
            stop_runs(procs)
            clean_shot_files(procs, done + [(list_path, out_path)])
            return f"could not write the screenshot list: {e}"
        cmd = [HTTPX, *safety.policy_args(job, HTTPX_SHOT_ARGS), "-silent", "-l", str(list_path), "-o", str(out_path)]
        work_dir = Path(tempfile.mkdtemp(prefix=f".{job['id']}_shots_{i}_", dir=program_dir))
        try:
            proc, reader, recent = start_logged_process(cmd, job, "httpx", cwd=work_dir)
        except OSError as e:
            shutil.rmtree(work_dir, ignore_errors=True)
            stop_runs(procs)
            clean_shot_files(procs, [(list_path, out_path)])
            return f"httpx could not start the screenshot pass: {e}"
        procs.append((proc, reader, recent, list_path, out_path, work_dir))
    log(f"job #{job['id']}: screenshotting {len(urls)} host(s) in {runs} parallel run(s)", job=job)
    deadline = time.monotonic() + HTTPX_SHOT_TIMEOUT if HTTPX_SHOT_TIMEOUT > 0 else None
    why = ""
    while True:
        if all(proc.poll() is not None for proc, *_ in procs):
            break
        if stop():
            stop_runs(procs)
            why = "stopped"
            break
        if deadline is not None and time.monotonic() > deadline:
            for proc, *_ in procs:
                if proc.poll() is None:
                    proc.kill()
            why = f"screenshots timed out after {int(HTTPX_SHOT_TIMEOUT)}s"
            break
        heartbeat(job["id"])
        time.sleep(0.5)
    if why:
        stop_runs(procs)
    errors = clean_shot_files(procs, [])
    return why or errors


def stop_runs(procs):
    """End every screenshot process that is still running."""
    for proc, *_ in procs:
        if proc.poll() is None:
            proc.terminate()
    for proc, *_ in procs:
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def clean_shot_files(procs, extra):
    """Wait for the screenshot runs, return the first error, and remove their
    list and output files. Each run's isolated captures and stored responses
    are merged into the program's output directory first, so a failed run's
    partial captures still reach the page."""
    errors = ""
    for proc, reader, recent, list_path, out_path, work_dir in procs:
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader.join(timeout=2)
        merge_probe_files(work_dir, list_path.parent)
        shutil.rmtree(work_dir, ignore_errors=True)
        if not errors and proc.returncode not in (0, None):
            err = "\n".join(recent).strip()
            errors = err[-1000:] or (
                f"the screenshot pass exited with status {proc.returncode}")
        for p in (list_path, out_path):
            try:
                p.unlink()
            except OSError:
                pass
    for list_path, out_path in extra:
        for p in (list_path, out_path):
            try:
                p.unlink()
            except OSError:
                pass
    return errors


def clean_stale_batches(max_age=6 * 3600, now=None):
    """Remove a batch's scratch directory left behind by a worker that was
    killed outright (a normal stop removes it). Anything younger than the
    longest a batch can take is left alone, so a second worker sharing the
    directory is safe."""
    if now is None:
        now = time.time()
    removed = 0
    try:
        paths = list(OUT_DIR.glob(".batch-*"))
    except OSError:
        return 0
    for path in paths:
        try:
            if now - path.stat().st_mtime > max_age:
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
                log(f"removed an abandoned batch directory: {path}")
        except OSError:
            pass
    return removed


def start_cleanup():
    """Start one background output cleanup if one isn't already running."""
    if not _cleanup_lock.acquire(blocking=False):
        return False

    def work():
        try:
            clean_stale_batches()
            cleanup_outputs()
        finally:
            _cleanup_lock.release()

    threading.Thread(target=work, name="huntdeck-cleanup", daemon=True).start()
    return True


def save_latest(job, out_path, results, probe_path):
    """A stable copy of a whole-program run, beside the dated files."""
    if job.get("kind") != "program":
        return
    try:
        with open(out_path.parent / "latest_subs.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(results) + ("\n" if results else ""))
        if probe_path:
            with open(probe_path, "r", encoding="utf-8", errors="replace") as src, \
                    open(out_path.parent / "latest_subs_httpx.txt", "w", encoding="utf-8") as dst:
                dst.write(src.read())
    except OSError as e:
        log(f"could not write the latest copy: {e}")


def run_one(job):
    """Run one job the old way: its own subfinder (the domains to enumerate)
    and its own httpx (found subdomains plus the direct probes, expanded IP
    ranges and wildcard-host URL patterns the server listed)."""
    targets = job.get("targets") or []
    probes = job.get("probes") or []
    if not targets and not probes and not (job.get("cidrs") or job.get("patterns")):
        log(f"job #{job['id']} failed: the job has no targets", job=job)
        flush_logs()
        api("POST", f"/api/v1/recon/jobs/{job['id']}/fail",
            {"worker": NAME, "attempt": job.get("attempt", 0), "error": "the job has no targets"})
        return
    out_path = job_dir(job) / job_filename(job)
    results = []
    halted = lambda: stopping() or job_paused(job["id"])
    if targets:
        heartbeat(job["id"], force=True)
        if halted():
            return
        code, err = run_subfinder(job, out_path, targets, halted)
        if code != 0 and not halted():
            log(f"job #{job['id']} failed: subfinder exited {code}: {err[-1000:]}", job=job)
            flush_logs()
            api("POST", f"/api/v1/recon/jobs/{job['id']}/fail",
                {"worker": NAME, "attempt": job.get("attempt", 0), "error": (err[-1000:] or f"subfinder exited with status {code}")})
            prune_old_runs(out_path.parent, KEEP_RUNS)
            return
        if halted():
            prune_old_runs(out_path.parent, KEEP_RUNS)
            return
        results = read_results(out_path)
    write_lines(out_path, results)

    probe_path, probe_err = "", ""
    hosts = dedupe_hosts(results + probes + cidr_hosts(job) + pattern_urls(job, results))
    if job.get("policy"):
        hosts = safety.expand_probes(hosts)
    try:
        hosts = safety.filter_candidates(job, hosts, api, NAME)
    except safety.PolicyError as e:
        hosts, probe_err = [], str(e)
    if hosts:
        heartbeat(job["id"], force=True)
        if halted():
            prune_old_runs(out_path.parent, KEEP_RUNS)
            return
        probe_path, probe_err = run_httpx(job, out_path, hosts, halted)
        if probe_err:
            log(f"job #{job['id']}: HTTP probe: {probe_err}", job=job)
    probe_results = read_probe_results(probe_path) if probe_path else []
    if halted():
        prune_old_runs(out_path.parent, KEEP_RUNS)
        return
    if probe_results:
        shot_urls = [r["url"] for r in probe_results if worth_screenshot(r["status"])]
        shot_err = run_screenshots(job, out_path.parent, shot_urls, halted) if not halted() else ""
        if shot_err:
            log(f"job #{job['id']}: screenshots: {shot_err}", job=job)
        prune_outputs(out_path.parent, KEEP_RUNS if KEEP_RUNS > 0 else 0)
        if probe_path:
            widen_probe_files(Path(probe_path).parent)
        probe_results = read_probe_results(probe_path)
    if halted():
        prune_old_runs(out_path.parent, KEEP_RUNS)
        return
    flush_logs()
    status, done = safety.upload(OUT_DIR, job,
                       {"worker": NAME, "attempt": job.get("attempt", 0),
                        "enumeration_complete": not job.get("_coverage_limited", False) and len(results) < MAX_RESULTS,
                        "probe_complete": not probe_err and HTTPX.strip().lower() not in ("", "off") and not job.get("_coverage_limited", False) and len(probe_results) < MAX_PROBE_LINES,
                        "capture_status": job.get("_capture_status", "skipped"),
                        "output_path": str(out_path), "results": results,
                        "probe_path": probe_path, "probe_error": probe_err,
                         "probe_results": probe_results}, api)
    if probe_path and status == 200:
        drop_probe_extras(probe_path)
    if status == 200:
        log(f"job #{job['id']} done: {len(results)} subdomain(s) -> {out_path}"
            + (f", probe -> {probe_path}" if probe_path else ""), job=job)
        save_latest(job, out_path, results, probe_path)
    else:
        log(f"uploading job #{job['id']} failed: HTTP {status} {done}", job=job)
    flush_logs()
    prune_old_runs(out_path.parent, KEEP_RUNS)

def claim_jobs():
    """Claim the jobs of one batch: up to HUNTDECK_RECON_BATCH_JOBS jobs or
    HUNTDECK_RECON_BATCH_DOMAINS domains or HUNTDECK_RECON_BATCH_CIDR_HOSTS
    range addresses, whichever comes first. A job is never split, so the
    last one may put the batch a little over budget. Returns (jobs, claim_ok);
    a failed claim after some jobs were taken still runs them, so they
    aren't left running on a dead claim."""
    jobs, domains, addresses = [], 0, 0
    limit = BATCH_JOBS if BATCH_JOBS > 0 else 1
    while not stopping() and len(jobs) < limit:
        try:
            safety.check_storage(OUT_DIR, MAX_STORAGE_BYTES, MIN_FREE_BYTES)
        except safety.PolicyError as e:
            log(str(e))
            return jobs, False
        status, resp = api("POST", "/api/v1/recon/jobs/claim", {"worker": NAME, "protocol": 2})
        if status == 0:
            return jobs, False
        if status != 200:
            log(f"claim failed: HTTP {status} {resp}")
            return jobs, False
        job = (resp or {}).get("job")
        if not job:
            return jobs, True
        targets = job.get("targets") or []
        probes = job.get("probes") or []
        if not targets and not probes and not (job.get("cidrs") or job.get("patterns")):
            api("POST", f"/api/v1/recon/jobs/{job['id']}/fail",
                {"worker": NAME, "attempt": job.get("attempt", 0), "error": "the job has no targets"})
            continue
        jobs.append(job)
        if job.get("policy"):
            break  # never mix programs' headers, exclusions or traffic budgets
        domains += len(targets)
        addresses += cidr_count(job)
        if (BATCH_DOMAINS > 0 and domains >= BATCH_DOMAINS) or \
                (BATCH_CIDR_HOSTS > 0 and addresses >= BATCH_CIDR_HOSTS):
            break
    return jobs, True


def release_recon_jobs(ids):
    """Return a paused batch's other claimed jobs to HuntDeck's queue so
    they are picked up again; paused jobs stay paused."""
    if not ids:
        return
    status, resp = api("POST", "/api/v1/recon/jobs/release",
                       {"worker": NAME, "ids": list(ids)})
    if status != 200:
        log(f"could not release the paused batch's other jobs: HTTP {status} {resp}", job_ids=ids)


def complete_batch_job(job, results, urls, batch_probe_path, probe_lines, probe_err, batch_dir, stop):
    """Upload one job's slice of a batch: its own subdomains file, the probe
    lines for the hosts it found or lists directly, its screenshots and
    stored responses. Returns false when the batch was stopped or paused
    before the job could be uploaded."""
    out_path = job_dir(job) / job_filename(job)
    write_lines(out_path, results)
    job_probe_path, job_probe_err, probe_results = "", "", []
    if urls and batch_probe_path:
        # a str: this path goes into the JSON body sent to HuntDeck
        job_probe_path = str(probe_path_for(out_path))
        write_lines(job_probe_path, [probe_lines[u] for u in urls])
        shot_urls = [u for u in urls if worth_screenshot(text_status(probe_lines[u]))]
        if shot_urls and not stop():
            shot_err = run_screenshots(job, batch_dir, shot_urls, stop)
            if shot_err:
                log(f"job #{job['id']}: screenshots: {shot_err}", job=job)
        if stop():
            return False
        copy_screenshots(out_path.parent, batch_dir, urls)
        copy_responses(out_path.parent, batch_dir, urls)
        prune_outputs(out_path.parent, KEEP_RUNS if KEEP_RUNS > 0 else 0)
        widen_probe_files(out_path.parent)
        probe_results = read_probe_results(job_probe_path, program_dir=out_path.parent,
                                           json_path=Path(str(batch_probe_path) + ".json"))
        job_probe_err = probe_err
    elif probe_err:
        job_probe_err = probe_err
    if stop():
        return False
    flush_logs()
    status, done = api("POST", f"/api/v1/recon/jobs/{job['id']}/complete",
                       {"worker": NAME, "output_path": str(out_path), "results": results,
                        "probe_path": job_probe_path, "probe_error": job_probe_err,
                        "probe_results": probe_results},
                       timeout=600)
    if status == 200:
        log(f"job #{job['id']} done (batch): {len(results)} subdomain(s) -> {out_path}"
            + (f", probe -> {job_probe_path}" if job_probe_path else ""), job=job)
        save_latest(job, out_path, results, job_probe_path)
    else:
        log(f"uploading job #{job['id']} failed: HTTP {status} {done}", job=job)
    flush_logs()
    prune_old_runs(out_path.parent, KEEP_RUNS)
    return True


def run_batch(jobs):
    """One subfinder -dL and one httpx -l for several jobs, then each job's
    slice is uploaded to it. The jobs keep their own pages and files."""
    if any(j.get("policy") for j in jobs):
        for job in jobs:
            run_one(job)
        return
    first = jobs[0]
    ids = [job["id"] for job in jobs]
    batch_job = dict(first, _log_job_ids=ids)
    halted = lambda: stopping() or job_paused(ids)
    batch_dir = Path(tempfile.mkdtemp(prefix=".batch-", dir=OUT_DIR))
    batch_name = f"batch #{first['id']}..#{jobs[-1]['id']}"
    try:
        targets, probes, seen, seen_probes = [], [], set(), set()
        for job in jobs:
            for t in job.get("targets") or []:
                if t not in seen:
                    seen.add(t)
                    targets.append(t)
            for p in job.get("probes") or []:
                if p not in seen_probes:
                    seen_probes.add(p)
                    probes.append(p)
        combined = batch_dir / "subs.txt"
        log(f"{batch_name}: {len(jobs)} job(s), "
            f"{len(targets)} target(s), {len(probes)} direct probe(s), "
            f"{sum(cidr_count(j) for j in jobs)} range address(es)", job_ids=ids)
        # Check in before starting work: a job paused since the last
        # heartbeat ends the batch here, and a resumed job's id leaves the
        # paused set before halted() reads it.
        heartbeat(first["id"], force=True)
        if halted():
            if job_paused(ids) and not stopping():
                log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                release_recon_jobs(ids)
            flush_logs()
            return
        results = []
        if targets:
            code, err = run_subfinder(batch_job, combined, targets, halted)
            if code != 0:
                if job_paused(ids) and not stopping():
                    log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                    release_recon_jobs(ids)
                elif not stopping():
                    log(f"{batch_name} failed: subfinder exited {code}: {err[-1000:]}", job_ids=ids)
                    flush_logs()
                    for job in jobs:
                        api("POST", f"/api/v1/recon/jobs/{job['id']}/fail",
                            {"worker": NAME, "error": (err[-1000:] or f"subfinder exited with status {code}")})
                        prune_old_runs(job_dir(job), KEEP_RUNS)
                flush_logs()
                return
            if halted():
                if job_paused(ids) and not stopping():
                    log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                    release_recon_jobs(ids)
                flush_logs()
                return
            results = read_results(combined)
        write_lines(combined, results)

        by_job = {job["id"]: [] for job in jobs}
        for host in results:
            for job in jobs:
                if owns_target(host, job.get("targets") or []):
                    by_job[job["id"]].append(host)

        # One httpx -l for every host the batch found and every direct probe,
        # expanded IP range and wildcard-host URL pattern.
        hosts = list(results) + list(probes)
        for job in jobs:
            hosts += cidr_hosts(job)
            hosts += pattern_urls(job, by_job[job["id"]])
        hosts = dedupe_hosts(hosts)
        batch_probe_path, probe_err, probe_lines = "", "", {}
        if hosts:
            heartbeat(first["id"], force=True)
            if halted():
                if job_paused(ids) and not stopping():
                    log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                    release_recon_jobs(ids)
                flush_logs()
                return
            batch_probe_path, probe_err = run_httpx(batch_job, combined, hosts, halted)
            if probe_err:
                log(f"{batch_name}: HTTP probe: {probe_err}", job_ids=ids)
            if batch_probe_path:
                probe_lines = {line.split(" ", 1)[0]: line for line in read_results(batch_probe_path)}

        if halted():
            if job_paused(ids) and not stopping():
                log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                release_recon_jobs(ids)
            flush_logs()
            return

        # Each job's pages, probe rows, screenshots and responses are
        # finished together: its captures are taken first, then it is
        # uploaded, so a program appears complete instead of showing a
        # screenshot-less job page for the whole batch's pass.
        for job in jobs:
            if halted():
                if job_paused(ids) and not stopping():
                    log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                    release_recon_jobs(ids)
                flush_logs()
                return
            found = {(h or "").lower() for h in by_job[job["id"]]}
            urls = [u for u in probe_lines if owns_probe(u, job, found)]
            if not complete_batch_job(job, by_job[job["id"]], urls, batch_probe_path,
                                      probe_lines, probe_err, batch_dir, halted):
                if job_paused(ids) and not stopping():
                    log(f"{batch_name}: paused job ended the batch", job_ids=ids)
                    release_recon_jobs(ids)
                flush_logs()
                return
    finally:
        flush_logs()
        shutil.rmtree(batch_dir, ignore_errors=True)

def purge_output():
    """Delete everything this worker saved under its output directory: every
    program's runs, screenshots, responses and latest copies. The directory
    itself stays, so the next run recreates what it needs, and a batch's
    `.batch-*` scratch directory is left to its own cleanup in case another
    worker is using it. HuntDeck asks for this from the Recon page; a running
    batch is finished (or stopped) first, so nothing is deleted while it is
    being written."""
    if not OUT_DIR.exists():
        log(f"nothing to delete: {OUT_DIR} doesn't exist")
        return
    removed = 0
    for path in OUT_DIR.iterdir():
        if path.name.startswith(".batch-"):
            # A batch's scratch directory belongs to a run in progress (this
            # worker's, or another worker's on a shared output directory);
            # its own cleanup removes it.
            continue
        try:
            if path.is_symlink() or not path.is_dir():
                path.unlink()
            else:
                shutil.rmtree(path)
            removed += 1
        except OSError as e:
            log(f"could not delete {path}: {e}")
    log(f"deleted {removed} saved output entr{'y' if removed == 1 else 'ies'} under {OUT_DIR}")


def main():
    global _stop, _last_purge, OUT_DIR
    os.umask(0o027)  # captures may contain private-program data
    if not OUT_DIR.is_absolute():
        OUT_DIR = Path.cwd() / OUT_DIR

    def on_signal(signum, _frame):
        global _stop
        _stop = True
        log(f"stopping ({signal.Signals(signum).name}); the current run is ended")

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    start_log_sink()
    log(f"worker {NAME}: {URL}, subfinder {SUBFINDER}, output {OUT_DIR}")
    clean_stale_batches()
    if not safety.retry_uploads(OUT_DIR, api):
        log("Pending uploads could not be acknowledged; restart the worker once HuntDeck is reachable.")
        return
    heartbeat(force=True, restarted=True)
    next_cleanup = 0.0
    while not _stop:
        if time.monotonic() >= next_cleanup and start_cleanup():
            next_cleanup = time.monotonic() + CLEANUP_EVERY
        # Check in before claiming work, so a pending purge, pause or stop is
        # carried out before a new job starts instead of after it finishes
        # (which would delete that new job's captures).
        heartbeat(force=True)
        if _purge and _purge != _last_purge:
            token = _purge
            purge_output()
            _last_purge = token
            heartbeat(force=True, purged=token)
            continue
        if _pause:
            # The queue was stopped from the Recon page. Keep checking in so
            # the page shows the worker online, and carry on when Resume
            # removes the stop request.
            time.sleep(INTERVAL)
            continue
        if not safety.retry_uploads(OUT_DIR, api):
            time.sleep(min(INTERVAL * 3, 30))
            continue
        jobs, claim_ok = claim_jobs()
        if not jobs:
            time.sleep(INTERVAL if claim_ok else min(INTERVAL * 3, 30))
            continue
        if _pause:
            # Stop all may have landed while the jobs were being claimed; it
            # cancels them in HuntDeck, so don't start work for them now.
            log("queue stopped while claiming: not starting the claimed jobs")
            continue
        if len(jobs) == 1:
            run_one(jobs[0])
        else:
            run_batch(jobs)
        flush_logs()
    heartbeat(force=True)
    log("stopped")
    flush_logs()


if __name__ == "__main__":
    main()
