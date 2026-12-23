# Subdomain reconnaissance

This fork uses worker protocol 2. Keep `scripts/recon_safety.py` beside the
worker. It revalidates scope before probe chunks, does not automatically
follow redirects, and isolates program headers and rate budgets. Interrupted
uploads/chunks are recoverable; partial coverage cannot declare hosts gone.
Programs with recorded restrictions skip headless captures. See
[fork worker details and storage budgets](fork.md#worker-changes).

HuntDeck can queue reconnaissance runs and show what they found: subdomain
enumeration for wildcard and root-domain assets, and an HTTP probe of every
URL, subdomain, domain and IP in scope. The work itself runs on the machine that has [`subfinder`][subfinder] and
[`httpx`][httpx]: HuntDeck has no outbound call of its own for it, and the
worker needs no credentials or token. That makes it fit the usual Docker
install: HuntDeck stays in its container, the worker runs on your WSL host
(or macOS or Linux machine) and talks to HuntDeck at `127.0.0.1:8080`.

[subfinder]: https://github.com/projectdiscovery/subfinder
[httpx]: https://github.com/projectdiscovery/httpx

## What it does

- **Scan domains directly.** Open **Recon → Scan domains**, enter an unused
  lowercase directory name such as `acme-recon`, and one or more domains
  (lines, spaces or commas). Confirm authorization and choose **Enumerate and
  probe**. Up to 500 distinct domains are accepted; URLs, IPs, paths and flags
  are rejected. A private independent program stores the scope and results;
  the worker saves files under `<output>/independent/acme-recon/`. Names cannot
  traverse directories or overwrite an existing local program. Queue that
  program again for later scans. The same screenshots, response storage and
  response navigation work as for platform programs. Platform authorization
  and out-of-scope rules are not checked for these user-supplied domains.

- **Subfinder for wildcards and root domains.** HuntDeck enumerates
  subdomains for targets that are wildcards (`*.example.com` entries) or root
  domains (`example.com`, including a URL whose host is that root such as
  `https://example.com/app`), judged by the target itself rather than the
  platform's asset type: HackerOne, for one, files `*.example.com` as a
  *URL*, and it is still enumerated. A subdomain, a URL whose host is a
  subdomain, or an IP is never widened to its parent: it is probed with httpx
  as written. A listed root domain stays in the direct probe list too, so it
  is enumerated and probed as listed. A wildcard is handed to subfinder
  without its `*.`, which subfinder refuses.
- **Wildcards inside URLs.** A scope URL whose host is a wildcard
  (`https://*.example.com/app/*`) enumerates that host's base domain and
  probes its path on every host found under it; a wildcard after the host
  (`https://example.com/api/*`) is probed at the concrete prefix before it.
  Nothing is dropped for containing a `*`.
- **IP ranges.** A CIDR entry is expanded into its addresses on the worker's
  machine and every one of them is probed, within
  `HUNTDECK_RECON_CIDR_HOSTS` (65,536 by default) for a job: more than one
  program lists a `/16`, and probing it is what makes the range useful.
- **Per target.** A search button beside each in-scope wildcard, domain or
  URL on the Targets page (and on a program's Scope tab) queues just that
  target: a wildcard or root domain is enumerated, everything else is probed.
- **Per program.** The **Subdomains** button in a program's header, and
  **Run full program** on its Subdomains tab, queue the program at once:
  subfinder for its wildcard and root-domain targets, httpx for every URL,
  subdomain, domain and IP in scope. A whole-program job is planned again
  from the program's current scope when the worker claims it, so changes made
  while it waits (and root domains in jobs queued before this behaviour) are
  included.
- **Several programs.** The Recon page (`/recon`) has a program picker with
  checkboxes, a **Select all** box in its header, and an optional target; the
  picker pages through every open program 100 at a time, with Previous / Next
  links, and a filter searches them. Platform tags (**All platforms**,
  **HackerOne**, **Bugcrowd**, and so on) narrow the picker, **Queue all** and
  **Run all programs** to one platform at a time, and combine with the search.
  **Queue all N programs** makes one whole-program job for every open program
  matching the filter with something in scope, in one click (the worker takes
  them 25 at a time). Every open program is listed, including the ones with
  nothing to run: they show a **no targets** chip instead of a checkbox.
- **Only what's in scope.** Every target is checked against the program's
  in-scope assets before a job is made. An out-of-scope host, or a host that
  names nothing the program lists, is refused.
- **Queue control.** The Recon page's **Queue control** panel shows how many
  jobs are queued, running, paused, done, failed and canceled, and offers:
  **Pause all** (holds every queued and running job without canceling it and
  stops the worker's current work; **Resume all** puts them back in the
  queue), **Stop all** (cancels every queued, running and paused job and stops
  the worker), **Resume all** (puts canceled and paused jobs back in the queue
  and lets the worker carry on), **Run all programs** (one
  whole-program job per program with something in scope, handed to the worker
  25 programs at a time until the list drains, so they are enumerated and
  probed in one batch; clicking it again while the list is queued changes the
  pace without losing finished runs; other runs batch several programs
  together), **Delete all jobs** (removes every job in
  every state, with its results and findings) and **Delete saved files**
  (asks the worker to delete its screenshots and responses; HuntDeck mounts
  that directory read-only, so the worker does it when it next checks in or
  when its current run ends). Queueing a program also resumes a stopped
  queue, so a click means "run this now". Each queued or running job also has
  a small **pause** button on the Recon page, a program's Subdomains tab and
  its own page; a paused job has a **resume** button in its place. Resuming
  one job puts just that job back in the queue and releases a Pause all stop
  request, leaving other paused jobs paused. The stop, pause, resume and delete
  requests travel through the worker's next heartbeat, so a worker that is
  offline acts on them as soon as it comes back, and no extra port or service
  is needed. The worker checks in before claiming new work, so a pending
  **Delete saved files** deletes the old output before the next run starts
  rather than after it finishes. The heartbeat also lists the worker's paused jobs
  (`paused_jobs`), so it ends work on an individually paused run and a new
  `POST /api/v1/recon/jobs/release` returns the batch's other running jobs to
  the queue. The panel updates itself while the page is open: its counts
  follow the queue and
  an action that wouldn't do anything right now (**Pause all** with nothing
  queued or running, **Stop all** with nothing queued, running or paused,
  **Resume all** with nothing canceled or paused and the queue running) is
  greyed out, so the buttons always match the state the worker is in. Each
  count is also a button that filters the jobs below, and a ticker says when
  the panel last read the queue, so it is clear the counts are live even while
  a long batch leaves them unchanged for a few minutes. While a run-all queue
  is being worked through 25 programs at a time, a **25 at a time** chip sits
  beside the queue's state.
- **A clean slate.** **Delete all jobs** on the Recon page (with a
  confirmation) removes every run, probed host and subdomain. The worker's
  files stay on its disk until **Delete saved files** is used.
- **Every month.** While a worker is checking in, HuntDeck queues a fresh
  whole-program run for every program **you have scanned before** whose last
  run is older than `HUNTDECK_RECON_RESCAN` (default `720h`, one month), so
  findings and the HTTP probe's pictures get refreshed without a click. Set
  it to `0` to only queue runs by hand. Programs you never ran, ignored
  programs, programs whose last run is recent, and programs with a job
  already queued, running or paused are left alone; queue a program once by
  hand to add it to the refresh.
- **Per-program schedules and retention.** A program's Subdomains tab can set
  its own whole-program rescan interval (15 minutes to 10 years, default
  43200 minutes / 30 days) and its own run retention (`keep_runs`, `0` uses
  `HUNTDECK_KEEP_RUNS`). Schedules are queued only while a worker is online
  and never queue a program with an active job; the last queued time is
  shown and exposed by the API.
- **Change tracking.** Finished whole-program runs compare findings and host
  state with the previous run and record `new`, `changed` and `gone` entries:
  subdomains and probed hosts, plus field changes (`status`, `title`, `tech`,
  `ip`, `server`, `cname`, `location`, `url`). URL-only scheme or
  trailing-slash churn is ignored; a moved redirect is reported as
  `location`. Only a whole-program run marks findings or hosts gone, so a
  single-target scan never looks like a loss. **Changes** on the Recon page
  (`/recon/changes`) filters by kind, host or program and a From/Through date
  range (inclusive, in your display timezone). **Export CSV** downloads all
  matching pages, not just the current page; each program's
  Subdomains tab shows its overview, current probed hosts and recent changes.
  Changes can notify through the `recon_new`, `recon_changed` and `recon_gone`
  events.
- **Cleanup preview and prune.** `/recon/cleanup` (also linked from
  Diagnostics) is a dry run of retention: it shows which finished runs would
  be pruned for the chosen keep count and optional program, without touching
  anything. Confirming **Prune** applies the same rules; queued, running and
  paused jobs are never touched.

A job already queued, running or paused for the same program and target is skipped,
so a second click doesn't run subfinder twice. When a run finishes, the
worker also probes what it found over HTTP with httpx (see below), together
with the URLs, domains and IPs the job lists for probing.

## Run the worker

Install [subfinder][subfinder] and [httpx][httpx] on your host and make sure
`subfinder -h` and `httpx -h` work. Then, from the HuntDeck checkout (or
anywhere, with the script copied there):

```sh
HUNTDECK_URL=http://127.0.0.1:8080 python3 scripts/subfinder-worker.py
```

It uses only Python 3's standard library. Leave it running while you use
HuntDeck: the Recon page shows it online, and queued jobs go to it.

| Variable | Default | Purpose |
|---|---|---|
| `HUNTDECK_URL` | `http://127.0.0.1:8080` | HuntDeck's address |
| `HUNTDECK_WORKER_NAME` | the hostname | The name shown on the Recon page |
| `HUNTDECK_SUBFINDER` | `subfinder` | subfinder's path |
| `HUNTDECK_HTTPX` | `httpx` | httpx's path (`off` skips the HTTP probe) |
| `HUNTDECK_SUBDOMAIN_DIR` | `~/huntdeck-subdomains` | Where runs are saved |
| `HUNTDECK_WORKER_INTERVAL` | `3` | Seconds to wait when the queue is empty |
| `HUNTDECK_SUBFINDER_ARGS` | `-silent -all -nW -t 50 -timeout 10` | Arguments for every run |
| `HUNTDECK_SUBFINDER_TIMEOUT` | `3600` | Seconds before a run is killed |
| `HUNTDECK_SUBFINDER_CHUNK` | `50` | Domains per subfinder run; a program with more is split into chunks that each get the timeout (`0` = never split) |
| `HUNTDECK_SUBFINDER_CHUNK_JOBS` | `4` | Subfinder chunks running at once |
| `HUNTDECK_SUBFINDER_ATTEMPTS` | `2` | Tries per subfinder chunk after a failure or timeout |
| `HUNTDECK_HTTPX_ARGS` | see below | Arguments for every probe |
| `HUNTDECK_HTTPX_TIMEOUT` | `3600` | Seconds before a probe chunk is killed |
| `HUNTDECK_HTTPX_CHUNK` | `50` | Hosts per httpx run; a longer list is split into chunks that each get the timeout and their outputs are merged (`0` = never split) |
| `HUNTDECK_HTTPX_CHUNK_JOBS` | `4` | httpx chunks running at once |
| `HUNTDECK_HTTPX_ATTEMPTS` | `2` | Rounds probing hosts a timed-out or failed chunk left without an answer |
| `HUNTDECK_HTTPX_SHOT_ARGS` | see below | Arguments for the screenshot pass |
| `HUNTDECK_HTTPX_SHOT_TIMEOUT` | `0` | Seconds before the screenshot pass is stopped; `0` captures every host, however long it takes |
| `HUNTDECK_HTTPX_SHOT_JOBS` | `4` | Serial screenshot runs working at once; each needs its own headless Chrome |
| `HUNTDECK_HTTPX_SHOT_ATTEMPTS` | `2` | Rounds of the pass: hosts still without a capture are tried again |
| `HUNTDECK_HTTPX_SHOT_CODES` | `all` | Which hosts get a capture: `all`, or `answered` to skip 404, 410 and 5xx pages |
| `HUNTDECK_KEEP_RUNS` | `2` | How many of a program's latest runs to keep, in HuntDeck and on disk (`0` keeps every run) |
| `HUNTDECK_KEEP_CAPTURE_DAYS` | `30` | Days the worker keeps screenshots and stored responses before its daily cleanup removes them (`0` keeps every capture) |
| `HUNTDECK_RECON_BATCH_JOBS` | `25` | How many queued jobs one subfinder and httpx run covers (`0` or `1` turns batching off) |
| `HUNTDECK_RECON_BATCH_DOMAINS` | `100` | A batch's domain budget: stop claiming when the combined targets reach it (`0` = no cap) |
| `HUNTDECK_RECON_CIDR_HOSTS` | `65536` | Addresses one job expands from its IP ranges; a larger range is cut off and the job's log says so |
| `HUNTDECK_RECON_BATCH_CIDR_HOSTS` | `65536` | A batch's IP-range budget: stop claiming when the combined ranges reach it (`0` = no cap) |

`-all` asks every source and can take a while; drop it to use only subfinder's
faster default sources. `-t 50` runs up to 50 domains (and active DNS lookups)
at once instead of 10, so a 100-domain batch finishes in about two waves rather
than ten, and `-timeout 10` stops one slow source holding a domain for 30
seconds. Lower `-t` if your connection or the sources complain.

### Keep it running automatically

HuntDeck runs in its container and cannot start a process on your host, so a
clicked scan is queued until a worker is online. Install the worker once as
a systemd user service, and it stays online (and starts again after a
reboot or login) without a terminal open:

```sh
cd /path/to/huntdeck
HUNTDECK_WORKER_NAME=wsl scripts/install-worker-service.sh
```

Then a click moves from **queued** to **running** within a few seconds. Set
`HUNTDECK_URL` and `HUNTDECK_SUBDOMAIN_DIR` the same way when installing if
you use other values.

Check it and follow its log:

```sh
systemctl --user status huntdeck-subfinder
journalctl --user -u huntdeck-subfinder -f
```

One worker runs one scan at a time; more clicks wait for the current batch to
finish, and capturing screenshots is now the slow part of a batch (about five
seconds a host, serial). A worker that starts again under the same `HUNTDECK_WORKER_NAME` puts
any job its previous process was running back in the queue, so a killed or
crashed worker's batch is retried at once instead of waiting for it to look
stale. To run scans in parallel, start another worker under a different name
(`HUNTDECK_WORKER_NAME=wsl-2` and `HUNTDECK_SERVICE_NAME=huntdeck-subfinder-2`
when installing).

The installer records the full path of `subfinder` and `httpx` as it found
them in your shell, because a systemd user service's `PATH` doesn't include
places like `~/.pdtm/go/bin` or `~/go/bin`. If a job fails with "subfinder
could not start", reinstall with the paths set:

```sh
HUNTDECK_SUBFINDER=~/.pdtm/go/bin/subfinder HUNTDECK_HTTPX=~/.pdtm/go/bin/httpx \
  HUNTDECK_WORKER_NAME=wsl scripts/install-worker-service.sh
```

A worker you stopped stays listed as offline, with a **Forget** button on its
row; forgetting it only drops its last-seen time, since a worker that starts
again under the same name is listed again. Workers that haven't checked in
for a month are dropped automatically.

### HTTP probe

After subfinder finishes (and immediately, for a run with no domain to enumerate), the
worker probes the run's subdomains plus every host and URL the job lists
directly with [httpx][httpx], and saves its output beside the run's file:

```sh
httpx -td -fr -title -nf -cl -server -cname -ip -sc -t 200 -rl 200 -location -probe -sr \
  -l <run>_subs.txt -o <run>_subs_httpx.txt -oa
```

`-probe` is always added to the main probe, even when you replace
`HUNTDECK_HTTPX_ARGS`, so every host and scheme httpx tries gets a row: a
live answer with its status, or `[FAILED]`. Without it dead subdomains left
no line, making the probed count look much lower than the number of hosts
the worker actually probed. `-sr` (`-store-response`) is always added too,
so each answered host's response is saved under `output/response/` and the
probe table can open it; a response saved by the screenshot pass is indexed
the same way.

The combined host list (found subdomains, direct probe targets, the addresses
of every IP range and the URLs of wildcard-host patterns) is split into
chunks of `HUNTDECK_HTTPX_CHUNK` (50 hosts by default; `0` puts the whole list
in one run). Each chunk gets its own `-l` list, run, timeout and scratch
working directory, and up to `HUNTDECK_HTTPX_CHUNK_JOBS` chunks (4 by
default) run at once; their text and JSON outputs are merged into the run's
files and their saved captures and responses into the program's output
directory, so parallel runs never race on httpx's index files. One large
host list can't use up a single timeout while holding useful partial output.
A chunk that times out or fails keeps its partial output, the remaining
chunks still run, and the hosts it left without an answer are probed again in
later rounds up to `HUNTDECK_HTTPX_ATTEMPTS` (2 by default). In a batch,
every host the whole batch found or lists goes into the same chunked list,
and the answers are split back to each program; an error is reported only if
hosts still have no answer after the retries. An IPv6 range larger than
4,096 addresses isn't expanded (its first addresses are mostly reserved
space, so probing them would be noise), and the job's log says which ranges
were left out. The defaults are `HUNTDECK_HTTPX_ARGS`; replace them with
your own flags if you want different fields. `-oa` also writes JSON, CSV and
Markdown copies beside the text file; the dashboard reads the JSON for the
fields it shows, then removes those three copies, leaving the text file.

Screenshots are a second pass (`HUNTDECK_HTTPX_SHOT_ARGS`, default `-ss -fr
-st 12 -sid 2 -t 1 -rl 5 -ho --ignore-certificate-errors`). Each run is serial
(`-t 1`, `-rl 5`): inside one httpx the headless Chrome it drives leaves most
pages empty when several capture at once (measured on the same 24 pages, six at
a time left 2 captured where one at a time got 22), and
`--ignore-certificate-errors` is needed for the many hosts whose wildcard
certificate doesn't match their name. Separate serial runs don't interfere, so
the list is split between `HUNTDECK_HTTPX_SHOT_JOBS` (4 by default) processes:
four captured 20 of 20 in 126 seconds where one took about 500. Each host is
captured once, over https when the probe found it (the page falls back to it
for the host's other scheme and port), and any host still missing a capture
when a round ends is tried again, up to `HUNTDECK_HTTPX_SHOT_ATTEMPTS` rounds.
Each screenshot run also gets its own scratch working directory and merges
its non-empty captures and stored responses into the program's output
directory afterwards, so parallel runs don't overwrite each other's indexes.

A capture costs about five seconds a host even in parallel, so a run with
thousands of hosts takes hours; that is the price of every host having one.
`HUNTDECK_HTTPX_SHOT_TIMEOUT` bounds the pass if you prefer speed over
coverage (`0`, the default, means no limit), and
`HUNTDECK_HTTPX_SHOT_CODES=answered` captures only pages that answered (2xx,
3xx, 401, 403), skipping 404, 410 and 5xx pages.

Captures are refreshed on every scan, so a rescan shows the current pages, and
`HUNTDECK_KEEP_RUNS` captures per host are kept (older files and 0-byte
captures, which mean the page did not load, are removed). Once a day the
worker also removes screenshots and stored responses older than
`HUNTDECK_KEEP_CAPTURE_DAYS` (30 days by default; `0` keeps every capture),
plus abandoned `.batch-*` scratch directories, zero-byte captures and empty
host folders; subdomain and httpx result files are kept. Each job's captures are taken just before
that job is uploaded and copied into its own `output/screenshot/` directory, so
a program's page is complete (subdomains, probe rows, screenshots, responses)
when the job appears instead of waiting for the whole batch's pass. Stored
responses are copied the same way, by scanning the saved per-host files: the
worker rewrites httpx's response index from what it saved, since parallel
runs could overwrite httpx's own index when they shared a directory.

- **Output:** `<HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/<job-id>_<what>_subs_httpx.txt`,
  with a whole-program run also writing `latest_subs_httpx.txt`.
- **On the run's page:** a table of the hosts httpx probed (failed attempts
  shown as `FAILED`), 100 per page
  with Previous/Next, one column per field: Host, Screenshot, Port, Status,
  Title, Tech, Length, Server, CNAME and IP. The Screenshot column shows a
  thumbnail for every host this run captured; clicking it opens the
  slideshow, or the raw PNG if JavaScript is off. Only the status is coloured, so a 403 reads
  orange and a 200 green at a glance; the rest of the row stays plain. It has
  its own filter (host, title, technology, IP, …), a **View all list** button
  that puts every host on one page (with **Show 100 per page** to go back),
  and a `.txt` download of httpx's own lines; the run's row on the Recon page
  counts every host it probed, including failed attempts (shown as `FAILED`).
  Up to 200,000 hosts are kept, each line cut to 4,000 characters;
  the file on disk keeps the full output. A run keeps up to 1,000,000
  subdomains.
- **Sorting:** click a column's header to sort by it, and again to reverse
  the order (Status is the default). Blanks stay at the bottom either way,
  and the filter, response search and order carry into Previous/Next.
- **Narrowing by status or capture:** chips above the table leave only one
  status class (2xx, 3xx, 4xx, 5xx, no answer) or only the hosts this run
  captured, each with how many hosts it would show; they combine with the
  host and response searches. Failed probes (status `FAILED`) are in **No
  answer**. Every row also has small buttons that open the
  live host in a new tab or copy its address.
- **Searching stored responses:** the box above the table searches the
  response httpx saved for every host, as plain words (all of them, in any order) or, ticked **Regex**,
  as a regular expression (case-insensitive either way). It reads the first 1 MiB
  of each response, at most 5,000 responses or 64 MiB per search, and the page
  says when it stopped short; narrow the host filter to search the rest. Without the `/recon`
  mount (below) there is nothing to read, so the box doesn't appear.
- **Screenshots on hover and click:** the Screenshot thumbnail previews the
  capture inline and opens it; hovering a row's port, status, title, tech,
  length, server, CNAME or IP also shows the screenshot `-ss` took of that
  URL, and clicking any of them opens it large, with **Previous**/**Next**
  buttons and the ← and → keys moving through every host of the run that has
  a capture (the table shows 100 hosts a page, the slideshow doesn't), **+**
  and **−** (or the zoom buttons, and `0` for **Fit**) zooming in and out,
  and **Esc** (or **Close**, or a click outside) closing it. When that exact file is missing or empty, the newest
  non-empty screenshot in the host's own directory is shown, so one failed
  capture doesn't hide an earlier good one. A second, serial screenshot pass
  fills in the hosts the first pass missed (see above). `-ss` saves them under
  `<HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/output/screenshot/`: each
  run works in a scratch directory inside the program's directory and its
  captures are merged there before the run finishes. The first probe downloads
  httpx's headless Chromium if it isn't there yet; that can take a minute.
- **Responses on click:** clicking a host opens the response httpx stored
  for it (`output/response/…`), as text in a dialog, up to 1 MiB of it, with
  **Copy**, **Download** and **Open** buttons for that response, and **←**
  and **→** moving through the responses on the page (with **Esc** or
  **Close** closing it). The dialog also has **Find in response** (plain
  text or regex, Enter/Shift+Enter for next/previous match, with a match
  count), a **Wrap lines** toggle, **Copy URL** for a direct link to the
  stored response and a **Jump to response** list for the page's hosts.
  The
  Results page's probed-host table does the same, and shows the same
  screenshot thumbnails and hover previews; there its slideshow walks the
  rows on the page.
- **The Results page** narrows its probed hosts by status class too, sorts
  either list by any header (hosts by host, program, status, title, tech or
  IP; subdomains by name, first or last sighting), and links each host to
  the live site.
- **Making the files viewable:** HuntDeck runs in a container, so the compose
  file mounts the worker's output directory read-only at `/recon`
  (`HUNTDECK_RECON_PATH` on the host, `HUNTDECK_RECON_FILES=/recon` inside).
  Without that mount the table still shows, but there are no screenshots to
  preview and the response links answer nothing. Create the directory before the first
  `docker compose up` (`mkdir -p ~/huntdeck-subdomains`), or Docker makes it
  owned by root and the worker can't write to it.
  httpx saves its screenshots and responses in directories only your user can
  read (0700), and the container runs as another user: after each probe the
  worker widens only those two directories and their files to 0750/0640, and
  the container joins your group (`HUNTDECK_RECON_GID`, default 1000; set it
  to `id -g` if yours differs). Some pages can't be screenshotted at all (a
  CDN whose TLS settings headless Chrome refuses, for instance); those ports
  simply show no preview.
- **Failure:** a probe that fails (httpx missing, a timeout with no useful
  output) doesn't fail the run: its subdomains are still saved, and the job
  page says why the probe didn't finish. A timeout that already wrote useful
  output keeps that output (including `[FAILED]` rows) and retries only the
  hosts that have no line at all; an error is shown only for hosts still
  missing after the attempts. Failed hosts are never sent to the screenshot
  pass. `HUNTDECK_HTTPX=off` skips probing entirely.

### Where results are saved

Each run is written on the worker's disk as well as uploaded to HuntDeck:

```
<HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/<job-id>_<what>_subs.txt
<HUNTDECK_SUBDOMAIN_DIR>/<platform>/<program>/<job-id>_<what>_subs_httpx.txt
```

`<what>` is `program` for a whole program, `targets` for a multi-domain job,
or the target itself. A whole-program run also updates
`<program>/latest_subs.txt` and `latest_subs_httpx.txt`. For example:

```
~/huntdeck-subdomains/hackerone/acme/12_program_subs.txt
~/huntdeck-subdomains/hackerone/acme/12_program_subs_httpx.txt
~/huntdeck-subdomains/hackerone/acme/latest_subs.txt
~/huntdeck-subdomains/hackerone/acme/latest_subs_httpx.txt
~/huntdeck-subdomains/bugcrowd/globex/13_api.globex.example_subs.txt
~/huntdeck-subdomains/bugcrowd/globex/13_api.globex.example_subs_httpx.txt
```

For a single domain the worker runs `subfinder -d <domain> … -o <file>`;
for several it writes a target list and runs `subfinder -dL <list> … -o
<file>`.

When several jobs are queued, the worker claims a batch of them (25 jobs or
100 domains by default, whichever comes first), puts **all** their
enumeration targets in one `-dL` list, runs subfinder over that list in parallel chunks,
then probes every host the batch found plus every direct probe target,
expanded IP range and wildcard-host URL pattern in one chunked `httpx … -l`
run. It splits
the hosts back to each job (program) whose enumeration target is the host or one
of its parents, or whose listed URL or host matches, and uploads each job's
own files, screenshots and probe rows (it captures that job's screenshots
first, then uploads it). A whole queue therefore takes tens of runs rather
than one per program, while every program keeps its own page and results. Set
`HUNTDECK_RECON_BATCH_JOBS=0` to go back to one job per subfinder run, or lower
`HUNTDECK_RECON_BATCH_DOMAINS` if your sources are slow: the subfinder and
httpx timeouts apply to the whole batch. A program that lists hundreds of
domains would blow that timeout on its own, so its list is split into chunks
of `HUNTDECK_SUBFINDER_CHUNK` (50 by default), each chunk gets its own run and
its own timeout, and up to `HUNTDECK_SUBFINDER_CHUNK_JOBS` (4 by default)
chunks run at once. A failed or timed-out chunk is tried up to
`HUNTDECK_SUBFINDER_ATTEMPTS` times (2 by default); every chunk's output,
including a failed attempt's partial output, is kept in the merged file.

Only the newest **two** runs of a program stay on disk and in HuntDeck
(`HUNTDECK_KEEP_RUNS`; `0` keeps every run; the worker reads the same variable
from its own environment, and a program can override it in HuntDeck). A run
leaves two files, `_subs.txt` and
`_subs_httpx.txt`: httpx's CSV, Markdown and JSON copies are removed once the
run is uploaded. When a run finishes, successfully or not, the worker removes
both files of older runs. `latest_subs*.txt` and the `output/` directory stay,
because the newest runs' pages still point at those screenshots and responses;
HuntDeck drops the older runs from its jobs list and a program's Subdomains tab
at the same time, so no page is left pointing at a file that has gone.

## Live terminal

Every job page (`/recon/<id>`) has an interactive **Terminal** panel that
streams what the worker is doing while it runs: its own progress lines, the
exact shell-quoted commands it executes for `subfinder` and `httpx`, and their
live verbose stderr. For a batch, the shared subfinder and httpx lines appear
on every job in the batch, while each job's own lines stay on its page. The
worker turns on verbose output (`-v -nc`) for the main subfinder and httpx
runs and removes `-silent` and colour flags from those commands, since
`subfinder` and `httpx` reject `-v` with `-silent`; screenshot runs keep their
own flags. Lines have ANSI colours and control characters removed and are
bounded in length before they are stored.

HuntDeck keeps a job's newest 5,000 terminal lines (shared lines are stored
once and linked to every job that showed them), in SQLite alongside the job;
they never go into seeds or leave your HuntDeck instance. Deleting a job or
resetting recon removes its lines, and pruning an old run removes the lines
only it linked to. The panel loads the newest lines with the page and then
polls after the last line's id, so new output appears without reloading.
**Worker**, **subfinder** and **httpx** filter the view, **Follow** keeps the
newest line in sight, **Copy** copies the loaded lines, **Clear** empties the
view (new lines still stream in; **Refresh** brings the stored lines back),
**Refresh** reloads the page, and **Download** saves every stored line as a
plain-text `_terminal.log` with timestamps and `$` command prefixes. Polling
pauses while the tab is hidden and stops when the job finishes; the page
then reloads once to show the finished state. A read-only copy serves no
recon pages or terminal API.

## Where to see the results

- **Recon** (`/recon`): the worker's state, its output directory, links to
  **Changes** and **Cleanup preview**, queued and
  past jobs with status and result count (it previews five jobs, with a
  **Show all** arrow for the rest of the page), and the program picker (it
  previews five programs, with a **Show all** arrow for the rest of the
  page). **Recon changes** (`/recon/changes`) lists recorded new, changed and
  gone findings and hosts, filtered by kind and text.
- **A job** (`/recon/<id>`): its targets, timestamps, the files the worker
  saved (subfinder's and httpx's probe), the **Terminal** panel described
  above, and a **Results** panel whose
  **Subdomain** and **HTTP probe** tabs switch between what subfinder found
  and the probe table, each previewing five rows with a **Show all** arrow,
  and a plain-text download for each.
- **A program's Subdomains tab**: an overview (live hosts, findings, changes
  and top technologies), current probed hosts, recent changes, per-program
  rescan schedule and retention controls, every subdomain found for the
  program across runs with when each was first and last seen, and the runs
  themselves. It also offers **Download all .txt**.
- **Results** (`/results`): every program's subdomains in one list, and every
  host each program's newest HTTP probe tried (failed attempts marked
  `FAILED`), behind **Subdomains** and
  **HTTP probe** tabs. Program checkboxes with a **Select all** box narrow
  both lists, and a search filters them. Its buttons open the raw lists:
  `GET /api/v1/results` (every subdomain, one per line, deduplicated) and
  `GET /api/v1/results_httprobe` (every probed host, one httpx line per URL).
  Both are plain text ready to pipe, take `q=` to filter and `download=1` to
  save them.
- **API**: `GET /api/v1/recon/jobs`, `GET /api/v1/recon/jobs/{id}`,
  `POST /api/v1/recon/jobs` (queue), `GET /api/v1/recon/jobs/{id}/logs`
  (a job's terminal lines after an `after` cursor, with `limit`, `has_more`
  and `next`), `GET /api/v1/recon/changes` (filter by `program`, `kind`, `q`,
  `since`, `limit`, `offset`), `GET /api/v1/recon/schedules`,
  `GET /api/v1/recon/programs/{platform}/{handle}`,
  `POST /api/v1/recon/programs/{platform}/{handle}/schedule` and
  `POST /api/v1/recon/programs/{platform}/{handle}/retention`, and the
  worker's `POST /api/v1/recon/logs` (report terminal
  lines), `POST /api/v1/recon/jobs/claim`, `…/jobs/release` (return a paused
  batch's other running jobs to the queue), `…/{id}/complete`, `…/{id}/fail`,
  `POST /api/v1/recon/worker` (heartbeat, whose `paused_jobs` list names the
  worker's individually paused jobs) and `GET /api/v1/recon/worker`.
  The job page also offers `GET /recon/{id}/logs.txt` for the whole terminal
  as plain text. The API page (`/api`) documents them all.

Results are yours, not public data: HuntDeck never puts them in seeds, and a
read-only copy doesn't serve recon at all.

## Security

HuntDeck has no login. A worker that can reach it can queue jobs, and
anyone who can open the Recon or Results page can read results, which name hosts in
private programs. Keep HuntDeck on `127.0.0.1` or a private network as the
[installation guide](../README.md) says, and keep the output directory as
private as the database. If you move HuntDeck's port, set
`HUNTDECK_URL` to match.
