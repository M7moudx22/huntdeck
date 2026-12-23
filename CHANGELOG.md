# Changelog

All notable changes to HuntDeck. Versions follow [Semantic Versioning](https://semver.org/):
the API under `/api/v1` and `/api/v2`, the configuration variables and the
database (upgraded in place on start) stay compatible within a major
version.

## Unreleased

- **Fork installs run fork source.** `ai-updates` is the default clone branch;
  Compose always builds the checkout. The fork image defaults seed downloads
  off rather than attempting an incompatible upstream seed. Pinned local
  tooling, offline secret checks, Python/browser regression tests and fork CI.
- **Recon correctness and safety.** Explicit enumeration/probe completeness,
  assignment attempts and idempotent uploads prevent false removals and stale
  completions. Protocol 2 refreshes scope before probes, enforces exclusions,
  URL schemes/ports and traffic rules, redacts required headers, isolates
  programs, retains pending uploads and checkpoints chunks. Captures skip
  programs whose recorded restrictions cannot be enforced by a browser.
  Schedules queue atomically; host representative/set ordering is deterministic.
- **Local workflow improvements.** Custom-scope edit/remove/undo and bulk
  previews; recon pre-run previews; atomic portable/report imports with dry
  runs and conflict choices; local scope and recon preferences in metadata
  exports; batched report workflow export queries. Mail notifications paginate
  with durable checkpoints and require consent to forward codes/action links.
  Search cancels stale requests and enforces one result budget. Diagnostics
  measures storage asynchronously and exposes age/completeness.

- **Direct domain scans.** Recon's **Scan domains** accepts one or several
  domains and an unused directory name, creates a private local program,
  and queues subdomain enumeration plus HTTP probing. Results, screenshots
  and stored-response navigation use the existing worker pipeline. Files go
  under `independent/<directory>/`; repeat runs use that program's queue action.
- **Custom scope.** Every program's Scope tab can add local in-scope or
  out-of-scope assets with notes. They are marked custom, survive platform
  polling and are excluded from public seeds. Local scope does not grant
  authorization to test.
- **Workflow filters.** Reports can filter by tags, scheduled/overdue/missing
  follow-ups and open/due/missing reminders. Customize adds sortable Tags,
  Follow-up and Reminder columns, also available in filtered CSV exports.
  Recon changes gains inclusive date-range filtering and an all-pages CSV.
- **Existing notification channels.** Apply a saved preset to a compatible
  existing channel without changing its name, destination or secrets.
- **Full-inbox mail flags.** Label and starred searches traverse all matching
  HuntMail pages instead of only the newest 200 messages. A failed or timed-out
  traversal reports an error rather than an incomplete total; no second copy
  of inbox bodies is stored.

- **Recon change tracking and notifications.** Finished runs now record
  findings and host state changes (`new`, `changed`, `gone`), with a
  `/recon/changes` page and `/api/v1/recon/changes` API (filter by program,
  kind, query and time). A URL-only scheme or trailing-slash change is not
  reported; a moved redirect is reported as `location`. Per-program
  whole-program rescan schedules and retention overrides live on a program's
  Subdomains tab and in `/api/v1/recon/schedules` and
  `/api/v1/recon/programs/{platform}/{handle}`; schedules queue only while a
  worker is online and default to every 12 hours (15 minutes to 10 years).
  `/recon/cleanup` previews retention and prunes only after confirmation,
  never touching active jobs. New notification events `recon_new`,
  `recon_changed` and `recon_gone` summarise a run's changes by program.
- **Stored-response tools.** The response dialog gains in-response search
  (Enter/Shift+Enter between matches), line wrapping, a copy-link button and
  a jump list for the page's responses.
- **Notifications.** Webhook channels can now target Slack incoming webhooks,
  ntfy topics and Pushover (in addition to generic JSON webhooks), with
  provider validation and masked addresses. Channels have daily quiet hours
  (instant messages wait until the window ends; digests still arrive at their
  time), reusable presets store only rules and timing, and new events cover
  `report_reminder` (follow-ups due), `mail_new` (HuntMail mail with a code or
  action link; bodies are never sent) and recon changes.
- **Report workflow.** Reports gain private notes, tags, follow-up dates,
  effort estimates and reminders (shown on the report page and kept across
  syncs; never read from or written to a platform). Reports can be bulk-edited
  (tag, state, follow-up), imported from CSV/JSON at `/reports/import`, and
  exported with workflow metadata at `/reports/export.json`. Analytics now
  reports logged effort, reports with effort and earnings per hour.
- **YesWeHack own reports.** HuntDeck reads your YesWeHack reports and
  payments through the API the website uses (paginated listing, report detail
  and logs; a reward is used as a payment fallback when no bounty log exists).
  Only safe summary fields are stored: never report text, messages or
  attachments.
- **Diagnostics and health checks.** New `/diagnostics` page,
  `/api/v1/diagnostics`, Prometheus text `/metrics`, and
  `huntdeck doctor [--json]` report version, database and recon-file sizes,
  schema version, stored counts and (outside read-only copies) recon workers.
  They never expose credentials, settings values, program names or report
  contents. `huntdeck sources test [NAME]` validates custom source documents
  without polling.
- **Saved views and portability.** Server-side saved views live at `/views`
  and `/api/v1/views` (list with optional `page`, save, delete), while
  browser views keep working. `/settings/portability` and
  `/api/v1/portability/export|import` move your own metadata (saved views,
  program and report tags, report notes/follow-up/effort/reminders, mail
  stars/labels/addresses, notification presets) between HuntDeck copies;
  credentials, sessions, webhook URLs, platform data and report contents are
  never included. Each export/import is recorded in history.
- **Universal search.** Ctrl/⌘-K opens a quick search palette for programs,
  your reports, mail, pages and scope checks; `/api/v1/search` and
  `/search/all` offer the same results. `/` still focuses the top search bar
  and the existing `/search` routing is unchanged. A skip link and the
  palette shortcut were added to keyboard navigation.
- **HuntMail productivity.** Messages can be starred and given local labels
  (kept in HuntDeck, never sent to HuntMail); the Email page filters by
  starred and label and pages those local filters over the newest 200
  messages.
- **Custom source checks.** `/sources` lists configured custom sources with
  test history and a **Test now** button; `GET /api/v1/sources` and
  `POST /api/v1/sources/{name}/test` expose the same, with HTTP 422 on
  failure. Errors are sanitised before storage/display: URLs become
  `[address]` and absolute paths `[path]`, and source locations are never
  shown. A successful check returns `{ok, programs, error, checked_at}`.
- **Read-only copies.** A read-only copy hides private and user-data pages
  and APIs (recon, results, reports, mail, invites, views, portability,
  custom sources, restart, credentials) and serves picture tours for the main
  pages instead; all non-GET requests except `/api/v1/match` are refused.
  Diagnostics and metrics expose counts and sizes only, and search omits
  private/user hits.
- Recon's stored-response dialog now walks the page's HTTP responses with the
  ← and → keys (with a position count and an Esc/arrow hint beneath the
  response), just as the screenshot slideshow walks its rows.
- Recon's HTTP probe tables now show a screenshot thumbnail for every host
  that has a capture, with the image linked directly so it opens even without
  JavaScript; clicking it still opens the slideshow, and a failed image load
  says so instead of appearing empty. Missing screenshot/response responses
  are no longer cacheable, so a capture that appears after a mount or worker
  delay is picked up on the next try.
- The Recon page's program picker now has platform tags (All platforms,
  HackerOne, Bugcrowd, and so on) to narrow the list to one platform; the
  platform filter also applies to Queue all programs, Run all programs and
  the queue control's count, and combines with the program search.
- The recon worker now saves HTTP responses on every probe (`-sr` is always
  passed), and runs each parallel httpx chunk and screenshot pass in its own
  scratch directory before merging captures and responses into the program's
  output directory. This fixes missing stored responses and screenshots on
  finished jobs caused by httpx's shared response/screenshot indexes being
  raced or overwritten by parallel runs.
- The worker now checks in before claiming new jobs, so a pending **Delete
  saved files** request is carried out before the next scan starts instead of
  after it finishes and deleting the new scan's captures.
- The recon worker now cleans its output directory daily: screenshots and
  stored responses older than 30 days are removed
  (`HUNTDECK_KEEP_CAPTURE_DAYS`, `0` keeps every capture), along with
  abandoned `.batch-*` scratch directories, zero-byte captures and empty host
  folders; subdomain and httpx result files are kept. Scheduled whole-program
  rescans now run monthly instead of every two weeks
  (`HUNTDECK_RECON_RESCAN`, default `720h`).
- The Recon page's jobs list now shows each job's program with the Programs
  list's metric columns: HuntScore, bounty, total paid, average bounty,
  paid / received / valid over the last 90 days with their charts, response,
  assets, hunters, new assets in the last 30 days and requirements.
- Recon now also enumerates root domains: a non-wildcard in-scope domain, or
  a URL whose host is the registrable root domain itself, is handed to
  subfinder as well as probed as listed. Subdomain targets and URLs whose host
  is a subdomain are never widened to their parent; wildcards and
  wildcard-host URLs behave as before. Whole-program jobs already queued are
  replanned from the program's current scope when the worker claims them, so
  they pick this up too (a job already running keeps its plan).
- The worker now reads httpx's `-probe` output format (`[SUCCESS] [status]`
  and `[FAILED]`) correctly, so successful hosts get their status code again
  and the screenshot pass runs for them instead of capturing nothing. Older
  lines without the probe marker still parse the same way.
- Recon’s HTTP probe now records every failed attempt too. The worker adds
  `-probe` to httpx’s main run, so a host that doesn’t answer gets a `FAILED`
  row instead of disappearing; the **Probed** counts, **HTTP probe** tables,
  raw `/api/v1/results_httprobe` export and downloads include those rows,
  while the **No answer** filter narrows to them. Failed hosts are skipped by
  the screenshot pass, and a retried chunk only re-probes hosts with no line
  at all.
- Every recon job page now has an interactive **Terminal** panel that streams
  the worker's progress, the exact shell-quoted commands it runs for
  `subfinder` and `httpx`, and their live verbose stderr while the job works;
  a batch's shared subfinder/httpx output appears on every job in the batch.
  The worker turns on `-v -nc` for those runs (without `-silent`, which they
  reject in verbose mode) and strips ANSI colour/control characters before
  reporting lines. Lines are stored in the new `recon_logs` and
  `recon_job_logs` tables (migration 0074), newest 5,000 per job, shared once
  per batch, removed when their jobs are reset or pruned, and never included
  in seeds. The panel filters by source, follows new output, copies, clears,
  refreshes and downloads the stored lines, pauses polling on hidden tabs and
  stops once the job finishes, while older lines load server-side. The worker
  API gains `POST /api/v1/recon/logs` and `GET /api/v1/recon/jobs/{id}/logs`
  with cursor paging (`after`, `limit`, `has_more`, `next`), plus
  `GET /recon/{id}/logs.txt` for a plain-text download; a read-only copy
  serves none of it.
- The Recon page can pause runs without canceling them: **Pause all** holds
  every queued and running job and stops the worker's current work, each
  queued or running job has a pause button (on the Recon page, a program's
  Subdomains tab and its own page) and each paused job has a resume button;
  paused jobs have their own count, status and filter. **Stop all** cancels
  paused jobs too, **Resume all** requeues paused and canceled jobs, and the
  worker heartbeat now lists the worker's paused jobs (`paused_jobs`) so it
  ends that work. A new worker API `POST /api/v1/recon/jobs/release` returns a
  paused batch's other running jobs to the queue.
- Recon probes no longer turn a long host list into one `httpx timed out
  after 3600s` failure: the worker splits the probe into chunks of
  `HUNTDECK_HTTPX_CHUNK` (50 hosts by default; `0` disables splitting), each
  with its own timeout and merged into the run's output. Up to
  `HUNTDECK_HTTPX_CHUNK_JOBS` chunks (4 by default) now run at once, a timed-out
  or failed chunk keeps its partial output without skipping the remaining
  chunks, and the hosts it left unprobed are retried up to
  `HUNTDECK_HTTPX_ATTEMPTS` rounds (2 by default). Subfinder chunks also run in
  parallel (`HUNTDECK_SUBFINDER_CHUNK_JOBS`, 4 by default) and retry a failed
  chunk (`HUNTDECK_SUBFINDER_ATTEMPTS`, 2 by default). Run all programs now
  hands out 25 programs at a time by default, matching the worker batch, and a
  run keeps up to 1,000,000 subdomains and 200,000 probe rows with a larger
  upload bound so large scopes are not truncated.
- Recon now decides what to enumerate from the target itself, not the
  platform's asset type. HackerOne (among others) files `*.example.com` as a
  *URL*, so whole-program runs on programs like Cloudflare or HackerOne listed
  it as a probe, skipped it for having a `*`, and finished with 0 results.
  Those wildcards are handed to subfinder again, and their found hosts are
  probed.
- A whole-program run's probe list now holds up to 50,000 in-scope hosts and
  URLs (was 10,000), so programs with a scope in the thousands are probed in
  full rather than losing the tail.
- Recon now covers the scope entries it used to leave out. A scope URL with a
  wildcard in its path (`https://example.com/api/*`) is probed at the concrete
  prefix before it instead of being dropped for its `*`; a URL whose host is a
  wildcard (`https://*.example.com/app/*`) enumerates the host's base domain
  and applies its path to every host found; and IP ranges are expanded on the
  worker's machine (`HUNTDECK_RECON_CIDR_HOSTS`, 65,536 addresses per job) and
  probed, instead of being skipped.
- The Recon page's **Queue control** panel runs the whole queue: **Stop all**
  cancels every queued and running job and asks the worker to pause (a worker
  that is offline pauses when it next checks in), **Resume all** puts the
  canceled jobs back in the queue and lets it carry on, **Run all programs**
  queues one whole-program job per program in a click and hands them to the
  worker 25 programs at a time until the list drains (clicking again while
  the list is queued changes the pace), **Delete all jobs**
  removes every job in every state with its results and findings, and
  **Delete saved files** asks the worker to delete its screenshots and
  stored responses (HuntDeck mounts that directory read-only). The page shows
  the queue's counts and whether it is stopped or a file deletion is pending,
  and updates them itself while the page is open, greying out an action that
  wouldn't do anything; each count is a button that filters the jobs below,
  and a small ticker shows when the panel last read the queue. Queueing a
  program also resumes a stopped queue. The worker reports the
  pause and the deletion through its heartbeat, so no second service or port
  is needed.
- Recon now enumerates subdomains only for wildcard assets (`*.` entries). A
  program's URLs, domains and IPs are probed with httpx exactly as listed, so
  a host that subfinder never returned is no longer missed; a run with no
  wildcard is a probe-only job. **Reset recon** on the Recon page stops
  everything and clears every run, probed host and subdomain (with a
  confirmation) for a fresh start.
- Subdomain reconnaissance: queue an enumeration for one in-scope target
  (from Targets or a program's Scope tab) or a whole program, or several
  programs on the new Recon page; a small worker on the machine with
  `subfinder` claims the jobs, saves each run under
  `~/huntdeck-subdomains/<platform>/<program>/` and uploads the lines.
  Results show on a program's new Subdomains tab, each job's page (filter,
  download) and the API (`/api/v1/recon/…`); they never go into seeds, and a
  read-only copy has none. Run it with
  `HUNTDECK_URL=http://127.0.0.1:8080 python3 scripts/subfinder-worker.py`
  (see [docs/recon.md](docs/recon.md)); `scripts/install-worker-service.sh`
  keeps the worker online as a systemd user service, so a clicked scan starts
  in seconds without a terminal. A worker that isn't running any more can be
  forgotten from its row on the Recon page (and drops off by itself after a
  month), so stale machines don't clutter the list. The program picker on the
  Recon page lists every open program (100 at a time), showing a **no
  domains** chip for the ones with nothing subfinder can enumerate, so the
  count matches Programs; a header checkbox selects the page and **Queue all**
  makes one whole-program run for every program with a domain, each still
  probed with httpx. The worker batches queued jobs: one subfinder (`-dL`) and
  one httpx (`-l`) cover up to 10 programs or 100 domains, and the found hosts
  are split back to the program each belongs to (`HUNTDECK_RECON_BATCH_JOBS`,
  `HUNTDECK_RECON_BATCH_DOMAINS`), so a large queue is tens of commands rather
  than one per program; a program with more than 50 domains runs in chunks so
  one big program can't fail its batch on the subfinder timeout. A restarted worker puts a killed batch's jobs back in
  the queue instead of leaving them running. It shows five at a time with a
  **Show all** arrow. A new
  **Results** page (`/results`) gathers every program's subdomains and every
  host the newest probe answered, with program checkboxes, a **Select all**
  box and search; its buttons open the raw plain-text lists
  `/api/v1/results` and `/api/v1/results_httprobe`.
  A run's results and probe table share one panel behind **Subdomain** and
  **HTTP probe** tabs, and both lists preview five rows until expanded. When
  a run finishes, the worker probes its subdomains
  with httpx (`-td -fr -title -nf -cl -server -cname -ip -sc -t 200 -rl 200
  -location`), saving `<job-id>_<what>_subs_httpx.txt` beside the
  subfinder file (whole-program runs also `latest_subs_httpx.txt`) and its
  screenshots and stored responses under `<program>/output/`. The run's page
  shows a table of 100 hosts per page, one column per field (port, status,
  title, tech, length, server, CNAME, IP), the status coloured by its code and
  shaped as a pill with a dot,
  filterable and sortable by any header with its own `.txt`
  download. A second box searches inside every stored response, by word or
  regex; hovering a port or any value cell previews that URL's screenshot,
  clicking one opens a large slideshow that walks every host of the run with a
  capture, not only the 100 on the page (Previous/Next, ← →, +/−/Fit to zoom,
  Esc), and clicking a host opens the response httpx stored (served from the
  worker's directory mounted at `/recon`), on the run's page and on Results.
  Stored responses are copied into each program's directory by scanning the
  batch's files, because httpx's shared response index loses most hosts when
  runs overlap; the worker rewrites that index from what it copied.
  A host's other capture stands in when its own file is empty. Screenshots are a second pass (`-ss -fr -st 12 -sid 2 -t 1
  -rl 5`) whose runs are serial inside (six pages at once left 2 of 24 captured
  where one at a time got 22) but split between four processes, which captured
  20 of 20 in 126s where one took about 500 (`HUNTDECK_HTTPX_SHOT_JOBS`); each
  host is captured once, misses are retried (`HUNTDECK_HTTPX_SHOT_ATTEMPTS`),
  wildcard certificate mismatches are ignored, every host is captured by
  default (`HUNTDECK_HTTPX_SHOT_CODES=answered` skips 404/410/5xx pages) and
  there is no time limit unless `HUNTDECK_HTTPX_SHOT_TIMEOUT` sets one. Captures
  are refreshed on every scan and the newest two per host are kept; each
  program's captures finish before that program is uploaded, so its page never
  appears without them. A
  probe that fails leaves the run done, with the reason. A program keeps only
  the latest two runs, in the jobs list and on the worker's disk
  (`HUNTDECK_KEEP_RUNS`, `0` for all): older runs' files are removed and their
  pages with them, so no page points at a file that has gone. The worker keeps
  each run's two text files and drops httpx's CSV, Markdown and JSON copies,
  and while it is online HuntDeck queues a fresh whole-program run for every
  program you have scanned before whose last run is older than
  `HUNTDECK_RECON_RESCAN` (two weeks by default; `0` disables it), so a
  program never scanned isn't started unasked. The Recon page's jobs list
  previews five rows with a **Show all** arrow, like the program picker,
  counts each job state, shows how long a run took, and queues a finished
  run's program again in one click (refusing while one is already active).
  A run's probe table narrows by status class and to the hosts it captured,
  links each row to the live host, has a **View all list** button that shows
  every host on one page, and its response dialog copies, downloads or opens
  the response; the Results page narrows its hosts by
  class too, sorts either list by any header, and links each host to the
  live site.
- Programs: **Valid reports** in the last 90 days counts Bugcrowd programs'
  accepted reports, resolved or not, as the program page's Accepted · 90 days
  does. It counted only the resolved ones, which missed most of a program's
  recent valid reports where it resolves them slowly. Its chart, its sort,
  the program page's header and the CSV's `valid_reports_90d` follow; the
  API's `resolved_90d` and `accepted_90d` are unchanged.

## v1.7.0 (2026-12-11)

- Analytics: a **Per report** tile, what the range's reports earned per
  report submitted, with the same per report that isn't a duplicate below
  (the analytics API's `earned_per_report` and `earned_per_non_duplicate`).
- Security: built with Go 1.27.5 and `golang.org/x/net` v0.64.0, which fix
  advisories in `net/http`, HTTP/2, `mime/multipart` and `encoding/json`.

## v1.6.0 (2026-12-10)

- Reports: **Update all** checks the platforms of the reports in view for
  changes now, rather than at the next poll (each platform's list is read,
  and only the reports that changed are read again). The poll API takes
  `mode=reports` for the same.
- Top bar: a page's buttons no longer slide under the search on a
  narrower window (Reports' Analytics at about 1270px): the search narrows
  first, "Updated" gives way, and Reports drops its button labels sooner.
- Website logins no longer fail at the email when the site fills it in
  from the last sign-in ("the field doesn't hold what was typed"): a field
  holding the right value is kept, and one holding another is emptied
  before typing. Bugcrowd's login met it once "Remember me" had been
  ticked.
- Bugcrowd: when Okta asks for a passkey (security key or biometric)
  first, the login picks "Verify with something else" and the
  authenticator app, rather than waiting until it times out.
- Duplicates show the report they duplicate, where the platform says:
  HackerOne its ID and, with the website login, its severity, CVSS score,
  state and submission date (the report page's "Duplicate of" box);
  Bugcrowd its title, target, submission date and a severity taken from
  the default priority of its VRT entry (Bugcrowd doesn't show the
  original's priority, but triage moves the duplicate to that entry; where
  the entry's priority varies, the priority triage set on the duplicate);
  Intigriti its ID. A duplicate of one of your own reports takes all of it
  from that report, its earnings included. The report page shows it, links
  to it and says how many days behind yours came; the reports API adds
  `duplicate_of_url`, `duplicate_of_report_id`, `original_severity` (with
  `original_severity_source`), `original_cvss`, `original_submitted_at`,
  `days_behind`, `original_state`, `original_bounty`, `original_title`,
  `original_vrt`, `original_target` and `original_versus`, and fills
  `duplicate_of`. The duplicates you already have are read again once,
  over the next polls.
- Bugcrowd: the VRT entry a report was submitted with, from its revisions
  when triage changed it, so the severity you submitted at is known for
  those too; the report page shows the VRT submitted and now, and the
  reports API adds `submitted_vrt`, `vrt`, their severities and
  `vrt_change`.
- API: the schema describes the new report fields and lists the values
  each takes.
- Reports: a **Duplicate** status in the rail (and `status=duplicate` in
  the API).
- Analytics: **Duplicates and their originals**, the original's severity
  against the one you submitted (lower, the same, higher, or None or N/A
  on their own), in all, by platform and by your severity, with the median
  days behind; the analytics API's `duplicate_originals`.
- Analytics: a report closed as informative counts as lowered by triage
  (to None), whatever severity it still shows; the reports API's
  `severity_agreement` says `downgraded` for it too.
- Analytics: reports closed as not applicable, out of scope or spam aren't
  ratings, so they no longer count as kept, raised or lowered by whatever
  severity they still show: they're **Not comparable (NA/OOS)** (the
  analytics API's `severity_agreement.not_rated`), apart from the other
  reports without both severities, **Not comparable (unrated)**. The
  reports API's `severity_agreement` is empty for them. The box's shares
  are now of every decided report in it, NA/OOS included, so they add up to
  100%, and NA/OOS has its own part of the bar; the "changed, from what not
  known" and "unrated" rows show only when there are such reports.

## v1.5.4 (2026-12-05)

- Earnings show in US dollars: a payment in another currency counts at its
  award day's exchange rate, from the European Central Bank's public
  reference rates, read only when you have such earnings (about once a
  day). The report page shows what was paid beside it; the API keeps the
  amount and currency paid and adds `amount_usd`.
  `HUNTDECK_EXCHANGE_RATES=false` turns it off.
- A synced report's **Edit** takes payments the platform doesn't show
  (a make-it-right payment, one paid outside the platform); syncs keep
  them, and the API marks them `by_hand`.
- Reports added by hand can be for HackenProof.

## v1.5.3 (2026-12-03)

- Opened over plain HTTP by a LAN address or hostname (a tailnet name, an
  IP, a name in `HUNTDECK_ALLOWED_HOSTS`), saving failed with "Sec-Fetch-Site
  is missing, and Origin does not match Host": the referrer policy is now
  `same-origin` (was `no-referrer`), so the browser sends HuntDeck's own
  address with its form posts. Other sites still get no referrer, and
  cross-site posts are still refused.
- Copy buttons work over plain HTTP too: where the browser withholds the
  clipboard (any page that isn't HTTPS or localhost), they copy the older
  way, and say "Couldn't copy" if the browser refuses that as well.
- README: HTTPS for other devices (`tailscale serve`), as plain HTTP over a
  LAN can be read by anyone on it.


## v1.5.2 (2026-12-01)

- Analytics, triage and your severity: Bugcrowd reports whose priority
  triage changed now count as kept, raised or lowered when their VRT entry
  is still the one you picked (what you submitted at is that entry's default
  priority). Reports already read are read once more on the next polls.

## v1.5.1 (2026-12-01)

- Test credentials: a claim that gets no set is tried at most once a day,
  and after a week HuntDeck stops asking on its own (status `gave_up`)
  until the platform shows more sets or a top-up, or you press **Check
  now**. The daily pass reads a program whose test credentials have had
  nothing happen for a week only weekly.

## v1.5.0 (2026-12-01)

- Invitations can be accepted as they come: Settings › Accounts › **Accept
  invitations as they come** (`H1_AUTO_ACCEPT`, `BC_AUTO_ACCEPT`,
  `IT_AUTO_ACCEPT`, off by default). A few minutes after a poll finds an
  invitation, HuntDeck accepts it, refreshes the program and asks for its
  test credentials. Ignored programs are skipped; a refused one is tried
  again after 6 hours. Accepting an invitation with **Accept** now asks for
  the program's test credentials too.
- API: a program's test credentials, the accounts it hands out for some
  scope entries, with the set you hold for each (username, password and
  every other value, the program's notes, whether it was rotated or
  revoked): `GET /api/v1/programs/{platform}/{handle}/credentials`, and
  `POST …/credentials/claim` to take a set from a given entry's pool.
  HackerOne (with its website login) and Bugcrowd. Reading also asks for
  them the way you would, once each (`ask=0` turns it off): it claims a
  set where some are left and you hold none, answers a HackerOne program's
  question with two of your `@wearehackerone.com` aliases when it asks
  only who you are (anything more is left to you), and requests a set on
  Bugcrowd when none are left; then reads again, and says what it did and
  where each entry stands (`status`, `actions`). A daily pass does the
  same for HackerOne's bounty programs and the Bugcrowd programs you're
  in. A program's page has a **Credentials** tab with them (each entry's
  status, the values of the sets you hold with copy buttons, and **Check
  now**), and with HuntMail the mail a program sent since HuntDeck asked (to the
  aliases it answered with, or naming the program): activation links, or
  the credentials. The values are stored encrypted, appear nowhere else, and a
  read-only copy shows none of it.
- API: each test credential set you hold is also read as logins
  (`accounts`): HackerOne's numbered and prefixed fields grouped,
  Bugcrowd's free text ("Org: … Username: … Password: …", several logins
  in one) read into username, email, password, URL and extras; what can't
  be read says why, and the original text is always kept.
- Programs and Invites: the Requirements column shows "creds" first, so
  it isn't hidden behind "+N", and Bugcrowd programs get it too once
  HuntDeck has read their test credentials.

## v1.4.1 (2026-11-29)

- Paid: a disclosed HackerOne report is dated by when its bounty was
  awarded, read once from its public timeline (HackerOne's website
  GraphQL, anonymously, one request per three reports), instead of when it
  was disclosed, which can be years later; Took is then the days to that
  bounty. Disclosed reports whose timeline shows a bounty with the amount
  hidden are listed too. The first polls after upgrading read the reports
  already stored, newest first, over a few hours. Until a report's
  timeline is read (or where it shows neither a bounty nor a resolution),
  it's dated by its disclosure: Took is "—", its date says so, and the API
  marks it `paid_at_is_disclosure`.
- Paid: an undisclosed HackerOne report dated by its resolution was paid
  on or before it (a program can close a report years after paying it), so
  its Took now reads "≤ N d", its date says so, and the API marks it
  `paid_at_is_resolution`. Took longest lists reports whose payment date is
  known first. A Bugcrowd report accepted the day it was submitted reads
  "0d" instead of "—".
- Paid: the page and `/api/v1/paid` no longer fail on a Bugcrowd report
  listed without a priority.
- Bugcrowd: a program's accepted reports were cut short when its
  CrowdStream listed an older report disclosed in the last six months (the
  feed places it by its disclosure, among the reports accepted then):
  HuntDeck took it for the end of the six months and stopped reading. It now
  reads the whole window, so those programs' accepted counts, charts and
  Paid rows fill in over the next week's full polls.
- Paid: older Bugcrowd reports that were disclosed, back to 2017, with
  their bounty where CrowdStream shows one. Each program's whole feed is
  read once, a batch per full poll; they don't count in its six-month
  stats.

## v1.4.0 (2026-11-29)

- A **Paid** page, under Disclosed: every bounty HackerOne Hacktivity and
  Bugcrowd CrowdStream show, report by report, disclosed or not, newest
  first, biggest first or took longest first, with the program, hunter,
  severity (Bugcrowd's priorities named as severities: P1 critical to P5
  none), bounty, days from submission to resolved or accepted, and the
  total paid. Bounties whose program hides the amount are listed too,
  without one. A disclosed report opens the report; one that isn't opens
  the program's Hacktivity or CrowdStream. Filters for date, bounty,
  platform, public or private programs and disclosed only, and the same
  list at `GET /api/v1/paid`.

## v1.3.1 (2026-11-27)

- Scope checks refuse a name too long to be a hostname before converting it
  from international characters, instead of after: a single long line sent
  to `POST /api/v1/match` (or the Match page) could keep a CPU busy for tens
  of seconds. Real names, international ones included, match as before.

## v1.3.0 (2026-11-25)

- Email › HuntMail › Overview lists the **top senders** of the last 7 days
  (HuntMail 1.6 or later): how much each site sent, how much of
  it was newsletters and its size, with **Block newsletters** on its row,
  or **Unblock** on one a block already covers. Beside the blocks where
  there's room.
- HuntDeck sets up and updates to HuntMail 1.6.0: its top senders, and
  fewer false codes and links (numbers in postal addresses aren't codes;
  verify and reset links need account wording).

## v1.2.0 (2026-11-24)

- Everything about HuntMail is on one page, **Email › HuntMail**, in two
  tabs: **Overview** (its numbers and your blocks) and **Setup** (its
  address, key and domains, and setting it up on Cloudflare or updating
  it). Settings no longer has an Email tab; its old addresses lead to the
  new one.
- Email: mail a platform passes on from its own domain (HackerOne's
  `@wearehackerone.com` forwarder, and Bugcrowd's, Intigriti's and
  YesWeHack's aliases) is guessed to be for the program its sender's name
  starts ("Acme" for that platform's Acme Corp), or, when the relay names
  the real sender in the subject as Bugcrowd's does, the program whose
  scope has that sender's domain.
- HuntDeck sets up and updates to HuntMail 1.5.0, whose search also
  matches the address mail arrived at, so mail forwarded in (which keeps
  the To it was first sent to) is found by the address it came to.

## v1.1.0 (2026-11-24)

- **Reports**: your own reports on HackerOne, Bugcrowd and Intigriti, read
  with the logins HuntDeck already has (titles, states, severities, dates
  and bounties; never write-ups or comments), plus reports added by hand.
  States are the same on every platform; tiles and filters show what needs
  your reply and what has gone quiet; a report's page has its timeline, and
  you can correct, snooze or mute one. Save view, My views, Customize
  columns and CSV work there as on Programs.
- **Analytics** (under Reports): acceptance and duplicate rates, reports and
  earnings by month, by severity and by platform, how triage treated the
  severities you submitted, your times against the ones programs publish,
  and your top programs, over any range. Customize arranges its boxes as
  on the Hunt board.
- A program's Overview shows your reports there, with your times against
  the program's.
- Notifications for your reports: a bounty, a new state, a program waiting
  on you (on for new channels), a severity change and a new report found.
- API: `GET /api/v1/reports` and `GET /api/v1/reports/analytics`. Command
  line: `huntdeck reports`.
- Settings › Polling: a switch per platform for reading your reports.
  Settings › Reports: after how many days without a word from the program
  a report has gone quiet (14 by default).
- **Email**: with [HuntMail](https://github.com/mdpsec/huntmail), a
  catch-all inbox on your own Cloudflare account, an Email page lists your
  mail with each program, the one-time code and links ready to copy, and
  each program gets an Email tab that makes fresh addresses for it and shows
  their mail. Mail is shown as text; HuntMail's own view opens in a new tab.
  Mail sent to other addresses names the program its sender's domain is in
  the scope of, as a guess, and without a code, the verify, reset, sign-in
  or invitation link it's about. On a wide screen a message opens beside the
  list (j and k move through it, o opens one). Page through it 30, 50 or 100
  at a time, or keep to one of HuntMail's domains; the **HuntMail** page
  shows its numbers, emails per day and mail by domain. HuntDeck sets
  HuntMail up on your Cloudflare account itself (Settings › Email: a domain
  on Cloudflare and an API token, used once and never kept), and updates it
  the same way; or enter an existing one's address and key there
  (`HUNTMAIL_URL`, `HUNTMAIL_API_KEY`, and `HUNTMAIL_DOMAINS` for the
  domains new addresses go on). With a HuntMail that tells newsletters
  apart, the Email page and the programs' Email tabs leave newsletters out:
  **Mail**, **Newsletters** and **All** switch between the rest, just them
  and everything. Blocks (on the HuntMail page, and a Block menu on every
  message) have HuntMail turn away mail from a domain (only its newsletters,
  or all of it), to an address, or to a program's addresses, as it arrives.
  HuntDeck now sets up HuntMail 1.4.0, which has both, and sorts a message's
  links (content first, the sender's own social, legal and unsubscribe links
  folded away). Mail to an address you made by hand names its program when
  the address starts with the program's name, or the sender's domain is
  named as the program is.
- The sidebar folds to its icons (the arrow at its bottom), and stays
  folded in that browser.
- Boxes side by side end level (Settings › Accounts and Display, the
  notification channel form), and form fields line up by their labels,
  with any help under the field. The channel form's event choices fill
  their rows on wide screens.

## v1.0.1 (2026-11-21)

- Phones: the Menu button's page list shows the pages' names again, not
  only their icons.
- `/programs/<platform>` (such as `/programs/hackerone/`) opens the
  Programs list narrowed to that platform, instead of a "not found" page.
- The Add program form's seed checkbox reads "Include in seeds": it has
  always covered every seed.

## v1.0.0 (2026-11-13)

The first public release.

### Platforms

- HackerOne (official Hacker API, plus its public program pages for stats;
  optional website login for private programs' stats and invitations),
  Bugcrowd, Intigriti and YesWeHack, each with your own credentials,
  **private invites included**. Logins with TOTP run in a built-in browser
  where a platform needs one; sessions are kept across restarts.
- Programs added by hand (`independent`), and custom sources: a script of
  yours writes any other platform's programs and scope as JSON.
- Polite polling: per-platform rate limits, `Retry-After`, bounded retries,
  quick polls every 15 minutes and full ones every 6 hours (editable in
  Settings), and a removal is only ever recorded from a complete listing.

### Tracking

- Scope and its history: what was added, removed or edited and when (dated
  from the platforms' own scope history where they have one), rules and
  bounty table changes with word-level diffs, status changes, announcements.
- Public program stats on every platform: bounties paid, reports received
  and valid in 90 days, average bounty, response times, hunters and
  leaderboards, Hacktivity and CrowdStream reports, with daily history.
  Estimates are marked as such; the Methodology page explains each number.
- HuntScore: which programs are best to hunt now, with its reasons.

### Web UI

- Hunt board (fresh attack surface, the week's scope changes, top picks,
  invites), Programs and Invites with a filter rail, views and column
  picker, program pages (overview, scope, policy, stats, changes, notes),
  Targets, Changes, Disclosed, Stats, the scope check, and Settings.
- Kept in the browser: a watchlist, notes on programs, named saved views,
  "new since your last visit" marks. Keyboard shortcuts (`?` lists them).
- Light and dark themes in three palettes; phone-friendly cards.

### Exports and API

- Plain-text target lists for recon tools, Burp, ZAP and Caido scope files,
  CSV, Atom feeds of changes, a bulk scope check for tool output.
- A REST API described by OpenAPI 3.1 (`/api/v1/openapi.json`) and an API
  page that sends requests for you. `/api/v2` adds, for each number, whether
  it's an estimate, where it comes from and when it last changed; program
  lists and pages, invites and `GET /api/v1/match` answer conditional
  requests (ETag, 304); `since=` lists only what changed.

### Notifications

- Discord, Telegram and webhooks, with rules per channel (event kinds,
  platforms, bounty and scope filters, tags), instant or as a daily digest,
  through an outbox that retries.

### Running it

- One container (Docker Compose or `docker run`), SQLite inside, a
  read-only root filesystem, non-root. The published image is linux/amd64;
  on arm64 (Apple Silicon, Raspberry Pi, ARM servers) build it with
  `docker compose up -d --build`.
- A new install loads the public starter seed on its first start, once, so
  it begins with months of history for the public programs
  (`HUNTDECK_SEED_URL=off` to start empty).
