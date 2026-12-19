# API and command line

The API page in the sidebar documents every endpoint and can send GETs for
you; `/api/v1/openapi.json` is the same as an OpenAPI 3.1 description.

There's no login and no token: scripts and curl work as they are against
your own HuntDeck.

Reconnaissance is run by a worker on the machine with subfinder and httpx,
not by HuntDeck itself: it enumerates a job's wildcard and root-domain assets
with subfinder, probes every URL, subdomain, domain and IP the job lists with
httpx, uploads the
subdomains and what its probe found for each host (status, title, technologies, length, server, CNAME
and IP, with the screenshot and stored response's paths), and checks in under
`/api/v1/recon/…`. Its findings are also two plain-text lists across every
program, ready to pipe: `/api/v1/results` (each subdomain once, in name order)
and `/api/v1/results_httprobe` (each host from every program's newest probe,
including failed attempts, one httpx line per URL). Each job's page also has a live terminal of the
worker's progress, exact subfinder/httpx commands and verbose stderr: the
worker reports lines in batches with `POST /api/v1/recon/logs`, and a page
reads them after a cursor with `GET /api/v1/recon/jobs/{id}/logs?after=0`.
See [Subdomain reconnaissance](recon.md).


Targets come back as plain text by default, streamed in full, so they pipe
straight into tools; everything else is JSON. Lists are paged: programs with
`limit` (default 100, max 1000) and `offset`, JSON targets with `limit`
(default 1000, max 5000) and `offset`, changes with `limit`; each returns `total`.
Plain-text targets take `limit` and `offset` too.


```sh
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&bounty=1"     # one per line
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=domains&format=json&limit=1000&offset=0"
curl -s "http://127.0.0.1:8080/api/v1/programs?visibility=private"
curl -s "http://127.0.0.1:8080/api/v1/programs?sort=huntscore&limit=20"   # best to hunt, with hunt_score parts and reasons
curl -s "http://127.0.0.1:8080/api/v1/invites?invite=pending"          # invitations you haven't accepted yet
curl -s -X POST http://127.0.0.1:8080/api/v1/invites/intigriti/<handle>/accept  # accept one, then refresh that program
curl -s "http://127.0.0.1:8080/api/v1/programs/hackerone/security"     # everything its page shows
curl -s "http://127.0.0.1:8080/api/v1/board"     # the hunt board's summary
curl -s "http://127.0.0.1:8080/api/v1/changes?since=30d&program=hackerone/security"
curl -sO "http://127.0.0.1:8080/api/v1/programs/hackerone/security/scope.burp.json"   # or scope.zap.context, scope.caido.json
curl -s "http://127.0.0.1:8080/api/v1/stats?sort=perreport&bounty=1"     # program stats
curl -s "http://127.0.0.1:8080/api/v1/stats/platforms"     # the Stats page: every platform, with a year of months
curl -s "http://127.0.0.1:8080/api/v1/stats/platforms/hackerone?limit=20"     # a platform and its programs
curl -s "http://127.0.0.1:8080/api/v1/changes?since=24h"
curl -s "http://127.0.0.1:8080/api/v1/match?host=app.example.com"
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&sort=best"   # newest, most promising first
subfinder -d example.com -silent | curl -s --data-binary @- "http://127.0.0.1:8080/api/v1/match?format=txt"   # keep the in-scope hosts
curl -s -X POST http://127.0.0.1:8080/api/v1/recon/jobs -d '{"program":"hackerone/acme"}'   # queue a program's recon
curl -s "http://127.0.0.1:8080/api/v1/recon/jobs?status=queued"   # what a worker can take
curl -s "http://127.0.0.1:8080/api/v1/recon/jobs/1/logs?after=0"   # a run's stored terminal lines
curl -s "http://127.0.0.1:8080/api/v1/results"   # every subdomain found, one per line
curl -s "http://127.0.0.1:8080/api/v1/results_httprobe"   # every host the newest probe tried (failed marked FAILED)
curl -s "http://127.0.0.1:8080/api/v1/reports?status=you"     # your reports waiting on your reply
curl -s "http://127.0.0.1:8080/api/v1/reports/analytics?range=year"   # your numbers this year
curl -s "http://127.0.0.1:8080/api/v1/status"
curl -s -X POST "http://127.0.0.1:8080/api/v1/poll/hackerone?mode=quick"
```

**Test credentials.** Some programs hand out test accounts on their own
systems: for some scope entries on HackerOne, for the whole program on
Bugcrowd (one entry, `scope_id` `program`).
`/api/v1/programs/{platform}/{handle}/credentials` lists those entries and
the set you hold for each: `username`, `password`, and every value as the
platform names it in `fields`, with the program's notes. HackerOne needs its
website login (`H1_EMAIL`, `H1_PASSWORD`), Bugcrowd its login; elsewhere
`supported` is false. A read is kept for 6 hours, then the platform is asked
again (or now, with `refresh=1`).

Unless `ask=0`, it then asks for credentials the way you would, once each,
and reads again to see what came back:

- a pool with sets left, and you hold none (or Bugcrowd can top yours up):
  it claims one ("Get credentials");
- a program that asks a question first (a HackerOne inquiry): when it asks
  only who you are (email, username, alias), it answers once with two of
  your `@wearehackerone.com` aliases, asking for an account on each; when it
  asks for more (a phone, documents, a company, payment, an account you
  make yourself), it sends nothing and marks it `needs_manual`;
- none left on Bugcrowd: it requests a set ("Request credentials").

`actions` says what the call did; each entry's `status` is where it stands
(`held`, `held_no_values` when the program sends them by email, `revoked`,
`available`, `pending` when asked and waiting, `needs_manual`, `inquiry`,
`requestable`, `none_left`, `not_offered`, `gave_up` when a week of claims
got none) and `last_action` what HuntDeck
last did about it. A claim that gets no set (the pool empty, or the
platform refuses) is tried again at most once a day, and after a week of
that HuntDeck stops asking on its own (`gave_up`), until the platform shows
more sets or a top-up, or **Check now** on the program's Credentials tab
tries again. A request isn't repeated for 30 days, and an inquiry is
answered only once. A daily pass does the same for HackerOne's bounty
programs and the Bugcrowd programs you're in: a program at most once a day,
and once nothing has happened to its test credentials for a week, weekly.

`accounts` reads each set you hold as logins, one item per login: HuntDeck
groups HackerOne's named fields (`username1` with `password1`,
`client_username` with `client_password`) and reads Bugcrowd's free text
(`Org: … Username: … Password: …`, several logins in one value split
apart) into `username`, `email`, `password`, `url` and anything else it
identified in `extra` (tenant, role, mfa, phone, message). What it can't
read as a login is still listed, with `parsed` false and a `parse_note`
saying why (a Traffic Control token, a message, a value without labels),
and every item keeps the original text in `raw`: `fields` stay the source
of truth.

`changed_at` says the program rotated a set, `gone_at` that it revoked or
took one back, and `error` that the last read failed (the credentials are
then from the read before). `POST …/credentials/claim` takes a set for the
entry named by `scope` (or the first you don't hold), and refuses (`409`,
code `already_held`) when you hold one for another of its entries, unless
`another=1`. The values are stored encrypted with the data directory's key,
appear nowhere else but the program page's Credentials tab (not other
endpoints, lists, CSV or seeds), are never cached, and a read-only copy
doesn't serve them.

```sh
curl -s "http://127.0.0.1:8080/api/v1/programs/hackerone/<handle>/credentials"
curl -s "http://127.0.0.1:8080/api/v1/programs/bugcrowd/<handle>/credentials?ask=0"   # read only
curl -s -X POST "http://127.0.0.1:8080/api/v1/programs/hackerone/<handle>/credentials/claim?scope=https://app.example.com"
```

**Your reports.** `/api/v1/reports` lists the reports on the Reports page,
latest activity first by default (`sort=submitted|activity|bounty|severity|program|state`),
with its filters (`status=open|you|stale|unpaid|valid|duplicate|closed|paid`,
`platform`, `state`, `severity` and `year`, several comma-separated, `since`,
`q` to search titles and programs; every report unless `status` says
otherwise), paged with `limit` (default 100, max 1000) and `offset`, each with its program,
state (normalised, and the platform's own as `platform_state`), severities,
dates, who it waits on, its payments and earnings per currency. Each payment
keeps the amount and currency paid, with `amount_usd` (at its award day's
exchange rate; null without one, or with `HUNTDECK_EXCHANGE_RATES=false`)
and `by_hand` (a payment the user added to a synced report, such as a
make-it-right payment the platform doesn't show). A duplicate carries what
its platform shows about the report it duplicates: `duplicate_of` (its ID,
from HackerOne and Intigriti) and `duplicate_of_url`, `original_severity`
(`na` where the platform shows it unrated) with `original_severity_source`
(`platform` where HackerOne shows it, `bug_type` where it's the default
priority of the VRT entry Bugcrowd names for it, `triage` where that
entry's priority varies and it's the priority triage set on yours as it
marked it a duplicate, `screenshot`,
`own_report`, or empty when not known), `original_cvss`,
`original_submitted_at`, `days_behind` (whole days after the original yours
came), `original_state`, Bugcrowd's `original_title`, `original_vrt` and
`original_target`, and `original_versus` (the original's severity against
the one you submitted: `lower`, `same`, `higher`, `none` for an original
rated None, `na` for an unrated one, or empty). When the original is one of
your own reports, `duplicate_of_report_id` names it and the `original_`
fields come from it, `original_bounty` (with `original_bounty_currency`)
included; no platform shows another hunter's bounty. A Bugcrowd report has
`submitted_vrt` and `vrt` (its VRT entry when submitted and now) with
`submitted_vrt_severity`, `vrt_severity` and `vrt_change` (`lowered`,
`raised` or `kept`); on Bugcrowd, `original_versus` compares with
`submitted_vrt_severity` where it's known, else `submitted_severity`. The schema at
`/api/v1/openapi.json` describes each field and the values it takes.
`/api/v1/reports/analytics` is the Analytics page as numbers (`range`, or
`from` and `to` months); `duplicate_originals` counts the range's
duplicates by how their originals compare, in all, by platform and by the
severity you submitted. They hold titles and states only, never write-ups
or comments.

Target filters: `kind` (wildcards, domains, urls, ips, cidrs, `roots` for
root domains, `all`, or an asset type such as apps, android, ios or hardware), `scope=out`,
`platform`, `bounty=1`, `private=1`, `include_paused=1`, `tag`,
`include_ignored=1`. Programs take `tag` and `ignored=include|only`.

**Freshness.** `/api/v2/programs`, `/api/v2/invites` and
`/api/v2/programs/{platform}/{handle}` are v1's with each number that can be
estimated or that polls refresh (bounty range, scope counts, everything in
`numbers`) as `{value, estimated, source, updated_at}`: `source` is the
platform, `derived` (counted or worked out by HuntDeck) or `manual` (programs
added by hand), and `updated_at` moves only when the value does (null where
it can't be dated). v1 keeps the flat shape. Both give each program
`updated_at` (anything about it changed) and `last_synced_at` (last read from
its platform). The Methodology page says what's an estimate on each
platform. `since=<RFC 3339 time or 24h/7d>` on the program lists keeps
programs changed after it, on targets those added or edited after it.
Program lists and pages, invites and `GET /api/v1/match` send an `ETag` and `Last-Modified`:
send them back as `If-None-Match` / `If-Modified-Since` for a `304` while
nothing changed. Text exports (targets,
`match?format=txt`, the ZAP context) take `comment=1` for a first line
`# generated_at=…` (an XML comment in ZAP's), the rest unchanged; every
export, Burp's and Caido's JSON too, has the time in `X-HuntDeck-Generated-At`.

```sh
curl -s -D h.txt "http://127.0.0.1:8080/api/v2/programs?since=7d" -o programs.json
curl -s -o /dev/null -w '%{http_code}\n' -H "If-None-Match: $(sed -n 's/^[Ee][Tt]ag: //p' h.txt | tr -d '\r')" \
  "http://127.0.0.1:8080/api/v2/programs?since=7d"   # 304 until something changes
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&since=24h&comment=1"
```

## Command line

The same data from inside the container (`docker compose exec huntdeck /huntdeck …`):

```sh
huntdeck status                       # what's stored, recent polls
huntdeck export wildcards             # *.example.com, one per line
huntdeck export domains --bounty      # only bounty-eligible scope on paying programs
huntdeck export domains --private     # only your private programs
huntdeck export domains --oos         # out-of-scope list, for filtering
huntdeck export wildcards --tag focus # only programs you tagged "focus"
huntdeck match https://app.example.com/login   # which programs cover this, in or out?
subfinder -d example.com -silent | huntdeck match -       # print only the in-scope hosts
huntdeck match -all - < hosts.txt     # every host: in, out or none, with its programs
huntdeck changes --since 72h          # new programs, invites, scope added/removed
huntdeck score -n 25                  # rescore now and list the top HuntScores
huntdeck poll --limit 20              # poll now (only the first 20 programs)
huntdeck poll --platform bc --refetch-scope   # download every scope now, even unchanged ones
huntdeck stats security               # fetch a HackerOne program's stats now (--platform for others)
huntdeck reports --platform h1        # read your own reports now (prints counts, never titles)
huntdeck seed export /data/seed-out.db.gz   # public programs' data, for a new install to start from
huntdeck seed import /data/seed.db.gz       # load one into a new, empty install
```

```sh
docker compose exec -T huntdeck /huntdeck export wildcards | sed 's/^\*\.//' | subfinder -silent
```

Exports skip paused and closed programs unless you pass `--include-paused`.
A wildcard `*.example.com` covers subdomains, not `example.com` itself. Always
check the program's rules before testing.
