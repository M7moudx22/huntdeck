# AI-updates fork

The public fork is <https://github.com/M7moudx22/huntdeck>, based on
<https://github.com/mdpsec/huntdeck> under the unchanged repository license.
`ai-updates` is the fork's default branch. Plain `git clone` checks it out:

```sh
git clone https://github.com/M7moudx22/huntdeck.git
cd huntdeck
git branch --show-current
docker compose up -d --build
```

The Compose service uses `pull_policy: build` and tags its own source build
`huntdeck-ai:local`. `docker compose up -d` also rebuilds it. Do not use
`docker compose pull`, `--no-build`, or the original author's published image
to install fork changes. Fetching source is explicit: builds never run `git
pull` behind your back.

To update, first check `/api/v1/status` for unfinished polls. Wait for them
before recreating the container. Back up the data volume, then:

```sh
git pull --ff-only
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/healthz
```

Keep Compose's localhost publication, non-root user, read-only root,
capability drop and `no-new-privileges`. No production deployment is needed
to run tests or build an image.

## Data compatibility

Fork and upstream assigned different meanings to migration 0068. The fork
keeps its shipped migrations and incorporates upstream's reports-run change
as 0083. Opening an incompatible migration history is refused, not guessed.
Never replace migration records or point an upstream image at a fork volume.
The fork image defaults seed downloads **off**; start with platform polling,
or configure a seed exported by a compatible fork build. Existing fork data
is upgraded with an automatic pre-migration database backup.

Full backups must include `/data/secret.key`, sessions and all database files;
metadata export alone cannot restore credentials or an entire installation.
Treat both backups and metadata exports as confidential.

## Development and verification

```sh
make tools          # pinned local binaries in ignored bin/tools
make check          # vet, lint, race tests, Python tests, offline secret check, govulncheck
make browser-test   # Chrome/Chromium on PATH; synthetic local fixture only
make docker
```

GitHub Actions runs these on pushes to `ai-updates` and pull requests. It
builds a container but does not publish images, deploy, load your `.env`, or
use your database. Runtime dependencies are still a single Go container and
SQLite; Python and Chrome tests are development tooling.

The offline scanner is a guard, not a guarantee. Before a public push also
inspect the diff and scan outgoing history without verification (never send
potential secrets to a provider to test them). Never add `.env`, `data/`,
sessions, backups or databases.

## Worker changes

Keep `subfinder-worker.py` and `recon_safety.py` from the same checkout.
Protocol 2 validates current scope before each probe chunk, applies explicit
exclusions even over local additions, and refuses closed, ignored,
unavailable-scope and no-automation programs. Automatic redirect following
is disabled; explicit URL scheme and port limits are honored. Program
headers are redacted from commands and stderr.

Programs run separately so headers and traffic budgets are never shared.
Rate-limited probe chunks are serial. Screenshots are skipped for programs
with exclusions, recorded headers/user agents or request limits: a headless
browser's subresource requests cannot reliably enforce those restrictions.
Unrestricted captures retain the existing browser behavior; always verify
authorization and program rules first.

Failed uploads stay under `.pending/` until acknowledged; retries are
idempotent and stale claim attempts are refused. Successful enumeration/probe
chunks have private, input-keyed, 24-hour checkpoints under `.checkpoints/`.
Reusing a checkpoint is conservatively partial coverage, so it cannot mark
hosts gone. Both directories can contain confidential recon results. Upload
recovery runs before the restart heartbeat reassigns abandoned work.

`HUNTDECK_RECON_MAX_BYTES` is an optional worker-output budget (0: unlimited).
`HUNTDECK_RECON_MIN_FREE_BYTES` defaults to 268435456 (256 MiB). Checks before
claims and chunks stop new work at the limit; they are not an exact hard
quota for a subprocess already writing files. Nothing is deleted to meet a
budget automatically. Use retention and cleanup first.

## Metadata and notification changes

Custom assets can be edited, removed and restored; bulk imports validate and
deduplicate up to 500 lines with a conflict preview. Platform-owned rows
cannot be changed through these controls. Recon previews show planned
inputs, exclusions, restrictions and output directory without queuing work.

Portable JSON now includes local scope and recon preferences. Preview uses
the exact import transaction then rolls it back. Merge preserves existing
scalar values, skip leaves conflicting objects alone, and replace changes
only supplied scalar settings/tag lists. Notes/reminders are deduplicated,
never deleted. Missing program/report references are itemized skips; database
errors roll the entire import back. Importing independent programs themselves
is not supported by this metadata format.

Mail notifications paginate with a persisted, overlapping timestamp checkpoint
and bounded cursor traversal. Codes/action links are omitted unless explicitly
enabled on that channel; the consent check also applies to older queued
messages. Diagnostics measure capture storage in the background and expose
measurement age and whether the estimate is partial.

## Remaining larger follow-ups

This stabilization release does not claim every review suggestion is finished.
Still planned: endpoint-level recon history (current comparisons remain per
host), splitting the older large recon files, importing independent programs
themselves, a guided full-volume restore/verification UI, and per-program
notification frequency quotas/explanations for each unmatched historical event.
Current host-detail caps, grouping, tag filters and daily digests are not
frequency quotas. Storage checks are soft budgets, not filesystem quotas.

For backup verification today, keep the original untouched: restore a stopped
volume archive into a **new isolated volume**, start the same fork build with
network access disabled, then run `/huntdeck doctor` and compare counts with
the backup source. Only switch your normal installation after verification;
never test a restore over your live volume or publish a backup for support.
