# Notifications

Mail codes and action links are **off by default** in this fork. Opt in on
each channel only if you trust that provider with sign-in secrets. The check
also covers previously queued messages. New-mail discovery traverses pages
to a persisted timestamp checkpoint; incomplete traversal cannot advance it.
Recent messages now show delivery attempt counts and retry timing. Recon
events are grouped by program/kind; a per-channel host-detail limit bounds
message size without losing the total count. Digest-only timing provides
daily summaries (this is not a per-program message-per-hour quota).

Saved presets can also be applied to an existing channel from the Presets
list: choose a channel with the same kind and webhook provider and press
**Apply to channel**. Confirming replaces only rules and instant/digest timing;
name, destination, secrets, enabled state and quiet hours remain unchanged.

Settings › Notifications sends changes to **Discord**, **Telegram**, **Slack**,
**ntfy**, **Pushover** or any **webhook**. Add as many channels as you like;
each picks its events, which programs count, when it's sent, and optional
daily quiet hours. Reusable presets store a set of choices (kind, provider,
rules and timing) without addresses or secrets.

- **Events:** new private invites, new programs, scope added, programs
  reopened, bounties raised and platform problems (polls failing three times
  in a row, and when they work again) are on by default. Scope removed,
  out-of-scope changes, scope edits, programs paused or no longer listed,
  other bounty table changes, rules edits and program announcements
  (Bugcrowd) can be turned on. On your own reports, a bounty awarded, a
  new state and a program waiting on your reply are on for new channels;
  a severity change and a new report found can be turned on (a report you
  muted never notifies, and the first time HuntDeck reads a platform's
  reports is their past, not news). **Mail and follow-ups** adds follow-up
  reminders due (`report_reminder`, on by default) and new HuntMail mail with
  a one-time code or action link (`mail_new`, off by default; only the code
  and public action link are sent, never the body, and the first listing
  marks existing mail as seen). **Recon** adds new hosts found
  (`recon_new`, on by default), changed hosts (`recon_changed`, on by
  default) and gone hosts (`recon_gone`, off by default), grouped by program
  and kind per run. Programs that
  pause and reopen again and again (3+ times a week: Intigriti pauses at its
  report limit) aren't notified for each flip: a pause is sent once it has
  lasted a day, and the reopening after it.
- **Which programs:** platforms, paying or private only, a minimum top
  bounty, tags to include or exclude, and "only wildcards and new root
  domains" for new scope. Ignored programs never notify. News on your own
  reports follows only the platforms: the rest is about programs to hunt.
- **When:** after each poll (all of a poll's changes in one message, grouped
  by program), a daily digest at a time in your time zone, or both. Quiet
  hours (`quiet_from`/`quiet_to` in your time zone) hold instant messages
  until the window ends; digests still arrive at their scheduled time.
- **Delivery:** messages wait in the database and are retried with backoff
  (and after `Retry-After` when a service asks), so a restart or an outage
  doesn't lose or repeat them. A channel's address that's refused (wrong URL
  or token) is reported under Recent messages. "Send test" checks a channel,
  and the form's "Send a test" checks an address before you save it.
- **Preview:** a channel's form shows what it would have sent in the last
  week (messages, events, how many a day, and a few of them), and follows
  what you tick.
- **Links:** set HuntDeck's address (e.g. your tailnet name) and messages
  link to the program here; otherwise to the platform.

Setting up a channel:

- **Discord:** channel settings › Integrations › Webhooks › New Webhook ›
  Copy Webhook URL. Mentions are switched off, so a program named
  `@everyone` can't ping anyone.
- **Telegram:** message @BotFather, send `/newbot` and copy the token; send
  your new bot a message, and use your user ID (ask @userinfobot) as the chat
  ID, or a group's (negative) or `@channelname`.
- **Slack:** create an Incoming Webhook in your workspace and paste its
  `https://hooks.slack.com/services/…` URL. Messages are sent as Block Kit
  text with the same event summary.
- **ntfy:** paste a topic URL such as `https://ntfy.sh/huntdeck` (including
  the topic, and any query string your server needs). Messages are plain-text
  ntfy notifications.
- **Pushover:** create an application at pushover.net/apps/build for the
  token, and use your user or delivery-group key. Both are validated; the
  user key is shown masked.
- **Webhook:** any http(s) URL gets a JSON POST per message:

  ```json
  {"version": 1, "type": "poll", "sent_at": "2026-10-27T09:16:00Z",
   "events": [{"kind": "scope_added", "at": "…", "platform": "bugcrowd",
     "program": {"platform": "bugcrowd", "handle": "globex", "name": "Globex", "private": false,
       "bounty": true, "top_bounty": 15000, "currency": "USD", "hunt_score": 62, "tags": ["focus"],
       "url": "https://bugcrowd.com/globex", "huntdeck_url": "https://huntdeck.example/programs/bugcrowd/globex"},
     "assets": [{"identifier": "*.globex.example", "type": "wildcard", "in_scope": true, "bounty": true,
       "max_severity": "critical", "new_root": true}],
     "assets_total": 1}]}
  ```

  `type` is `poll`, `digest` or `test`; event kinds are `invite`, `launch`,
  `scope_added`, `scope_removed`, `scope_out`, `scope_changed`, `reopened`,
  `paused`, `removed`, `bounty_raised`, `rewards_changed`, `policy_changed`,
  `announcement`, `platform_problem`, `platform_recovered`, `report_state`,
  `report_bounty`, `report_waiting`, `report_severity`, `report_new`,
  `report_reminder`, `mail_new`, `recon_new`, `recon_changed`, `recon_gone`
  and `test`, with `old`, `new`,
  `detail` and `change_id` where they apply. The `report_*` kinds carry
  `report` instead of `program`: `id`, `title`, `url` (on the platform),
  `state`, `severity`, `program_name`, `program_handle`, `private`, a
  bounty's `amount` and `currency`, and `huntdeck_url`. `mail_new` carries a
  `mail` object (`id`, `subject`, `sender`, `to`, `code`, `action_kind`,
  `action_url`, `received_at`, `huntdeck_url`) and no message body. Recon
  events carry the program and the affected hosts as `assets` with a `note`
  (`host`, `subdomain`, `no longer seen` or `field: old → new`). New fields
  may be added; existing ones keep their meaning. With a signing secret, each
  request carries `X-HuntDeck-Signature: sha256=<hex HMAC-SHA256 of the body>`.

Channel URLs and tokens are stored in the database (the same place as your
private program data) and are never shown again or logged. Presets store only
the channel kind/provider, rules and timing; saving a channel with
`preset_name` creates a preset, and the notifications page can reuse or
delete one. Quiet hours are stored per channel and validated as a daily
window (`quiet_from` and `quiet_to`, both set or both empty, different times).
