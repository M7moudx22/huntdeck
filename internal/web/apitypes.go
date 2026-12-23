package web

import (
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Bodies of the JSON API's responses that the handlers build here (the
// program, stats and report types sit with the code that fills them).
// openapi.go turns every type a response uses into the spec's schemas, so
// changing a field here changes /api/v1/openapi.json and the API page too.

// apiErrorJSON is every error: a sentence for people, not a code.
type apiErrorJSON struct {
	Error string `json:"error"`
	// Code names the error where a caller may act on it (test credentials:
	// already_held, none_left, not_offered, no_scope, unsupported,
	// no_login, platform_error).
	Code string `json:"code,omitempty"`
}

// apiOKJSON is /healthz's answer ("ok" or "unavailable") and a started
// poll's ("started").
type apiOKJSON struct {
	Status string `json:"status"`
}

type apiStatusJSON struct {
	Version   string              `json:"version"`
	Platforms []apiStatusPlatform `json:"platforms"`
	LastPolls []apiStatusRun      `json:"last_polls"`
}

type apiStatusPlatform struct {
	Platform        string         `json:"platform"`
	Programs        int            `json:"programs"`
	Private         int            `json:"private"`
	Open            int            `json:"open"`
	Bounty          int            `json:"bounty"`
	Removed         int            `json:"removed"`
	InScopeEntries  int            `json:"in_scope_entries"`
	OutScopeEntries int            `json:"out_of_scope_entries"`
	Targets         map[string]int `json:"in_scope_targets"` // by kind
	// CheckedAt is when the platform's listing was last read (its latest
	// poll, or on a copy loaded from a seed, when its programs were last
	// seen listed).
	CheckedAt *time.Time `json:"checked_at"`
}

type apiStatusRun struct {
	Platform     string     `json:"platform"`
	Mode         string     `json:"mode"`
	Status       string     `json:"status"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	ProgramsSeen int        `json:"programs_seen"`
	Changes      int        `json:"changes"`
	Requests     int64      `json:"requests"`
	Error        string     `json:"error,omitempty"`
}

// Recon (internal/web/api_recon.go): subfinder jobs the dashboard queues
// and the worker on the user's own machine runs.
type apiReconJobListJSON struct {
	Total int           `json:"total"`
	Jobs  []apiReconJob `json:"jobs"`
}

// apiReconPattern is a scope URL whose host is a wildcard, such as
// "https://*.example.com/app/*": the worker puts its path on every host
// subfinder finds under Base. Path stops at the entry's first wildcard.
type apiReconPattern struct {
	Scheme string `json:"scheme,omitempty"` // http or https; empty when the entry had none
	Host   string `json:"host"`             // the host as written, wildcard included
	Base   string `json:"base"`             // the domain subfinder enumerates for it
	Path   string `json:"path"`             // the path to probe on each found host
}

// apiReconJob is one enumeration: a whole program or one chosen target.
type apiReconJob struct {
	Attempt             int64             `json:"attempt"`
	EnumerationComplete bool              `json:"enumeration_complete"`
	ProbeComplete       bool              `json:"probe_complete"`
	CaptureStatus       string            `json:"capture_status"`
	Policy              *apiReconPolicy   `json:"policy,omitempty"`
	ID                  int64             `json:"id"`
	Program             apiProgramRef     `json:"program"`
	Kind                string            `json:"kind"`                  // program or target
	Target              string            `json:"target,omitempty"`      // the chosen target for a target job
	TargetKind          string            `json:"target_kind,omitempty"` // domain, url, root or wildcard
	Targets             []string          `json:"targets"`               // the domains subfinder enumerates (wildcards and roots)
	Probes              []string          `json:"probes,omitempty"`      // the hosts and URLs httpx probes as listed
	CIDRs               []string          `json:"cidrs,omitempty"`       // the IP ranges the worker expands and probes
	Patterns            []apiReconPattern `json:"patterns,omitempty"`    // URL paths the worker applies to enumerated hosts
	Status              string            `json:"status"`                // queued, running, paused, done, failed or canceled
	Results             int               `json:"results"`
	ProbeCount          int               `json:"probe_count,omitempty"` // httpx output rows, including failed attempts
	OutputPath          string            `json:"output_path,omitempty"` // where the worker saved its file
	ProbePath           string            `json:"probe_path,omitempty"`  // where httpx saved the run's HTTP probe
	ProbeError          string            `json:"probe_error,omitempty"` // why the HTTP probe failed, if it did
	Error               string            `json:"error,omitempty"`
	Worker              string            `json:"worker,omitempty"`
	RequestedAt         time.Time         `json:"requested_at"`
	StartedAt           *time.Time        `json:"started_at,omitempty"`
	FinishedAt          *time.Time        `json:"finished_at,omitempty"`
}

// apiReconCreatedJSON is a queue request's answer: how many jobs were
// made, and how many programs were skipped (no targets, paused, or the
// same job already queued).
type apiReconCreatedJSON struct {
	Created int `json:"created"`
	Skipped int `json:"skipped"`
}

// apiReconClaimJSON is a worker's claim: a job, or null when the queue is
// empty.
type apiReconClaimJSON struct {
	Job *apiReconJob `json:"job"`
}

// apiReconWorkerListJSON is the workers on the user's machines.
type apiReconWorkerListJSON struct {
	Online  bool             `json:"online"`
	Workers []apiReconWorker `json:"workers"`
}

// apiReconWorker is one subfinder worker: its last heartbeat and where it
// writes.
type apiReconWorker struct {
	Name       string    `json:"name"`
	Version    string    `json:"version,omitempty"`
	OutputDir  string    `json:"output_dir,omitempty"`
	Subfinder  string    `json:"subfinder,omitempty"`
	CurrentJob *int64    `json:"current_job,omitempty"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// apiReconLog is one line of a run's terminal: the worker's progress, an
// exact command from subfinder or httpx, or their live stderr output.
type apiReconLog struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Source string    `json:"source"` // worker, subfinder or httpx
	Kind   string    `json:"kind"`   // log, command, stdout or stderr
	Text   string    `json:"text"`
}

// apiReconLogListJSON is a cursor page of one run's terminal lines.
type apiReconLogListJSON struct {
	JobID   int64         `json:"job_id"`
	Logs    []apiReconLog `json:"logs"`
	Total   int           `json:"total"`
	HasMore bool          `json:"has_more"`
	Next    int64         `json:"next"` // last log id in this page, for after=
}

// apiReconLogsStoredJSON is how many of a worker's reported lines were
// linked to jobs that still exist.
type apiReconLogsStoredJSON struct {
	Stored int `json:"stored"`
}

type apiProgramListJSON struct {
	Total    int              `json:"total"`
	Programs []apiProgramItem `json:"programs"`
}

// apiProgramItem is a program as the Programs list has it.
type apiProgramItem struct {
	apiProgramRef
	Invite         *apiInvite        `json:"invite,omitempty"` // private programs only
	OffersBounty   bool              `json:"offers_bounty"`
	FirstSeenAt    time.Time         `json:"first_seen_at"`
	RemovedAt      *time.Time        `json:"removed_at,omitempty"`
	InScope        int               `json:"in_scope_entries"`
	OutOfScope     int               `json:"out_of_scope_entries"`
	Wildcards      int               `json:"wildcards"`
	Domains        int               `json:"domains"`
	StartedAt      *time.Time        `json:"started_at,omitempty"`
	ScopeChangedAt *time.Time        `json:"scope_changed_at,omitempty"`
	Stats          *apiYourStats     `json:"your_stats,omitempty"`
	Credentials    bool              `json:"test_credentials"`
	Requirements   *apiRequirements  `json:"requirements"`
	Disclosed      int               `json:"disclosed_reports"`
	Hunt           *store.HuntDetail `json:"hunt_score"`
	Ignored        bool              `json:"ignored"`
	Tags           []string          `json:"tags"`
	Bounty         *apiBounty        `json:"bounty"`
	NewScope30d    int               `json:"new_scope_30d"`
	Apps           int               `json:"apps"`
	APIs           int               `json:"apis"`
	ResumedAt      *time.Time        `json:"resumed_at,omitempty"` // last went from paused or closed to open
	Numbers        apiProgramNumbers `json:"numbers"`
	Trends         *apiProgramTrends `json:"trends,omitempty"` // with trends=1
	apiProgramFreshness
}

// apiProgramFreshness is when a program last changed and was last
// checked.
type apiProgramFreshness struct {
	// UpdatedAt is the last time anything HuntDeck keeps of the program
	// changed: first seen, a recorded change (scope, policy, status,
	// bounty table…), one of its numbers, or its removal.
	UpdatedAt time.Time `json:"updated_at"`
	// LastSyncedAt is the last time HuntDeck read the program from its
	// platform, whether anything changed or not; null for programs added
	// by hand.
	LastSyncedAt *time.Time `json:"last_synced_at"`
}

// apiInvite is the user's invitation to a private program: pending until
// accepted on the platform (where it lists pending invitations: Intigriti),
// when it was sent and when it was accepted, where known.
type apiInvite struct {
	Pending   bool       `json:"pending"`
	InvitedAt *time.Time `json:"invited_at,omitempty"`
	JoinedAt  *time.Time `json:"joined_at,omitempty"`
}

// apiProgramNumbers are the Programs page's columns, in currency; null
// where the platform doesn't publish the number. An estimate (worked out
// from what the platform does publish; see the Methodology page) is
// flagged.
type apiProgramNumbers struct {
	Currency             string   `json:"currency"`
	Paid90d              *float64 `json:"paid_90d"`
	Paid90dEstimated     bool     `json:"paid_90d_estimated"` // an estimate by how it's worked out, or counted from under 90 days of saved totals
	PaidTotal            *float64 `json:"paid_total"`
	PaidTotalEstimated   bool     `json:"paid_total_estimated"`
	AvgBountyLow         *float64 `json:"average_bounty_low"`
	AvgBountyHigh        *float64 `json:"average_bounty_high"`
	RewardedReports      *int     `json:"rewarded_reports"`
	Received90d          *int     `json:"reports_received_90d"`
	Received90dEstimated bool     `json:"reports_received_90d_estimated"` // counted from under 90 days of saved totals
	CountedDays          *int     `json:"reports_received_counted_days"`  // worked out from this many days of saved totals; under 90 is an estimate
	Resolved90d          *int     `json:"resolved_90d"`
	Resolved90dEstimated bool     `json:"resolved_90d_estimated"`
	Accepted90d          *int     `json:"accepted_90d"`
	Reports7d            *int     `json:"reports_7d"`
	ReportsThisMonth     *int     `json:"reports_this_month"`
	TotalReports         *int     `json:"total_reports"`
	AcceptedTotal        *int     `json:"accepted_total"`
	Hunters              *int     `json:"hunters"`
	Hunters90d           *int     `json:"hunters_90d"` // researchers who earned leaderboard points in 90 days (Intigriti); 100 means 100 or more
	FirstResponseHours   *float64 `json:"first_response_hours"`
	ValidationHours      *float64 `json:"validation_hours"`
}

// apiProgramTrends are the Programs page's 90-day lines, a point a day.
type apiProgramTrends struct {
	Received []apiDayValue `json:"reports_received_90d"`
	Paid     []apiDayValue `json:"paid_90d"`
	Resolved []apiDayValue `json:"resolved_90d"`
}

// apiProgramJSON is one program in full: its scope, public stats and
// reports.
type apiProgramJSON struct {
	apiProgramRef
	Invite             *apiInvite         `json:"invite,omitempty"` // private programs only
	OffersBounty       bool               `json:"offers_bounty"`
	Currency           string             `json:"currency,omitempty"`
	FastPayments       bool               `json:"fast_payments"`
	SafeHarbor         bool               `json:"safe_harbor"`
	StartedAt          *time.Time         `json:"started_at,omitempty"`
	JoinedAt           *time.Time         `json:"joined_at,omitempty"`
	FirstSeenAt        time.Time          `json:"first_seen_at"`
	LastSeenAt         time.Time          `json:"last_seen_at"`
	RemovedAt          *time.Time         `json:"removed_at,omitempty"`
	ScopeSyncedAt      *time.Time         `json:"scope_synced_at,omitempty"`
	ScopeCheckedAt     *time.Time         `json:"scope_checked_at,omitempty"`
	ScopeUnavailableAt *time.Time         `json:"scope_unavailable_at,omitempty"`
	Stats              *apiYourStats      `json:"your_stats,omitempty"`
	PublicStats        *apiPublicStats    `json:"program_stats,omitempty"`
	Scope              []apiScopeEntry    `json:"scope"`
	Disclosed          *disclosedJSON     `json:"disclosed_reports,omitempty"`
	Resolved           *resolvedJSON      `json:"resolved_reports,omitempty"`
	Accepted           *acceptedJSON      `json:"accepted_reports,omitempty"`
	Hunt               *store.HuntDetail  `json:"hunt_score"`
	Ignored            bool               `json:"ignored"`
	Tags               []string           `json:"tags"`
	Bounty             *apiBounty         `json:"bounty"` // as the Programs list has it
	Numbers            *apiProgramNumbers `json:"numbers"`
	Trends             *apiProgramTrends  `json:"trends"`
	Requirements       *apiRequirements   `json:"requirements"`
	TestCredentials    []string           `json:"test_credentials"` // scope the platform hands out test credentials for
	Testing            *apiTestingRules   `json:"testing_rules"`
	Facts              apiProgramFacts    `json:"facts"`
	Brief              apiProgramBrief    `json:"brief"`
	Announcements      []apiAnnouncement  `json:"announcements"`
	apiProgramFreshness
}

// apiScopeEntry is one scope entry as the platform lists it, with the
// targets HuntDeck reads from it.
type apiScopeEntry struct {
	InScope        bool             `json:"in_scope"`
	AssetType      string           `json:"asset_type"`
	PlatformType   string           `json:"platform_asset_type"`
	Identifier     string           `json:"identifier"`
	BountyEligible bool             `json:"bounty_eligible"`
	Credentials    bool             `json:"test_credentials"`
	MaxSeverity    string           `json:"max_severity,omitempty"`
	Instruction    string           `json:"instruction,omitempty"`
	FirstSeenAt    time.Time        `json:"first_seen_at"`
	AddedAt        *time.Time       `json:"added_at,omitempty"`
	RemovedAt      *time.Time       `json:"removed_at,omitempty"`
	Targets        []apiScopeTarget `json:"targets"`
}

type apiScopeTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type apiStatsListJSON struct {
	Sort     string          `json:"sort"`
	Total    int             `json:"total"`
	Totals   []apiStatsTotal `json:"totals"` // by currency
	Programs []apiStatsRow   `json:"programs"`
}

// apiStatsTotal is the programs whose amounts are in one currency, their
// 90-day figures added up as the Stats page adds them (/api/v1/stats/platforms):
// the Programs list's figures, Bugcrowd's estimates included; money from
// programs that pay bounties only.
type apiStatsTotal struct {
	Currency           string  `json:"currency"`
	Programs           int     `json:"programs"` // every program the filter matches, with stats or not
	BountiesPaid90d    float64 `json:"bounties_paid_90d"`
	PaidPrograms       int     `json:"bounties_paid_90d_programs"` // how many programs that adds up
	PaidEstimated      bool    `json:"bounties_paid_90d_estimated"`
	ReportsReceived90d int     `json:"reports_received_90d"`
	ReceivedPrograms   int     `json:"reports_received_90d_programs"`
	ReceivedEstimated  bool    `json:"reports_received_90d_estimated"`
	BountiesPaidTotal  float64 `json:"bounties_paid_total"`
	PaidTotalEstimated bool    `json:"bounties_paid_total_estimated"`
}

type apiStatsRow struct {
	apiProgramRef
	OffersBounty  bool            `json:"offers_bounty"`
	Wildcards     int             `json:"wildcards"`
	PaidPerReport *float64        `json:"bounties_paid_per_report_90d"`
	Stats         *apiPublicStats `json:"program_stats"`
}

type apiTargetListJSON struct {
	Total   int            `json:"total"`
	Limit   int            `json:"limit"`
	Offset  int            `json:"offset"`
	Targets []apiTargetRow `json:"targets"`
}

type apiTargetRow struct {
	Kind    string        `json:"kind"`
	Value   string        `json:"value"`
	InScope bool          `json:"in_scope"`
	Bounty  bool          `json:"bounty_eligible"`
	AddedAt *time.Time    `json:"added_at,omitempty"`
	Program apiProgramRef `json:"program"`
	Score   *float64      `json:"score,omitempty"`   // sort=best only
	Reasons []string      `json:"reasons,omitempty"` // sort=best only
	// NewToYou (sort=best only): in scope when you got access to its
	// private program, added_at being when you did.
	NewToYou bool `json:"new_to_you,omitempty"`
}

type apiChangeListJSON struct {
	Total   int         `json:"total"`
	Changes []apiChange `json:"changes"`
}

type apiChange struct {
	ID          int64         `json:"id"`
	OccurredAt  time.Time     `json:"occurred_at"`
	Kind        string        `json:"kind"`
	Field       string        `json:"field,omitempty"`
	OldValue    string        `json:"old_value,omitempty"`
	NewValue    string        `json:"new_value,omitempty"`
	Description string        `json:"description"`
	Program     apiProgramRef `json:"program"`
}

type apiDisclosedListJSON struct {
	Total   int               `json:"total"`
	Reports []apiDisclosedRow `json:"reports"`
}

type apiDisclosedRow struct {
	disclosureJSON
	Currency string        `json:"currency,omitempty"`
	Program  apiProgramRef `json:"program"`
}

// apiPaidListJSON is one page of paid reports (the Paid page).
type apiPaidListJSON struct {
	Total   int          `json:"total"`
	Reports []apiPaidRow `json:"reports"`
}

// apiPaidRow is a report a platform shows a bounty for. A disclosed one has
// its title, link and severity; the rest only the amount (none when the
// program hides it), the program and when.
type apiPaidRow struct {
	ID          string     `json:"id"`
	Title       string     `json:"title,omitempty"`
	URL         string     `json:"url,omitempty"`
	Severity    string     `json:"severity,omitempty"` // a Bugcrowd priority as one: P1 critical to P5 none
	Priority    string     `json:"priority,omitempty"` // Bugcrowd's, "P1" to "P5"
	Bounty      *float64   `json:"bounty,omitempty"`   // absent when the program hides the amount
	SubmittedAt *time.Time `json:"submitted_at,omitempty"`
	PaidAt      time.Time  `json:"paid_at"`
	// PaidAtDisclosed says paid_at is the disclosure: the report's
	// resolution wasn't seen, so when it was paid isn't known.
	PaidAtDisclosed bool `json:"paid_at_is_disclosure,omitempty"`
	// PaidAtResolution says paid_at is the report's resolution (or another
	// activity after its bounty): it was paid on or before, and
	// days_to_paid is the most it took.
	PaidAtResolution bool          `json:"paid_at_is_resolution,omitempty"`
	DaysToPaid       *int          `json:"days_to_paid,omitempty"`
	Reporter         string        `json:"reporter,omitempty"`
	Disclosed        bool          `json:"disclosed"`
	SourceURL        string        `json:"source_url,omitempty"` // the program's Hacktivity (HackerOne) or CrowdStream (Bugcrowd)
	Currency         string        `json:"currency,omitempty"`
	Program          apiProgramRef `json:"program"`
}

// apiMatchJSON is one program's verdict on a host, and the rule that
// decided it (or lists it).
type apiMatchJSON struct {
	InScope bool          `json:"in_scope"`
	Via     string        `json:"via"`
	Kind    string        `json:"via_kind"`
	Program apiProgramRef `json:"program"`
}

type apiPastMatch struct {
	apiMatchJSON
	Identifier string    `json:"identifier"`
	RemovedAt  time.Time `json:"removed_at"`
}

type apiHostMatchJSON struct {
	Host    string         `json:"host"`
	Matches []apiMatchJSON `json:"matches"`
	// Past are matches against scope programs have removed.
	Past []apiPastMatch `json:"past"`
	// Under is live scope at or under the host that doesn't decide it:
	// wildcards on the host itself (they cover its subdomains, not it) and
	// its listed subdomains, the first 50 of UnderTotal.
	Under      []apiMatchJSON `json:"under"`
	UnderTotal int            `json:"under_total"`
	// Mentioning, when nothing decides the host or is under it, is live
	// scope whose target contains it ("canva-apps" finds *.canva-apps.cn),
	// the first 50 of MentioningTotal.
	Mentioning      []apiMatchJSON `json:"mentioning"`
	MentioningTotal int            `json:"mentioning_total"`
}

type apiBulkMatchJSON struct {
	In      int             `json:"in"`
	Out     int             `json:"out"`
	None    int             `json:"none"`
	Results []apiBulkResult `json:"results"`
}

type apiBulkResult struct {
	Input   string         `json:"input"`
	Verdict string         `json:"verdict"` // in, out or none
	Matches []apiMatchJSON `json:"matches"`
}

// apiTestCredentialsJSON is a program's test credentials: the scope
// entries it hands them out for, and the set the user holds for each.
// Values are secrets: only this endpoint shows them.
type apiTestCredentialsJSON struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
	// Supported says HuntDeck reads this platform's test credentials.
	Supported bool       `json:"supported"`
	FetchedAt *time.Time `json:"fetched_at"` // the last read from the platform
	// Error is why the last read failed: the credentials are from the one
	// before.
	Error       string              `json:"error,omitempty"`
	Claimed     bool                `json:"claimed,omitempty"` // this request claimed a set
	Credentials []apiTestCredential `json:"credentials"`
	// Actions are what this request did on the platform: claimed,
	// answered (an inquiry), requested, none_left, needs_manual, failed.
	Actions []apiTestCredentialAction `json:"actions"`
}

// apiTestCredentialAction is one thing a request did (or left for you)
// about an entry.
type apiTestCredentialAction struct {
	ScopeIdentifier string `json:"scope_identifier"`
	ScopeID         string `json:"scope_id"`
	Action          string `json:"action"`
	Note            string `json:"note,omitempty"`
}

// apiTestCredentialLastAction is the last thing HuntDeck did about an
// entry.
// apiTestCredentialAccount is one login read from a set's fields. Fields
// stay the source of truth: an account that isn't parsed says why
// (parse_note), and raw always has the original text.
type apiTestCredentialAccount struct {
	Label        string            `json:"label"`         // the platform's own field or bucket name
	SourceField  string            `json:"source_field"`  // the field it was read from (the login's, for one read from several)
	SourceFields []string          `json:"source_fields"` // every field it was read from
	Parsed       bool              `json:"parsed"`        // a username (or email, or phone number) was identified
	ParseNote    string            `json:"parse_note"`    // why not, or what was left unread; never a value
	Username     string            `json:"username"`      // the login: the username, else the email, else the phone number
	Email        string            `json:"email"`
	Password     string            `json:"password"` // empty when the program gives none
	URL          string            `json:"url"`
	Extra        map[string]string `json:"extra"` // anything else identified: tenant, role, mfa, phone, message, …
	Raw          string            `json:"raw"`   // the original text: the value, or "field: value" lines for several fields
}

type apiTestCredentialLastAction struct {
	Action string     `json:"action"`
	At     *time.Time `json:"at"`
	Note   string     `json:"note,omitempty"`
}

// apiTestCredential is one scope entry's test credentials.
type apiTestCredential struct {
	ScopeIdentifier string `json:"scope_identifier"`
	ScopeID         string `json:"scope_id"` // the platform's ID for the entry; "program" for a whole program's (Bugcrowd)
	// Status sums it up: held, held_no_values, revoked, available,
	// pending, needs_manual, inquiry, requestable, none_left, not_offered.
	Status  string `json:"status"`
	Offered bool   `json:"offered"` // the program hands them out for it now
	Held    bool   `json:"held"`    // you hold a set
	Revoked bool   `json:"revoked"` // the program revoked your set
	// Username and Password copy the first fields that look like them.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Fields are every value of the set, as the platform names them.
	Fields map[string]string `json:"fields,omitempty"`
	// Accounts are fields read as logins, one per login identified; empty
	// when no set is held.
	Accounts     []apiTestCredentialAccount   `json:"accounts"`
	Notes        string                       `json:"notes,omitempty"`       // the program's notes on your set
	Available    *int                         `json:"available"`             // sets left to claim; null when the platform doesn't say
	TopUp        bool                         `json:"top_up,omitempty"`      // more can be had to complete your set (Bugcrowd)
	Requestable  bool                         `json:"requestable,omitempty"` // one can be requested from the program (Bugcrowd)
	Asked        bool                         `json:"asked,omitempty"`       // the inquiry was answered, or a request is pending
	AskedAt      *time.Time                   `json:"asked_at,omitempty"`
	AskedWith    string                       `json:"asked_with,omitempty"` // the aliases HuntDeck answered an inquiry with
	LastAction   *apiTestCredentialLastAction `json:"last_action,omitempty"`
	Inquiry      string                       `json:"inquiry,omitempty"`      // what the program asks before handing them out
	Instructions string                       `json:"instructions,omitempty"` // the program's notes on its test credentials
	CredentialID string                       `json:"credential_id,omitempty"`
	ClaimedAt    *time.Time                   `json:"claimed_at,omitempty"`
	FirstSeenAt  time.Time                    `json:"first_seen_at"`
	FetchedAt    time.Time                    `json:"fetched_at"`
	ChangedAt    *time.Time                   `json:"changed_at,omitempty"` // the values last changed (rotated)
	GoneAt       *time.Time                   `json:"gone_at,omitempty"`    // the set was revoked or taken back
	Source       string                       `json:"source"`               // the platform it came from
}
