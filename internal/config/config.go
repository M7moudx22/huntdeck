// Package config loads HuntDeck configuration from environment variables.
//
// Every variable can instead be read from a file by setting NAME_FILE to a
// path (the Docker secrets convention). Setting both NAME and NAME_FILE is an
// error, so a stale value can't silently win.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the fully resolved runtime configuration.
type Config struct {
	Listen  string // HUNTDECK_LISTEN, host:port for the HTTP server
	DataDir string // HUNTDECK_DATA_DIR, holds the database and backups
	// HUNTDECK_RECON_FILES: where the subfinder worker's output directory is
	// mounted inside the container (the compose file mounts it at /recon),
	// so a run's page can show the screenshots httpx took and the responses
	// it stored. Empty: the probe's fields are shown, but not its files.
	ReconFiles string // HUNTDECK_RECON_FILES
	// HUNTDECK_RECON_RESCAN: how often programs that have been scanned
	// before get a fresh whole-program run while a worker is checking in
	// (default 30 days). 0 leaves the queue to the user.
	ReconRescan time.Duration // HUNTDECK_RECON_RESCAN
	// HUNTDECK_KEEP_RUNS: how many of a program's runs to keep in the jobs
	// list and on its Subdomains tab (default 2; 0 keeps every run). The
	// worker reads the same variable from its own environment to decide how
	// many runs of files to keep on its disk.
	ReconKeep int        // HUNTDECK_KEEP_RUNS
	LogLevel  slog.Level // HUNTDECK_LOG_LEVEL: debug, info, warn, error
	LogFormat string     // HUNTDECK_LOG_FORMAT: text or json
	Proxy     *url.URL   // HUNTDECK_PROXY, optional proxy for platform traffic and the login browser
	// HUNTDECK_CHROME: the Chrome or Chromium for logins that need a browser
	// (Intigriti's web login); found on PATH if unset. It runs windowed, on a
	// virtual display without one, unless HUNTDECK_CHROME_HEADLESS is set.
	Chrome         string
	ChromeHeadless bool
	// HUNTDECK_CHROME_TIMEZONE: the browser's clock, which should match the
	// proxy's country (default: HUNTDECK_TIMEZONE).
	ChromeTimezone string
	// HUNTDECK_VNC: keep one virtual display for the login browsers, with
	// a VNC server on it, and serve noVNC at /novnc/ to watch and take
	// them over. Off by default.
	VNC bool
	// HUNTDECK_NOVNC_DIR: where the noVNC web client is (the image has it
	// in /usr/share/novnc).
	NoVNCDir string
	// HUNTDECK_READ_ONLY: a read-only install for showing other people,
	// such as a demo loaded from a seed: nothing can be changed through the
	// web UI or API, Settings and invites aren't served, and it never
	// polls. It refuses to start with platform credentials, VNC or a proxy
	// set, so it can't hold anything of an account's.
	ReadOnly bool
	// HUNTDECK_SEED_URL: where a new install downloads its starter seed
	// from, once, on its first start with an empty database (DefaultSeedURL
	// unless set; "off" for none). Never fetched again once the database
	// holds programs, nor by a read-only copy, which loads its own.
	SeedURL string
	// HUNTDECK_EXCHANGE_RATES: read the European Central Bank's exchange
	// rates (when there are earnings in a currency other than US dollars),
	// so earnings show in dollars. On unless false.
	ExchangeRates bool

	// HUNTDECK_ALLOWED_HOSTS: hostnames the web UI may be reached by, besides
	// IP addresses and localhost (guards against DNS rebinding).
	AllowedHosts []string
	// HUNTDECK_TIMEZONE: the IANA time zone dates and times are shown in,
	// until one is chosen in Settings. Data is always stored in UTC.
	Timezone string
	// HUNTDECK_FEEDBACK_EMAIL: where the UI's "Send feedback" links mail
	// to (a plain mailto:, nothing is sent by HuntDeck); none if empty.
	FeedbackEmail string
	// HUNTDECK_CLIENT_IP_HEADER: the header a proxy in front puts the
	// visitor's address in (CF-Connecting-IP behind Cloudflare), for a
	// read-only copy's per-visitor limits. Set it only when every request
	// comes through that proxy, or visitors can choose their own address.
	ClientIPHeader string
	// HUNTDECK_PUBLIC_URL: where a read-only copy is published, such as
	// https://huntdeck.io. With it the copy may be indexed by search
	// engines (its API isn't) and its pages carry canonical links, a
	// sitemap and link previews. A full install is never indexed.
	PublicURL string
	// HUNTDECK_X_ACCOUNT: an X (Twitter) account to follow for news, such
	// as huntdeck: a read-only copy links to it, and its link previews
	// name it. None if empty.
	XAccount string
	// RepoURL is HuntDeck's source repository (HUNTDECK_REPO_URL), such as
	// https://github.com/mdpsec/huntdeck: a read-only copy links to it so
	// visitors can run their own. None if empty.
	RepoURL string
	// HUNTDECK_TURNSTILE_SITEKEY: the site key of a Cloudflare Turnstile
	// widget in pre-clearance mode, for a copy whose API sits behind a
	// Cloudflare challenge. With it, the pages get Cloudflare's clearance
	// cookie from an invisible widget before they call the API, so the
	// challenge lets them through. The key is public (it's in the page);
	// Cloudflare checks the cookie itself, so HuntDeck holds no secret,
	// verifies nothing and sets no cookie or session of its own. Empty
	// (the default) changes nothing: no script, no widget, no policy
	// change.
	TurnstileSitekey string

	HackerOne HackerOne
	Bugcrowd  Bugcrowd
	Intigriti Intigriti
	YesWeHack YesWeHack
	// HuntMail is the user's HuntMail inbox, read by the Email page.
	HuntMail HuntMail
	// HUNTDECK_SOURCES: platforms HuntDeck has no client for, read from
	// documents a script of the user's writes (sources.go).
	Sources Sources
}

// HackerOne holds HackerOne credentials and polling settings.
type HackerOne struct {
	Username string // H1_USERNAME
	Token    Secret // H1_TOKEN
	// H1_EMAIL, H1_PASSWORD and H1_TOTP_SECRET sign in to the website, for
	// private programs' stats and pending invitations; the login runs in
	// Chrome. H1_OTP is taken for H1_TOTP_SECRET too.
	Email         string
	Password      Secret
	TOTPSecret    Secret
	FullInterval  time.Duration // H1_FULL_INTERVAL: refresh every program's scope; 0 disables
	QuickInterval time.Duration // H1_QUICK_INTERVAL: list programs, fetch new ones only; 0 disables
	RatePerSecond float64       // H1_RATE: request budget (API allows 10/s)
	Concurrency   int           // H1_CONCURRENCY: parallel scope fetches
	AutoAccept    bool          // H1_AUTO_ACCEPT: accept invitations as they come
}

// Enabled reports whether HackerOne credentials are configured.
func (h HackerOne) Enabled() bool { return h.Username != "" && h.Token != "" }

// Bugcrowd holds Bugcrowd credentials and polling settings. With
// PublicOnly and no credentials, only public programs are polled.
type Bugcrowd struct {
	Email         string        // BC_EMAIL
	Password      Secret        // BC_PASSWORD
	TOTPSecret    Secret        // BC_TOTP_SECRET: base32 key of the authenticator app
	Session       Secret        // BC_SESSION: session cookie copied from a browser
	PublicOnly    bool          // BC_PUBLIC_ONLY: poll public programs without credentials
	FullInterval  time.Duration // BC_FULL_INTERVAL
	QuickInterval time.Duration // BC_QUICK_INTERVAL
	RatePerSecond float64       // BC_RATE: Bugcrowd's WAF blocks fast clients
	Concurrency   int           // BC_CONCURRENCY
	AutoAccept    bool          // BC_AUTO_ACCEPT: accept invitations as they come
}

// Enabled reports whether Bugcrowd should be polled.
func (b Bugcrowd) Enabled() bool { return b.Email != "" || b.Session != "" || b.PublicOnly }

// Intigriti holds the Intigriti API token and polling settings.
type Intigriti struct {
	Token Secret // IT_TOKEN: personal access token
	// IT_EMAIL, IT_PASSWORD and IT_TOTP_SECRET sign in to the web app, which
	// has program stats the API lacks; the first login runs in Chrome.
	Email         string
	Password      Secret
	TOTPSecret    Secret
	FullInterval  time.Duration // IT_FULL_INTERVAL
	QuickInterval time.Duration // IT_QUICK_INTERVAL
	RatePerSecond float64       // IT_RATE
	Concurrency   int           // IT_CONCURRENCY
	AutoAccept    bool          // IT_AUTO_ACCEPT: accept invitations as they come
}

// Enabled reports whether Intigriti should be polled.
func (i Intigriti) Enabled() bool { return i.Token != "" }

// YesWeHack holds YesWeHack credentials and polling settings. With
// PublicOnly and no credentials, only public programs are polled.
type YesWeHack struct {
	Email         string        // YWH_EMAIL
	Password      Secret        // YWH_PASSWORD
	TOTPSecret    Secret        // YWH_TOTP_SECRET
	Token         Secret        // YWH_TOKEN: bearer token copied from a browser (lasts hours)
	PublicOnly    bool          // YWH_PUBLIC_ONLY
	FullInterval  time.Duration // YWH_FULL_INTERVAL
	QuickInterval time.Duration // YWH_QUICK_INTERVAL
	RatePerSecond float64       // YWH_RATE
	Concurrency   int           // YWH_CONCURRENCY
}

// Enabled reports whether YesWeHack should be polled.
func (y YesWeHack) Enabled() bool { return y.Email != "" || y.Token != "" || y.PublicOnly }

// HuntMail is the user's HuntMail inbox: a catch-all for hunting on their
// own Cloudflare account (https://github.com/mdpsec/huntmail). Its address
// holds a secret base path, so it's kept as a Secret like the key.
type HuntMail struct {
	URL Secret // HUNTMAIL_URL
	Key Secret // HUNTMAIL_API_KEY
	// HUNTMAIL_DOMAINS: domains to make new addresses on; HuntMail's own
	// list when empty.
	Domains []string
}

// Enabled reports whether a HuntMail inbox is set up.
func (h HuntMail) Enabled() bool { return h.URL != "" && h.Key != "" }

// Secret is a string that renders as [REDACTED] when printed or logged.
type Secret string

// Reveal returns the secret value. Call it only where the value is sent.
func (s Secret) Reveal() string { return string(s) }

func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return "[REDACTED]"
}

// GoString keeps %#v from printing the value.
func (s Secret) GoString() string { return s.String() }

// LogValue keeps slog from printing the value.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// DBPath is the location of the SQLite database inside DataDir.
func (c Config) DBPath() string { return filepath.Join(c.DataDir, "huntdeck.db") }

// BackupDir is where pre-migration backups are written.
func (c Config) BackupDir() string { return filepath.Join(c.DataDir, "backups") }

// Defaults used when a variable is unset.
const (
	DefaultListen    = "0.0.0.0:8080"
	DefaultDataDir   = "/data"
	DefaultLogFormat = "text"
	DefaultTimezone  = "America/New_York"
	// DefaultSeedURL is the public starter seed, refreshed daily: public
	// programs' platform data and history only (a signed-out seed).
	DefaultSeedURL = "https://github.com/mdpsec/huntdeck/releases/download/seed/seed.db.gz"
)

// Source abstracts environment and file access so Load is testable.
type Source struct {
	LookupEnv func(string) (string, bool)
	ReadFile  func(string) ([]byte, error)
}

// OSSource reads from the real process environment and filesystem.
var OSSource = Source{LookupEnv: os.LookupEnv, ReadFile: os.ReadFile}

// Load resolves the configuration, applying defaults and validating values.
// All problems are reported together.
func Load(src Source) (Config, error) {
	r := resolver{src: src}
	cfg := Config{
		Listen:    r.get("HUNTDECK_LISTEN", DefaultListen),
		DataDir:   r.get("HUNTDECK_DATA_DIR", DefaultDataDir),
		LogFormat: strings.ToLower(r.get("HUNTDECK_LOG_FORMAT", DefaultLogFormat)),
		Timezone:  r.get("HUNTDECK_TIMEZONE", DefaultTimezone),
	}
	if !ValidTimezone(cfg.Timezone) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_TIMEZONE %q: not a time zone name like Australia/Brisbane or UTC", cfg.Timezone))
	}
	if cfg.ClientIPHeader = r.get("HUNTDECK_CLIENT_IP_HEADER", ""); cfg.ClientIPHeader != "" && !validHeaderName(cfg.ClientIPHeader) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_CLIENT_IP_HEADER %q: not a header name like CF-Connecting-IP", cfg.ClientIPHeader))
	}
	if cfg.FeedbackEmail = r.get("HUNTDECK_FEEDBACK_EMAIL", ""); cfg.FeedbackEmail != "" {
		if a, err := mail.ParseAddress(cfg.FeedbackEmail); err != nil || a.Name != "" || a.Address != cfg.FeedbackEmail {
			r.errs = append(r.errs, fmt.Errorf("HUNTDECK_FEEDBACK_EMAIL %q: not a plain email address like hello@example.com", cfg.FeedbackEmail))
		}
	}

	if cfg.PublicURL = strings.TrimSuffix(r.get("HUNTDECK_PUBLIC_URL", ""), "/"); cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			r.errs = append(r.errs, fmt.Errorf("HUNTDECK_PUBLIC_URL %q: not an https address like https://demo.example.com", cfg.PublicURL))
		}
	}

	if cfg.XAccount = strings.TrimPrefix(r.get("HUNTDECK_X_ACCOUNT", ""), "@"); cfg.XAccount != "" && !validXAccount(cfg.XAccount) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_X_ACCOUNT %q: not an X handle like huntdeck (letters, digits and _, at most 15)", cfg.XAccount))
	}

	if cfg.RepoURL = strings.TrimSuffix(r.get("HUNTDECK_REPO_URL", ""), "/"); cfg.RepoURL != "" {
		if u, err := url.Parse(cfg.RepoURL); err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			r.errs = append(r.errs, fmt.Errorf("HUNTDECK_REPO_URL %q: not an https address like https://github.com/mdpsec/huntdeck", cfg.RepoURL))
		}
	}

	if cfg.TurnstileSitekey = strings.TrimSpace(r.get("HUNTDECK_TURNSTILE_SITEKEY", "")); cfg.TurnstileSitekey != "" && !validSitekey(cfg.TurnstileSitekey) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_TURNSTILE_SITEKEY %q: not a Turnstile site key like 0x4AAAAAAA… "+
			"(letters, digits, - and _, 12 to 64 of them; the site key from the widget, never its secret key)", cfg.TurnstileSitekey))
	}

	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_LISTEN %q: %w", cfg.Listen, err))
	}
	if cfg.DataDir == "" {
		r.errs = append(r.errs, errors.New("HUNTDECK_DATA_DIR must not be empty"))
	}
	if cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_LOG_FORMAT %q: must be text or json", cfg.LogFormat))
	}
	if err := cfg.LogLevel.UnmarshalText([]byte(r.get("HUNTDECK_LOG_LEVEL", "info"))); err != nil {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_LOG_LEVEL: %w", err))
	}
	cfg.Chrome = r.get("HUNTDECK_CHROME", "")
	cfg.ChromeHeadless = r.bool("HUNTDECK_CHROME_HEADLESS", false)
	cfg.ChromeTimezone = r.get("HUNTDECK_CHROME_TIMEZONE", cfg.Timezone)
	cfg.VNC = r.bool("HUNTDECK_VNC", false)
	cfg.NoVNCDir = r.get("HUNTDECK_NOVNC_DIR", "/usr/share/novnc")
	if !ValidTimezone(cfg.ChromeTimezone) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_CHROME_TIMEZONE %q: not a time zone name like America/New_York", cfg.ChromeTimezone))
	}
	if p := r.get("HUNTDECK_PROXY", ""); p != "" {
		u, err := url.Parse(p)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.Host == "" {
			r.errs = append(r.errs, errors.New("HUNTDECK_PROXY: must be a URL like http://127.0.0.1:8080 or socks5://host:port"))
		} else {
			cfg.Proxy = u
		}
	}

	for _, h := range strings.Split(r.get("HUNTDECK_ALLOWED_HOSTS", ""), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			cfg.AllowedHosts = append(cfg.AllowedHosts, h)
		}
	}

	cfg.HackerOne = HackerOne{
		Username:      r.get("H1_USERNAME", ""),
		Token:         Secret(r.get("H1_TOKEN", "")),
		Email:         r.get("H1_EMAIL", ""),
		Password:      Secret(r.get("H1_PASSWORD", "")),
		TOTPSecret:    Secret(r.get("H1_TOTP_SECRET", r.get("H1_OTP", ""))),
		FullInterval:  r.duration("H1_FULL_INTERVAL", 6*time.Hour),
		QuickInterval: r.duration("H1_QUICK_INTERVAL", 15*time.Minute),
		RatePerSecond: r.float("H1_RATE", 5, 0.1, 10),
		Concurrency:   r.int("H1_CONCURRENCY", 4, 1, 16),
		AutoAccept:    r.bool("H1_AUTO_ACCEPT", false),
	}
	if (cfg.HackerOne.Username == "") != (cfg.HackerOne.Token == "") {
		r.errs = append(r.errs, errors.New("H1_USERNAME and H1_TOKEN must be set together"))
	}
	if h := cfg.HackerOne; (h.Email == "") != (h.Password == "") {
		r.errs = append(r.errs, errors.New("H1_EMAIL and H1_PASSWORD must be set together"))
	}

	cfg.Bugcrowd = Bugcrowd{
		Email:         r.get("BC_EMAIL", ""),
		Password:      Secret(r.get("BC_PASSWORD", "")),
		TOTPSecret:    Secret(r.get("BC_TOTP_SECRET", "")),
		Session:       Secret(r.get("BC_SESSION", "")),
		PublicOnly:    r.bool("BC_PUBLIC_ONLY", false),
		FullInterval:  r.duration("BC_FULL_INTERVAL", 6*time.Hour),
		QuickInterval: r.duration("BC_QUICK_INTERVAL", 30*time.Minute),
		RatePerSecond: r.float("BC_RATE", 1, 0.1, 3),
		Concurrency:   r.int("BC_CONCURRENCY", 2, 1, 4),
		AutoAccept:    r.bool("BC_AUTO_ACCEPT", false),
	}
	if b := cfg.Bugcrowd; (b.Email == "") != (b.Password == "") {
		r.errs = append(r.errs, errors.New("BC_EMAIL and BC_PASSWORD must be set together"))
	}
	if b := cfg.Bugcrowd; b.TOTPSecret != "" && b.Email == "" {
		r.errs = append(r.errs, errors.New("BC_TOTP_SECRET needs BC_EMAIL and BC_PASSWORD"))
	}

	cfg.Intigriti = Intigriti{
		Token:         Secret(r.get("IT_TOKEN", "")),
		Email:         r.get("IT_EMAIL", ""),
		Password:      Secret(r.get("IT_PASSWORD", "")),
		TOTPSecret:    Secret(r.get("IT_TOTP_SECRET", "")),
		FullInterval:  r.duration("IT_FULL_INTERVAL", 6*time.Hour),
		QuickInterval: r.duration("IT_QUICK_INTERVAL", 15*time.Minute),
		RatePerSecond: r.float("IT_RATE", 2, 0.1, 10),
		Concurrency:   r.int("IT_CONCURRENCY", 2, 1, 8),
		AutoAccept:    r.bool("IT_AUTO_ACCEPT", false),
	}

	if i := cfg.Intigriti; (i.Email == "") != (i.Password == "") {
		r.errs = append(r.errs, errors.New("IT_EMAIL and IT_PASSWORD must be set together"))
	}
	if i := cfg.Intigriti; i.Email != "" && i.Token == "" {
		r.errs = append(r.errs, errors.New("IT_EMAIL needs IT_TOKEN: the web login only adds stats to the API's programs"))
	}
	if i := cfg.Intigriti; i.TOTPSecret != "" && i.Email == "" {
		r.errs = append(r.errs, errors.New("IT_TOTP_SECRET needs IT_EMAIL and IT_PASSWORD"))
	}

	cfg.YesWeHack = YesWeHack{
		Email:         r.get("YWH_EMAIL", ""),
		Password:      Secret(r.get("YWH_PASSWORD", "")),
		TOTPSecret:    Secret(r.get("YWH_TOTP_SECRET", "")),
		Token:         Secret(r.get("YWH_TOKEN", "")),
		PublicOnly:    r.bool("YWH_PUBLIC_ONLY", false),
		FullInterval:  r.duration("YWH_FULL_INTERVAL", 6*time.Hour),
		QuickInterval: r.duration("YWH_QUICK_INTERVAL", 30*time.Minute),
		RatePerSecond: r.float("YWH_RATE", 2, 0.1, 5),
		Concurrency:   r.int("YWH_CONCURRENCY", 2, 1, 4),
	}
	if y := cfg.YesWeHack; (y.Email == "") != (y.Password == "") {
		r.errs = append(r.errs, errors.New("YWH_EMAIL and YWH_PASSWORD must be set together"))
	}
	if y := cfg.YesWeHack; y.TOTPSecret != "" && y.Email == "" {
		r.errs = append(r.errs, errors.New("YWH_TOTP_SECRET needs YWH_EMAIL and YWH_PASSWORD"))
	}

	cfg.HuntMail = HuntMail{URL: Secret(strings.TrimSpace(r.get("HUNTMAIL_URL", ""))), Key: Secret(strings.TrimSpace(r.get("HUNTMAIL_API_KEY", "")))}
	if h := cfg.HuntMail; (h.URL == "") != (h.Key == "") {
		r.errs = append(r.errs, errors.New("HUNTMAIL_URL and HUNTMAIL_API_KEY must be set together"))
	}
	if u := cfg.HuntMail.URL; u != "" {
		if err := huntMailURL(u.Reveal()); err != nil {
			r.errs = append(r.errs, fmt.Errorf("HUNTMAIL_URL: %w", err))
		}
	}
	for _, d := range strings.FieldsFunc(r.get("HUNTMAIL_DOMAINS", ""), func(c rune) bool { return c == ',' || c == ' ' }) {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if !validDomain(d) {
			r.errs = append(r.errs, fmt.Errorf("HUNTMAIL_DOMAINS: %q is not a domain like example.com", d))
			continue
		}
		cfg.HuntMail.Domains = append(cfg.HuntMail.Domains, d)
	}

	list, errs := parseSources(r.get("HUNTDECK_SOURCES", ""))
	cfg.Sources = Sources{List: list, Interval: r.duration("HUNTDECK_SOURCES_INTERVAL", time.Hour)}
	r.errs = append(r.errs, errs...)

	cfg.ReadOnly = r.bool("HUNTDECK_READ_ONLY", false)
	if cfg.ReadOnly {
		r.errs = append(r.errs, readOnlyConflicts(cfg)...)
	}
	cfg.ReconFiles = r.get("HUNTDECK_RECON_FILES", "")
	if cfg.ReconFiles != "" && !filepath.IsAbs(cfg.ReconFiles) {
		r.errs = append(r.errs, fmt.Errorf("HUNTDECK_RECON_FILES %q: not an absolute path", cfg.ReconFiles))
	}
	cfg.ReconRescan = r.duration("HUNTDECK_RECON_RESCAN", 30*24*time.Hour)
	cfg.ReconKeep = r.int("HUNTDECK_KEEP_RUNS", 2, 0, 1000)
	cfg.SeedURL = seedURL(r.get("HUNTDECK_SEED_URL", DefaultSeedURL), &r.errs)
	cfg.ExchangeRates = r.bool("HUNTDECK_EXCHANGE_RATES", true)

	return cfg, errors.Join(r.errs...)
}

type resolver struct {
	src  Source
	errs []error
}

func (r *resolver) duration(name string, def time.Duration) time.Duration {
	v := r.get(name, "")
	if v == "" {
		return def
	}
	if v == "0" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		r.errs = append(r.errs, fmt.Errorf("%s %q: must be a duration of at least 1m (e.g. 15m, 6h) or 0 to disable", name, v))
		return def
	}
	return d
}

func (r *resolver) bool(name string, def bool) bool {
	v := r.get(name, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("%s %q: must be true or false", name, v))
		return def
	}
	return b
}

func (r *resolver) float(name string, def, lo, hi float64) float64 {
	v := r.get(name, "")
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < lo || f > hi {
		r.errs = append(r.errs, fmt.Errorf("%s %q: must be a number from %g to %g", name, v, lo, hi))
		return def
	}
	return f
}

func (r *resolver) int(name string, def, lo, hi int) int {
	v := r.get(name, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		r.errs = append(r.errs, fmt.Errorf("%s %q: must be a whole number from %d to %d", name, v, lo, hi))
		return def
	}
	return n
}

// get returns NAME, or the trimmed contents of the file named by NAME_FILE,
// or def when neither is set.
func (r *resolver) get(name, def string) string {
	val, hasVal := r.src.LookupEnv(name)
	path, hasFile := r.src.LookupEnv(name + "_FILE")
	switch {
	case hasVal && hasFile:
		r.errs = append(r.errs, fmt.Errorf("%s and %s_FILE are both set; use one", name, name))
		return def
	case hasFile:
		b, err := r.src.ReadFile(path)
		if err != nil {
			// Don't include the error text: it can echo file contents on some platforms.
			r.errs = append(r.errs, fmt.Errorf("%s_FILE: cannot read %q", name, path))
			return def
		}
		return strings.TrimSpace(string(b))
	case hasVal:
		return val
	default:
		return def
	}
}

// ValidTimezone reports whether name is an IANA time zone name (or UTC).
// "Local" and "" aren't: they'd mean whatever the container happens to use.
func ValidTimezone(name string) bool {
	if name == "" || name == "Local" {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// readOnlyConflicts are the settings a read-only install refuses: anything
// that would make it poll, sign in or reach a platform as an account.
func readOnlyConflicts(cfg Config) []error {
	var out []error
	for _, c := range []struct {
		on   bool
		what string
	}{
		{cfg.HackerOne.Enabled() || cfg.HackerOne.Email != "", "HackerOne credentials (H1_*)"},
		{cfg.Bugcrowd.Enabled(), "Bugcrowd credentials (BC_*)"},
		{cfg.Intigriti.Enabled() || cfg.Intigriti.Email != "", "Intigriti credentials (IT_*)"},
		{cfg.YesWeHack.Enabled(), "YesWeHack credentials (YWH_*)"},
		{cfg.VNC, "HUNTDECK_VNC"},
		{cfg.Proxy != nil, "HUNTDECK_PROXY"},
		{len(cfg.Sources.List) > 0, "HUNTDECK_SOURCES"},
		{cfg.HuntMail.URL != "" || cfg.HuntMail.Key != "", "HUNTMAIL_URL and HUNTMAIL_API_KEY"},
	} {
		if c.on {
			out = append(out, fmt.Errorf("HUNTDECK_READ_ONLY never polls or signs in: unset %s", c.what))
		}
	}
	return out
}

// huntMailURL checks a HuntMail address without saying what it is: it
// holds a secret. https (http only for this machine), with a base path.
func huntMailURL(raw string) error {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return errors.New("should look like https://<worker>.<subdomain>.workers.dev/<base path>, as HuntMail's setup printed it")
	case u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1")):
		return errors.New("must start with https://")
	case strings.Trim(u.Path, "/") == "":
		return errors.New("needs its base path, the part after the host that HuntMail's setup printed")
	}
	return nil
}

// validDomain reports whether d looks like a domain name: labels of
// letters, digits and dashes, at least two of them.
func validDomain(d string) bool {
	labels := strings.Split(d, ".")
	if len(d) > 253 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
				return false
			}
		}
	}
	return true
}

// validHeaderName reports whether name is an HTTP header name: letters,
// digits and dashes.
func validHeaderName(name string) bool {
	for _, c := range name {
		ok := c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !ok {
			return false
		}
	}
	return name != "" && len(name) <= 64
}

// validXAccount reports whether s is an X handle: 1 to 15 letters, digits
// and underscores.
func validXAccount(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// validSitekey reports whether s looks like a Cloudflare Turnstile site
// key: 12 to 64 letters, digits, dashes and underscores (the ones
// Cloudflare issues read like 0x4AAAAAAA…, and its test keys like
// 1x00000000000000000000AA). A whole URL, a copied snippet or an empty
// value is refused rather than quietly serving a broken widget.
func validSitekey(s string) bool {
	if len(s) < 12 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// seedURL reads HUNTDECK_SEED_URL: "off" (or "none", "false", "0") for no
// starter seed, else an https URL.
func seedURL(v string, errs *[]error) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "off", "none", "false", "0":
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		*errs = append(*errs, errors.New(`HUNTDECK_SEED_URL must be an https URL, or "off"`))
		return ""
	}
	return v
}
