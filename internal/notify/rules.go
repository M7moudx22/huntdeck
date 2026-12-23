package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Rules choose what a channel is sent (stored as JSON).
type Rules struct {
	Events      []string `json:"events"`
	Platforms   []string `json:"platforms,omitempty"` // empty: all
	BountyOnly  bool     `json:"bounty_only,omitempty"`
	PrivateOnly bool     `json:"private_only,omitempty"`
	// MinBounty keeps programs whose top bounty is at least this much;
	// programs whose top bounty isn't known pass.
	MinBounty   float64  `json:"min_bounty,omitempty"`
	Tags        []string `json:"tags,omitempty"`         // programs with any of these (empty: all)
	ExcludeTags []string `json:"exclude_tags,omitempty"` // never programs with these
	// MajorScopeOnly keeps only wildcards and new root domains in "scope
	// added" events.
	MajorScopeOnly bool `json:"major_scope_only,omitempty"`
	// SensitiveMail is explicit consent to send codes and action URLs off-box.
	SensitiveMail  bool `json:"sensitive_mail,omitempty"`
	ReconHostLimit int  `json:"recon_host_limit,omitempty"` // per-program recon event, 0: normal cap
}

// DefaultRules are a new channel's rules.
func DefaultRules() Rules {
	var r Rules
	for _, k := range EventKinds {
		if k.Default {
			r.Events = append(r.Events, k.Key)
		}
	}
	return r
}

// ParseRules reads stored rules; unreadable ones send nothing.
func ParseRules(s string) Rules {
	var r Rules
	_ = json.Unmarshal([]byte(s), &r)
	return r
}

// JSON encodes the rules for storage.
func (r Rules) JSON() string {
	b, _ := json.Marshal(r) // plain fields; can't fail
	return string(b)
}

// Has reports whether the rules send events of kind.
func (r Rules) Has(kind string) bool {
	return slices.Contains(r.Events, kind) || kind == EventPlatformRecovered && slices.Contains(r.Events, EventPlatformProblem)
}

// Match returns e as this channel should get it, or false to skip it.
func (r Rules) Match(e Event) (Event, bool) {
	e = r.SafeEvent(e)
	if !r.Has(e.Kind) {
		return e, false
	}
	if e.Kind != EventMailNew && len(r.Platforms) > 0 && !slices.Contains(r.Platforms, e.Platform) {
		return e, false
	}
	p := e.Program
	if p == nil { // platform events
		return e, true
	}
	switch {
	case p.ignored,
		r.BountyOnly && !p.Bounty,
		r.PrivateOnly && !p.Private,
		r.MinBounty > 0 && p.TopBounty != nil && *p.TopBounty < r.MinBounty,
		len(r.Tags) > 0 && !slices.ContainsFunc(p.Tags, func(t string) bool { return slices.Contains(r.Tags, t) }),
		slices.ContainsFunc(p.Tags, func(t string) bool { return slices.Contains(r.ExcludeTags, t) }):
		return e, false
	}
	if r.MajorScopeOnly && e.Kind == EventScopeAdded {
		var keep []Asset
		for _, a := range e.Assets {
			if a.Type == scope.AssetWildcard || a.NewRoot {
				keep = append(keep, a)
			}
		}
		if len(keep) == 0 {
			return e, false
		}
		e.Assets, e.AssetsTotal = keep, 0
	}
	return e, true
}

// SafeEvent also applies at delivery, including messages queued by older builds.
func (r Rules) SafeEvent(e Event) Event {
	if e.Mail != nil && !r.SensitiveMail {
		m := *e.Mail
		m.Code, m.ActionURL = "", ""
		e.Mail = &m
	}
	if r.ReconHostLimit > 0 && (e.Kind == EventReconNew || e.Kind == EventReconChanged || e.Kind == EventReconGone) && len(e.Assets) > r.ReconHostLimit {
		if e.AssetsTotal < len(e.Assets) {
			e.AssetsTotal = len(e.Assets)
		}
		e.Assets = e.Assets[:r.ReconHostLimit]
	}
	return e
}

// Config is a channel's address and secrets (stored as JSON).
type Config struct {
	URL      string `json:"url,omitempty"`      // Discord webhook, webhook URL or ntfy address
	Token    string `json:"token,omitempty"`    // Telegram bot token or Pushover application token
	ChatID   string `json:"chat_id,omitempty"`  // Telegram chat
	Secret   string `json:"secret,omitempty"`   // webhook signing secret, optional
	Provider string `json:"provider,omitempty"` // webhook provider: "" (generic), slack, ntfy or pushover
	User     string `json:"user,omitempty"`     // Pushover user or group key
}

// ParseConfig reads a stored config.
//
//nolint:gosec // returns stored private configuration to delivery code, never a public JSON response
func ParseConfig(s string) Config {
	var c Config
	_ = json.Unmarshal([]byte(s), &c)
	return c
}

// JSON encodes the config for storage.
func (c Config) JSON() string {
	b, _ := json.Marshal(c) //nolint:gosec // stored in the database on purpose; never logged or shown (see Masked)
	return string(b)
}

var (
	discordWebhook = regexp.MustCompile(`^https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]+/[A-Za-z0-9_-]+$`)
	telegramToken  = regexp.MustCompile(`^[0-9]{3,}:[A-Za-z0-9_-]{20,}$`)
	telegramChat   = regexp.MustCompile(`^(?:-?[0-9]+|@[A-Za-z0-9_]{4,})$`)
	slackWebhook   = regexp.MustCompile(`^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+$`)
	pushoverKey    = regexp.MustCompile(`^[A-Za-z0-9]{20,64}$`)
)

// Validate checks a config for a channel kind; errors are safe to show.
func (c Config) Validate(kind string) error {
	switch kind {
	case store.NotifyDiscord:
		if !discordWebhook.MatchString(c.URL) {
			return errors.New("the Discord webhook URL should look like https://discord.com/api/webhooks/123/abc (channel settings › Integrations › Webhooks › Copy Webhook URL)")
		}
	case store.NotifyTelegram:
		if !telegramToken.MatchString(c.Token) {
			return errors.New("the Telegram bot token should look like 123456:ABC-… (from @BotFather)")
		}
		if !telegramChat.MatchString(c.ChatID) {
			return errors.New("the Telegram chat ID should be a number (negative for groups) or @channelname")
		}
	case store.NotifyWebhook:
		switch c.Provider {
		case "", "generic":
			u, err := url.Parse(c.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
				return errors.New("the webhook URL should be an http or https URL")
			}
		case "slack":
			if !slackWebhook.MatchString(c.URL) {
				return errors.New("the Slack webhook URL should look like https://hooks.slack.com/services/T…/B…/…")
			}
		case "ntfy":
			u, err := url.Parse(c.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") == "" {
				return errors.New("the ntfy URL should be an http or https address including a topic, such as https://ntfy.sh/huntdeck")
			}
		case "pushover":
			if !pushoverKey.MatchString(c.Token) {
				return errors.New("the Pushover application token should be 30 letters and digits (from pushover.net/apps/build)")
			}
			if !pushoverKey.MatchString(c.User) {
				return errors.New("the Pushover user key should be 30 letters and digits (from your Pushover dashboard)")
			}
		default:
			return errors.New("unknown webhook provider")
		}
	default:
		return fmt.Errorf("unknown channel kind %q", kind)
	}
	return nil
}

// Masked shows where a channel sends without its secrets.
func (c Config) Masked(kind string) string {
	switch kind {
	case store.NotifyTelegram:
		return "chat " + c.ChatID
	case store.NotifyDiscord:
		if i := strings.LastIndex(c.URL, "/"); i > 0 {
			return c.URL[:i] + "/…"
		}
	case store.NotifyWebhook:
		switch c.Provider {
		case "slack":
			return "Slack webhook …"
		case "ntfy":
			if u, err := url.Parse(c.URL); err == nil {
				return u.Scheme + "://" + u.Host + "/…"
			}
		case "pushover":
			return "Pushover user …" + c.User[max(0, len(c.User)-4):]
		default:
			if u, err := url.Parse(c.URL); err == nil {
				return u.Scheme + "://" + u.Host + "/…"
			}
		}
	}
	return "…"
}

// ParseDigestAt reads a digest time, "HH:MM"; "" is no digest.
func ParseDigestAt(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return "", errors.New("the digest time should be like 09:00")
	}
	return t.Format("15:04"), nil
}

// LastSlot is the latest digest time at or before now, in loc.
func LastSlot(digestAt string, now time.Time, loc *time.Location) time.Time {
	hh, mm, _ := strings.Cut(digestAt, ":")
	h, _ := strconv.Atoi(hh)
	m, _ := strconv.Atoi(mm)
	local := now.In(loc)
	slot := time.Date(local.Year(), local.Month(), local.Day(), h, m, 0, 0, loc)
	if slot.After(now) {
		slot = time.Date(local.Year(), local.Month(), local.Day()-1, h, m, 0, 0, loc)
	}
	return slot.UTC()
}

// Providers are the webhook channel's providers, in display order.
var ProviderLabels = map[string]string{"": "Webhook", "generic": "Webhook", "slack": "Slack", "ntfy": "ntfy", "pushover": "Pushover"}

// ProviderLabel returns a config's provider name for display.
func ProviderLabel(provider string) string {
	if l, ok := ProviderLabels[provider]; ok {
		return l
	}
	return "Webhook"
}

// ParseClock reads an HH:MM time; "" means none.
func ParseClock(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return "", errors.New("the time should be like 22:00")
	}
	return t.Format("15:04"), nil
}

// ParseQuietHours reads the daily quiet window; both must be set and differ
// or both empty.
func ParseQuietHours(from, to string) (string, string, error) {
	var err error
	if from, err = ParseClock(from); err != nil {
		return "", "", errors.New("quiet hours start: " + err.Error())
	}
	if to, err = ParseClock(to); err != nil {
		return "", "", errors.New("quiet hours end: " + err.Error())
	}
	if (from == "") != (to == "") {
		return "", "", errors.New("set both quiet hours start and end, or leave both empty")
	}
	if from != "" && from == to {
		return "", "", errors.New("quiet hours start and end must differ")
	}
	return from, to, nil
}

// InQuietHours reports whether now falls in a channel's daily quiet window
// and, if so, when it ends.
func InQuietHours(from, to string, now time.Time, loc *time.Location) (time.Time, bool) {
	if from == "" || to == "" || loc == nil {
		return time.Time{}, false
	}
	fh, fm := clockMinutes(from)
	th, tm := clockMinutes(to)
	local := now.In(loc)
	nowM := local.Hour()*60 + local.Minute()
	var in bool
	if fh*60+fm < th*60+tm {
		in = nowM >= fh*60+fm && nowM < th*60+tm
	} else {
		in = nowM >= fh*60+fm || nowM < th*60+tm
	}
	if !in {
		return time.Time{}, false
	}
	y, mo, d := local.Date()
	end := time.Date(y, mo, d, th, tm, 0, 0, loc)
	if !end.After(local) {
		end = end.AddDate(0, 0, 1)
	}
	return end.UTC(), true
}

func clockMinutes(s string) (int, int) {
	hh, mm, _ := strings.Cut(s, ":")
	h, _ := strconv.Atoi(hh)
	m, _ := strconv.Atoi(mm)
	return h, m
}
