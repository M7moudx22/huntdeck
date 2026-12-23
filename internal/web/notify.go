package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Notifier sends test messages (the notify.Notifier).
type Notifier interface {
	Test(ctx context.Context, c store.NotifyChannel) error
}

// channelKinds are the channel kinds, in display order.
var channelKinds = []struct{ Key, Label string }{
	{store.NotifyDiscord, "Discord"}, {store.NotifyTelegram, "Telegram"}, {store.NotifyWebhook, "Webhook"},
}

func channelKindLabel(k string) string {
	for _, c := range channelKinds {
		if c.Key == k {
			return c.Label
		}
	}
	return k
}

type notificationsData struct {
	Channels   []channelRow
	Deliveries []store.Delivery
	Presets    []store.NotifyPreset
	BaseURL    string // saved address for links
	Suggested  string // how this browser reached HuntDeck
	Timezone   string
	Examples   previewView // this week's messages, every kind
}

type channelRow struct {
	store.NotifyChannel
	Provider string // webhook provider, if any
	Where    string // address without secrets
	Events   string // what it sends, in words
	Filters  string // and for which programs
}

// KindLabel names the channel's kind or webhook provider for lists.
func (c channelRow) KindLabel() string {
	if c.Kind == store.NotifyWebhook {
		return notify.ProviderLabel(c.Provider)
	}
	return channelKindLabel(c.Kind)
}

// examplesShown is how many example messages the Notifications page shows.
const examplesShown = 3

// notifications lists the channels.
func (s *server) notifications(w http.ResponseWriter, r *http.Request) {
	s.renderNotifications(w, r, http.StatusOK, "")
}

func (s *server) applyNotifyPreset(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.renderNotifications(w, r, http.StatusNotFound, "No such preset.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderNotifications(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	channel, ok := parseID(r.PostForm.Get("channel"))
	if !ok {
		s.renderNotifications(w, r, http.StatusBadRequest, "Choose an existing channel.")
		return
	}
	if err := s.Store.ApplyNotifyPreset(r.Context(), id, channel); err != nil {
		s.renderNotifications(w, r, http.StatusBadRequest, "Could not apply preset. Choose a channel with the same kind and provider.")
		return
	}
	http.Redirect(w, r, "/settings/notifications?msg=preset-applied", http.StatusSeeOther)
}

func (s *server) renderNotifications(w http.ResponseWriter, r *http.Request, status int, flashErr string) {
	ctx := r.Context()
	chans, err := s.Store.NotifyChannels(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := notificationsData{Suggested: baseURL(r), Timezone: s.location(ctx).String()}
	for _, c := range chans {
		rules := notify.ParseRules(c.Rules)
		cfg := notify.ParseConfig(c.Config)
		d.Channels = append(d.Channels, channelRow{NotifyChannel: c, Provider: cfg.Provider, Where: cfg.Masked(c.Kind),
			Events: eventsText(rules), Filters: filtersText(rules)})
	}
	if d.Presets, err = s.Store.NotifyPresets(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Deliveries, err = s.Store.RecentDeliveries(ctx, 20); err != nil {
		s.serverError(w, r, err)
		return
	}
	var every notify.Rules
	for _, k := range notify.EventKinds {
		every.Events = append(every.Events, k.Key)
	}
	if d.Examples, err = s.preview(ctx, every, true, "", examplesShown); err != nil {
		s.serverError(w, r, err)
		return
	}
	set, err := s.Store.Settings(ctx, notify.BaseURLSetting)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.BaseURL = set[notify.BaseURLSetting]
	s.render(w, r, status, "notifications", pageData{Title: "Notifications", Nav: "notifications", Data: d, FlashErr: flashErr})
}

// eventsText is the kinds of event rules send, in words.
func eventsText(r notify.Rules) string {
	var kinds []string
	usual := true // the kinds a new channel sends
	for _, k := range notify.EventKinds {
		if r.Has(k.Key) {
			kinds = append(kinds, k.Short)
		}
		usual = usual && r.Has(k.Key) == k.Default
	}
	switch {
	case len(kinds) == len(notify.EventKinds):
		return "Everything"
	case len(kinds) == 0:
		return "Nothing"
	}
	t := strings.Join(kinds, ", ")
	if usual {
		return "The usual: " + t
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

// filtersText is which programs rules send events about, in words.
func filtersText(r notify.Rules) string {
	var out []string
	if len(r.Platforms) > 0 {
		names := make([]string, len(r.Platforms))
		for i, p := range r.Platforms {
			names[i] = platformLabel(p)
		}
		out = append(out, strings.Join(names, ", "))
	}
	if r.BountyOnly {
		out = append(out, "paying only")
	}
	if r.PrivateOnly {
		out = append(out, "private only")
	}
	if r.MajorScopeOnly {
		out = append(out, "wildcards and new roots")
	}
	if r.MinBounty > 0 {
		out = append(out, "top bounty "+humanize.Money(r.MinBounty, "USD")+"+")
	}
	if len(r.Tags) > 0 {
		out = append(out, "tagged "+strings.Join(r.Tags, ", "))
	}
	if len(r.ExcludeTags) > 0 {
		out = append(out, "not tagged "+strings.Join(r.ExcludeTags, ", "))
	}
	if len(out) == 0 {
		return "all programs"
	}
	return strings.Join(out, " · ")
}

// deleteChannel removes a channel.
func (s *server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	c, ok := s.channelFromPath(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteNotifyChannel(r.Context(), c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/settings/notifications?msg=channel-deleted", http.StatusSeeOther)
}

// saveBaseURL stores HuntDeck's address for links in messages.
func (s *server) saveBaseURL(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	v := strings.TrimRight(strings.TrimSpace(r.PostFormValue("base_url")), "/")
	if v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			s.renderNotifications(w, r, http.StatusBadRequest, "The address should look like https://huntdeck.your-tailnet.ts.net.")
			return
		}
	}
	err := s.Store.Write(r.Context(), func(tx *store.Tx) error {
		if v == "" {
			return tx.DeleteSetting(r.Context(), notify.BaseURLSetting)
		}
		return tx.PutSetting(r.Context(), notify.BaseURLSetting, v)
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/settings/notifications?msg=address-saved", http.StatusSeeOther)
}

// saveNotifyPreset stores the channel form's rules and timing as a reusable
// preset, without its address or secrets.
func (s *server) saveNotifyPreset(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	form := r.PostForm
	name := strings.TrimSpace(form.Get("preset_name"))
	if name == "" {
		name = strings.TrimSpace(form.Get("name")) + " preset"
	}
	rules, problem := s.rulesFrom(form)
	if problem != "" {
		s.renderNotifications(w, r, http.StatusBadRequest, problem)
		return
	}
	digestAt, err := notify.ParseDigestAt(form.Get("digest_at"))
	if err != nil {
		s.renderNotifications(w, r, http.StatusBadRequest, "Daily digest: "+err.Error()+".")
		return
	}
	kind := oneOf(form.Get("kind"), store.NotifyDiscord, store.NotifyTelegram, store.NotifyWebhook)
	provider := ""
	if kind == store.NotifyWebhook {
		provider = form.Get("provider")
		if _, ok := notify.ProviderLabels[provider]; !ok || provider == "generic" {
			provider = ""
		}
	}
	instant := isTrue(form.Get("instant"))
	if !instant && digestAt == "" {
		s.renderNotifications(w, r, http.StatusBadRequest, "A preset needs after-each-poll, a digest time, or both.")
		return
	}
	if _, err := s.Store.SaveNotifyPreset(r.Context(), store.NotifyPreset{Name: name, Kind: kind, Provider: provider,
		Rules: rules.JSON(), Instant: instant, DigestAt: digestAt}); err != nil {
		s.renderNotifications(w, r, http.StatusBadRequest, sentence(err))
		return
	}
	http.Redirect(w, r, "/settings/notifications?msg=preset-saved", http.StatusSeeOther)
}

// deleteNotifyPreset removes a saved preset.
func (s *server) deleteNotifyPreset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderNotifications(w, r, http.StatusNotFound, "No such preset.")
		return
	}
	if err := s.Store.DeleteNotifyPreset(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderNotifications(w, r, http.StatusNotFound, "No such preset.")
			return
		}
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/settings/notifications?msg=preset-deleted", http.StatusSeeOther)
}
