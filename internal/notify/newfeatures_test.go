package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestFromReconChanges(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	p := store.NotifyProgram{ProgramRef: store.ProgramRef{ID: 1, Platform: "fake", Handle: "acme", Name: "Acme",
		URL: "https://platform.example/acme"}, OffersBounty: true}
	changes := []store.ReconNotifyChange{
		{ReconChange: store.ReconChange{ID: 1, ProgramID: 1, Host: "api.acme.example", Kind: "new", Field: "subdomain", NewValue: "api.acme.example", DetectedAt: at}, Program: p},
		{ReconChange: store.ReconChange{ID: 2, ProgramID: 1, Host: "www.acme.example", Kind: "new", Field: "probe", NewValue: "https://www.acme.example", DetectedAt: at}, Program: p},
		{ReconChange: store.ReconChange{ID: 3, ProgramID: 1, Host: "api.acme.example", Kind: "changed", Field: "title", OldValue: "Old", NewValue: "New", DetectedAt: at.Add(time.Minute)}, Program: p},
		{ReconChange: store.ReconChange{ID: 4, ProgramID: 1, Host: "old.acme.example", Kind: "gone", Field: "subdomain", OldValue: "old.acme.example", DetectedAt: at}, Program: p},
	}
	events := FromReconChanges(changes)
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 grouped by kind: %+v", len(events), events)
	}
	byKind := map[string]Event{}
	for _, e := range events {
		byKind[e.Kind] = e
	}
	nw := byKind[EventReconNew]
	if nw.count() != 2 || len(nw.Assets) != 2 || nw.Assets[0].Note != "subdomain" || nw.Assets[1].Note != "host" ||
		nw.Program == nil || nw.Program.Handle != "acme" {
		t.Errorf("new = %+v", nw)
	}
	ch := byKind[EventReconChanged]
	if ch.count() != 1 || len(ch.Assets) != 1 || ch.Assets[0].Note != "title: Old → New" || !ch.At.Equal(at.Add(time.Minute)) {
		t.Errorf("changed = %+v", ch)
	}
	gn := byKind[EventReconGone]
	if gn.count() != 1 || len(gn.Assets) != 1 || gn.Assets[0].Note != "no longer seen" {
		t.Errorf("gone = %+v", gn)
	}
	// Many changes in one group count past the asset cap.
	var many []store.ReconNotifyChange
	for range maxAssets + 5 {
		many = append(many, store.ReconNotifyChange{ReconChange: store.ReconChange{ID: 1, ProgramID: 1, Host: "h.acme.example",
			Kind: "new", Field: "subdomain", DetectedAt: at}, Program: p})
	}
	big := FromReconChanges(many)[0]
	if len(big.Assets) != maxAssets || big.AssetsTotal != maxAssets+5 || big.count() != maxAssets+5 {
		t.Errorf("big = %d assets, total %d, count %d", len(big.Assets), big.AssetsTotal, big.count())
	}
}

func TestFromMail(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if _, ok := FromMail(huntmail.Email{ID: "m1", Newsletter: true, Codes: []string{"123456"}}); ok {
		t.Error("newsletter with a code notified")
	}
	if _, ok := FromMail(huntmail.Email{ID: "m1", Subject: "plain", Text: "body"}); ok {
		t.Error("plain mail notified")
	}
	ev, ok := FromMail(huntmail.Email{ID: "m2", ReceivedAt: at, To: "me@example.com", HeaderFrom: "Sender <s@example.com>",
		Subject: "Your code", Codes: []string{"654321", "999999"}, Text: "secret body"})
	if !ok || ev.Kind != EventMailNew || ev.Mail == nil || ev.Mail.Code != "654321" || ev.Mail.Sender != "Sender <s@example.com>" ||
		ev.Mail.Subject != "Your code" || !ev.At.Equal(at) {
		t.Fatalf("code mail = %+v ok=%v", ev, ok)
	}
	ev, ok = FromMail(huntmail.Email{ID: "m3", ReceivedAt: at, From: "noreply@example.com", Subject: "Confirm",
		Action: &huntmail.Action{Kind: "Verify", URL: "https://example.com/verify?t=abc", Text: "verify now"}})
	if !ok || ev.Mail.ActionKind != "Verify" || ev.Mail.ActionURL != "https://example.com/verify?t=abc" || ev.Mail.Sender != "noreply@example.com" {
		t.Fatalf("action mail = %+v ok=%v", ev, ok)
	}
	// Rendered messages show the code/link but never the mail's body.
	r := renderer{st: discordStyle{}, base: "https://huntdeck.example", loc: time.UTC}
	codeEv, _ := FromMail(huntmail.Email{ID: "m2", ReceivedAt: at, HeaderFrom: "Sender", Subject: "Your code", Codes: []string{"654321"}, Text: "secret body"})
	msg := r.parts(store.OutboxPoll, []Event{codeEv}, at, discordLimit)[0]
	if !strings.Contains(msg, "654321") || !strings.Contains(msg, "/email/m2") || strings.Contains(msg, "secret body") {
		t.Errorf("rendered mail = %s", msg)
	}
}

type fakeMailSource struct {
	emails  []huntmail.Email
	hidden  []huntmail.Email
	listErr error
	getErr  error
	listed  int
	got     []string
}

func (f *fakeMailSource) List(_ context.Context, _ huntmail.Filter) (huntmail.Page, error) {
	f.listed++
	if f.listErr != nil {
		return huntmail.Page{}, f.listErr
	}
	return huntmail.Page{Emails: append([]huntmail.Email(nil), f.emails...)}, nil
}

func (f *fakeMailSource) Get(_ context.Context, id string) (huntmail.Email, error) {
	f.got = append(f.got, id)
	if f.getErr != nil {
		return huntmail.Email{}, f.getErr
	}
	for _, e := range append(append([]huntmail.Email(nil), f.emails...), f.hidden...) {
		if e.ID == id {
			return e, nil
		}
	}
	return huntmail.Email{}, huntmail.ErrNotFound
}

func TestMailNotificationsFirstRunAndOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	hook := newSink(t)
	e.channel("hook", store.NotifyWebhook, Config{URL: hook.srv.URL + "/in"},
		Rules{Events: []string{EventMailNew}, SensitiveMail: true}, true, "")
	m := &fakeMailSource{emails: []huntmail.Email{
		{ID: "old", ReceivedAt: e.clock.Add(-time.Hour), HeaderFrom: "Old", Subject: "old code", Codes: []string{"111111"}},
	}}
	e.n.Mail = m
	e.tick()
	if len(hook.got()) != 0 {
		t.Fatalf("first mail listing notified: %v", hook.got())
	}
	if set, err := e.store.Settings(ctx, mailNotifySetting); err != nil || set[mailNotifySetting] == "" {
		t.Fatalf("initialized setting = %v, %v", set, err)
	}
	// A new code and a new action link notify; a newsletter and plain mail
	// don't, and bodies are never sent.
	m.emails = append(m.emails,
		huntmail.Email{ID: "new1", ReceivedAt: e.clock, To: "me@example.com", HeaderFrom: "Bank", Subject: "Your code",
			Codes: []string{"222222"}, Text: "SECRET BODY"},
		huntmail.Email{ID: "new2", ReceivedAt: e.clock, HeaderFrom: "Site", Subject: "Verify",
			Action: &huntmail.Action{Kind: "Verify", URL: "https://example.com/verify"}},
		huntmail.Email{ID: "nl", ReceivedAt: e.clock, HeaderFrom: "News", Subject: "Newsletter", Newsletter: true, Codes: []string{"333333"}},
		huntmail.Email{ID: "plain", ReceivedAt: e.clock, HeaderFrom: "Friend", Subject: "Hi", Text: "body"},
	)
	e.tick()
	got := hook.got()
	if len(got) != 1 {
		t.Fatalf("new mail messages = %d: %v", len(got), got)
	}
	for _, want := range []string{"Your code", "222222", "Verify", "https://example.com/verify"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("mail message lacks %q: %s", want, got[0])
		}
	}
	for _, leak := range []string{"SECRET BODY", "Newsletter", "333333", "Friend"} {
		if strings.Contains(got[0], leak) {
			t.Errorf("mail message leaked %q: %s", leak, got[0])
		}
	}
	e.tick()
	if len(hook.got()) != 1 {
		t.Errorf("mail notified twice: %d", len(hook.got()))
	}
	// Mail not on the listing page is read by ID; a failed listing is
	// ignored rather than breaking other notifications.
	m.hidden = append(m.hidden, huntmail.Email{ID: "hidden", ReceivedAt: e.clock, HeaderFrom: "Hidden", Subject: "Code",
		Codes: []string{"444444"}})
	if _, err := e.store.RecordMailSeen(ctx, []string{"hidden"}, e.clock); err != nil {
		t.Fatal(err)
	}
	m.listErr = errors.New("down")
	e.tick()
	if len(hook.got()) != 1 {
		t.Errorf("failed listing changed deliveries: %d", len(hook.got()))
	}
	m.listErr = nil
	e.tick()
	if len(m.got) == 0 || len(hook.got()) != 2 || !strings.Contains(hook.got()[1], "444444") {
		t.Errorf("mail fetched by ID: got=%v hook=%v", m.got, hook.got())
	}
}

func TestReminderAndQuietHoursNotifications(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	hook := newSink(t)
	chID := e.channel("hook", store.NotifyWebhook, Config{URL: hook.srv.URL + "/in"},
		Rules{Events: []string{EventReportReminder}}, true, "")
	rid, err := e.store.AddManualReport(ctx, store.ReportInput{Platform: "independent", ProgramName: "Acme",
		Title: "XSS on example.com", State: "new", SubmittedAt: e.clock.Add(-48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	remID, err := e.store.AddMyReportReminder(ctx, rid, e.clock.Add(-time.Hour), "ask for status")
	if err != nil {
		t.Fatal(err)
	}
	e.tick()
	got := hook.got()
	if len(got) != 1 || !strings.Contains(got[0], "Follow-up reminder due") || !strings.Contains(got[0], "ask for status") ||
		!strings.Contains(got[0], "XSS on example.com") {
		t.Fatalf("reminder message = %v", got)
	}
	e.tick()
	if len(hook.got()) != 1 {
		t.Errorf("reminder notified twice: %d", len(hook.got()))
	}
	_ = remID

	// Quiet hours hold a message until the window ends.
	e.clock = time.Date(2026, 10, 27, 8, 30, 0, 0, time.UTC)
	c, err := e.store.NotifyChannel(ctx, chID)
	if err != nil {
		t.Fatal(err)
	}
	c.QuietFrom, c.QuietTo = "08:00", "09:00"
	if _, err := e.store.SaveNotifyChannel(ctx, *c); err != nil {
		t.Fatal(err)
	}
	rem2, err := e.store.AddMyReportReminder(ctx, rid, e.clock.Add(-time.Minute), "quiet reminder")
	if err != nil {
		t.Fatal(err)
	}
	e.tick()
	if len(hook.got()) != 1 {
		t.Fatalf("message sent during quiet hours: %v", hook.got())
	}
	// The reminder was queued and marked notified even while deferred.
	if notices, _ := e.store.DueReportReminderNotices(ctx, e.clock); len(notices) != 0 {
		t.Errorf("deferred reminder still due: %+v", notices)
	}
	_ = rem2
	e.clock = time.Date(2026, 10, 27, 9, 1, 0, 0, time.UTC)
	e.tick()
	if got := hook.got(); len(got) != 2 || !strings.Contains(got[1], "quiet reminder") {
		t.Fatalf("after quiet hours = %v", got)
	}
}

func TestQuietHoursParsing(t *testing.T) {
	for _, tt := range []struct {
		from, to string
		ok       bool
	}{
		{"", "", true}, {"22:00", "07:00", true}, {"12:00", "14:00", true},
		{"22:00", "", false}, {"", "07:00", false}, {"10:00", "10:00", false}, {"25:00", "07:00", false},
	} {
		from, to, err := ParseQuietHours(tt.from, tt.to)
		if (err == nil) != tt.ok {
			t.Errorf("ParseQuietHours(%q,%q) = %q,%q,%v", tt.from, tt.to, from, to, err)
		}
	}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 1, h, m, 0, 0, time.UTC) }
	if until, quiet := InQuietHours("22:00", "07:00", at(23, 0), time.UTC); !quiet || !until.Equal(at(7, 0).Add(24*time.Hour)) {
		t.Errorf("overnight 23:00 quiet=%v until=%v", quiet, until)
	}
	if until, quiet := InQuietHours("22:00", "07:00", at(6, 59), time.UTC); !quiet || !until.Equal(at(7, 0)) {
		t.Errorf("overnight 06:59 quiet=%v until=%v", quiet, until)
	}
	if _, quiet := InQuietHours("22:00", "07:00", at(7, 0), time.UTC); quiet {
		t.Error("07:00 is still quiet")
	}
	if _, quiet := InQuietHours("12:00", "14:00", at(13, 0), time.UTC); !quiet {
		t.Error("13:00 isn't quiet")
	}
	if _, quiet := InQuietHours("", "", at(13, 0), time.UTC); quiet {
		t.Error("empty quiet hours are quiet")
	}
}

func TestWebhookProvidersValidateAndMask(t *testing.T) {
	for _, tt := range []struct {
		name string
		c    Config
		ok   bool
	}{
		{"slack", Config{Provider: "slack", URL: "https://hooks.slack.com/services/T000/B000/abc"}, true},
		{"slack bad host", Config{Provider: "slack", URL: "https://example.com/services/T000/B000/abc"}, false},
		{"ntfy", Config{Provider: "ntfy", URL: "https://ntfy.sh/huntdeck-topic"}, true},
		{"ntfy no topic", Config{Provider: "ntfy", URL: "https://ntfy.sh/"}, false},
		{"pushover", Config{Provider: "pushover", Token: strings.Repeat("a", 30), User: strings.Repeat("b", 30)}, true},
		{"pushover bad token", Config{Provider: "pushover", Token: "short", User: strings.Repeat("b", 30)}, false},
		{"unknown", Config{Provider: "other", URL: "https://example.com/hook"}, false},
	} {
		if err := tt.c.Validate(store.NotifyWebhook); (err == nil) != tt.ok {
			t.Errorf("%s: Validate = %v", tt.name, err)
		}
	}
	secret := strings.Repeat("b", 30)
	if m := (Config{Provider: "pushover", Token: strings.Repeat("a", 30), User: secret}).Masked(store.NotifyWebhook); strings.Contains(m, secret) || !strings.HasSuffix(m, "bbbb") {
		t.Errorf("pushover masked = %q", m)
	}
	if m := (Config{Provider: "slack", URL: "https://hooks.slack.com/services/T000/B000/secret"}).Masked(store.NotifyWebhook); strings.Contains(m, "secret") {
		t.Errorf("slack masked = %q", m)
	}
	if m := (Config{Provider: "ntfy", URL: "https://ntfy.sh/private-topic"}).Masked(store.NotifyWebhook); strings.Contains(m, "private-topic") {
		t.Errorf("ntfy masked = %q", m)
	}
}
