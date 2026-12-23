package notify

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

type pagedNotifyMail struct {
	pages map[string]huntmail.Page
	calls []string
}

func (m *pagedNotifyMail) List(_ context.Context, f huntmail.Filter) (huntmail.Page, error) {
	m.calls = append(m.calls, f.Cursor)
	return m.pages[f.Cursor], nil
}
func (m *pagedNotifyMail) Get(context.Context, string) (huntmail.Email, error) {
	return huntmail.Email{}, huntmail.ErrNotFound
}

func TestMailNotificationPaginationAndCheckpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		return tx.PutSetting(ctx, mailNotifySetting, e.clock.Add(-time.Hour).Format(time.RFC3339))
	}); err != nil {
		t.Fatal(err)
	}
	m := &pagedNotifyMail{pages: map[string]huntmail.Page{"": {NextCursor: "next"}, "next": {Emails: []huntmail.Email{{ID: "zz-tail", ReceivedAt: e.clock}}}}}
	page := m.pages[""]
	for i := range 100 {
		page.Emails = append(page.Emails, huntmail.Email{ID: fmt.Sprintf("m-%03d", i), ReceivedAt: e.clock})
	}
	m.pages[""] = page
	e.n.Mail = m
	if err := e.n.queueMailNotifications(ctx, e.clock); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.calls, []string{"", "next"}) {
		t.Fatalf("pages=%v", m.calls)
	}
	remaining, err := e.store.UnnotifiedMailSeen(ctx, 100)
	if err != nil || !slices.Contains(remaining, "zz-tail") {
		t.Fatalf("second page wasn't persisted: %v %v", remaining, err)
	}
	// A loop is incomplete and must not advance the checkpoint or record mail.
	before, _ := e.store.Settings(ctx, mailNotifySetting)
	m.pages = map[string]huntmail.Page{"": {NextCursor: "loop"}, "loop": {NextCursor: "loop", Emails: []huntmail.Email{{ID: "must-not-commit", ReceivedAt: e.clock.Add(time.Hour)}}}}
	if err := e.n.queueMailNotifications(ctx, e.clock); err == nil {
		t.Fatal("cursor loop accepted")
	}
	after, _ := e.store.Settings(ctx, mailNotifySetting)
	if before[mailNotifySetting] != after[mailNotifySetting] {
		t.Fatal("partial listing advanced checkpoint")
	}
}

func TestSensitiveMailRequiresExplicitConsent(t *testing.T) {
	t.Parallel()
	event := Event{Kind: EventMailNew, Mail: &Mail{Code: "123456", ActionURL: "https://example.com/verify?fake=value"}}
	for _, enabled := range []bool{false, true} {
		r := Rules{Events: []string{EventMailNew}, SensitiveMail: enabled}
		got, ok := r.Match(event)
		if !ok {
			t.Fatal("event lost")
		}
		if (got.Mail.Code != "") != enabled || (got.Mail.ActionURL != "") != enabled {
			t.Fatalf("sensitive mail consent=%v", enabled)
		}
	}
	if event.Mail.Code == "" {
		t.Fatal("routing mutated another channel's event")
	}
}

func TestReconNotificationHostLimitKeepsCount(t *testing.T) {
	t.Parallel()
	event := Event{Kind: EventReconNew, Assets: []Asset{{Identifier: "a.example.com"}, {Identifier: "b.example.com"}}}
	got, ok := (Rules{Events: []string{EventReconNew}, ReconHostLimit: 1}).Match(event)
	if !ok || len(got.Assets) != 1 || got.AssetsTotal != 2 || len(event.Assets) != 2 {
		t.Fatalf("host detail limit=%+v", got)
	}
}
