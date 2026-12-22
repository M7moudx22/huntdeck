package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSavedViews(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	id, err := s.SaveSavedView(ctx, "  My view ", "/programs", "?sort=paid90")
	if err != nil || id == 0 {
		t.Fatalf("save = %d, %v", id, err)
	}
	// Same page and name replaces the query and keeps the ID.
	id2, err := s.SaveSavedView(ctx, "My view", "/programs", "sort=scope")
	if err != nil || id2 != id {
		t.Fatalf("replace = %d, %v; want %d", id2, err, id)
	}
	if _, err := s.SaveSavedView(ctx, "other", "/stats", "sort=top"); err != nil {
		t.Fatal(err)
	}
	views, err := s.SavedViews(ctx, "/programs")
	if err != nil || len(views) != 1 || views[0].Query != "sort=scope" || views[0].Name != "My view" {
		t.Fatalf("views = %+v, %v", views, err)
	}
	all, err := s.SavedViews(ctx, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("all = %+v, %v", all, err)
	}
	for _, tt := range []struct{ name, page, query string }{
		{"", "/programs", ""},
		{"x", "programs", ""},
		{"x", "/programs", "a\nb"},
		{"x", "/bad path", ""},
	} {
		if _, err := s.SaveSavedView(ctx, tt.name, tt.page, tt.query); err == nil {
			t.Errorf("saved invalid view %+v", tt)
		}
	}
	if err := s.DeleteSavedView(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSavedView(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}

func TestCustomSourceChecksAndPortabilityRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	if err := s.RecordCustomSourceCheck(ctx, "acme", false, 0, "boom"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := s.RecordCustomSourceCheck(ctx, "acme", true, 4, ""); err != nil {
		t.Fatal(err)
	}
	checks, err := s.CustomSourceChecks(ctx, "acme", 10)
	if err != nil || len(checks) != 2 || !checks[0].OK || checks[0].Programs != 4 || checks[1].Error != "boom" {
		t.Fatalf("checks = %+v, %v", checks, err)
	}
	if err := s.RecordPortabilityRun(ctx, "export", "user metadata", "detail", ""); err != nil {
		t.Fatal(err)
	}
	runs, err := s.PortabilityRuns(ctx, 10)
	if err != nil || len(runs) != 1 || runs[0].Kind != "export" || runs[0].Detail != "detail" {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
}

func TestMailFlagsAndSeen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	if err := s.SetMailFlag(ctx, "m1", true, "  follow up "); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMailFlag(ctx, "m2", false, "follow up"); err != nil {
		t.Fatal(err)
	}
	flags, err := s.MailFlags(ctx, []string{"m1", "m2", "m3"})
	if err != nil || len(flags) != 2 || !flags["m1"].Starred || flags["m1"].Label != "follow up" || flags["m2"].Starred {
		t.Fatalf("flags = %+v, %v", flags, err)
	}
	labels, err := s.MailLabels(ctx)
	if err != nil || len(labels) != 1 || labels[0].Name != "follow up" || labels[0].Count != 2 {
		t.Fatalf("labels = %+v, %v", labels, err)
	}
	if err := s.SetMailFlag(ctx, "m1", false, ""); err != nil {
		t.Fatal(err)
	}
	flags, _ = s.MailFlags(ctx, []string{"m1", "m2"})
	if _, ok := flags["m1"]; ok {
		t.Errorf("cleared flag still present: %+v", flags)
	}

	added, err := s.RecordMailSeen(ctx, []string{"a", "b"}, now)
	if err != nil || len(added) != 2 {
		t.Fatalf("seen = %v, %v", added, err)
	}
	added, err = s.RecordMailSeen(ctx, []string{"b", "c"}, now)
	if err != nil || len(added) != 1 || added[0] != "c" {
		t.Fatalf("second seen = %v, %v", added, err)
	}
	pending, err := s.UnnotifiedMailSeen(ctx, 10)
	if err != nil || len(pending) != 3 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	cid, err := s.SaveNotifyChannel(ctx, NotifyChannel{Name: "hook", Kind: NotifyWebhook, Config: `{"url":"http://127.0.0.1/h"}`, Rules: `{}`, Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.QueueMailNotifications(ctx, []string{"a", "b"}, []OutboxMessage{{ChannelID: cid, Kind: OutboxPoll, Events: "[]"}}, nil, now); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.UnnotifiedMailSeen(ctx, 10)
	if len(pending) != 1 || pending[0] != "c" {
		t.Errorf("after queue pending = %v, want c", pending)
	}
}

func TestDiagnosticsAndSearchMyReports(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	if _, err := s.AddManualReport(ctx, ReportInput{Platform: "independent", ProgramName: "Acme", Title: "Stored XSS on example.com",
		State: "new", SubmittedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	d, err := s.Diagnostics(ctx)
	if err != nil || d.Reports != 1 || d.SchemaVersion == 0 || d.At.IsZero() {
		t.Fatalf("diagnostics = %+v, %v", d, err)
	}
	hits, err := s.SearchMyReports(ctx, "xss", 5)
	if err != nil || len(hits) != 1 || hits[0].Title != "Stored XSS on example.com" || hits[0].ProgramName != "Acme" {
		t.Fatalf("hits = %+v, %v", hits, err)
	}
	if hits, _ := s.SearchMyReports(ctx, "nothing-matches", 5); len(hits) != 0 {
		t.Errorf("unexpected hits %+v", hits)
	}
	if f := FileSize(""); f != 0 {
		t.Errorf("FileSize empty = %d", f)
	}
}
