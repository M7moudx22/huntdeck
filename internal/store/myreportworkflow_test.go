package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestReportNotesTagsAndReminders(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	id, err := s.AddManualReport(ctx, ReportInput{Platform: "independent", ProgramName: "Acme", Title: "XSS on example.com",
		State: "new", SubmittedAt: now.Add(-48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddMyReportNote(ctx, id, "   "); err == nil {
		t.Error("empty note accepted")
	}
	noteID, err := s.AddMyReportNote(ctx, id, "first note")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddMyReportNote(ctx, 9999, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("note on missing report = %v", err)
	}
	if err := s.UpdateMyReportNote(ctx, id, noteID, "edited note"); err != nil {
		t.Fatal(err)
	}
	notes, err := s.MyReportNotes(ctx, id)
	if err != nil || len(notes) != 1 || notes[0].Body != "edited note" {
		t.Fatalf("notes = %+v, %v", notes, err)
	}
	if err := s.UpdateMyReportNote(ctx, id, 9999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("edit missing note = %v", err)
	}

	if err := s.SetMyReportTags(ctx, id, "XSS, needs-followup, xss, , triage"); err != nil {
		t.Fatal(err)
	}
	tags, err := s.MyReportTags(ctx, id)
	if err != nil || len(tags) != 3 || tags[0] != "needs-followup" || tags[1] != "triage" || tags[2] != "xss" {
		t.Fatalf("tags = %v, %v", tags, err)
	}
	if all, _ := s.AllReportTags(ctx); len(all) != 3 {
		t.Errorf("all tags = %+v", all)
	}
	if err := s.SetMyReportTags(ctx, 9999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("tags on missing report = %v", err)
	}
	if got := CleanReportTags(" A ,a,, B ," + string(make([]byte, 100))); len(got) < 2 {
		t.Errorf("clean tags = %v", got)
	}

	follow := now.Add(72 * time.Hour)
	if err := s.SetMyReportWorkflow(ctx, id, &follow, 45); err != nil {
		t.Fatal(err)
	}
	r, err := s.MyReportByID(ctx, id)
	if err != nil || r.FollowUpAt == nil || !r.FollowUpAt.Equal(follow) || r.EffortMinutes != 45 {
		t.Fatalf("workflow = %+v, %v", r, err)
	}
	if err := s.SetMyReportWorkflow(ctx, 9999, nil, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("workflow on missing report = %v", err)
	}

	if _, err := s.AddMyReportReminder(ctx, id, time.Time{}, ""); err == nil {
		t.Error("reminder without a date accepted")
	}
	dueAt := now.Add(-time.Hour)
	rid, err := s.AddMyReportReminder(ctx, id, dueAt, "ping the triager")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddMyReportReminder(ctx, id, now.Add(24*time.Hour), "later"); err != nil {
		t.Fatal(err)
	}
	due, err := s.DueMyReportReminders(ctx, now)
	if err != nil || len(due) != 1 || due[0].ID != rid {
		t.Fatalf("due reminders = %+v, %v", due, err)
	}
	notices, err := s.DueReportReminderNotices(ctx, now)
	if err != nil || len(notices) != 1 || notices[0].Reminder.ID != rid || notices[0].Report.Title != "XSS on example.com" ||
		notices[0].Report.ProgramName != "Acme" {
		t.Fatalf("notices = %+v, %v", notices, err)
	}
	cid, err := s.SaveNotifyChannel(ctx, NotifyChannel{Name: "hook", Kind: NotifyWebhook, Config: `{"url":"http://127.0.0.1/h"}`, Rules: `{}`, Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.QueueReportReminders(ctx, []int64{rid}, []OutboxMessage{{ChannelID: cid, Kind: OutboxPoll, Events: "[]"}}, nil, now); err != nil {
		t.Fatal(err)
	}
	if notices, _ := s.DueReportReminderNotices(ctx, now); len(notices) != 0 {
		t.Errorf("notified reminder still due: %+v", notices)
	}
	// Marking done removes it from due reminders and reopens when cleared.
	if err := s.SetMyReportReminderDone(ctx, id, rid, true); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.DueMyReportReminders(ctx, now.Add(48*time.Hour)); len(due) != 1 {
		t.Errorf("done reminder still due: %+v", due)
	}
	if err := s.SetMyReportReminderDone(ctx, id, rid, false); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMyReportReminder(ctx, id, rid); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMyReportReminder(ctx, id, rid); !errors.Is(err, ErrNotFound) {
		t.Errorf("second reminder delete = %v", err)
	}
	if err := s.DeleteMyReportNote(ctx, id, noteID); err != nil {
		t.Fatal(err)
	}
}

func TestBulkReportEditsAndSyncKeepsWorkflow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	if _, err := s.SaveReports(ctx, "fake", []platform.Report{
		{Key: "r1", ProgramHandle: "acme", ProgramName: "Acme", Title: "One", State: platform.ReportNew,
			SubmittedAt: now.Add(-48 * time.Hour), Marker: "m1"},
		{Key: "r2", ProgramHandle: "acme", ProgramName: "Acme", Title: "Two", State: platform.ReportNew,
			SubmittedAt: now.Add(-24 * time.Hour), Marker: "m2"},
	}); err != nil {
		t.Fatal(err)
	}
	rs, err := s.MyReports(ctx, ReportFilter{})
	if err != nil || len(rs) != 2 {
		t.Fatalf("reports = %+v, %v", rs, err)
	}
	ids := []int64{rs[0].ID, rs[1].ID}
	r1 := rs[0].ID
	if rs[1].Key == "r1" {
		r1 = rs[1].ID
	}
	if _, err := s.BulkReportState(ctx, ids, "triaged"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BulkReportTag(ctx, ids, "Need Follow-up", true); err != nil {
		t.Fatal(err)
	}
	at := now.Add(24 * time.Hour)
	if _, err := s.BulkReportFollowUp(ctx, ids, &at); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BulkReportTag(ctx, ids, "need follow-up", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BulkReportState(ctx, ids, ""); err == nil {
		t.Error("empty bulk state accepted")
	}
	if _, err := s.BulkReportTag(ctx, ids, " ", true); err == nil {
		t.Error("empty bulk tag accepted")
	}
	// The user's workflow metadata survives a sync that changes the report.
	if err := s.SetMyReportTags(ctx, r1, "important"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddMyReportNote(ctx, r1, "my note"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveReports(ctx, "fake", []platform.Report{
		{Key: "r1", ProgramHandle: "acme", ProgramName: "Acme", Title: "One renamed", State: platform.ReportResolved,
			SubmittedAt: now.Add(-48 * time.Hour), Marker: "m1b"},
		{Key: "r2", ProgramHandle: "acme", ProgramName: "Acme", Title: "Two", State: platform.ReportNew,
			SubmittedAt: now.Add(-24 * time.Hour), Marker: "m2"},
	}); err != nil {
		t.Fatal(err)
	}
	r, err := s.MyReportByID(ctx, r1)
	if err != nil {
		t.Fatal(err)
	}
	if r.State != platform.ReportTriaged || r.Title != "One renamed" {
		t.Errorf("sync didn't update synced fields or overwrote hand-set state: %+v", r)
	}
	if tags, _ := s.MyReportTags(ctx, r1); len(tags) != 1 || tags[0] != "important" {
		t.Errorf("sync overwrote tags: %v", tags)
	}
	if notes, _ := s.MyReportNotes(ctx, r1); len(notes) != 1 || notes[0].Body != "my note" {
		t.Errorf("sync overwrote notes: %+v", notes)
	}
	if r.FollowUpAt == nil || !r.FollowUpAt.Equal(at) || r.EffortMinutes != 0 {
		t.Errorf("sync overwrote follow-up: %+v", r)
	}
}
