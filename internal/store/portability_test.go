package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestPortableExportImport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	src := newTestStore(t, func() time.Time { return now })
	var pid int64
	if err := src.Write(ctx, func(tx *Tx) error {
		var err error
		pid, err = tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SetTags(ctx, pid, []string{"focus", "vip"}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AddMailAddress(ctx, pid, "acme@example.com", "scope"); err != nil {
		t.Fatal(err)
	}
	if err := src.SetMailFlag(ctx, "m1", true, "otp"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.SaveSavedView(ctx, "paid", "/programs", "sort=paid90"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.SaveNotifyPreset(ctx, NotifyPreset{Name: "focus", Kind: NotifyWebhook, Provider: "slack",
		Rules: `{"events":["invite"]}`, Instant: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.SaveReports(ctx, "fake", []platform.Report{{Key: "r1", ProgramHandle: "acme", ProgramName: "Acme",
		Title: "XSS", State: platform.ReportNew, SubmittedAt: now.Add(-48 * time.Hour), Marker: "m1"}}); err != nil {
		t.Fatal(err)
	}
	reps, _ := src.MyReports(ctx, ReportFilter{})
	rid := reps[0].ID
	if err := src.SetMyReportTags(ctx, rid, "xss, urgent"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AddMyReportNote(ctx, rid, "note one"); err != nil {
		t.Fatal(err)
	}
	due := now.Add(24 * time.Hour)
	remID, err := src.AddMyReportReminder(ctx, rid, due, "follow up")
	if err != nil {
		t.Fatal(err)
	}
	if err := src.SetMyReportReminderDone(ctx, rid, remID, true); err != nil {
		t.Fatal(err)
	}
	follow := now.Add(48 * time.Hour)
	if err := src.SetMyReportWorkflow(ctx, rid, &follow, 30); err != nil {
		t.Fatal(err)
	}

	doc, err := src.ExportPortable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != PortableFormat || doc.Version != PortableVersion || len(doc.SavedViews) != 1 ||
		len(doc.ProgramTags) != 1 || len(doc.MailAddresses) != 1 || len(doc.MailFlags) != 1 ||
		len(doc.NotifyPresets) != 1 || len(doc.Reports) != 1 {
		t.Fatalf("export = %+v", doc)
	}
	pr := doc.Reports[0]
	if pr.Key != "r1" || len(pr.Tags) != 2 || len(pr.Notes) != 1 || len(pr.Reminders) != 1 || pr.Reminders[0].DoneAt == nil ||
		pr.FollowUpAt == nil || pr.EffortMinutes != 30 {
		t.Errorf("portable report = %+v", pr)
	}
	raw, _ := json.Marshal(doc)
	for _, leak := range []string{"https://acme.example", "password", "secret", "http://"} {
		if strings.Contains(strings.ToLower(string(raw)), leak) {
			t.Errorf("export contains %q: %s", leak, raw)
		}
	}

	dst := newTestStore(t, func() time.Time { return now })
	var dpid int64
	if err := dst.Write(ctx, func(tx *Tx) error {
		var err error
		dpid, err = tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "acme", Name: "Acme", URL: "https://acme.example/", State: "open"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.SaveReports(ctx, "fake", []platform.Report{{Key: "r1", ProgramHandle: "acme", ProgramName: "Acme",
		Title: "XSS", State: platform.ReportNew, SubmittedAt: now.Add(-48 * time.Hour), Marker: "m1"}}); err != nil {
		t.Fatal(err)
	}
	// Add one entry for a program and a report that don't exist here: they
	// are skipped without failing the import.
	doc.ProgramTags = append(doc.ProgramTags, PortableTags{Platform: "fake", Handle: "missing", Tags: []string{"x"}})
	doc.Reports = append(doc.Reports, PortableReport{Platform: "fake", Key: "missing"})
	res, err := dst.ImportPortable(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Views != 1 || res.Tags != 1 || res.ReportTags != 1 || res.Addresses != 1 || res.Flags != 1 ||
		res.Presets != 1 || res.Reports != 1 || res.Notes != 1 || res.Reminders != 1 || res.Skipped != 2 {
		t.Fatalf("import result = %+v", res)
	}
	if tags, _ := dst.ProgramTags(ctx, dpid); len(tags) != 2 {
		t.Errorf("program tags = %v", tags)
	}
	dreps, _ := dst.MyReports(ctx, ReportFilter{})
	if len(dreps) != 1 {
		t.Fatalf("dest reports = %+v", dreps)
	}
	dr, _ := dst.MyReportByID(ctx, dreps[0].ID)
	if dr.FollowUpAt == nil || dr.EffortMinutes != 30 || len(dr.Tags) != 2 {
		t.Errorf("dest report workflow = %+v", dr)
	}
	if notes, _ := dst.MyReportNotes(ctx, dr.ID); len(notes) != 1 || notes[0].Body != "note one" {
		t.Errorf("dest notes = %+v", notes)
	}
	if rems, _ := dst.MyReportReminders(ctx, dr.ID); len(rems) != 1 || rems[0].DoneAt == nil {
		t.Errorf("dest reminders = %+v", rems)
	}
	// Importing again adds no duplicate notes or reminders.
	res, err = dst.ImportPortable(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Notes != 0 || res.Reminders != 0 {
		t.Errorf("second import result = %+v", res)
	}
	bad := doc
	bad.Format = "other"
	if _, err := dst.ImportPortable(ctx, bad); err == nil {
		t.Error("imported a document with the wrong format")
	}
	bad = doc
	bad.Version = 99
	if _, err := dst.ImportPortable(ctx, bad); err == nil {
		t.Error("imported a document with the wrong version")
	}
}
