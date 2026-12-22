package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestReportWorkflowFilters(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	rs := e.addReports(t)
	ctx := context.Background()
	if err := e.store.SetMyReportTags(ctx, rs[0].ID, "triage"); err != nil {
		t.Fatal(err)
	}
	past := e.store.Now().Add(-time.Hour)
	if err := e.store.SetMyReportWorkflow(ctx, rs[0].ID, &past, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AddMyReportReminder(ctx, rs[0].ID, past, "follow up"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"tag=triage", "followup=overdue", "reminder=due", "tag=triage&followup=set&reminder=open"} {
		res, body := e.do(e.client(), "GET", "/api/v1/reports?"+query, nil, nil)
		var got apiMyReportListJSON
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK || got.Total != 1 || got.Reports[0].ID != rs[0].ID {
			t.Fatalf("%s: unexpected results", query)
		}
	}
	for _, key := range []string{"followup", "reminder"} {
		res, body := e.do(e.client(), "GET", "/reports?status=all&sort="+key, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "Follow-up") || !strings.Contains(body, "Reminder") {
			t.Fatal("workflow columns missing")
		}
	}
}

func TestMailFlagsSearchOlderThan200(t *testing.T) {
	t.Parallel()
	fm := &fakeMail{}
	for i := range 450 {
		fm.emails = append(fm.emails, huntmail.Email{ID: fmt.Sprintf("m%d", i), Subject: fmt.Sprintf("Message %d", i), To: "test@example.com"})
	}
	e := newTestEnv(t, func(d *Deps) { d.Mail = fm })
	if err := e.store.SetMailFlag(context.Background(), "m449", true, "follow"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"label=follow", "star=1", "label=follow&star=1"} {
		res, body := e.do(e.client(), "GET", "/email?"+query, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "Message 449") || strings.Contains(body, ">Message 0<") {
			t.Fatalf("full inbox filter %s failed", query)
		}
	}
}

func TestApplyNotificationPreset(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	id, err := e.store.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "Acme alerts", Kind: store.NotifyWebhook,
		Config: `{"provider":"ntfy","url":"https://example.com/topic","token":"fake-secret"}`, Rules: `{}`, Enabled: true, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := e.store.SaveNotifyPreset(ctx, store.NotifyPreset{Name: "Digest", Kind: store.NotifyWebhook, Provider: "ntfy", Rules: `{"events":["scope_added"]}`, DigestAt: "09:00"})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := e.store.NotifyChannel(ctx, id)
	res, _ := e.do(e.client(), "POST", fmt.Sprintf("/settings/notifications/presets/%d/apply", presetID), url.Values{"channel": {fmt.Sprint(id)}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("apply: %d", res.StatusCode)
	}
	after, _ := e.store.NotifyChannel(ctx, id)
	if before.Config != after.Config || before.Name != after.Name || !after.Enabled || after.Instant || after.DigestAt != "09:00" || after.Rules == before.Rules {
		t.Fatal("preset changed destination or failed to apply timing/rules")
	}
	wrong, err := e.store.SaveNotifyPreset(ctx, store.NotifyPreset{Name: "Other", Kind: store.NotifyDiscord, Rules: `{}`, Instant: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.ApplyNotifyPreset(ctx, wrong, id); err == nil {
		t.Fatal("accepted incompatible preset")
	}
}

func TestCustomScopeEntry(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	for _, side := range []string{"in", "out"} {
		res, _ := e.do(e.client(), "POST", "/programs/fake/acme/scope/add", url.Values{"identifier": {"custom.example.net"}, "side": {side}, "instruction": {"Local notes"}}, nil)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("add %s: %d", side, res.StatusCode)
		}
		res, body := e.do(e.client(), "GET", "/programs/fake/acme?tab=scope&show="+side, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "custom.example.net") || !strings.Contains(body, "Added locally") {
			t.Fatal("custom scope missing")
		}
	}
	p, err := e.store.Program(context.Background(), "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range p.Entries {
		if entry.Manual {
			count++
			if len(entry.Targets) == 0 {
				t.Fatal("missing derived targets")
			}
		}
	}
	if count != 2 {
		t.Fatalf("local entries: %d", count)
	}
}

func TestReconChangeDateRange(t *testing.T) {
	t.Parallel()
	f := store.ReconChangeFilter{}
	if err := reconChangeDates(&f, "2026-12-01", "2026-12-01", time.UTC); err != nil {
		t.Fatal(err)
	}
	if f.Before.Sub(f.Since) != 24*time.Hour {
		t.Fatal("last day not inclusive")
	}
	e := newTestEnv(t)
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"from=2026-12-01&to=2026-12-02", 200}, {"from=invalid", 400},
		{"from=2026-12-02&to=2026-12-01", 400}, {"format=csv&from=2026-12-01", 200},
	} {
		res, body := e.do(e.client(), "GET", "/recon/changes?"+tc.query, nil, nil)
		if res.StatusCode != tc.status {
			t.Errorf("%s: %d", tc.query, res.StatusCode)
		}
		if strings.Contains(tc.query, "csv") && !strings.Contains(body, "old_value,new_value") {
			t.Fatal("CSV header missing")
		}
	}
}
