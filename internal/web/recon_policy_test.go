package web

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestReconCandidateExclusionsAndRestrictions(t *testing.T) {
	t.Parallel()
	p := &store.ProgramDetail{ProgramRef: store.ProgramRef{ID: 1, State: "open"}}
	for _, e := range []struct {
		ident, kind string
		in          bool
	}{{"*.example.com", "wildcard", true}, {"blocked.example.com", "domain", false}, {"blocked.example.com", "domain", true}, {"192.0.2.0/24", "cidr", true}, {"192.0.2.8", "ip", false}, {"https://paths.example.net/allowed/*", "url", true}} {
		p.Entries = append(p.Entries, store.EntryView{Identifier: e.ident, InScope: e.in, Targets: scope.Targets(e.kind, e.ident)})
	}
	got := allowedReconCandidates(p, []string{"https://api.example.com", "blocked.example.com", "192.0.2.8", "192.0.2.9", "https://paths.example.net/allowed/one", "https://paths.example.net/other"})
	if !slices.Equal(got.Allowed, []string{"https://api.example.com", "192.0.2.9", "https://paths.example.net/allowed/one"}) || got.Rejected != 3 {
		t.Fatalf("filter=%+v", got)
	}
	p.Testing = &platform.TestingRules{NoAutomation: true}
	if got := allowedReconCandidates(p, []string{"api.example.com"}); len(got.Allowed) != 0 {
		t.Fatal("no-automation ignored")
	}
}

func TestReconFilterAssignmentAndLegacyWorker(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	res, body := doJSON(t, e, "POST", "/api/v1/recon/jobs", apiReconCreateJSON{Program: "fake/acme"})
	if res.StatusCode != http.StatusAccepted {
		t.Fatal(body)
	}
	_, body = doJSON(t, e, "POST", "/api/v1/recon/jobs/claim", map[string]any{"worker": "old"})
	var claim apiReconClaimJSON
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job != nil {
		t.Fatalf("legacy worker got policy job: %s", body)
	}
	if _, err := e.store.CreateReconJob(context.Background(), store.ReconJob{ProgramID: 1, Kind: store.ReconProgramJob, Targets: []string{"acme.example"}}); err != nil {
		t.Fatal(err)
	}
	_, body = doJSON(t, e, "POST", "/api/v1/recon/jobs/claim", apiReconClaimRequest{Worker: "modern", Protocol: 2})
	if err := json.Unmarshal([]byte(body), &claim); err != nil || claim.Job == nil {
		t.Fatalf("claim=%s", body)
	}
	j := claim.Job
	res, _ = doJSON(t, e, "POST", "/api/v1/recon/jobs/"+itoa(j.ID)+"/filter", apiReconFilterRequest{Worker: "stale", Attempt: j.Attempt, Candidates: []string{"www.acme.example"}})
	if res.StatusCode != 409 {
		t.Fatalf("stale filter=%d", res.StatusCode)
	}
	res, body = doJSON(t, e, "POST", "/api/v1/recon/jobs/"+itoa(j.ID)+"/filter", apiReconFilterRequest{Worker: "modern", Attempt: j.Attempt, Candidates: []string{"www.acme.example", "admin.acme.example"}})
	var filtered apiReconFilterJSON
	if err := json.Unmarshal([]byte(body), &filtered); err != nil || res.StatusCode != 200 || !slices.Equal(filtered.Allowed, []string{"www.acme.example"}) {
		t.Fatalf("filter=%s", body)
	}
}

func TestReconURLSchemePortAndRevokedTarget(t *testing.T) {
	t.Parallel()
	p := &store.ProgramDetail{ProgramRef: store.ProgramRef{ID: 1, State: "open"}, Entries: []store.EntryView{{InScope: true, Targets: scope.Targets("url", "https://api.example.com:8443/v1/*")}}}
	got := allowedReconCandidates(p, []string{"https://api.example.com:8443/v1/x", "http://api.example.com:8443/v1/x", "https://api.example.com/v1/x", "https://api.example.com:8443/v2/x"})
	if !slices.Equal(got.Allowed, []string{"https://api.example.com:8443/v1/x"}) {
		t.Fatalf("URL restriction=%+v", got)
	}
	defaultPort := &store.ProgramDetail{ProgramRef: store.ProgramRef{ID: 1, State: "open"}, Entries: []store.EntryView{{InScope: true, Targets: scope.Targets("url", "https://api.example.com/v1/*")}}}
	got = allowedReconCandidates(defaultPort, []string{"https://api.example.com/v1/x", "https://api.example.com:443/v1/x", "https://api.example.com:8443/v1/x"})
	if !slices.Equal(got.Allowed, []string{"https://api.example.com/v1/x", "https://api.example.com:443/v1/x"}) {
		t.Fatalf("default URL port restriction=%+v", got)
	}
	j := &store.ReconJob{Kind: store.ReconTargetJob, Probes: []string{"https://api.example.com:8443/v2/"}}
	if refreshedReconPlan(j, p).hasWork() {
		t.Fatal("revoked target widened to another path")
	}
}
