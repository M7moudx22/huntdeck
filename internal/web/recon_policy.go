package web

import (
	"encoding/json"
	"errors"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/recon"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A selected-target run is an intersection, never a widening to another
// path on the same host when that target has since been revoked.
func refreshedReconPlan(j *store.ReconJob, p *store.ProgramDetail) reconPlan {
	current := programReconPlan(p)
	if j.Kind != store.ReconTargetJob {
		return current
	}
	plan := reconPlan{Domains: slices.Clone(j.Targets), Probes: slices.Clone(j.Probes), CIDRs: slices.Clone(j.CIDRs), Patterns: slices.Clone(j.Patterns)}
	plan.Domains = slices.DeleteFunc(plan.Domains, func(v string) bool { return !slices.Contains(current.Domains, v) })
	plan.Probes = allowedReconCandidates(p, plan.Probes).Allowed
	plan.CIDRs = slices.DeleteFunc(plan.CIDRs, func(v string) bool { return !slices.Contains(current.CIDRs, v) })
	plan.Patterns = slices.DeleteFunc(plan.Patterns, func(v recon.ProbePattern) bool { return !slices.Contains(current.Patterns, v) })
	return plan
}

// apiReconPolicy is delivered only to the local worker, never terminal logs.
type apiReconPolicy struct {
	RateLimit      float64 `json:"rate_limit"`
	UserAgent      string  `json:"user_agent,omitempty"`
	Header         string  `json:"header,omitempty"`
	FilterRequired bool    `json:"filter_required"`
	CaptureAllowed bool    `json:"capture_allowed"`
}

type apiReconFilterRequest struct {
	Worker     string   `json:"worker"`
	Attempt    int64    `json:"attempt"`
	Candidates []string `json:"candidates"`
}

type apiReconFilterJSON struct {
	Allowed  []string        `json:"allowed"`
	Rejected int             `json:"rejected"`
	Policy   *apiReconPolicy `json:"policy,omitempty"`
}

func reconAutomationAllowed(p *store.ProgramDetail) bool {
	return p.RemovedAt == nil && p.ScopeUnavailableAt == nil && !p.Ignored && p.State == "open" && (p.Testing == nil || !p.Testing.NoAutomation)
}

func reconNeedsPolicy(p *store.ProgramDetail) bool {
	if p.Testing != nil && (p.Testing.NoAutomation || p.Testing.RateLimit > 0 || p.Testing.Header != "" || p.Testing.UserAgent != "") {
		return true
	}
	for _, e := range p.Entries {
		if !e.InScope && e.RemovedAt == nil {
			return true
		}
	}
	return false
}

func reconPolicy(p *store.ProgramDetail) *apiReconPolicy {
	r := &apiReconPolicy{FilterRequired: true, CaptureAllowed: !reconNeedsPolicy(p)}
	if p.Testing != nil {
		r.RateLimit, r.UserAgent, r.Header = p.Testing.RateLimit, p.Testing.UserAgent, p.Testing.Header
	}
	return r
}

// Filter just before every probe pass, not merely when a job is queued. A
// positive local entry never overrides a platform's explicit exclusion here.
func allowedReconCandidates(p *store.ProgramDetail, candidates []string) apiReconFilterJSON {
	out := apiReconFilterJSON{Allowed: []string{}}
	var rules, exclusions []scope.Rule
	for _, e := range p.Entries {
		if e.RemovedAt != nil {
			continue
		}
		for _, t := range e.Targets {
			rule := scope.Rule{ProgramID: p.ID, InScope: e.InScope, Target: t}
			rules = append(rules, rule)
			if !e.InScope {
				exclusions = append(exclusions, rule)
			}
		}
	}
	for _, candidate := range candidates {
		if !reconAutomationAllowed(p) {
			out.Rejected++
			continue
		}
		allowed := false
		for _, rule := range rules {
			if rule.InScope && reconRuleMatches(rule, candidate) {
				allowed = true
				break
			}
		}
		if !allowed || len(scope.Match(exclusions, candidate)) > 0 {
			out.Rejected++
			continue
		}
		out.Allowed = append(out.Allowed, candidate)
	}
	return out
}

// Scope search is deliberately permissive about schemes/ports. A probe must
// instead honor an explicit URL scheme and port, not broaden it to the host.
func reconRuleMatches(rule scope.Rule, candidate string) bool {
	if len(scope.Match([]scope.Rule{rule}, candidate)) == 0 {
		return false
	}
	if rule.Target.Kind != scope.KindURL {
		return true
	}
	raw := rule.Target.Value
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := neturl.Parse(raw)
	if err != nil {
		return false
	}
	v, err := neturl.Parse(candidate)
	if err != nil {
		return false
	}
	port := func(u *neturl.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if u.Scheme == "https" {
			return "443"
		}
		if u.Scheme == "http" {
			return "80"
		}
		return ""
	}
	if u.Scheme == "" {
		return u.Port() == "" || port(u) == port(v)
	}
	if !strings.EqualFold(u.Scheme, v.Scheme) {
		return false
	}
	// An explicit URL target includes its effective port: https://host/path
	// does not authorize the same path on another port.
	return port(u) == port(v)
}

func (s *server) apiReconFilter(w http.ResponseWriter, r *http.Request) {
	if !s.reconAPI(w) {
		return
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "No such job.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var in apiReconFilterRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Candidates) > 1000 {
		writeJSONError(w, http.StatusBadRequest, "Supply at most 1000 candidate hosts or URLs.")
		return
	}
	j, err := s.Store.ReconJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "No such job.")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if j.Status != store.ReconRunning || j.Worker != strings.TrimSpace(in.Worker) || j.Attempt != in.Attempt {
		writeJSONError(w, http.StatusConflict, "This job assignment is no longer current.")
		return
	}
	p, err := s.Store.Program(r.Context(), j.Program.Platform, j.Program.Handle)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := allowedReconCandidates(p, in.Candidates)
	out.Policy = reconPolicy(p)
	writeJSON(w, http.StatusOK, out)
}
