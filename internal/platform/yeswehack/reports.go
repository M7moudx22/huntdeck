package yeswehack

// The account's own reports and payments (platform.ReportFetcher), from
// api.yeswehack.com:
//
//   - POST /v2/hunter/reports?page=N&resultsPerPage=100, every page:
//     report summaries (state, title, program, severity, reward, dates).
//   - GET /reports/{id} for each report whose marker moved since the last
//     read, and GET /reports/{id}/logs for its paginated timeline: state
//     changes and bounty awards, never the write-up or messages.
//   - The report's reward field supplies a payment when no bounty log is
//     present.
//
// Never kept: description, technical information, proof of concept,
// messages, attachments, names or any other free text. Verified against
// the endpoints the YesWeHack web app uses (2026-12).

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// ReportsConfigured implements platform.ReportFetcher: reports need a
// login or pasted token; public mode lists programs only.
func (c *Client) ReportsConfigured() bool {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return c.email != "" || c.token != "" || c.host != nil
}

type ywhReportJSON struct {
	ID      json.RawMessage `json:"id"`
	LocalID string          `json:"local_id"`
	Title   string          `json:"title"`
	Scope   string          `json:"scope"`
	Program struct {
		Title string `json:"title"`
		Slug  string `json:"slug"`
	} `json:"program"`
	Status json.RawMessage `json:"status"`
	// Criticity may be at the top level or inside cvss; both are kept
	// because the API exposes it in both places on different endpoints.
	Criticity string `json:"criticity"`
	CVSS      *struct {
		Criticity string  `json:"criticity"`
		Score     float64 `json:"score"`
	} `json:"cvss"`
	Reward                      *float64 `json:"reward"`
	Currency                    string   `json:"currency"`
	CreatedAt                   string   `json:"created_at"`
	ChangedAt                   string   `json:"changed_at"`
	AskForFixVerificationStatus string   `json:"ask_for_fix_verification_status"`
	DuplicateOf                 any      `json:"duplicate_of"`
}

type ywhReportDetail struct {
	ywhReportJSON
}

type ywhLogJSON struct {
	ID                 json.RawMessage `json:"id"`
	Type               string          `json:"type"`
	CreatedAt          string          `json:"created_at"`
	Status             string          `json:"status"`
	OldStatus          string          `json:"old_status"`
	NewStatus          string          `json:"new_status"`
	OldCVSS            any             `json:"old_cvss"`
	NewCVSS            any             `json:"new_cvss"`
	OldPriority        any             `json:"old_priority"`
	NewPriority        any             `json:"new_priority"`
	RewardType         string          `json:"reward_type"`
	BountyRewardAmount *float64        `json:"bounty_reward_amount"`
	Private            *bool           `json:"private"`
	DuplicateOf        any             `json:"duplicate_of"`
}

// idString reads an ID that may be a number or a string.
func ywhID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return str
	}
	return strings.Trim(s, `"`)
}

// ywhStatus reads status, which the listing sends as an object with
// workflow_state and details may send as a string.
func ywhStatus(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		WorkflowState string `json:"workflow_state"`
		State         string `json:"state"`
		Name          string `json:"name"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return firstString(obj.WorkflowState, obj.State, obj.Name)
	}
	return ""
}

func firstString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ywhStates maps YesWeHack's workflow states to HuntDeck's.
var ywhStates = map[string]string{
	"new":            platform.ReportNew,
	"under_review":   platform.ReportTriaged,
	"accepted":       platform.ReportAccepted,
	"more_info":      platform.ReportNew,
	"resolved":       platform.ReportResolved,
	"informative":    platform.ReportInformative,
	"wont_fix":       platform.ReportAcceptedRisk,
	"rtfs":           platform.ReportAccepted,
	"spam":           platform.ReportSpam,
	"out_of_scope":   platform.ReportOutOfScope,
	"not_applicable": platform.ReportNotApplicable,
	"invalid":        platform.ReportNotApplicable,
	"duplicate":      platform.ReportDuplicate,
	"auto_close":     platform.ReportNotApplicable,
}

func ywhState(raw string) string {
	if st, ok := ywhStates[strings.ToLower(strings.TrimSpace(raw))]; ok {
		return st
	}
	return platform.ReportNew
}

// ywhSeverity maps YesWeHack's criticity codes or words to HuntDeck's.
func ywhSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "c", "critical":
		return platform.SeverityCritical
	case "h", "high":
		return platform.SeverityHigh
	case "m", "medium":
		return platform.SeverityMedium
	case "l", "low":
		return platform.SeverityLow
	case "n", "none":
		return platform.SeverityNone
	}
	return ""
}

// ywhTime parses the API's RFC 3339 timestamps.
func ywhTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		if t2, err2 := time.Parse(time.RFC3339Nano, s); err2 == nil {
			t = t2
		} else {
			return nil
		}
	}
	t = t.UTC()
	return &t
}

func ywhCriticity(r ywhReportJSON) string {
	if c := firstString(r.Criticity); c != "" {
		return c
	}
	if r.CVSS != nil {
		return r.CVSS.Criticity
	}
	return ""
}

func ywhScore(r ywhReportJSON) *float64 {
	if r.CVSS != nil && r.CVSS.Score > 0 {
		v := r.CVSS.Score
		return &v
	}
	return nil
}

// convertYWHReport reads only the listing's safe fields.
func convertYWHReport(rj ywhReportJSON) platform.Report {
	status := ywhStatus(rj.Status)
	crit := ywhCriticity(rj)
	created := ywhTime(rj.CreatedAt)
	changed := ywhTime(rj.ChangedAt)
	key := strings.TrimSpace(rj.LocalID)
	if key == "" {
		key = ywhID(rj.ID)
	}
	if key == "" || created == nil {
		return platform.Report{}
	}
	r := platform.Report{
		Key:            key,
		ProgramHandle:  rj.Program.Slug,
		ProgramName:    firstString(rj.Program.Title, rj.Program.Slug),
		Title:          strings.TrimSpace(rj.Title),
		URL:            "https://yeswehack.com/reports/" + url.PathEscape(key),
		State:          ywhState(status),
		RawState:       status,
		Severity:       ywhSeverity(crit),
		SeverityLabel:  crit,
		SubmittedAt:    *created,
		LastActivityAt: changed,
	}
	if r.SeverityLabel == r.Severity {
		r.SeverityLabel = ""
	}
	if strings.EqualFold(status, "more_info") {
		r.WaitingOn = "you"
	}
	if rj.CVSS != nil {
		r.CVSS = ywhScore(rj)
	}
	markerParts := []string{status, strings.TrimSpace(rj.ChangedAt), crit, ywhRewardString(rj.Reward), rj.Currency, rj.AskForFixVerificationStatus}
	r.Marker = strings.Join(markerParts, "|")
	raw, _ := json.Marshal(map[string]any{
		"status": status, "scope": strings.TrimSpace(rj.Scope), "criticity": crit,
		"ask_for_fix_verification_status": rj.AskForFixVerificationStatus,
	})
	r.Raw = raw
	return r
}

func ywhRewardString(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

// FetchReports implements platform.ReportFetcher.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.ReportsConfigured() {
		return false, errors.New("yeswehack: reports need YWH_TOKEN or YWH_EMAIL/YWH_PASSWORD")
	}
	var list []ywhReportJSON
	seen := map[string]bool{}
	total, pages := -1, 1
	for page := 1; page <= pages; page++ {
		if page > maxPages {
			break
		}
		var p struct {
			Items      []ywhReportJSON `json:"items"`
			Pagination struct {
				NbPages   int `json:"nb_pages"`
				NbResults int `json:"nb_results"`
			} `json:"pagination"`
		}
		u := fmt.Sprintf("%s/v2/hunter/reports?page=%d&resultsPerPage=100", c.base, page)
		if err := c.requestJSON(ctx, "POST", u, map[string]any{}, &p); err != nil {
			return false, fmt.Errorf("yeswehack: list reports page %d: %w", page, err)
		}
		if total < 0 {
			total, pages = p.Pagination.NbResults, p.Pagination.NbPages
			if pages < 1 {
				pages = 1
			}
			if pages > maxPages {
				return false, fmt.Errorf("yeswehack: list reports: more than %d pages", maxPages)
			}
		}
		if len(p.Items) == 0 {
			break
		}
		added := 0
		for _, it := range p.Items {
			id := ywhID(it.ID)
			if id == "" {
				id = strings.TrimSpace(it.LocalID)
			}
			if id != "" && seen[id] {
				continue
			}
			if id != "" {
				seen[id] = true
			}
			list = append(list, it)
			added++
		}
		if added == 0 {
			break
		}
		if len(list) >= total && total >= 0 {
			break
		}
	}
	if total < 0 {
		return false, errors.New("yeswehack: list reports: response has no pagination.nb_results (format changed?)")
	}
	complete := len(list) >= total
	slices.SortStableFunc(list, func(a, b ywhReportJSON) int {
		at, bt := ywhTime(a.CreatedAt), ywhTime(b.CreatedAt)
		switch {
		case at == nil && bt == nil:
			return cmp.Compare(ywhID(b.ID), ywhID(a.ID))
		case at == nil:
			return 1
		case bt == nil:
			return -1
		default:
			return bt.Compare(*at)
		}
	})
	var batch []platform.Report
	details := 0
	var detailErr error
	for _, rj := range list {
		r := convertYWHReport(rj)
		if r.Key == "" || r.SubmittedAt.IsZero() {
			continue
		}
		if known[r.Key] != r.Marker && details < maxDetails && detailErr == nil {
			details++
			if err := c.addYWHDetail(ctx, &r, ywhID(rj.ID)); err != nil {
				if ctx.Err() != nil {
					return false, err
				}
				detailErr = fmt.Errorf("yeswehack: report %s: %w", r.Key, err)
			}
		}
		batch = append(batch, r)
		if len(batch) == 25 {
			if err := save(ctx, batch); err != nil {
				return false, err
			}
			batch = nil
		}
	}
	if len(batch) > 0 {
		if err := save(ctx, batch); err != nil {
			return false, err
		}
	}
	var incomplete error
	if !complete {
		incomplete = fmt.Errorf("yeswehack: listed %d of %d reports", len(list), total)
	}
	return complete, errors.Join(detailErr, incomplete)
}

// addYWHDetail reads one report's detail and its logs, keeping only the
// dates, states, severities and bounty amounts.
func (c *Client) addYWHDetail(ctx context.Context, r *platform.Report, id string) error {
	if id == "" {
		return errors.New("missing report id")
	}
	var d ywhReportDetail
	if err := c.getJSON(ctx, c.base.String()+"/reports/"+url.PathEscape(id), &d); err != nil {
		return err
	}
	if det := convertYWHReport(d.ywhReportJSON); det.Key != "" {
		r.State, r.RawState = det.State, det.RawState
		if det.Severity != "" {
			r.Severity, r.SeverityLabel = det.Severity, det.SeverityLabel
		}
		if det.CVSS != nil {
			r.CVSS = det.CVSS
		}
		r.WaitingOn = det.WaitingOn
		if det.LastActivityAt != nil {
			r.LastActivityAt = det.LastActivityAt
		}
		if det.ProgramHandle != "" {
			r.ProgramHandle, r.ProgramName = det.ProgramHandle, det.ProgramName
		}
		if det.Title != "" {
			r.Title = det.Title
		}
	}
	var logs []ywhLogJSON
	for page := 1; page <= maxPages; page++ {
		var lp struct {
			Items      []ywhLogJSON `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		u := fmt.Sprintf("%s/reports/%s/logs?page=%d&resultsPerPage=100", c.base, url.PathEscape(id), page)
		if err := c.getJSON(ctx, u, &lp); err != nil {
			return err
		}
		logs = append(logs, lp.Items...)
		if lp.Pagination.NbPages <= page || len(lp.Items) == 0 {
			break
		}
	}
	addYWHLogs(r, d.ywhReportJSON, logs)
	r.Detailed = true
	if raw, err := json.Marshal(map[string]any{"state": r.RawState, "severity": r.Severity}); err == nil {
		r.Raw = raw
	}
	return nil
}

func addYWHLogs(r *platform.Report, detail ywhReportJSON, logs []ywhLogJSON) {
	slices.SortStableFunc(logs, func(a, b ywhLogJSON) int {
		at, bt := ywhTime(a.CreatedAt), ywhTime(b.CreatedAt)
		switch {
		case at == nil && bt == nil:
			return 0
		case at == nil:
			return 1
		case bt == nil:
			return -1
		default:
			return at.Compare(*bt)
		}
	})
	r.Events = nil
	r.Payments = nil
	var bountyLogs []platform.ReportPayment
	currency := strings.TrimSpace(detail.Currency)
	for _, l := range logs {
		at := ywhTime(l.CreatedAt)
		if at == nil || (l.Private != nil && *l.Private) {
			continue
		}
		from := strings.TrimSpace(l.OldStatus)
		to := strings.TrimSpace(l.NewStatus)
		if to == "" && strings.TrimSpace(l.Status) != "" {
			to = strings.TrimSpace(l.Status)
		}
		if to != "" && (from != "" || l.Type == "status" || l.Type == "status_change" || strings.Contains(strings.ToLower(l.Type), "status")) {
			r.Events = append(r.Events, platform.ReportEvent{At: *at, Kind: platform.EventState, From: from, To: to})
			if r.TriagedAt == nil && ywhState(to) == platform.ReportTriaged {
				r.TriagedAt = at
			}
			if r.ClosedAt == nil {
				switch ywhState(to) {
				case platform.ReportResolved, platform.ReportDuplicate, platform.ReportInformative,
					platform.ReportNotApplicable, platform.ReportOutOfScope, platform.ReportSpam, platform.ReportAcceptedRisk:
					r.ClosedAt = at
				}
			}
		}
		if l.BountyRewardAmount != nil && *l.BountyRewardAmount > 0 {
			kind := ywhPaymentKind(l.RewardType)
			ref := ywhID(l.ID)
			if ref == "" {
				ref = "log:" + at.Format(time.RFC3339) + ":" + kind
			}
			pay := platform.ReportPayment{Ref: ref, Kind: kind, Amount: *l.BountyRewardAmount, Currency: currency, AwardedAt: *at, Status: l.RewardType}
			bountyLogs = append(bountyLogs, pay)
		}
	}
	if len(bountyLogs) > 0 {
		r.Payments = bountyLogs
	} else if detail.Reward != nil && *detail.Reward > 0 {
		at := time.Time{}
		if t := ywhTime(detail.ChangedAt); t != nil {
			at = *t
		} else if t := ywhTime(detail.CreatedAt); t != nil {
			at = *t
		}
		r.Payments = []platform.ReportPayment{{Ref: "reward", Kind: "bounty", Amount: *detail.Reward, Currency: currency, AwardedAt: at}}
	}
	r.PaymentsKnown = true
	for _, p := range r.Payments {
		r.Events = append(r.Events, platform.ReportEvent{At: p.AwardedAt, Kind: platform.EventBounty, To: p.Kind})
	}
	if c := firstNonEmpty(detail.CreatedAt); c != "" {
		if t := ywhTime(c); t != nil && r.LastActivityAt == nil {
			r.LastActivityAt = t
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func ywhPaymentKind(rewardType string) string {
	switch strings.ToLower(strings.TrimSpace(rewardType)) {
	case "bonus", "gift", "swag":
		return "bonus"
	case "retest", "retesting":
		return "retest"
	default:
		return "bounty"
	}
}
