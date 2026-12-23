package web

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Report workflow: notes, tags, follow-up dates, effort estimates,
// reminders, bulk edits, exports and manual imports. All of it is private
// to the user's own copy (readOnlyHidden covers /reports and its
// subpaths).

func (s *server) reportNoteAdd(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	if _, err := s.Store.AddMyReportNote(r.Context(), id, r.PostFormValue("body")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "No such report.")
			return
		}
		s.renderError(w, r, http.StatusBadRequest, "Write a note first.")
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-note-saved#notes", http.StatusSeeOther)
}

func (s *server) reportNoteEdit(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	noteID, err := strconv.ParseInt(r.PathValue("note"), 10, 64)
	if err != nil || noteID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "No such note.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	if err := s.Store.UpdateMyReportNote(r.Context(), id, noteID, r.PostFormValue("body")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "No such note.")
			return
		}
		s.renderError(w, r, http.StatusBadRequest, "Write a note first.")
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-note-saved#notes", http.StatusSeeOther)
}

func (s *server) reportNoteDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	noteID, err := strconv.ParseInt(r.PathValue("note"), 10, 64)
	if err != nil || noteID <= 0 {
		s.renderError(w, r, http.StatusNotFound, "No such note.")
		return
	}
	if err := s.Store.DeleteMyReportNote(r.Context(), id, noteID); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such note.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-note-deleted#notes", http.StatusSeeOther)
}

func (s *server) reportTagsSave(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	if err := s.Store.SetMyReportTags(r.Context(), id, r.PostFormValue("tags")); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-tags-saved", http.StatusSeeOther)
}

func (s *server) reportWorkflowSave(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	var followUp *time.Time
	if raw := strings.TrimSpace(r.PostFormValue("follow_up")); raw != "" {
		t, err := time.ParseInLocation(time.DateOnly, raw, s.shownZone())
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "The follow-up date should be a date: 2026-03-14.")
			return
		}
		u := t.UTC()
		followUp = &u
	}
	effort, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("effort_minutes")))
	if err != nil || effort < 0 || effort > 100000 {
		s.renderError(w, r, http.StatusBadRequest, "Effort should be a number of minutes, 0 or more.")
		return
	}
	if err := s.Store.SetMyReportWorkflow(r.Context(), id, followUp, effort); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-workflow-saved", http.StatusSeeOther)
}

func (s *server) reportReminderAdd(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("due"))
	t, err := time.ParseInLocation(time.DateOnly, raw, s.shownZone())
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "The reminder date should be a date: 2026-03-14.")
		return
	}
	if _, err := s.Store.AddMyReportReminder(r.Context(), id, t.UTC(), r.PostFormValue("note")); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-reminder-saved#reminders", http.StatusSeeOther)
}

func (s *server) reportReminderDone(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("reminder"), 10, 64)
	if err != nil || rid <= 0 {
		s.renderError(w, r, http.StatusNotFound, "No such reminder.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	if err := s.Store.SetMyReportReminderDone(r.Context(), id, rid, r.PostFormValue("done") == "1"); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such reminder.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-reminder-saved#reminders", http.StatusSeeOther)
}

func (s *server) reportReminderDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("reminder"), 10, 64)
	if err != nil || rid <= 0 {
		s.renderError(w, r, http.StatusNotFound, "No such reminder.")
		return
	}
	if err := s.Store.DeleteMyReportReminder(r.Context(), id, rid); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such reminder.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"?msg=report-reminder-deleted#reminders", http.StatusSeeOther)
}

// reportsBulk applies one edit to every selected report.
func (s *server) reportsBulk(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	var ids []int64
	for _, raw := range r.PostForm["id"] {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
		if len(ids) >= 1000 {
			break
		}
	}
	if len(ids) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Choose at least one report.")
		return
	}
	action := strings.TrimSpace(r.PostFormValue("action"))
	var err error
	switch action {
	case "state":
		state := strings.TrimSpace(r.PostFormValue("state"))
		if !validState(state) {
			s.renderError(w, r, http.StatusBadRequest, "Choose a state.")
			return
		}
		_, err = s.Store.BulkReportState(r.Context(), ids, state)
	case "tag-add", "tag-remove":
		_, err = s.Store.BulkReportTag(r.Context(), ids, r.PostFormValue("tag"), action == "tag-add")
	case "follow-up":
		var at *time.Time
		if raw := strings.TrimSpace(r.PostFormValue("follow_up")); raw != "" {
			t, perr := time.ParseInLocation(time.DateOnly, raw, s.shownZone())
			if perr != nil {
				s.renderError(w, r, http.StatusBadRequest, "The follow-up date should be a date: 2026-03-14.")
				return
			}
			u := t.UTC()
			at = &u
		}
		_, err = s.Store.BulkReportFollowUp(r.Context(), ids, at)
	default:
		s.renderError(w, r, http.StatusBadRequest, "Choose an action.")
		return
	}
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, "/reports?msg=reports-bulk-saved", http.StatusSeeOther)
}

// reportsExportJSON exports every report with its workflow metadata:
// notes, tags, follow-up dates, effort estimates and reminders.
type reportExportJSON struct {
	ExportedAt time.Time             `json:"exported_at"`
	Reports    []reportExportRowJSON `json:"reports"`
}

type reportExportRowJSON struct {
	Platform          string                     `json:"platform"`
	Key               string                     `json:"key,omitempty"`
	ProgramName       string                     `json:"program"`
	Title             string                     `json:"title"`
	URL               string                     `json:"url,omitempty"`
	State             string                     `json:"state"`
	Severity          string                     `json:"severity,omitempty"`
	SubmittedSeverity string                     `json:"submitted_severity,omitempty"`
	SubmittedAt       time.Time                  `json:"submitted_at"`
	ClosedAt          *time.Time                 `json:"closed_at,omitempty"`
	Source            string                     `json:"source"`
	Payments          []apiReportPayment         `json:"payments"`
	Tags              []string                   `json:"tags"`
	FollowUpAt        *time.Time                 `json:"follow_up_at,omitempty"`
	EffortMinutes     int                        `json:"effort_minutes"`
	Notes             []reportExportNoteJSON     `json:"notes"`
	Reminders         []reportExportReminderJSON `json:"reminders"`
}

type reportExportNoteJSON struct {
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type reportExportReminderJSON struct {
	DueAt  time.Time  `json:"due_at"`
	Note   string     `json:"note"`
	DoneAt *time.Time `json:"done_at,omitempty"`
}

func (s *server) reportsExportJSON(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all, err := s.Store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := reportExportJSON{ExportedAt: s.Store.Now(), Reports: make([]reportExportRowJSON, 0, len(all))}
	ids := make([]int64, len(all))
	for i, r := range all {
		ids[i] = r.ID
	}
	workflows, err := s.Store.ReportWorkflows(ctx, ids)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, rep := range all {
		row := reportExportRowJSON{Platform: rep.Platform, Key: rep.Key, ProgramName: rep.ProgramName, Title: rep.Title, URL: rep.URL,
			State: rep.State, Severity: rep.Severity, SubmittedSeverity: rep.SubmittedSeverity, SubmittedAt: rep.SubmittedAt,
			ClosedAt: rep.ClosedAt, Source: rep.Source, Tags: rep.Tags, FollowUpAt: rep.FollowUpAt, EffortMinutes: rep.EffortMinutes,
			Payments: []apiReportPayment{}, Notes: []reportExportNoteJSON{}, Reminders: []reportExportReminderJSON{}}
		for _, p := range rep.Payments {
			if p.ByHand() || rep.Source == store.ReportByHand {
				row.Payments = append(row.Payments, apiReportPayment{Kind: p.Kind, Amount: p.Amount, Currency: p.Currency,
					AwardedAt: p.AwardedAt, PaidAt: p.PaidAt, AmountUSD: p.USD, ByHand: p.ByHand()})
			}
		}
		for _, n := range workflows[rep.ID].Notes {
			row.Notes = append(row.Notes, reportExportNoteJSON{Body: n.Body, CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt})
		}
		for _, rm := range workflows[rep.ID].Reminders {
			row.Reminders = append(row.Reminders, reportExportReminderJSON{DueAt: rm.DueAt, Note: rm.Note, DoneAt: rm.DoneAt})
		}
		out.Reports = append(out.Reports, row)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-reports.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

// reportsImportForm is the manual import page (/reports/import): paste
// CSV or JSON reports to add by hand.
func (s *server) reportsImportForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "reportimport", pageData{Title: "Import reports", Nav: "reports",
		Data: reportsImportData{Done: r.URL.Query().Get("done"), Skipped: r.URL.Query().Get("skipped")}})
}

type reportsImportData struct {
	Done, Skipped string
	Error         string
	Raw           string
	Preview       []reportRow
	Issues        []string
	IsPreview     bool
	Duplicates    string
}

func (s *server) reportsImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		s.render(w, r, http.StatusBadRequest, "reportimport", pageData{Title: "Import reports", Nav: "reports",
			Data: reportsImportData{Error: "The form couldn't be read."}})
		return
	}
	raw := r.PostFormValue("data")
	rows, problem := parseReportImport(raw)
	if problem != "" {
		s.render(w, r, http.StatusBadRequest, "reportimport", pageData{Title: "Import reports", Nav: "reports",
			Data: reportsImportData{Error: problem}})
		return
	}
	if len(rows) > 2000 {
		s.renderError(w, r, http.StatusBadRequest, "Import at most 2000 reports at once.")
		return
	}
	data := reportsImportData{Raw: raw, IsPreview: r.PostForm.Get("preview") == "1", Duplicates: r.PostForm.Get("duplicates")}
	var inputs []store.ReportInput
	skipped := 0
	for i, row := range rows {
		var f reportForm
		in, problem := s.readReportForm(row, &f)
		if problem != "" {
			skipped++
			data.Issues = append(data.Issues, "Row "+strconv.Itoa(i+1)+": "+problem)
			continue
		}
		inputs = append(inputs, in)
		data.Preview = append(data.Preview, s.reportRow(store.MyReport{Platform: in.Platform, ProgramName: in.ProgramName, Title: in.Title, State: in.State, Severity: in.Severity, SubmittedSeverity: in.SubmittedSeverity, SubmittedAt: in.SubmittedAt, Payments: in.Payments}, s.Store.Now(), 0))
	}
	imported, duplicates, err := s.Store.ImportManualReports(r.Context(), inputs, data.IsPreview, data.Duplicates == "append")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	skipped += duplicates
	if data.IsPreview {
		data.Done, data.Skipped = strconv.Itoa(imported), strconv.Itoa(skipped)
		s.render(w, r, http.StatusOK, "reportimport", pageData{Title: "Report import preview", Nav: "reports", Data: data})
		return
	}
	http.Redirect(w, r, "/reports/import?done="+strconv.Itoa(imported)+"&skipped="+strconv.Itoa(skipped), http.StatusSeeOther)
}

// parseReportImport reads CSV or a JSON array into form values the
// report form's own reader validates.
func parseReportImport(raw string) ([]url.Values, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "Paste CSV or JSON reports to import."
	}
	var rows []url.Values
	if strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "{") {
		var items []map[string]any
		if strings.HasPrefix(raw, "{") {
			var wrapper struct {
				Reports []map[string]any `json:"reports"`
			}
			if err := json.Unmarshal([]byte(raw), &wrapper); err != nil {
				return nil, "That JSON couldn't be read. Paste an array of reports or an export file."
			}
			items = wrapper.Reports
		} else if err := json.Unmarshal([]byte(raw), &items); err != nil {
			return nil, "That JSON couldn't be read. Paste an array of reports."
		}
		for _, item := range items {
			row := url.Values{}
			str := func(key string, aliases ...string) string {
				for _, k := range append([]string{key}, aliases...) {
					if v, ok := item[k]; ok {
						switch t := v.(type) {
						case string:
							return t
						case float64:
							return strconv.FormatFloat(t, 'f', -1, 64)
						}
					}
				}
				return ""
			}
			plat := str("platform")
			if plat == "" {
				plat = "independent"
			}
			row.Set("platform", plat)
			row.Set("program", str("program", "program_name"))
			row.Set("title", str("title"))
			row.Set("url", str("url"))
			row.Set("state", str("state"))
			row.Set("severity", str("severity"))
			row.Set("submitted_severity", str("submitted_severity"))
			row.Set("submitted", str("submitted", "submitted_at"))
			row.Set("closed", str("closed", "closed_at"))
			if subs, ok := item["submitted_at"].(string); ok && len(subs) >= 10 {
				row.Set("submitted", subs[:10])
			}
			if cls, ok := item["closed_at"].(string); ok && len(cls) >= 10 {
				row.Set("closed", cls[:10])
			}
			if pays, ok := item["payments"].([]any); ok {
				for i, pv := range pays {
					if i >= paymentRows {
						break
					}
					pm, _ := pv.(map[string]any)
					pf := func(k string) string {
						switch t := pm[k].(type) {
						case string:
							return t
						case float64:
							return strconv.FormatFloat(t, 'f', -1, 64)
						}
						return ""
					}
					row.Set("pay_kind_"+strconv.Itoa(i), pf("kind"))
					row.Set("pay_amount_"+strconv.Itoa(i), pf("amount"))
					row.Set("pay_currency_"+strconv.Itoa(i), pf("currency"))
					d := pf("awarded_at")
					if len(d) >= 10 {
						d = d[:10]
					}
					row.Set("pay_date_"+strconv.Itoa(i), d)
				}
			}
			rows = append(rows, row)
		}
		if len(rows) == 0 {
			return nil, "No reports found in that JSON."
		}
		return rows, ""
	}
	cr := csv.NewReader(strings.NewReader(raw))
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, "That CSV couldn't be read."
	}
	idx := map[string]int{}
	for i, h := range header {
		idx[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
	}
	if _, ok := idx["title"]; !ok {
		return nil, "The CSV needs a header row with at least platform, program, title, state and submitted."
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "That CSV couldn't be read: " + err.Error()
		}
		get := func(keys ...string) string {
			for _, k := range keys {
				if i, ok := idx[k]; ok && i < len(rec) {
					if v := strings.TrimSpace(rec[i]); v != "" {
						return v
					}
				}
			}
			return ""
		}
		plat := get("platform")
		if plat == "" {
			plat = "independent"
		}
		row := url.Values{}
		row.Set("platform", plat)
		row.Set("program", get("program", "program_name"))
		row.Set("title", get("title"))
		row.Set("url", get("url"))
		row.Set("state", get("state"))
		row.Set("severity", get("severity"))
		row.Set("submitted_severity", get("submitted_severity"))
		sub := get("submitted", "submitted_at")
		if len(sub) >= 10 {
			sub = sub[:10]
		}
		row.Set("submitted", sub)
		cl := get("closed", "closed_at")
		if len(cl) >= 10 {
			cl = cl[:10]
		}
		row.Set("closed", cl)
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, "No report rows found in that CSV."
	}
	if len(rows) > 5000 {
		return nil, "Import at most 5000 reports at a time."
	}
	return rows, ""
}

// reportWorkflowView carries the report page's workflow sections.
type reportWorkflowView struct {
	Notes     []store.MyReportNote
	Reminders []store.MyReportReminder
	FollowUp  string // YYYY-MM-DD in the shown zone, or ""
	Effort    int
	TagsText  string
	Now       time.Time
}
