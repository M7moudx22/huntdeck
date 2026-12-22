package web

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/huntmail"
)

// Local HuntMail productivity flags: stars and labels kept in HuntDeck's
// store (mail_flags) and never sent to HuntMail. HuntMail has no filter
// for them, so label/star searches traverse all matching inbox pages.

// mailFlagSearch retains only matching headers, not whole messages. An
// incomplete traversal returns an error instead of claiming a partial total.
func (s *server) mailFlagSearch(ctx context.Context, f huntmail.Filter, label string, starred bool) (huntmail.Page, error) {
	f.Cursor, f.Limit, f.NoText = "", 200, true
	seen := map[string]bool{}
	var out huntmail.Page
	for {
		if err := ctx.Err(); err != nil {
			return huntmail.Page{}, err
		}
		p, err := s.Mail.List(ctx, f)
		if err != nil {
			return huntmail.Page{}, err
		}
		rows := mailRows(p.Emails, nil)
		if err := s.applyMailFlags(ctx, rows); err != nil {
			return huntmail.Page{}, err
		}
		for _, row := range rows {
			if (label == "" || row.Label == label) && (!starred || row.Starred) {
				out.Emails = append(out.Emails, row.Email)
			}
		}
		if p.NextCursor == "" {
			return out, nil
		}
		if seen[p.NextCursor] {
			return huntmail.Page{}, errors.New("HuntMail repeated a paging cursor; search could not complete")
		}
		seen[p.NextCursor] = true
		f.Cursor = p.NextCursor
	}
}

// applyMailFlags attaches local stars and labels to a list's rows.
func (s *server) applyMailFlags(ctx context.Context, rows []mailRow) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	flags, err := s.Store.MailFlags(ctx, ids)
	if err != nil {
		return err
	}
	for i := range rows {
		if f, ok := flags[rows[i].ID]; ok {
			rows[i].Starred, rows[i].Label = f.Starred, f.Label
		}
	}
	return nil
}

// mailFlag sets or clears a message's star or label. The form posts
// action=star value=0|1, or action=label value=<text> (empty clears).
func (s *server) mailFlag(w http.ResponseWriter, r *http.Request) {
	if s.Mail == nil {
		s.renderError(w, r, http.StatusNotFound, "HuntMail isn't set up.")
		return
	}
	id := r.PathValue("id")
	if !huntmail.ValidID(id) {
		s.renderError(w, r, http.StatusNotFound, "No such message.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	flags, err := s.Store.MailFlags(r.Context(), []string{id})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	f := flags[id]
	switch r.PostFormValue("action") {
	case "star":
		f.Starred = r.PostFormValue("value") == "1"
	case "label":
		if r.PostFormValue("clear") == "1" {
			f.Label = ""
		} else {
			f.Label = strings.Join(strings.Fields(r.PostFormValue("value")), " ")
			if len(f.Label) > 40 {
				f.Label = strings.ToValidUTF8(f.Label[:40], "")
			}
		}
	default:
		s.renderError(w, r, http.StatusBadRequest, "Unknown mail action.")
		return
	}
	if err := s.Store.SetMailFlag(r.Context(), id, f.Starred, f.Label); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, safeMailReturn(r.PostFormValue("return"), id), http.StatusSeeOther)
}

// safeMailReturn only allows local paths back to the user's own Email
// pages, never an open redirect.
func safeMailReturn(raw, id string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.ContainsAny(raw, "\\\r\n") &&
		(raw == "/email" || strings.HasPrefix(raw, "/email?") || strings.HasPrefix(raw, "/email/")) {
		return raw
	}
	return "/email?open=" + id
}
