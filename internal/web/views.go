package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// viewsData is the Saved views page's data.
type viewsData struct {
	Views []store.SavedView
}

func (s *server) viewsPage(w http.ResponseWriter, r *http.Request) {
	views, err := s.Store.SavedViews(r.Context(), "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "views", pageData{Title: "Saved views", Nav: "views", Data: viewsData{Views: views}})
}

func (s *server) viewsSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form.")
		return
	}
	if _, err := s.Store.SaveSavedView(r.Context(), r.PostFormValue("name"), r.PostFormValue("page"), r.PostFormValue("query")); err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, "/views?msg=view-saved", http.StatusSeeOther)
}

func (s *server) viewsDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderError(w, r, http.StatusNotFound, "No such view.")
		return
	}
	if err := s.Store.DeleteSavedView(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such view.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/views?msg=view-deleted", http.StatusSeeOther)
}

// API saved views.

type apiSavedViewJSON struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Page      string    `json:"page"`
	Query     string    `json:"query"`
	CreatedAt time.Time `json:"created_at"`
}

type apiSavedViewListJSON struct {
	Views []apiSavedViewJSON `json:"views"`
}

func viewJSON(v store.SavedView) apiSavedViewJSON {
	return apiSavedViewJSON{ID: v.ID, Name: v.Name, Page: v.Page, Query: v.Query, CreatedAt: v.CreatedAt}
}

func (s *server) apiSavedViews(w http.ResponseWriter, r *http.Request) {
	views, err := s.Store.SavedViews(r.Context(), r.URL.Query().Get("page"))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiSavedViewListJSON{Views: []apiSavedViewJSON{}}
	for _, v := range views {
		out.Views = append(out.Views, viewJSON(v))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiSavedViewSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Bad form.")
		return
	}
	id, err := s.Store.SaveSavedView(r.Context(), r.PostFormValue("name"), r.PostFormValue("page"), r.PostFormValue("query"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	all, err := s.Store.SavedViews(r.Context(), r.PostFormValue("page"))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	for _, v := range all {
		if v.ID == id {
			writeJSON(w, http.StatusOK, viewJSON(v))
			return
		}
	}
	writeJSON(w, http.StatusOK, apiSavedViewJSON{ID: id})
}

func (s *server) apiSavedViewDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusNotFound, "No such view.")
		return
	}
	if err := s.Store.DeleteSavedView(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "No such view.")
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiOKJSON{Status: "deleted"})
}
