package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/independent"
	"github.com/mdpsec/huntdeck/internal/store"
)

// reconDomains accepts domains only, never command-line flags, URLs or paths.
// Wildcards are optional; each domain is both enumerated and probed directly.
func reconDomains(raw string) ([]string, error) {
	var domains []string
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	}) {
		d := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(token), "*."), ".")
		if len(d) > 253 || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
			return nil, errors.New("Enter domain names only, such as example.com; not URLs, IPs or paths.")
		}
		for _, label := range strings.Split(d, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, errors.New("Enter valid domain names, with no empty labels or leading hyphens.")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return nil, errors.New("Enter ASCII domain names (use punycode for international names).")
				}
			}
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
		if len(domains) > 500 {
			return nil, errors.New("Enter at most 500 domains per run.")
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("Enter at least one domain.")
	}
	return domains, nil
}

// reconScanDomains uses a private independent program as the durable workspace.
// Keeping the ordinary job pipeline preserves probe captures and navigation.
func (s *server) reconScanDomains(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.SaveOwn == nil {
		s.renderError(w, r, http.StatusForbidden, "Domain scans aren't available here.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bad form or domain list too large.")
		return
	}
	domains, err := reconDomains(r.PostForm.Get("domains"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("directory"))
	if len(name) == 0 || len(name) > 60 || independent.Slug(name, func(string) bool { return false }) != name {
		s.renderError(w, r, http.StatusBadRequest, "Choose a directory name of up to 60 lowercase letters, numbers and single hyphens (for example acme-recon).")
		return
	}
	if r.PostForm.Get("authorized") != "1" {
		s.renderError(w, r, http.StatusBadRequest, "Confirm that you are authorized to scan these domains.")
		return
	}
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	ids, err := s.Store.ProgramIDs(ctx, store.Independent)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, exists := ids[name]; exists {
		s.renderError(w, r, http.StatusConflict, "That directory is already used by a local program. Choose another name, or queue that program again.")
		return
	}
	own, err := s.Store.OwnPrograms(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var entries []platform.ScopeEntry
	for _, d := range domains {
		entries = append(entries,
			platform.ScopeEntry{Identifier: "*." + d, AssetType: "wildcard", PlatformAssetType: "wildcard", InScope: true},
			platform.ScopeEntry{Identifier: d, AssetType: "domain", PlatformAssetType: "domain", InScope: true})
	}
	p := independent.Program{Program: platform.Program{Handle: name, Name: name, URL: "https://" + domains[0],
		State: platform.StateOpen, Private: true}, Scope: entries}
	if !s.saveListing(w, r, ctx, listingOf(own, name, &p)) {
		return
	}
	created, _, _, err := s.queueRecon(ctx, []store.ProgramKey{{Platform: store.Independent, Handle: name}}, "", "", "")
	if err == nil && created > 0 {
		err = s.Store.ClearReconStop(ctx)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirectRecon(w, r, "/recon", "msg=recon-queued")
}
