package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/store"
)

func TestReconDomainInput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, input string
		want        []string
	}{
		{"multiple", "EXAMPLE.com, *.example.net.\nexample.com", []string{"example.com", "example.net"}},
		{"empty", "", nil}, {"url", "https://example.com", nil},
		{"flag", "--output=example.com", nil}, {"path", "../example.com", nil},
		{"ip", "127.0.0.1", nil}, {"bad label", "-bad.example.com", nil},
		{"empty label", "bad..example.com", nil}, {"unicode", "é.example.com", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := reconDomains(tc.input)
			if (err != nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestReconScanDomains(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	c := e.client()
	form := url.Values{"domains": {"example.com\nexample.net"}, "directory": {"acme-recon"}, "authorized": {"1"}}
	res, body := e.do(c, http.MethodPost, "/recon/domains", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("queue: %d %.200s", res.StatusCode, body)
	}
	jobs, _, err := e.store.ReconJobs(context.Background(), store.ReconJobFilter{})
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs: %d, %v", len(jobs), err)
	}
	j := jobs[0]
	if j.Program.Handle != "acme-recon" || !j.Program.Private || j.Kind != store.ReconProgramJob ||
		!slices.Contains(j.Targets, "example.com") || !slices.Contains(j.Targets, "example.net") ||
		!slices.Contains(j.Probes, "example.com") || !slices.Contains(j.Probes, "example.net") {
		t.Fatalf("unexpected domain job")
	}
	res, _ = e.do(c, http.MethodPost, "/recon/domains", form, nil)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("collision: %d", res.StatusCode)
	}
	for _, tc := range []struct{ key, value string }{{"directory", "../escape"}, {"directory", "new"}, {"domains", "https://example.com"}, {"authorized", ""}} {
		f := url.Values{"domains": {"example.com"}, "directory": {"globex-recon"}, "authorized": {"1"}}
		f.Set(tc.key, tc.value)
		res, _ = e.do(c, http.MethodPost, "/recon/domains", f, nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("invalid %s: %d", tc.key, res.StatusCode)
		}
	}
	res, body = e.do(c, http.MethodGet, "/recon", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Enumerate and probe") {
		t.Fatal("scan form missing")
	}
}
