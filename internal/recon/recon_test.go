package recon

import (
	"slices"
	"testing"

	"github.com/mdpsec/huntdeck/internal/scope"
)

func TestNormalizeDomain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.com", "example.com", false},
		{"  Example.COM.  ", "example.com", false},
		{"*.example.com", "example.com", false},
		{"https://api.example.com/v2", "api.example.com", false},
		{"API.example.com:8443", "api.example.com", false},
		{"//example.com/path", "example.com", false},
		{"example.com/path", "example.com", false},
		{"https://*.example.com", "example.com", false},
		{"http://[2001:db8::1]/", "", true},
		{"192.0.2.1", "", true},
		{"192.0.2.0/24", "", true},
		{"api.*.example.com", "", true},
		{"example.*", "", true},
		{"localhost", "", true},
		{"-bad.example", "", true},
		{"", "", true},
		{"https://", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeDomain(tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("NormalizeDomain(%q) = %q, %v; want %q, err %v", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestReduceDomains(t *testing.T) {
	t.Parallel()
	got := ReduceDomains([]string{
		"api.example.com", "example.com", "*.example.net", "example.net",
		"https://shop.example.org/a", "EXAMPLE.com", "192.0.2.1", "a.*.example.com",
	})
	want := []string{"example.com", "example.net", "shop.example.org"}
	if !slices.Equal(got, want) {
		t.Fatalf("ReduceDomains = %v, want %v", got, want)
	}
}

func TestEnumerate(t *testing.T) {
	t.Parallel()
	got := Enumerate([]scope.Target{
		{Kind: scope.KindWildcard, Value: "*.acme.example", Host: "acme.example", Apex: "acme.example"},
		{Kind: scope.KindWildcard, Value: "*.app.acme.example", Host: "app.acme.example", Apex: "acme.example"},
		{Kind: scope.KindWildcard, Value: "example.*", Host: ""},
		{Kind: scope.KindWildcard, Value: "192.0.2.0/24", Host: "192.0.2.0/24"},
	})
	// A wildcard's parent already finds its subdomains.
	want := []string{"acme.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("Enumerate = %v, want %v", got, want)
	}
}

func TestProbe(t *testing.T) {
	t.Parallel()
	got := Probe([]scope.Target{
		{Kind: scope.KindDomain, Value: "api.globex.example", Host: "api.globex.example", Apex: "globex.example"},
		{Kind: scope.KindURL, Value: "https://app.globex.example/v1", Host: "app.globex.example", Apex: "globex.example"},
		{Kind: scope.KindURL, Value: "shop.globex.example/v2", Host: "shop.globex.example", Apex: "globex.example"},
		{Kind: scope.KindIP, Value: "192.0.2.1", Host: "192.0.2.1"},
		{Kind: scope.KindCIDR, Value: "192.0.2.0/24"},
		{Kind: scope.KindWildcard, Value: "*.wild.example", Host: "wild.example"},
		{Kind: scope.KindDomain, Value: "api.globex.example", Host: "api.globex.example"},
	})
	want := []string{"192.0.2.1", "api.globex.example", "https://app.globex.example/v1", "shop.globex.example/v2"}
	if !slices.Equal(got, want) {
		t.Fatalf("Probe = %v, want %v", got, want)
	}
}

func TestCleanResults(t *testing.T) {
	t.Parallel()
	got := CleanResults([]string{
		"B.Example.com", "a.example.com", "https://c.example.com/x", "*.d.example.com",
		"a.example.com", "", "# comment", "192.0.2.1", "bad_host.example.com",
	})
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("CleanResults = %v, want %v", got, want)
	}
}
