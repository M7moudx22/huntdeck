// Package recon holds the rules subdomain reconnaissance shares: which
// targets can be handed to subfinder, and which lines it may return.
// Executing subfinder and writing its files is the worker's job on the
// user's machine (scripts/subfinder-worker.py); nothing here does I/O.
package recon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/idna"

	"github.com/mdpsec/huntdeck/internal/scope"
)

// MaxDomainsPerJob bounds the target list handed to one subfinder run.
// -all asks every source, so a thousand domains in one job already takes a
// long time.
const MaxDomainsPerJob = 1000

// MaxResults bounds how many lines a worker may upload for one job.
const MaxResults = 200000

// MaxProbeLines and MaxProbeLine bound httpx's output kept for one job:
// enough for a large program, small enough for the database and the page.
const (
	MaxProbeLines = 20000
	MaxProbeLine  = 4000
)

// ErrNotDomain is returned for something subfinder can't enumerate.
var ErrNotDomain = errors.New("not a domain")

// NormalizeDomain turns a scope value, URL or wildcard into the bare
// domain subfinder takes: "*.example.com" and
// "https://api.example.com/v2" become "example.com" and
// "api.example.com". IPs, CIDR ranges and wildcards inside a label are
// refused.
func NormalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: empty", ErrNotDomain)
	}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
		if !strings.Contains(s, "://") {
			s = "//" + strings.TrimPrefix(s, "//")
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: %q isn't a URL with a host", ErrNotDomain, raw)
		}
		s = u.Hostname()
	} else {
		// A pasted host may carry a port; "example.com/path" is a URL in
		// all but the scheme.
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		} else if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
	}
	s = strings.TrimPrefix(strings.TrimSpace(s), "*.")
	if strings.Contains(s, "*") {
		return "", fmt.Errorf("%w: %q has a wildcard subfinder can't take", ErrNotDomain, raw)
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" {
		return "", fmt.Errorf("%w: empty", ErrNotDomain)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%w: %q is an IP address", ErrNotDomain, raw)
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %v", ErrNotDomain, raw, err)
	}
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if !validHostname(ascii) {
		return "", fmt.Errorf("%w: %q", ErrNotDomain, raw)
	}
	return ascii, nil
}

// validHostname says whether s is a dotted hostname (not a bare label),
// as subfinder needs.
func validHostname(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
		if i == len(labels)-1 { // a top level label isn't only digits
			numeric := true
			for _, c := range l {
				numeric = numeric && c >= '0' && c <= '9'
			}
			if numeric {
				return false
			}
		}
	}
	return true
}

// FromScope returns the domains to enumerate for a program's in-scope
// targets: each wildcard's base, each domain's host, each URL's host and
// the registrable domain (root) they sit under. A root is often not in
// scope itself; it's what finds the assets the scope names, and HuntDeck
// already lists roots as recon targets of their own. ReduceDomains keeps
// a listed parent over its children, so a program naming both a root and
// one of its hosts runs subfinder once. Targets whose kind has no host
// (apps, CIDRs, IPs and wild patterns such as "example.*") contribute
// nothing.
func FromScope(targets []scope.Target) []string {
	var out []string
	for _, t := range targets {
		switch t.Kind {
		case scope.KindWildcard, scope.KindDomain, scope.KindURL, scope.KindRoot:
			out = append(out, firstNonEmpty(t.Host, t.Apex))
			if t.Apex != "" {
				out = append(out, t.Apex)
			}
		}
	}
	return ReduceDomains(out)
}

// ReduceDomains normalises a list, drops duplicates, invalid values, and a
// domain whose parent is already listed (subfinder enumerates the parent's
// subdomains anyway). The list is sorted.
func ReduceDomains(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		d, err := NormalizeDomain(v)
		if err != nil || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Strings(out)
	// A listed parent already finds its subdomains, so a child whose parent
	// is also listed is dropped. Keeping the parent's own finding is the
	// point of a program's whole-scope run.
	var kept []string
	for _, d := range out {
		child := false
		for _, p := range out {
			if p != d && strings.HasSuffix(d, "."+p) {
				child = true
				break
			}
		}
		if !child {
			kept = append(kept, d)
		}
	}
	if len(kept) > MaxDomainsPerJob {
		kept = kept[:MaxDomainsPerJob]
	}
	return kept
}

// CleanResults normalises subfinder's output: lowercased bare hostnames,
// no ports, wildcard prefixes or URLs, deduplicated and in name order. It
// keeps at most MaxResults lines.
func CleanResults(lines []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, min(len(lines), 1024))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A wildcard line ("*.example.com") names the host too; a URL
		// line is a host with a scheme.
		if host, err := NormalizeDomain(line); err == nil && !seen[host] {
			seen[host] = true
			out = append(out, host)
			if len(out) == MaxResults {
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
