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
// Chunked workers split a larger list and run chunks in parallel, so this
// leaves room for the largest scopes without letting one job balloon.
const MaxDomainsPerJob = 10000

// MaxResults bounds how many lines a worker may upload for one job. It is a
// safety bound, well above what any real scope has found in a single run.
const MaxResults = 1000000

// MaxProbeLines and MaxProbeLine bound httpx's output kept for one job:
// high enough to keep a large program's whole probe without dropping the
// tail, while still bounding what one upload can store.
const (
	MaxProbeLines = 200000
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

// Enumerate returns the domains to hand subfinder for targets that name a
// host to enumerate: each target's host, reduced and sorted. The caller
// decides which targets qualify (wildcards and root domains, never a
// subdomain widened to its parent).
func Enumerate(targets []scope.Target) []string {
	var out []string
	for _, t := range targets {
		if t.Host != "" {
			out = append(out, t.Host)
		}
	}
	return ReduceDomains(out)
}

// MaxProbeTargets bounds the hosts and URLs handed to httpx directly from a
// program's scope. It's above the largest real scope HuntDeck has seen (some
// ten thousand entries); a larger list would only make a job's claim and
// upload unwieldy.
const MaxProbeTargets = 200000

// ProbePattern is a URL asset whose host is a wildcard, such as
// "https://*.ui.com/distributors/": its path belongs on every host
// subfinder finds under the host's wildcard, so the worker adds them after
// enumeration.
type ProbePattern struct {
	Scheme string `json:"scheme,omitempty"` // http or https; empty when the entry had none
	Host   string `json:"host"`             // the hostname as written, wildcards included
	Base   string `json:"base"`             // the domain subfinder enumerates for it
	Path   string `json:"path"`             // the path up to its first wildcard
}

// splitURL reads a scope URL target into its scheme, host and path, taking
// entries without a scheme too ("api.example.com/v2"). It says false for
// something that isn't a URL with a host.
func splitURL(raw string) (scheme, host, path string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t") {
		return "", "", "", false
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", "", "", false
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.EscapedPath(), true
}

// WildcardHost is the base domain a URL target's wildcard host enumerates:
// "https://*.ui.com/x" or "*.zebra.com/x" give "ui.com" and
// "zebra.com"; a wildcard inside a label ("us*.admin.example.com") gives
// the label's parent ("admin.example.com"). An entry whose host has no
// wildcard, or whose base isn't a domain ("www.paypal-*.com" → "com"),
// says false: there is nothing subfinder can take.
func WildcardHost(raw string) (string, bool) {
	_, host, _, ok := splitURL(raw)
	if !ok || !strings.Contains(host, "*") {
		return "", false
	}
	i := strings.Index(host, "*")
	if j := strings.Index(host[i:], "."); j >= 0 {
		host = host[i+j+1:]
	} else {
		return "", false
	}
	base, err := NormalizeDomain(host)
	if err != nil {
		return "", false
	}
	return base, true
}

// URLPatterns returns the URL targets whose host is a wildcard, with their
// paths cut at the first wildcard (only a prefix is a URL httpx can probe),
// deduplicated and sorted.
func URLPatterns(targets []scope.Target) []ProbePattern {
	seen := map[ProbePattern]bool{}
	var out []ProbePattern
	for _, t := range targets {
		if t.Kind != scope.KindURL {
			continue
		}
		scheme, host, path, ok := splitURL(t.Value)
		if !ok || !strings.Contains(host, "*") {
			continue
		}
		base, ok := WildcardHost(t.Value)
		if !ok {
			continue
		}
		if i := strings.Index(path, "*"); i >= 0 {
			path = path[:i]
		}
		p := ProbePattern{Scheme: scheme, Host: host, Base: base, Path: path}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Scheme != b.Scheme {
			return a.Scheme < b.Scheme
		}
		return a.Path < b.Path
	})
	return out
}

// CIDRs returns the IP ranges to probe, deduplicated and sorted. A range
// has no single host, so the worker expands it on its own machine.
func CIDRs(targets []scope.Target) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range targets {
		if t.Kind != scope.KindCIDR {
			continue
		}
		v := strings.TrimSpace(t.Value)
		if v == "" || seen[v] {
			continue
		}
		if _, err := netip.ParsePrefix(v); err != nil {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Probe returns the hosts and URLs httpx should probe for the scope entries
// the caller passes (everything but wildcards, whose found subdomains are
// probed instead): a domain's host, a URL, and an IP. A root domain that is
// also enumerated stays here so the listed target itself is probed. A URL
// whose path has a wildcard is probed at the path's concrete prefix
// ("https://example.com/api/*" → "https://example.com/api/"). A URL whose
// host is a wildcard is
// not a probe of its own: URLPatterns hands it to the worker to apply to
// the hosts subfinder finds. Patterns and CIDR ranges have no single host
// and are skipped (CIDRs reports the ranges for the worker). The list is
// deduplicated and sorted.
func Probe(targets []scope.Target) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || strings.Contains(v, "*") || seen[strings.ToLower(v)] {
			return
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	for _, t := range targets {
		switch t.Kind {
		case scope.KindURL:
			addURL(t.Value, add)
		case scope.KindDomain, scope.KindIP:
			add(firstNonEmpty(t.Host, t.Value))
		}
	}
	sort.Strings(out)
	if len(out) > MaxProbeTargets {
		out = out[:MaxProbeTargets]
	}
	return out
}

// addURL adds a URL target to a probe list, reducing a wildcard path to its
// concrete prefix and dropping a wildcard host (URLPatterns has it).
func addURL(raw string, add func(string)) {
	if !strings.Contains(raw, "*") {
		add(raw)
		return
	}
	scheme, host, path, ok := splitURL(raw)
	if !ok || strings.Contains(host, "*") {
		return
	}
	if i := strings.Index(path, "*"); i >= 0 {
		path = path[:i]
	}
	v := host + path
	if scheme != "" {
		v = scheme + "://" + v
	}
	add(v)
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
