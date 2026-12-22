package custom

import (
	"errors"
	"strings"
	"testing"
)

func TestSafeError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  string
		want []string
		not  []string
	}{
		{"url", "GET https://example.com/private?token=abc failed", []string{"[address]"}, []string{"example.com", "token"}},
		{"file url", "open file:///tmp/source.json", []string{"[address]"}, []string{"source.json"}},
		{"absolute path", "read /home/user/secret.json: permission denied", []string{"[path]"}, []string{"/home/user", "secret.json"}},
		{"windows path", `open C:\Users\me\source.json failed`, []string{"[path]"}, []string{`C:\Users`}},
		{"prose slashes", "and/or HTTP/2 or N/A", []string{"and/or HTTP/2 or N/A"}, nil},
		{"short", "custom acme: bad document", []string{"custom acme: bad document"}, nil},
	}
	for _, tt := range tests {
		got := SafeError(errors.New(tt.err))
		for _, want := range tt.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", tt.name, got, want)
			}
		}
		for _, bad := range tt.not {
			if strings.Contains(got, bad) {
				t.Errorf("%s: %q leaks %q", tt.name, got, bad)
			}
		}
	}
	if SafeError(nil) != "" {
		t.Error("nil error isn't empty")
	}
	if got := SafeError(errors.New(strings.Repeat("x", 900))); len(got) != 500 {
		t.Errorf("long error length = %d, want 500", len(got))
	}
}
