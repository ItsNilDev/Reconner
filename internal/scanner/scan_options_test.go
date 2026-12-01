package scanner

import (
	"context"
	"testing"
)

func TestIsWildcardScopePattern(t *testing.T) {
	cases := map[string]bool{
		"*.example.com": true,
		"*":             true,
		"example.*":     true,
		"example.com":   false,
		"a.example.com": false,
		"":              false,
	}
	for raw, want := range cases {
		if got := IsWildcardScopePattern(raw); got != want {
			t.Errorf("IsWildcardScopePattern(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestNoHostScopeBlocksEveryHost(t *testing.T) {
	ctx := WithNoHostScope(context.Background())
	if hostScopeSet(ctx) == nil {
		t.Fatal("explicit empty host scope must be non-nil")
	}
	for _, host := range []string{"play.google.com", "example.com", "anything.test"} {
		if hostInScope(ctx, host) {
			t.Errorf("expected %q out of scope", host)
		}
	}
	if got := filterURLsByHostScope(ctx, []string{"https://example.com/a"}); len(got) != 0 {
		t.Errorf("filterURLsByHostScope=%v, want empty", got)
	}
}

// TestStrictWatchScopeHonorsProgramBoundary proves that a breadth round uses
// the eligibility matcher: an exact asset (including a subpath-scoped entry's
// host) covers only its host, while a wildcard covers both its apex and its
// descendants (unless explicitly excluded).
func TestStrictWatchScopeHonorsProgramBoundary(t *testing.T) {
	entries := []WatchScopeEntry{
		{host: "exact.example.com"},
		{host: "wild.example.org", IsWildcard: true},
		{host: "www.glassdoor.com", PathPrefix: "/Salaries/"},
	}
	ctx := WithStrictWatchScope(context.Background(), entries)

	cases := map[string]bool{
		"exact.example.com":     true,
		"a.exact.example.com":   false,
		"wild.example.org":      true,
		"a.wild.example.org":    true,
		"a.b.wild.example.org":  true,
		"www.glassdoor.com":     true,
		"api.www.glassdoor.com": false,
		"unrelated.example.net": false,
	}
	for host, want := range cases {
		if got := hostInScope(ctx, host); got != want {
			t.Errorf("hostInScope(%q)=%v, want %v", host, got, want)
		}
	}

	// Explicit exclusion blocks the wildcard apex while keeping non-excluded descendants.
	exclCtx := WithExclusions(ctx, ParseExclusions("wild.example.org"))
	if hostInScope(exclCtx, "wild.example.org") {
		t.Errorf("excluded wildcard apex must be out of scope")
	}
	if !hostInScope(exclCtx, "a.wild.example.org") {
		t.Errorf("non-excluded descendant must remain in scope")
	}
}

func TestDeferNewHostNotify(t *testing.T) {
	ctx := context.Background()
	if deferNewHostNotify(ctx) {
		t.Fatal("deferNewHostNotify must default to false")
	}
	if !deferNewHostNotify(WithDeferNewHostNotify(ctx)) {
		t.Fatal("WithDeferNewHostNotify must set deferNewHostNotify to true")
	}
}

func TestHostScopeAcceptsURLsAndSubdomains(t *testing.T) {
	ctx := WithHostScope(context.Background(), []string{"https://App.Example.com/account", "*.example.org"})
	for _, host := range []string{"app.example.com", "api.app.example.com", "www.example.org"} {
		if !hostInScope(ctx, host) {
			t.Errorf("expected %q in scope", host)
		}
	}
	for _, host := range []string{"evil-example.com", "example.net"} {
		if hostInScope(ctx, host) {
			t.Errorf("expected %q out of scope", host)
		}
	}
}
