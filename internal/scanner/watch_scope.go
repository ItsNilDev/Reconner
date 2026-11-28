package scanner

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	assetutil "github.com/recon-platform/internal/assets"
	"github.com/recon-platform/internal/database"
	"golang.org/x/net/idna"
)

// WatchScopeEntry is one eligible program asset identifier.
//
// The eligible set is the UNION over every program linked to the project
// (project_programs is a join table), never the single program id stored on a
// previously landed row. A host that is eligible under ANY linked program is
// landable.
type WatchScopeEntry struct {
	ProgramID  string
	AssetID    string
	Identifier string
	IsWildcard bool

	// host is the normalized hostname used for matching (lowercase, punycode,
	// no trailing dot, no port).
	host string
}

// NormalizedHost returns the normalized host of a WatchScopeEntry (for scheduler intersection).
func (e WatchScopeEntry) NormalizedHost() string { return e.host }

// WithNormalizedHost returns a copy of e with its normalized host replaced,
// used when intersecting a broader program wildcard with a narrower approved
// project wildcard.
func (e WatchScopeEntry) WithNormalizedHost(host string) WatchScopeEntry {
	e.host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return e
}

// WatchScopeHost is a discovered host ready for landing.
type WatchScopeHost struct {
	// Value is what gets stored in assets.value: the hostname, or "host:port"
	// when the port is not 80/443, so a non-default port is never lost.
	Value string
	// Host is the hostname used for matching.
	Host string
	// Port is the explicit port of the discovered host, empty when there is
	// none or when it is the default for the scheme.
	Port string
}

// LoadWatchEligibleScope reads the eligible program scope of a project.
//
// Returns the entries, whether the project has ANY linked program (a project
// without one is a manual project: nothing is ever landable for it), and an
// error. Identifiers that cannot be bare hosts (a path-scoped URL) or that use
// an unsupported glob are skipped with one warning line each.
func LoadWatchEligibleScope(ctx context.Context, db *database.DB, targetID string) ([]WatchScopeEntry, bool, error) {
	var linked int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM project_programs WHERE target_id = ?`, targetID).Scan(&linked); err != nil {
		return nil, false, fmt.Errorf("count linked programs: %w", err)
	}

	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT pp.program_id, a.id, a.identifier, COALESCE(a.is_wildcard,0), COALESCE(a.asset_type,'')
		FROM project_programs pp
		JOIN bounty_program_assets a ON a.program_id = pp.program_id
		WHERE pp.target_id = ?
		  AND a.active = 1 AND a.in_scope = 1 AND a.eligible_submission = 1
	`, targetID)
	if err != nil {
		return nil, linked > 0, fmt.Errorf("query eligible scope: %w", err)
	}
	defer rows.Close()

	var entries []WatchScopeEntry
	var skipped []string
	for rows.Next() {
		var e WatchScopeEntry
		var wildcard int
		var assetType string
		if err := rows.Scan(&e.ProgramID, &e.AssetID, &e.Identifier, &wildcard, &assetType); err != nil {
			continue
		}
		if !assetutil.IsScannableWebAsset(assetType, e.Identifier) {
			// App listings, app packages, prose notes, and network assets
			// cannot become watch-landed hosts.
			continue
		}
		host, ok := normalizeScopeIdentifier(e.Identifier)
		if !ok {
			skipped = append(skipped, e.Identifier)
			continue
		}
		e.IsWildcard = wildcard == 1 || IsSubdomainWildcardIdentifier(e.Identifier)
		e.host = host
		entries = append(entries, e)
	}
	return entries, linked > 0, nil
}

// normalizeScopeIdentifier normalizes a program identifier to a bare hostname.
//
// It returns ok=false when the identifier cannot cover a bare host:
//   - a path-scoped URL (https://example.com/api/v1/) covers only that subpath,
//     so landing the bare domain would approve scope the program never gave;
//   - an unsupported glob (*example.com without the dot, sub.*.example.com).
func normalizeScopeIdentifier(raw string) (string, bool) {
	host, _, ok := splitScopeHostPort(raw)
	if !ok {
		return "", false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	if strings.Contains(host, "*") {
		// Only the "*.<domain>" form is supported.
		if !strings.HasPrefix(host, "*.") || strings.Contains(host[2:], "*") {
			return "", false
		}
		host = host[2:]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// NormalizeSubdomainWildcardApex parses a subdomain wildcard identifier such as
// "*.example.com", "https://*.example.com/", or "*.example.com:8443" and returns
// its normalized ASCII apex ("example.com", true). Rejects exact domains,
// path-scoped URLs ("https://example.com/*"), mid-domain globs ("sub.*.example.com"),
// missing-dot globs ("*example.com"), and IP literals.
func NormalizeSubdomainWildcardApex(raw string) (string, bool) {
	host, _, ok := splitScopeHostPort(raw)
	if !ok {
		return "", false
	}
	host = strings.TrimSpace(host)
	if !strings.HasPrefix(host, "*.") || strings.Contains(host[2:], "*") {
		return "", false
	}
	apex := strings.TrimSuffix(host[2:], ".")
	if apex == "" || net.ParseIP(apex) != nil {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(apex)
	if err != nil || ascii == "" || net.ParseIP(ascii) != nil {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// IsSubdomainWildcardIdentifier reports whether raw is a valid subdomain wildcard pattern.
func IsSubdomainWildcardIdentifier(raw string) bool {
	_, ok := NormalizeSubdomainWildcardApex(raw)
	return ok
}

// NormalizeWatchScopeBareHost parses a bare non-IP host (no non-"/" path, no "*")
// such as "example.com" or "https://example.com/" and returns its normalized ASCII host.
func NormalizeWatchScopeBareHost(raw string) (string, bool) {
	host, _, ok := splitScopeHostPort(raw)
	if !ok {
		return "", false
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.Contains(host, "*") || net.ParseIP(host) != nil {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || ascii == "" || net.ParseIP(ascii) != nil {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// splitScopeHostPort splits a raw scope token into its hostname, its explicit
// port and whether the token carries a path. A token with a path is not a bare
// host.
func splitScopeHostPort(raw string) (host, port string, bareHost bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", "", false
		}
		if p := strings.TrimSpace(u.EscapedPath()); p != "" && p != "/" {
			return "", "", false
		}
		h, pt := splitHostPort(u.Host)
		return h, pt, true
	}
	// No scheme: split off a path by hand.
	if i := strings.Index(raw, "/"); i >= 0 {
		if p := strings.Trim(raw[i:], "/"); p != "" {
			return "", "", false
		}
		raw = raw[:i]
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		raw = raw[:i]
	}
	h, pt := splitHostPort(raw)
	return h, pt, true
}

// splitHostPort separates an explicit port from a hostname. A non-numeric
// colon suffix is treated as part of the host.
func splitHostPort(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if _, perr := strconv.Atoi(p); perr == nil {
			return h, p
		}
	}
	return strings.Trim(raw, "[]"), ""
}

// normalizeWatchHost normalizes a discovered host for matching and for storage.
func normalizeWatchHost(raw string) (WatchScopeHost, bool) {
	host, port, bare := splitScopeHostPort(raw)
	if !bare || host == "" {
		return WatchScopeHost{}, false
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return WatchScopeHost{}, false
	}
	host = strings.ToLower(ascii)
	if host == "" {
		return WatchScopeHost{}, false
	}
	value := host
	if port != "" && port != "80" && port != "443" {
		value = host + ":" + port
	}
	return WatchScopeHost{Value: value, Host: host, Port: port}, true
}

// matchWatchHost finds the eligible entry that covers a discovered host.
//
// An exact match wins over a wildcard match. A wildcard "*.<base>" covers
// "a.<base>" and "a.b.<base>" but NOT the apex "<base>". The port never blocks
// a match: it is stripped for matching, so a program asset "example.com:8443"
// still covers the host "example.com".
func matchWatchHost(entries []WatchScopeEntry, host WatchScopeHost) (WatchScopeEntry, bool) {
	var wildcardHit WatchScopeEntry
	var wildcardOK bool
	for _, e := range entries {
		if e.IsWildcard {
			base := strings.TrimSuffix(e.host, ".")
			if base == "" || host.Host == base {
				continue // a wildcard never covers the apex
			}
			if strings.HasSuffix(host.Host, "."+base) {
				if !wildcardOK {
					wildcardHit = e
					wildcardOK = true
				}
				continue
			}
			continue
		}
		if e.host == host.Host {
			return e, true // exact match wins
		}
	}
	return wildcardHit, wildcardOK
}

// IsWatchScopeHostEligible reports whether a discovered host is inside the
// eligible program scope of a project. It returns the owning program and asset
// ids so the watch host lifecycle can store the match without repeating the
// lookup. A project with no linked program has no eligible scope.
func IsWatchScopeHostEligible(ctx context.Context, db *database.DB, targetID, rawHost string) (bool, string, string) {
	ok, programID, assetID, _ := IsWatchScopeHostEligibleE(ctx, db, targetID, rawHost)
	return ok, programID, assetID
}

// MatchWatchEligibleHost checks whether rawHost is eligible under the
// pre-loaded watch scope entries and exclusion set without querying the DB.
func MatchWatchEligibleHost(ctx context.Context, entries []WatchScopeEntry, excl ExclusionSet, rawHost string) (bool, string, string) {
	if excl.ExcludesDestination(ctx, rawHost) {
		return false, "", ""
	}
	host, ok := normalizeWatchHost(rawHost)
	if !ok {
		return false, "", ""
	}
	entry, ok := matchWatchHost(entries, host)
	if !ok {
		return false, "", ""
	}
	return true, entry.ProgramID, entry.AssetID
}

// IsWatchScopeHostEligibleE is the error-returning form of
// IsWatchScopeHostEligible. A scope read failure is returned so a caller that
// can act on it blocks the task instead of treating the host as out of scope.
func IsWatchScopeHostEligibleE(ctx context.Context, db *database.DB, targetID, rawHost string) (bool, string, string, error) {
	entries, hasProgram, err := LoadWatchEligibleScope(ctx, db, targetID)
	if err != nil {
		return false, "", "", err
	}
	excl, err := LoadExclusionsE(ctx, db, targetID)
	if err != nil {
		return false, "", "", err
	}
	if !hasProgram || len(entries) == 0 {
		return false, "", "", nil
	}
	ok, programID, assetID := MatchWatchEligibleHost(ctx, entries, excl, rawHost)
	return ok, programID, assetID, nil
}

// HostMatchesWatchScope applies exact and wildcard program rules to raw. A
// bare exact host covers only the apex; a *.base rule covers descendants but
// not the apex itself.
func HostMatchesWatchScope(entries []WatchScopeEntry, raw string) (string, string, bool) {
	host, ok := normalizeWatchHost(raw)
	if !ok {
		return "", "", false
	}
	entry, ok := matchWatchHost(entries, host)
	if !ok {
		return "", "", false
	}
	return entry.ProgramID, entry.AssetID, true
}

// WildcardRootMatchesWatchScope reports whether raw (either "*.<apex>" or any
// form NormalizeSubdomainWildcardApex accepts) is covered by a wildcard
// WatchScopeEntry (e.IsWildcard && (e.host == apex || strings.HasSuffix(apex, "."+e.host))).
func WildcardRootMatchesWatchScope(entries []WatchScopeEntry, raw string) (string, string, bool) {
	apex, ok := NormalizeSubdomainWildcardApex(raw)
	if !ok {
		return "", "", false
	}
	for _, e := range entries {
		if !e.IsWildcard {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(e.host, "."))
		if base != "" && (base == apex || strings.HasSuffix(apex, "."+base)) {
			return e.ProgramID, e.AssetID, true
		}
	}
	return "", "", false
}
