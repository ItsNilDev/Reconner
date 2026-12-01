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
	// PathPrefix is empty for whole-host entries ("", "/", "/*", "/**") and holds
	// the normalized path prefix (e.g. "/Salaries/") for subpath-scoped URLs.
	PathPrefix string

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
// error. Whole-host rules (including root wildcards such as "https://host/*")
// get PathPrefix == ""; subpath-scoped URLs get a non-empty PathPrefix so
// URLMatchesWatchScope can match them without letting bare-host matchers
// approve unrelated paths. Unsupported globs are skipped.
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
		host, wildHost, pathPrefix, ok := parseScopeEntry(e.Identifier)
		if !ok {
			skipped = append(skipped, e.Identifier)
			continue
		}
		e.IsWildcard = wildHost || (wildcard == 1 && pathPrefix == "" && !hasPathWildcardGlob(e.Identifier))
		e.PathPrefix = pathPrefix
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
// "*.example.com", "https://*.example.com/", "https://*.example.com/*", or
// "*.example.com:8443" and returns its normalized ASCII apex ("example.com", true).
// Rejects exact domains, host-only path wildcards ("https://example.com/*"),
// subpath URLs ("https://*.example.com/api"), mid-domain globs
// ("sub.*.example.com"), missing-dot globs ("*example.com"), and IP literals.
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

// NormalizeWatchScopeBareHost parses a bare non-IP host (empty, "/", "/*", or
// "/**" path; no "*" in host) such as "example.com", "https://example.com/", or
// "https://example.com/*" and returns its normalized ASCII host.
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

// isRootWildcardPath reports whether a URL path represents the whole host
// ("", "/", "/*", "/**").
func isRootWildcardPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return true
	}
	trimmed := strings.Trim(p, "/")
	return trimmed == "" || trimmed == "*" || trimmed == "**"
}

// stripPathWildcardSuffix removes trailing wildcard glob segments ("/*", "/**",
// "/*/", "/**/", or trailing "*") from a URL path while preserving the directory
// slash when present (e.g. "/*" -> "/", "/Salaries/*" -> "/Salaries/").
func stripPathWildcardSuffix(p string) string {
	for {
		switch {
		case strings.HasSuffix(p, "/**"):
			p = strings.TrimSuffix(p, "**")
		case strings.HasSuffix(p, "/*"):
			p = strings.TrimSuffix(p, "*")
		case strings.HasSuffix(p, "/*/"):
			p = strings.TrimSuffix(p, "*/")
		case strings.HasSuffix(p, "/**/"):
			p = strings.TrimSuffix(p, "**/")
		case strings.HasSuffix(p, "*"):
			p = strings.TrimSuffix(p, "*")
		default:
			return p
		}
	}
}

// StripPathWildcardGlob strips trailing path wildcard globs ("/*", "/**", "*")
// from a URL's path without altering host wildcards such as "*.example.com".
// Examples:
//   - "https://api.fishbowlapp.com/*" -> "https://api.fishbowlapp.com/"
//   - "https://www.glassdoor.com/Salaries/*" -> "https://www.glassdoor.com/Salaries/"
//   - "*.example.com" -> "*.example.com"
func StripPathWildcardGlob(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return trimmed
		}
		cleaned := stripPathWildcardSuffix(u.Path)
		if cleaned == u.Path {
			return trimmed
		}
		u.Path = cleaned
		u.RawPath = ""
		return u.String()
	}
	slash := strings.Index(trimmed, "/")
	if slash < 0 {
		return trimmed
	}
	hostPart := trimmed[:slash]
	rest := trimmed[slash:]
	suffix := ""
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		suffix = rest[i:]
		rest = rest[:i]
	}
	cleaned := stripPathWildcardSuffix(rest)
	return hostPart + cleaned + suffix
}

// hasPathWildcardGlob reports whether raw contains a wildcard "*" inside its
// path component (as opposed to only in the hostname).
func hasPathWildcardGlob(raw string) bool {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		return strings.Contains(u.Path, "*")
	}
	if i := strings.Index(raw, "/"); i >= 0 {
		pathPart := raw[i:]
		if q := strings.IndexAny(pathPart, "?#"); q >= 0 {
			pathPart = pathPart[:q]
		}
		return strings.Contains(pathPart, "*")
	}
	return false
}

// parseScopeEntry parses a program asset identifier into a normalized host,
// whether the host itself is a subdomain wildcard ("*.base"), and an optional
// normalized PathPrefix (empty for whole-host identifiers including root
// wildcards "/*", "/**").
func parseScopeEntry(raw string) (host string, isWildcardHost bool, pathPrefix string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, "", false
	}
	var rawHost, rawPath string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", false, "", false
		}
		rawHost, _ = splitHostPort(u.Host)
		rawPath = u.Path
	} else {
		clean := raw
		if i := strings.IndexAny(clean, "?#"); i >= 0 {
			clean = clean[:i]
		}
		if i := strings.Index(clean, "/"); i >= 0 {
			rawHost, _ = splitHostPort(clean[:i])
			rawPath = clean[i:]
		} else {
			rawHost, _ = splitHostPort(clean)
		}
	}
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", false, "", false
	}
	if strings.Contains(rawHost, "*") {
		if !strings.HasPrefix(rawHost, "*.") || strings.Contains(rawHost[2:], "*") {
			return "", false, "", false
		}
		isWildcardHost = true
		rawHost = rawHost[2:]
	}
	rawHost = strings.TrimSuffix(rawHost, ".")
	if rawHost == "" {
		return "", false, "", false
	}
	ascii, err := idna.Lookup.ToASCII(rawHost)
	if err != nil || ascii == "" {
		return "", false, "", false
	}
	host = strings.ToLower(ascii)

	rawPath = strings.TrimSpace(rawPath)
	if isRootWildcardPath(rawPath) {
		return host, isWildcardHost, "", true
	}
	cleaned := stripPathWildcardSuffix(rawPath)
	if strings.Contains(cleaned, "*") {
		return "", false, "", false
	}
	if isRootWildcardPath(cleaned) {
		return host, isWildcardHost, "", true
	}
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return host, isWildcardHost, cleaned, true
}

// splitScopeHostPort splits a raw scope token into its hostname, its explicit
// port and whether the token covers the whole host (empty, "/", "/*", or "/**"
// path). A token with a non-root subpath is not a bare host.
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
		if p := strings.TrimSpace(u.EscapedPath()); !isRootWildcardPath(p) {
			return "", "", false
		}
		h, pt := splitHostPort(u.Host)
		return h, pt, true
	}
	// No scheme: split off a path by hand.
	if i := strings.Index(raw, "/"); i >= 0 {
		pathPart := raw[i:]
		if q := strings.IndexAny(pathPart, "?#"); q >= 0 {
			pathPart = pathPart[:q]
		}
		if !isRootWildcardPath(pathPart) {
			return "", "", false
		}
		raw = raw[:i]
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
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

// matchWatchHost finds the eligible whole-host entry that covers a discovered host.
//
// An exact match wins over a wildcard match. A wildcard "*.<base>" covers both
// the apex "<base>" and descendants ("a.<base>", "a.b.<base>"). Subpath-scoped
// entries (PathPrefix != "") are skipped so a subpath-only program never
// accidentally approves the whole host for unrelated paths. The port never
// blocks a match: it is stripped for matching, so a program asset
// "example.com:8443" still covers the host "example.com".
func matchWatchHost(entries []WatchScopeEntry, host WatchScopeHost) (WatchScopeEntry, bool) {
	var wildcardHit WatchScopeEntry
	var wildcardOK bool
	for _, e := range entries {
		if e.PathPrefix != "" {
			continue
		}
		if e.IsWildcard {
			base := strings.TrimSuffix(e.host, ".")
			if base == "" {
				continue
			}
			if host.Host == base || strings.HasSuffix(host.Host, "."+base) {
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

// pathMatchesPrefix reports whether urlPath falls under prefix on a path-segment
// boundary. Trailing wildcard globs on urlPath are stripped before comparison.
func pathMatchesPrefix(urlPath, prefix string) bool {
	if prefix == "" {
		return true
	}
	urlPath = stripPathWildcardSuffix(strings.TrimSpace(urlPath))
	if urlPath == "" {
		return false
	}
	if !strings.HasPrefix(urlPath, "/") {
		urlPath = "/" + urlPath
	}
	base := strings.TrimSuffix(prefix, "/")
	if base == "" {
		return true
	}
	return urlPath == base || strings.HasPrefix(urlPath, base+"/")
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

// HostMatchesWatchScope applies exact whole-host and wildcard program rules to
// raw. A bare exact host covers only itself; a *.base rule covers both the apex
// base and its descendants. Subpath-scoped entries (PathPrefix != "") never
// match via HostMatchesWatchScope.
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

// URLMatchesWatchScope reports whether rawURL (a full URL, schemeless
// host/path, or bare host) is covered by entries, including whole-host rules,
// wildcard rules (apex + descendants), and subpath-prefix rules
// (PathPrefix != "").
func URLMatchesWatchScope(entries []WatchScopeEntry, rawURL string) (programID, assetID string, ok bool) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return "", "", false
	}
	var rawHost, urlPath string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", "", false
		}
		rawHost, _ = splitHostPort(u.Host)
		urlPath = u.Path
	} else {
		clean := raw
		if i := strings.IndexAny(clean, "?#"); i >= 0 {
			clean = clean[:i]
		}
		if i := strings.Index(clean, "/"); i >= 0 {
			rawHost, _ = splitHostPort(clean[:i])
			urlPath = clean[i:]
		} else {
			rawHost, _ = splitHostPort(clean)
		}
	}
	rawHost = strings.TrimSuffix(strings.TrimSpace(rawHost), ".")
	if rawHost == "" || strings.Contains(rawHost, "*") {
		return "", "", false
	}
	ascii, err := idna.Lookup.ToASCII(rawHost)
	if err != nil || ascii == "" {
		return "", "", false
	}
	host := strings.ToLower(ascii)

	var wildcardHit WatchScopeEntry
	var wildcardOK bool
	for _, e := range entries {
		if e.IsWildcard {
			base := strings.TrimSuffix(e.host, ".")
			if base == "" {
				continue
			}
			if host == base || strings.HasSuffix(host, "."+base) {
				if e.PathPrefix == "" || pathMatchesPrefix(urlPath, e.PathPrefix) {
					if !wildcardOK {
						wildcardHit = e
						wildcardOK = true
					}
				}
			}
			continue
		}
		if e.host == host && (e.PathPrefix == "" || pathMatchesPrefix(urlPath, e.PathPrefix)) {
			return e.ProgramID, e.AssetID, true
		}
	}
	if wildcardOK {
		return wildcardHit.ProgramID, wildcardHit.AssetID, true
	}
	return "", "", false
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
		if !e.IsWildcard || e.PathPrefix != "" {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(e.host, "."))
		if base != "" && (base == apex || strings.HasSuffix(apex, "."+base)) {
			return e.ProgramID, e.AssetID, true
		}
	}
	return "", "", false
}
