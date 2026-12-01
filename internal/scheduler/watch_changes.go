package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/recon-platform/internal/database"
	"github.com/recon-platform/internal/scanner"
)

// watchChange is one row in the long-lived watch round audit trail. Details
// rows (status, title, tech, redirect) stay in this table for the detail tier,
// but only new_subdomain reaches the default Changes feed.
type watchChange struct {
	URL        string
	ChangeType string
	OldValue   string
	NewValue   string
	Severity   string
	Metadata   string // JSON object
	OldStatus  int    // numeric HTTP codes for a status_change row
	NewStatus  int
}

type watchHTTPSnapshot struct {
	URL          string
	StatusCode   int
	Title        string
	Server       string
	Technologies string
	RedirectURL  string
}

func joinWatchTechnologies(raw string) string {
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err == nil {
		sort.Strings(list)
		return strings.Join(list, ", ")
	}
	return strings.Trim(raw, "[]\"")
}

const (
	newHostMetadataCap    = 500
	newHostBellPreviewCap = 50
)

type newHostMetadataEntry struct {
	Host     string `json:"host"`
	URL      string `json:"url,omitempty"`
	Status   int    `json:"status"`
	Severity string `json:"severity"`
	Title    string `json:"title,omitempty"`
	Server   string `json:"server,omitempty"`
}

func highestNewHostSeverity(entries []newHostMetadataEntry) string {
	for _, e := range entries {
		if e.Severity == "medium" {
			return "medium"
		}
	}
	return "low"
}

func newHostSeverityRank(sev string) int {
	switch sev {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func sortNewHostEntries(entries []newHostMetadataEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		ri, rj := newHostSeverityRank(entries[i].Severity), newHostSeverityRank(entries[j].Severity)
		if ri != rj {
			return ri < rj
		}
		validI := scanner.ValidHTTPStatus(entries[i].Status)
		validJ := scanner.ValidHTTPStatus(entries[j].Status)
		if validI != validJ {
			return validI
		}
		if entries[i].Status != entries[j].Status {
			return entries[i].Status < entries[j].Status
		}
		return entries[i].Host < entries[j].Host
	})
}

type watchHostCandidate struct {
	Host    string
	InScope bool
	Service watchHTTPSnapshot
}

// emitWatchNewHosts writes one consolidated new_subdomain event for all
// in-scope hosts first seen alive in this round. The event row and announced
// markers for all evaluated candidates are written in one transaction, so a
// crash can never duplicate an announcement and out-of-scope hosts never
// re-trigger. The first finished watch round is a baseline and announces nothing.
func (s *Scheduler) emitWatchNewHosts(ctx context.Context, taskID, targetID string) []watchChange {
	finished := 0
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks
		WHERE target_id=? AND type=? AND status='finished' AND id<>?`,
		targetID, watchScanType, taskID).Scan(&finished); err != nil {
		s.logger.Warn("watch new-host: baseline check failed", "error", err)
		return nil
	}
	if finished == 0 {
		announcedPrior := 0
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM watch_hosts
			WHERE target_id=? AND announced_at IS NOT NULL`, targetID).Scan(&announcedPrior); err != nil {
			s.logger.Warn("watch new-host: prior baseline check failed", "error", err)
			return nil
		}
		if announcedPrior == 0 {
			s.baselineWatchHosts(ctx, targetID)
			return nil
		}
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT w.host, COALESCE(s.is_alive,0)
		FROM watch_hosts w
		LEFT JOIN subdomains s ON s.target_id=w.target_id AND s.subdomain=w.host
		WHERE w.target_id=? AND w.first_alive_at IS NOT NULL AND w.announced_at IS NULL
		ORDER BY w.first_alive_at, w.host`, targetID)
	if err != nil {
		s.logger.Warn("watch new-host: candidate query failed", "error", err)
		return nil
	}
	type rawCandidate struct {
		host  string
		alive bool
	}
	var raw []rawCandidate
	for rows.Next() {
		var c rawCandidate
		var alive int
		if err := rows.Scan(&c.host, &alive); err != nil {
			_ = rows.Close()
			s.logger.Warn("watch new-host: candidate scan failed", "error", err)
			return nil
		}
		c.alive = alive == 1
		raw = append(raw, c)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		s.logger.Warn("watch new-host: candidate rows error", "error", err)
		return nil
	}

	// Manual breadth projects use the project's effective scope. Linked
	// projects add program eligibility as a separate requirement. A scope read
	// failure leaves eligibility unknown, so the host is not announced.
	state, scopeErr := s.loadTaskScopeState(ctx, targetID)
	if scopeErr != nil {
		s.logger.Warn("watch new-host: scope could not be read", "error", scopeErr)
		return nil
	}
	if len(raw) == 0 {
		return nil
	}
	svcByHost, svcErr := batchWatchHTTPServices(ctx, s.db, targetID)
	if svcErr != nil {
		s.logger.Warn("watch new-host: http services query failed", "error", svcErr)
		return nil
	}

	candidates := make([]watchHostCandidate, 0, len(raw))
	for _, c := range raw {
		if !c.alive {
			continue
		}
		// A wildcard scope pattern is not an observable host. Never emit it as
		// a new host and never label it in or out of scope.
		if scanner.IsWildcardScopePattern(c.host) {
			// Close the bad row so it cannot stay pending every round.
			if _, err := s.db.ExecContext(ctx, `UPDATE watch_hosts SET announced_at=CURRENT_TIMESTAMP
				WHERE target_id=? AND host=?`, targetID, c.host); err != nil {
				s.logger.Warn("watch new-host: wildcard marker failed", "host", c.host, "error", err)
			}
			continue
		}
		inScope := false
		if state.linked {
			inScope, _, _ = scanner.MatchWatchEligibleHost(ctx, state.entries, state.exclusions, c.host)
		} else {
			inScope = state.allowsProjectHost(ctx, c.host)
		}
		candidates = append(candidates, watchHostCandidate{
			Host:    c.host,
			InScope: inScope,
			Service: svcByHost[normalizeWatchedHost(c.host)],
		})
	}
	if len(candidates) == 0 {
		return nil
	}

	entries := make([]newHostMetadataEntry, 0, len(candidates))
	for _, c := range candidates {
		if !c.InScope {
			continue
		}
		entries = append(entries, newHostMetadataEntry{
			Host:     c.Host,
			URL:      c.Service.URL,
			Status:   c.Service.StatusCode,
			Severity: newHostSeverity(c.Service.StatusCode),
			Title:    c.Service.Title,
			Server:   c.Service.Server,
		})
	}
	sortNewHostEntries(entries)

	total := len(entries)
	allHosts := make([]string, total)
	for i, e := range entries {
		allHosts[i] = e.Host
	}
	storedEntries := entries
	storedHosts := allHosts
	truncated := false
	if total > newHostMetadataCap {
		storedEntries = entries[:newHostMetadataCap]
		storedHosts = allHosts[:newHostMetadataCap]
		truncated = true
	}

	var watchChangeID string
	var change watchChange
	if total > 0 {
		severity := highestNewHostSeverity(entries)
		metaBytes, err := json.Marshal(map[string]any{
			"source":    "watch",
			"task_id":   taskID,
			"total":     total,
			"truncated": truncated,
			"hosts":     storedHosts,
			"entries":   storedEntries,
		})
		if err != nil {
			s.logger.Warn("watch new-host: metadata marshal failed", "error", err)
			metaBytes = []byte(`{"source":"watch"}`)
		}
		watchChangeID = uuid.New().String()
		change = watchChange{
			URL:        "",
			ChangeType: "new_subdomain",
			NewValue:   fmt.Sprintf("%d new host(s)", total),
			Severity:   severity,
			Metadata:   string(metaBytes),
		}
	}

	// One transaction for the consolidated event and every marker. Out-of-scope
	// hosts are marked announced too so they never re-trigger.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.logger.Warn("watch new-host: begin failed", "error", err)
		return nil
	}
	defer func() { _ = tx.Rollback() }()
	if total > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO watch_round_changes
			(id,target_id,task_id,url,change_type,old_value,new_value,severity,metadata,detected_at)
			VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`,
			watchChangeID, targetID, taskID, change.URL, change.ChangeType,
			change.OldValue, change.NewValue, change.Severity, change.Metadata); err != nil {
			s.logger.Warn("watch new-host: insert failed", "error", err)
			return nil
		}
	}
	const hostChunkSize = 500
	for start := 0; start < len(candidates); start += hostChunkSize {
		end := start + hostChunkSize
		if end > len(candidates) {
			end = len(candidates)
		}
		chunk := candidates[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, 0, len(chunk)+1)
		args = append(args, targetID)
		for _, c := range chunk {
			args = append(args, c.Host)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE watch_hosts SET announced_at=CURRENT_TIMESTAMP
			WHERE target_id=? AND announced_at IS NULL AND host IN (`+placeholders+`)`, args...); err != nil {
			s.logger.Warn("watch new-host: marker update failed", "error", err)
			return nil
		}
	}
	if err := tx.Commit(); err != nil {
		s.logger.Warn("watch new-host: commit failed", "error", err)
		return nil
	}
	if total == 0 {
		return nil
	}
	changes := []watchChange{change}
	if s.hub != nil {
		s.hub.Broadcast("changes_written", map[string]any{"target_id": targetID, "count": len(changes)})
	}
	// The quiet round still writes its audit row above; it only suppresses the
	// bell, the notification_created broadcast and the Telegram new-host alert.
	if !scanner.NotificationsQuiet(ctx, s.db, targetID) {
		var domain string
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(TRIM(name),''), domain) FROM targets WHERE id=?`, targetID).Scan(&domain); err != nil {
			s.logger.Warn("watch new-host: target display lookup failed", "target_id", targetID, "error", err)
		}
		summary := fmt.Sprintf("%d new host(s) on %s", total, domain)
		previewHosts := storedHosts
		previewEntries := storedEntries
		if len(previewEntries) > newHostBellPreviewCap {
			previewEntries = previewEntries[:newHostBellPreviewCap]
		}
		metaBytes, err := json.Marshal(map[string]any{
			"source":    "watch",
			"change_id": watchChangeID,
			"task_id":   taskID,
			"total":     total,
			"truncated": truncated,
			"hosts":     previewHosts,
			"entries":   previewEntries,
		})
		if err != nil {
			s.logger.Warn("watch new-host: notification metadata marshal failed", "error", err)
			metaBytes = []byte(`{"source":"watch"}`)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO notifications
			(id,target_id,type,title,body,url,severity,is_read,metadata,change_id,old_value,new_value)
			VALUES (?,?,?,?,?,?,?,0,?,?,?,?)`,
			uuid.New().String(), targetID, "new_host", "New hosts", summary,
			"/targets/"+targetID, change.Severity, string(metaBytes), watchChangeID, "", summary); err != nil {
			s.logger.Warn("watch new-host: notification insert failed", "target_id", targetID, "error", err)
		} else if s.hub != nil {
			s.hub.Broadcast("notification_created", map[string]any{
				"target_id": targetID,
				"type":      "new_host",
				"severity":  change.Severity,
				"change_id": watchChangeID,
			})
		}
		if s.notifier != nil {
			s.notifier.NotifyNewHosts("newhost:"+taskID, summary, allHosts, targetID)
		}
	}
	return changes
}

// emitDeepNewHosts emits one consolidated new_host notification for every host
// discovered during a deep scan, enriched with observed HTTP status codes after
// http_probe completes.
func (s *Scheduler) emitDeepNewHosts(ctx context.Context, taskID, targetID, domain string, beforeNames map[string]bool) {
	rows, err := s.db.QueryContext(ctx, `SELECT subdomain FROM subdomains WHERE target_id=? AND COALESCE(catchall,0)=0`, targetID)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("deep new-host: subdomain query failed", "target_id", targetID, "error", err)
		}
		return
	}
	var newHosts []string
	seen := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			if s.logger != nil {
				s.logger.Warn("deep new-host: subdomain scan failed", "target_id", targetID, "error", err)
			}
			return
		}
		if name == "" || beforeNames[name] || seen[name] || scanner.IsWildcardScopePattern(name) {
			continue
		}
		seen[name] = true
		newHosts = append(newHosts, name)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		if s.logger != nil {
			s.logger.Warn("deep new-host: subdomain rows error", "target_id", targetID, "error", err)
		}
		return
	}
	if len(newHosts) == 0 || scanner.NotificationsQuiet(ctx, s.db, targetID) {
		return
	}

	svcByHost, svcErr := batchWatchHTTPServices(ctx, s.db, targetID)
	if svcErr != nil {
		if s.logger != nil {
			s.logger.Warn("deep new-host: http services query failed", "target_id", targetID, "error", svcErr)
		}
		svcByHost = map[string]watchHTTPSnapshot{}
	}
	entries := make([]newHostMetadataEntry, 0, len(newHosts))
	for _, host := range newHosts {
		svc := svcByHost[normalizeWatchedHost(host)]
		entries = append(entries, newHostMetadataEntry{
			Host:     host,
			URL:      svc.URL,
			Status:   svc.StatusCode,
			Severity: newHostSeverity(svc.StatusCode),
			Title:    svc.Title,
			Server:   svc.Server,
		})
	}
	sortNewHostEntries(entries)

	total := len(entries)
	allHosts := make([]string, total)
	for i, e := range entries {
		allHosts[i] = e.Host
	}
	storedEntries := entries
	storedHosts := allHosts
	truncated := false
	if total > newHostMetadataCap {
		storedEntries = entries[:newHostMetadataCap]
		storedHosts = allHosts[:newHostMetadataCap]
		truncated = true
	}

	display := domain
	var targetDisplay string
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(TRIM(name),''), domain) FROM targets WHERE id=?`, targetID).Scan(&targetDisplay); err == nil && targetDisplay != "" {
		display = targetDisplay
	}
	severity := highestNewHostSeverity(entries)
	notifID := uuid.New().String()
	body := fmt.Sprintf("%d new host(s) on %s", total, display)
	metaBytes, err := json.Marshal(map[string]any{
		"source":    "deep",
		"change_id": notifID,
		"task_id":   taskID,
		"total":     total,
		"truncated": truncated,
		"hosts":     storedHosts,
		"entries":   storedEntries,
	})
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("deep new-host: notification metadata marshal failed", "target_id", targetID, "error", err)
		}
		metaBytes = []byte(`{"source":"deep"}`)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO notifications
		(id,target_id,type,title,body,url,severity,is_read,metadata,change_id,old_value,new_value)
		VALUES (?,?,?,?,?,?,?,0,?,?,?,?)`,
		notifID, targetID, "new_host", "New hosts", body,
		"/targets/"+targetID, severity, string(metaBytes), notifID, "", body); err != nil {
		if s.logger != nil {
			s.logger.Warn("deep new-host: notification insert failed", "target_id", targetID, "error", err)
		}
		return
	}
	s.broadcastAndScore("notification_created", map[string]any{
		"target_id": targetID,
		"type":      "new_host",
		"severity":  severity,
		"change_id": notifID,
		"old_value": "",
		"new_value": body,
		"url":       "/targets/" + targetID,
		"hosts":     allHosts,
	})
}

func (s *Scheduler) baselineWatchHosts(ctx context.Context, targetID string) {
	_, err := s.db.ExecContext(ctx, `UPDATE watch_hosts SET announced_at=CURRENT_TIMESTAMP
		WHERE target_id=? AND announced_at IS NULL AND first_alive_at IS NOT NULL`, targetID)
	if err != nil {
		s.logger.Warn("watch new-host: baseline marker failed", "error", err)
	}
}

func normalizeWatchedHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

func scanWatchService(scannerRow interface {
	Scan(dest ...any) error
}) (watchHTTPSnapshot, error) {
	var h watchHTTPSnapshot
	var tech string
	err := scannerRow.Scan(&h.URL, &h.StatusCode, &h.Title, &h.Server, &tech, &h.RedirectURL)
	if err != nil {
		return watchHTTPSnapshot{}, err
	}
	h.Technologies = joinWatchTechnologies(tech)
	return h, nil
}

// batchWatchHTTPServices loads the best valid HTTP service (status 100–599,
// preferring https://) for every host of targetID in a single query.
func batchWatchHTTPServices(ctx context.Context, db *database.DB, targetID string) (map[string]watchHTTPSnapshot, error) {
	rows, err := db.QueryContext(ctx, `SELECT COALESCE(d.subdomain,''), COALESCE(s.url,''),
		COALESCE(s.status_code,0), COALESCE(s.title,''), COALESCE(s.server,''),
		COALESCE(s.technologies,'[]'), COALESCE(s.redirect_url,'')
		FROM http_services s LEFT JOIN subdomains d ON d.id=s.subdomain_id
		WHERE s.target_id=? AND COALESCE(s.status_code,0) BETWEEN 100 AND 599
		ORDER BY CASE WHEN d.id IS NOT NULL THEN 0 ELSE 1 END,
		         CASE WHEN LOWER(s.url) LIKE 'https://%' THEN 0 ELSE 1 END, s.url`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]watchHTTPSnapshot)
	for rows.Next() {
		var subdomain, tech string
		var h watchHTTPSnapshot
		if err := rows.Scan(&subdomain, &h.URL, &h.StatusCode, &h.Title, &h.Server, &tech, &h.RedirectURL); err != nil {
			return nil, err
		}
		host := normalizeWatchedHost(subdomain)
		if host == "" {
			host = normalizeWatchedHost(scanner.URLHost(h.URL))
		}
		if host == "" {
			continue
		}
		if _, exists := out[host]; exists {
			continue
		}
		h.Technologies = joinWatchTechnologies(tech)
		out[host] = h
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// watchHTTPServiceForHost matches a host exactly. A prefix LIKE would let
// a.example.test.evil borrow the service of a.example.test. The subdomain_id
// relation is authoritative when present; otherwise the URL host is compared
// after normalization.
func watchHTTPServiceForHost(ctx context.Context, db *database.DB, targetID, host string) watchHTTPSnapshot {
	wanted := normalizeWatchedHost(host)
	if wanted == "" {
		return watchHTTPSnapshot{}
	}
	selectCols := `SELECT COALESCE(s.url,''),COALESCE(s.status_code,0),COALESCE(s.title,''),
		COALESCE(s.server,''),COALESCE(s.technologies,'[]'),COALESCE(s.redirect_url,'')`
	if h, err := scanWatchService(db.QueryRowContext(ctx, selectCols+`
		FROM http_services s JOIN subdomains d ON d.id=s.subdomain_id
		WHERE s.target_id=? AND LOWER(d.subdomain)=?
		  AND COALESCE(s.status_code,0) BETWEEN 100 AND 599
		ORDER BY CASE WHEN LOWER(s.url) LIKE 'https://%' THEN 0 ELSE 1 END, s.url LIMIT 1`, targetID, wanted)); err == nil {
		return h
	}

	rows, err := db.QueryContext(ctx, selectCols+`
		FROM http_services s WHERE s.target_id=? AND COALESCE(s.status_code,0) BETWEEN 100 AND 599
		  AND INSTR(LOWER(s.url), ?) > 0
		ORDER BY CASE WHEN LOWER(s.url) LIKE 'https://%' THEN 0 ELSE 1 END, s.url LIMIT 200`, targetID, wanted)
	if err != nil {
		return watchHTTPSnapshot{}
	}
	defer rows.Close()
	for rows.Next() {
		h, err := scanWatchService(rows)
		if err != nil {
			continue
		}
		if normalizeWatchedHost(scanner.URLHost(h.URL)) == wanted {
			return h
		}
	}
	return watchHTTPSnapshot{}
}

func newHostSeverity(status int) string {
	if status >= 200 && status < 300 {
		return "medium"
	}
	return "low"
}
