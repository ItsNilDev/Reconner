package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	assetutil "github.com/recon-platform/internal/assets"
	"github.com/recon-platform/internal/bounty"
	"github.com/recon-platform/internal/scanner"
	"github.com/recon-platform/internal/scheduler"
)

// maxBulkResetTargets bounds one reset request. A reset may force upstream
// program refreshes, so an unbounded list could tie up the API for minutes.
const maxBulkResetTargets = 100

const (
	// The provider deadline below is deliberately NOT derived from a shared
	// bulk deadline: a parent timeout expiring halfway through a batch used to
	// make every later target fail at load time instead of failing only the
	// refresh that ran out of budget.
	identityUnknownMode = "unknown"
	// maxResetBodyBytes bounds JSON request bodies for both reset handlers.
	maxResetBodyBytes = 1 << 20 // 1 MiB
)

// resetRefreshBudget is a variable only so tests can shrink the provider
// deadline without waiting eight real seconds.
var resetRefreshBudget = 8 * time.Second

// errRefreshBudgetExhausted marks a provider fetch that hit its own per-program
// deadline. It is mapped to a clear client message without exposing the raw
// provider error.
var errRefreshBudgetExhausted = errors.New("refresh budget exhausted")

type bulkResetTargetsRequest struct {
	IDs                 []string `json:"ids"`
	RefreshProgramCache bool     `json:"refresh_program_cache"`
}

type resetTargetResult struct {
	ID                string `json:"id"`
	Name              string `json:"name,omitempty"`
	OK                bool   `json:"ok"`
	Assets            int    `json:"assets,omitempty"`
	RefreshedPrograms int    `json:"refreshed_programs,omitempty"`
	Reason            string `json:"reason,omitempty"`
	Message           string `json:"message,omitempty"`
}

type programRefreshOutcome struct {
	err error
}

type resetTargetOptions struct {
	callerID            int64
	isAdmin             bool
	refreshProgramCache bool
	// refreshedPrograms is shared by every target in one request so 5 projects
	// linked to the same program trigger one provider refresh, not five.
	refreshedPrograms map[string]programRefreshOutcome
}

// resetAbortError is a clean, target-scoped refusal inside the destructive
// transaction. The transaction is rolled back before the reason reaches the
// caller; no screenshot file is unlinked for an aborted reset.
type resetAbortError struct {
	reason  string
	message string
}

func (e *resetAbortError) Error() string { return e.message }

func resetFailure(res resetTargetResult, reason, message string) resetTargetResult {
	res.OK = false
	res.Assets = 0
	res.RefreshedPrograms = 0
	// The name was read before authorization, so it may belong to another
	// tenant. Never echo it back on a failure path.
	res.Name = ""
	res.Reason = reason
	res.Message = message
	return res
}

// logResetError keeps internal diagnostics while client-visible reset messages
// stay generic. Useful loggers are optional (tests construct bare handlers).
func (h *Handler) logResetError(op string, err error) {
	if err != nil && h != nil && h.logger != nil {
		h.logger.Error(op, "error", err)
	}
}

func (h *Handler) handleBulkResetTargets(w http.ResponseWriter, r *http.Request) {
	// A caller must not be able to stream an arbitrarily large JSON body into
	// memory. Decode failures (including exceeding the cap) get one generic
	// client error.
	r.Body = http.MaxBytesReader(w, r.Body, maxResetBodyBytes)
	var req bulkResetTargetsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxBulkResetTargets {
		h.writeError(w, http.StatusBadRequest, fmt.Sprintf("provide between 1 and %d target ids", maxBulkResetTargets))
		return
	}
	ids := make([]string, 0, len(req.IDs))
	seenIDs := make(map[string]bool, len(req.IDs))
	for _, raw := range req.IDs {
		id := strings.TrimSpace(raw)
		// Deduplicate before processing: a repeated id is one reset, not a
		// second attempt that could race the first one's reservation.
		if id == "" || seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		h.writeError(w, http.StatusBadRequest, "no target ids provided")
		return
	}

	callerID, isAdmin := h.callerScope(r)
	// Do not wrap this context in one shared bulk deadline: a long batch used
	// to poison every later target load once that deadline expired. Each
	// provider refresh carries its own short deadline instead.
	ctx := r.Context()
	// Forced refresh is an admin capability. A member's flag is ignored (not a
	// hard failure): the reset still repopulates from the local catalog snapshot
	// and reports refreshed_programs = 0.
	opts := resetTargetOptions{
		callerID:            callerID,
		isAdmin:             isAdmin,
		refreshProgramCache: isAdmin && req.RefreshProgramCache,
		refreshedPrograms:   make(map[string]programRefreshOutcome),
	}

	results := make([]resetTargetResult, 0, len(ids))
	resetCount := 0
	for _, id := range ids {
		result := h.resetTargetByID(ctx, id, opts)
		if result.OK {
			resetCount++
		}
		results = append(results, result)
	}
	h.writeSuccess(w, map[string]any{
		"results":   results,
		"reset":     resetCount,
		"failed":    len(results) - resetCount,
		"requested": len(ids),
	})
}

func (h *Handler) handleResetTarget(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxResetBodyBytes)
	var req struct {
		RefreshProgramCache bool `json:"refresh_program_cache"`
	}
	// The body is optional: a plain POST resets from the local catalog snapshot.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		h.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	callerID, isAdmin := h.callerScope(r)
	ctx := r.Context()
	result := h.resetTargetByID(ctx, mux.Vars(r)["id"], resetTargetOptions{
		callerID:            callerID,
		isAdmin:             isAdmin,
		refreshProgramCache: isAdmin && req.RefreshProgramCache,
		refreshedPrograms:   make(map[string]programRefreshOutcome),
	})
	if result.OK {
		h.writeSuccess(w, map[string]any{
			"id":                 result.ID,
			"assets":             result.Assets,
			"refreshed_programs": result.RefreshedPrograms,
		})
		return
	}
	h.writeError(w, resetFailureStatus(result.Reason), result.Message)
}

func resetFailureStatus(reason string) int {
	switch reason {
	case "not_found":
		return http.StatusNotFound
	case "forbidden":
		return http.StatusForbidden
	case "scan_active", "reset_in_progress", "scope_conflict":
		return http.StatusConflict
	case "program_refresh_failed":
		return http.StatusBadGateway
	case "no_eligible_assets", "invalid_scope":
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

// resetTargetByID is the shared reset path for the single and bulk endpoints.
// Every target is evaluated independently: authorization, active-scan checks,
// the scheduler reservation, refresh, and the cleanup transaction are all
// scoped to one id. A refusal for one target never affects the others.
func (h *Handler) resetTargetByID(ctx context.Context, targetID string, opts resetTargetOptions) resetTargetResult {
	res := resetTargetResult{ID: targetID}

	var name string
	var ownerID int64
	var scanStatus string
	err := h.db.QueryRowContext(ctx, `SELECT COALESCE(name,''),COALESCE(owner_id,0),COALESCE(scan_status,'idle')
		FROM targets WHERE id=?`, targetID).Scan(&name, &ownerID, &scanStatus)
	res.Name = name
	if errors.Is(err, sql.ErrNoRows) {
		return resetFailure(res, "not_found", "target not found")
	}
	if err != nil {
		return resetFailure(res, "reset_failed", "failed to load target")
	}
	if !opts.isAdmin && ownerID != opts.callerID {
		return resetFailure(res, "forbidden", "you do not have access to this target")
	}

	// Pre-flight: running/paused work blocks a reset. Pending and interrupted
	// tasks do not — they are drained through the scheduler below.
	var taskStatus string
	err = h.db.QueryRowContext(ctx, `SELECT status FROM tasks WHERE target_id=? AND status IN ('running','paused')
		ORDER BY status LIMIT 1`, targetID).Scan(&taskStatus)
	if err == nil {
		return resetFailure(res, "scan_active", fmt.Sprintf("A scan or watch round is currently running (status: %s)", taskStatus))
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return resetFailure(res, "reset_failed", "failed to check active tasks")
	}
	if scanStatus == "running" || scanStatus == "paused" {
		return resetFailure(res, "scan_active", fmt.Sprintf("A scan or watch round is currently running (status: %s)", scanStatus))
	}
	if h.sched != nil && h.sched.HasActiveTask(targetID) {
		return resetFailure(res, "scan_active", "A scan or watch round is currently running (status: active task)")
	}

	reserved := false
	if h.sched != nil {
		reservationOK, reason := h.sched.BeginTargetReset(targetID)
		if !reservationOK {
			// Both reasons are 409s, but an in-flight scan and a concurrent
			// reset are different problems for the operator.
			if reason == "scan_active" {
				return resetFailure(res, "scan_active", "A scan or watch round is currently running")
			}
			return resetFailure(res, "reset_in_progress", "Another reset is already in progress for this target")
		}
		reserved = true
		defer func() {
			if reserved {
				h.sched.EndTargetReset(targetID)
			}
		}()
	}

	programIDs, err := h.resetLinkedProgramIDs(ctx, targetID)
	if err != nil {
		h.logResetError("reset load linked programs", err)
		return resetFailure(res, "reset_failed", "failed to load linked programs")
	}

	// Fail-safe ordering: refresh the shared catalog BEFORE the destructive
	// transaction. Provider side effects are committed independently and are not
	// rolled back if the target reset later fails.
	refreshed, err := h.refreshProgramsForReset(ctx, programIDs, opts)
	if err != nil {
		h.logResetError("reset program refresh", err)
		message := "upstream program refresh failed"
		if errors.Is(err, errRefreshBudgetExhausted) {
			message = "refresh budget exhausted; no target data was changed"
		}
		return resetFailure(res, "program_refresh_failed", message)
	}
	res.RefreshedPrograms = refreshed

	outcome, err := h.resetTargetTx(ctx, targetID, programIDs, res)
	if err != nil {
		h.logResetError("reset transaction", err)
		return resetFailure(res, "reset_failed", "reset transaction failed")
	}
	if outcome.reason != "" {
		return resetFailure(outcome.result, outcome.reason, outcome.message)
	}
	res = outcome.result

	// Queued tasks are drained only AFTER the destructive transaction commits.
	// Cancelling earlier meant a failed refresh/tx left the project's queued
	// work destroyed even though nothing else changed. The task rows are kept
	// until this point on purpose: CancelQueuedTasksForTarget reads their ids
	// to drop both the SQLite rows and the scheduler's in-memory queue. The
	// reservation is still held, so no drained task can start meanwhile.
	if h.sched != nil {
		if err := h.sched.CancelQueuedTasksForTarget(targetID); err != nil {
			h.logResetError("reset cancel queued tasks", err)
			if errors.Is(err, scheduler.ErrTargetResetInProgress) {
				return resetFailure(res, "reset_in_progress", "Another reset is already in progress for this target")
			}
			return resetFailure(res, "task_cancel_failed", "failed to cancel queued tasks")
		}
	}
	// Remove every remaining task row (the scheduler already marked queued ones
	// cancelled). Cascades clean task_logs / task_phases with them.
	if _, err := h.db.ExecContext(ctx, `DELETE FROM tasks WHERE target_id=?`, targetID); err != nil {
		h.logResetError("reset delete task rows", err)
		return resetFailure(res, "reset_failed", "reset transaction failed")
	}

	// Release the reservation before waking the watch scheduler: the clean
	// assets and watch_next_run must already be committed.
	if h.sched != nil {
		h.sched.EndTargetReset(targetID)
		reserved = false
		h.sched.NudgeWatch()
	}
	h.unlinkOrphanScreenshots(outcome.screenshotPaths)
	if h.hub != nil {
		h.hub.Broadcast("target_updated", map[string]string{"id": targetID, "target_id": targetID})
	}
	return res
}

type resetTxOutcome struct {
	result          resetTargetResult
	reason          string
	message         string
	screenshotPaths []string
}

func (h *Handler) resetLinkedProgramIDs(ctx context.Context, targetID string) ([]string, error) {
	rows, err := h.db.QueryContext(ctx, `SELECT program_id FROM project_programs WHERE target_id=? ORDER BY program_id`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (h *Handler) refreshProgramsForReset(ctx context.Context, programIDs []string, opts resetTargetOptions) (int, error) {
	if !opts.refreshProgramCache || len(programIDs) == 0 {
		return 0, nil
	}
	if h.bounty == nil {
		return 0, fmt.Errorf("program cache service is unavailable")
	}
	refreshed := 0
	for _, programID := range programIDs {
		outcome, seen := opts.refreshedPrograms[programID]
		if !seen {
			// Each program gets its own fresh 8s budget. Deriving it from a
			// shared batch context would let an earlier slow refresh poison
			// later targets, which then failed while merely loading the target.
			refreshCtx, cancel := context.WithTimeout(ctx, resetRefreshBudget)
			_, err := h.bounty.RefreshProgramDetails(refreshCtx, programID)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				err = fmt.Errorf("refresh program %s: %w", programID, errRefreshBudgetExhausted)
			} else if err != nil {
				err = fmt.Errorf("refresh program %s: %w", programID, err)
			}
			outcome = programRefreshOutcome{err: err}
			opts.refreshedPrograms[programID] = outcome
		}
		if outcome.err != nil {
			return refreshed, outcome.err
		}
		refreshed++
	}
	return refreshed, nil
}

// resetTargetTx performs the whole per-target cleanup and re-population in one
// transaction. Screenshot paths are returned for unlinking only after commit.
func (h *Handler) resetTargetTx(ctx context.Context, targetID string, programIDs []string, res resetTargetResult) (resetTxOutcome, error) {
	outcome := resetTxOutcome{result: res}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, err
	}
	defer tx.Rollback()

	var activeTasks int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks WHERE target_id=? AND status IN ('running','paused')`, targetID).Scan(&activeTasks); err != nil {
		return outcome, err
	}
	if activeTasks > 0 {
		outcome.reason = "scan_active"
		outcome.message = "A scan or watch round is currently running (status: running)"
		return outcome, nil
	}

	var domain string
	var watchOnly, monitorEnabled int
	if err := tx.QueryRowContext(ctx, `SELECT domain,COALESCE(watch_only,0),COALESCE(monitor_enabled,0) FROM targets WHERE id=?`, targetID).Scan(&domain, &watchOnly, &monitorEnabled); err != nil {
		return outcome, err
	}

	// Collect ids BEFORE deleting the source rows so change receipts and global
	// notifications can be cleaned up without orphan references.
	changeIDs := make([]string, 0)
	for _, query := range []string{
		`SELECT id FROM monitoring_changes WHERE target_id=?`,
		`SELECT id FROM watch_round_changes WHERE target_id=?`,
		`SELECT id FROM bounty_scope_events WHERE target_id=?`,
		`SELECT id FROM watch_scope_events WHERE target_id=?`,
	} {
		ids, err := collectResetIDs(ctx, tx, query, targetID)
		if err != nil {
			return outcome, err
		}
		changeIDs = append(changeIDs, ids...)
	}
	notificationIDs, err := collectResetIDs(ctx, tx, `SELECT id FROM notifications WHERE target_id=?`, targetID)
	if err != nil {
		return outcome, err
	}
	screenshotPaths, err := collectScreenshotPaths(ctx, tx, targetID)
	if err != nil {
		return outcome, err
	}

	for _, id := range append(append([]string{}, changeIDs...), notificationIDs...) {
		// An empty id would match the (target_id IS NULL OR target_id='')
		// branch of the global-notification predicate with LIKE '%%', i.e.
		// it would delete unrelated global notifications.
		if id == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM change_seen WHERE change_id=?`, id); err != nil {
			return outcome, err
		}
		// Global notifications (target_id NULL or '') can point at a deleted
		// change via change_id or metadata. Drop those references too.
		if _, err := tx.ExecContext(ctx, `DELETE FROM notifications
			WHERE (target_id IS NULL OR target_id='') AND (change_id=? OR metadata LIKE ?)`, id, "%"+id+"%"); err != nil {
			return outcome, err
		}
	}

	for _, table := range resetCleanupTables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE target_id = ?", targetID); err != nil {
			return outcome, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM telegram_outbox WHERE target_id=? AND status IN ('pending','failed')`, targetID); err != nil {
		return outcome, err
	}

	// Stored login profiles are operator settings: keep them, clear only their
	// derived verification state and the sanitized usage log.
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_events WHERE target_id=?`, targetID); err != nil {
		return outcome, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identities SET last_refreshed=NULL, refresh_attempts=0,
		status=?, last_verified_at=NULL, expires_at=NULL, captured_at=NULL WHERE target_id=?`, identityUnknownMode, targetID); err != nil {
		return outcome, err
	}

	assetCount := 0
	if len(programIDs) > 0 {
		assetCount, err = repopulateLinkedAssets(ctx, tx, targetID, programIDs, watchOnly == 1, monitorEnabled == 1)
	} else {
		assetCount, err = repopulateManualAssets(ctx, tx, targetID, domain, watchOnly == 1, monitorEnabled == 1)
	}
	if err != nil {
		var abort *resetAbortError
		if errors.As(err, &abort) {
			outcome.reason = abort.reason
			outcome.message = abort.message
			return outcome, nil
		}
		return outcome, err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE targets SET
		status='idle', scan_status='idle', subdomain_count=0, alive_host_count=0, finding_count=0,
		last_scan_at=NULL, monitor_last_run=NULL, watch_last_run=NULL,
		watch_fail_count=0, watch_root_index=0, watch_paused=0,
		watch_next_run = CASE WHEN watch_only=1 THEN datetime('now') ELSE NULL END,
		watch_stagger_pending = CASE WHEN watch_only=1 THEN 1 ELSE 0 END,
		quiet_until_first_run=1, quiet_set_at=CURRENT_TIMESTAMP,
		updated_at=CURRENT_TIMESTAMP
		WHERE id=?`, targetID); err != nil {
		return outcome, err
	}

	if err := tx.Commit(); err != nil {
		return outcome, err
	}
	// The quiet flag is now durable. Drop both 1s suppression caches at once so
	// a notification queued in this instant sees the new state, not stale data.
	scanner.InvalidateQuietCache(targetID)
	bounty.InvalidateQuietCache(targetID)
	outcome.result.OK = true
	outcome.result.Assets = assetCount
	outcome.screenshotPaths = screenshotPaths
	return outcome, nil
}

var resetCleanupTables = []string{
	// Discovery & surface.
	"subdomains", "http_services", "js_files", "js_findings", "css_files",
	"parameters", "directory_findings", "admin_panel_findings", "backup_findings",
	"open_redirect_findings", "nuclei_findings", "vuln_findings", "open_ports",
	"network_hosts", "network_services", "wp_sites",
	// Verification / guided / OOB / browser.
	"candidates", "candidate_transitions", "evidence", "http_interactions",
	"objects", "actions", "object_relationships", "workflow_variables",
	"authorization_observations", "hypotheses", "state_snapshots",
	"capture_sessions", "blind_xss_probes", "oob_probes", "browser_states",
	// Screenshots (files are unlinked only after commit).
	"screenshots",
	// Watch, monitor & changes.
	"watch_hosts", "watch_round_changes", "watch_scope_events",
	"monitoring_changes", "http_observation_baselines",
	// Scope history & decisions (the shared catalog's revisions are untouched).
	"bounty_scope_events", "bounty_scope_decisions",
	// Managed assets and all out-of-scope rules are rebuilt below.
	"assets", "target_exclusions",
	// "tasks" is deliberately absent: its rows are the scheduler's source of
	// truth for cancelling queued work AFTER this transaction commits. They are
	// deleted in resetTargetByID once cancellation has drained the queue.
}

func collectResetIDs(ctx context.Context, tx *sql.Tx, query, targetID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func collectScreenshotPaths(ctx context.Context, tx *sql.Tx, targetID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT file_path, thumbnail_path FROM screenshots WHERE target_id=?`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	paths := make([]string, 0)
	for rows.Next() {
		var file, thumb string
		if err := rows.Scan(&file, &thumb); err != nil {
			return nil, err
		}
		if strings.TrimSpace(file) != "" {
			paths = append(paths, file)
		}
		if strings.TrimSpace(thumb) != "" {
			paths = append(paths, thumb)
		}
	}
	return paths, rows.Err()
}

// resetProgram mirrors only the catalog fields needed to rebuild a project's
// initial assets. It is read from the local snapshot (never EnsureDetails), so
// a reset without forced refresh performs no network calls.
type resetProgram struct {
	id        string
	provider  string
	handle    string
	scopeHash string
	assets    []resetProgramAsset
}

type resetProgramAsset struct {
	id                 string
	identifier         string
	assetType          string
	active             bool
	inScope            bool
	eligibleSubmission bool
	eligibleBounty     bool
	maxSeverity        string
	instruction        string
	rawHash            string
}

func loadResetProgram(ctx context.Context, q queryRower, programID string) (resetProgram, error) {
	p := resetProgram{id: programID}
	var handle, scopeHash string
	err := q.QueryRowContext(ctx, `SELECT COALESCE(provider,''),COALESCE(handle,''),COALESCE(scope_hash,'')
		FROM bounty_programs WHERE id=?`, programID).Scan(&p.provider, &handle, &scopeHash)
	if err != nil {
		return p, err
	}
	p.handle, p.scopeHash = handle, scopeHash

	rows, err := q.QueryContext(ctx, `SELECT id,identifier,COALESCE(asset_type,''),active,in_scope,
		eligible_submission,eligible_bounty,COALESCE(max_severity,''),COALESCE(instruction,''),COALESCE(raw_hash,'')
		FROM bounty_program_assets WHERE program_id=? ORDER BY identifier COLLATE NOCASE`, programID)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var a resetProgramAsset
		var active, inScope, submission, bounty int
		if err := rows.Scan(&a.id, &a.identifier, &a.assetType, &active, &inScope, &submission, &bounty,
			&a.maxSeverity, &a.instruction, &a.rawHash); err != nil {
			return p, err
		}
		a.active, a.inScope, a.eligibleSubmission, a.eligibleBounty = active == 1, inScope == 1, submission == 1, bounty == 1
		p.assets = append(p.assets, a)
	}
	return p, rows.Err()
}

// resetManagedAssetKind mirrors bounty.managedAssetKind so re-populated rows
// carry exactly the kind a fresh createProjectFromProgram import would write.
func resetManagedAssetKind(a resetProgramAsset) string {
	kind := "reference"
	switch a.assetType {
	case "cidr", "ip":
		kind = "network"
	case "domain", "wildcard", "url", "page", "js", "api":
		kind = "web"
	}
	if kind == "web" && !assetutil.IsScannableWebAsset(a.assetType, a.identifier) {
		return "reference"
	}
	return kind
}

// resetProgramDenyRules mirrors bounty.programDenyRules.
func resetProgramDenyRules(p resetProgram) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, a := range p.assets {
		identifier := strings.TrimSpace(a.identifier)
		if !a.active || (a.inScope && a.eligibleSubmission) || identifier == "" || seen[identifier] {
			continue
		}
		seen[identifier] = true
		out = append(out, identifier)
	}
	return out
}

func repopulateLinkedAssets(ctx context.Context, tx *sql.Tx, targetID string, programIDs []string, watchOnly, monitorEnabled bool) (int, error) {
	// A genuine fresh import (bounty.CreateProjectFromProgram) sets every
	// initial asset's monitor_enabled from watchOnly alone: deep projects get
	// 1, breadth projects get 0. The project-level monitor switch is not part
	// of that formula, so a reset must not invent a different one.
	monitor := 1
	if watchOnly {
		monitor = 0
	}
	_ = monitorEnabled // accepted for call-site clarity; deliberately unused
	values := make([]string, 0)
	seen := make(map[string]bool)
	for _, programID := range programIDs {
		p, err := loadResetProgram(ctx, tx, programID)
		if err != nil {
			return 0, err
		}
		for _, pattern := range resetProgramDenyRules(p) {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO target_exclusions
				(id,target_id,source,program_id,pattern) VALUES(?,?,'bounty',?,?)`,
				uuid.New().String(), targetID, p.id, pattern); err != nil {
				return 0, err
			}
		}
		for _, a := range p.assets {
			if !a.active || !a.inScope || !a.eligibleSubmission {
				continue
			}
			kind := resetManagedAssetKind(a)
			if kind == "reference" || assetutil.IsAppStoreAsset(a.identifier) {
				continue
			}
			if watchOnly && kind == "network" {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(a.identifier))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			meta, _ := json.Marshal(map[string]any{
				"provider": p.provider, "program": p.handle, "raw_hash": a.rawHash,
				"eligible_bounty": a.eligibleBounty, "max_severity": a.maxSeverity,
				"instruction": a.instruction,
			})
			if _, err := tx.ExecContext(ctx, `INSERT INTO assets
				(id,target_id,name,value,kind,asset_type,source,source_id,approval_status,
				 initial_import,monitor_enabled,metadata,created_at,updated_at)
				VALUES(?,?,?,?,?,?,?,?,'approved',1,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`,
				uuid.New().String(), targetID, a.identifier, a.identifier, kind, a.assetType,
				"bounty:"+p.provider, a.id, monitor, string(meta)); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") {
					return 0, &resetAbortError{reason: "scope_conflict", message: "scope matches another existing project"}
				}
				return 0, err
			}
			values = append(values, a.identifier)
		}
		// history_reset_at is audit-only (a human-readable timestamp). The
		// authoritative suppression watermark is history_reset_rowid: watch
		// change detection compares revision rowids, never this timestamp, so
		// clock skew or a manual UPDATE here cannot resurrect old history.
		if _, err := tx.ExecContext(ctx, `UPDATE project_programs SET
			history_reset_rowid = (SELECT MAX(rowid) FROM bounty_program_revisions WHERE program_id=?),
			history_reset_at = CURRENT_TIMESTAMP, last_scope_hash=?, last_checked_at=CURRENT_TIMESTAMP
			WHERE target_id=? AND program_id=?`, p.id, p.scopeHash, targetID, p.id); err != nil {
			return 0, err
		}
	}
	if len(values) == 0 {
		return 0, &resetAbortError{reason: "no_eligible_assets", message: "no eligible assets remain in the linked program(s)"}
	}
	domain := strings.Join(values, ",")
	if _, err := tx.ExecContext(ctx, `UPDATE targets SET domain=? WHERE id=?`, domain, targetID); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return 0, &resetAbortError{reason: "scope_conflict", message: "scope matches another existing project"}
		}
		return 0, err
	}
	if err := syncTargetKind(ctx, tx, targetID); err != nil {
		return 0, err
	}
	return len(values), nil
}

func repopulateManualAssets(ctx context.Context, tx *sql.Tx, targetID, domain string, watchOnly, monitorEnabled bool) (int, error) {
	values, err := normalizeScopeValues(domain)
	if err != nil || len(values) == 0 {
		return 0, &resetAbortError{reason: "no_eligible_assets", message: "no valid assets remain in the project scope"}
	}
	// Same value as a fresh manual import: initial assets are monitored unless
	// this is a breadth project, regardless of the project-level switch.
	monitor := 1
	if watchOnly {
		monitor = 0
	}
	_ = monitorEnabled
	for _, value := range values {
		kind, _, _ := detectAssetKind(value)
		assetType := normalizeManualAssetType("", value, kind)
		// No monitor_* metadata survives: every row is a fresh initial import.
		if _, err := tx.ExecContext(ctx, `INSERT INTO assets
			(id,target_id,name,value,kind,asset_type,source,source_id,approval_status,
			 initial_import,monitor_enabled,metadata,created_at,updated_at)
			VALUES(?,?,'',?,?,?,'manual','','approved',1,?,'{}',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`,
			uuid.New().String(), targetID, value, kind, assetType, monitor); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return 0, &resetAbortError{reason: "scope_conflict", message: "scope matches another existing project"}
			}
			return 0, err
		}
	}
	if err := syncTargetKind(ctx, tx, targetID); err != nil {
		return 0, err
	}
	return len(values), nil
}
