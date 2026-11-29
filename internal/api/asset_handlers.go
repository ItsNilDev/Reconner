package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/recon-platform/internal/models"
	"github.com/recon-platform/internal/scanner"
	"github.com/recon-platform/internal/scheduler"
)

func normalizeAssetValue(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", fmt.Errorf("asset value is required")
	}
	if strings.Contains(v, "://") {
		if strings.ContainsAny(v, "\r\n\t ") {
			return "", fmt.Errorf("asset URLs cannot contain unescaped whitespace")
		}
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return "", fmt.Errorf("asset URL must use http or https and include a host")
		}
		u.Scheme = strings.ToLower(u.Scheme)
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			u.Host = "[" + host + "]"
		} else {
			u.Host = host
		}
		u.Fragment = "" // fragments are browser-local and never reach the scanner.
		return u.String(), nil
	}
	if strings.ContainsAny(v, "\r\n\t ,;") {
		return "", fmt.Errorf("add one asset at a time")
	}
	v = strings.ToLower(strings.TrimSuffix(v, "/"))
	if ip := net.ParseIP(strings.Trim(v, "[]")); ip != nil {
		return ip.String(), nil
	}
	if _, network, err := net.ParseCIDR(v); err == nil {
		return network.String(), nil
	}
	if normalized, err := scanner.NormalizeNetworkScope(v); err == nil && strings.Contains(normalized, "-") {
		return normalized, nil
	}
	if strings.ContainsAny(v, "/?#") && !strings.HasPrefix(v, "*.") {
		// A path/query without a scheme is ambiguous and was previously mangled
		// into a fake hostname. Require an explicit URL instead.
		return "", fmt.Errorf("paths and queries require an http:// or https:// URL")
	}
	return v, nil
}

// detectAssetKind classifies an asset value into web | network | mixed using the
// same Public-Suffix-aware splitter the scanner uses, so the scan menu can ask
// for the right module set (web, network, or BOTH for a mixed asset).
func detectAssetKind(value string) (kind, netScope string, webHosts []string) {
	trimmed := strings.Trim(strings.TrimSpace(value), "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return "network", ip.String(), nil
	}
	if _, network, err := net.ParseCIDR(strings.TrimSpace(value)); err == nil {
		return "network", network.String(), nil
	}
	if normalized, err := scanner.NormalizeNetworkScope(value); err == nil && strings.Contains(normalized, "-") {
		return "network", normalized, nil
	}
	webHosts, netScope = scanner.SplitScope(value)
	switch {
	case len(webHosts) > 0 && netScope != "":
		return "mixed", netScope, webHosts
	case netScope != "":
		return "network", netScope, webHosts
	default:
		return "web", netScope, webHosts
	}
}

func classifyProjectScope(values []string) string {
	hasWeb, hasNetwork := false, false
	for _, value := range values {
		kind, _, _ := detectAssetKind(value)
		switch kind {
		case "network":
			hasNetwork = true
		case "mixed":
			hasWeb, hasNetwork = true, true
		default:
			hasWeb = true
		}
	}
	switch {
	case hasWeb && hasNetwork:
		return "mixed"
	case hasNetwork:
		return "network"
	default:
		return "web"
	}
}

// syncTargetKind recomputes targets.kind from non-suspended assets so adding,
// editing, or deleting assets never leaves targets.kind stale. If a target has
// no non-suspended assets, its kind is left unchanged.
func syncTargetKind(ctx context.Context, exec queryRower, targetID string) error {
	rows, err := exec.QueryContext(ctx, `
		SELECT COALESCE(kind,''), COALESCE(asset_type,''), COALESCE(value,'')
		FROM assets
		WHERE target_id = ? AND COALESCE(approval_status,'approved') != 'suspended'`, targetID)
	if err != nil {
		return err
	}
	defer rows.Close()

	count := 0
	hasWeb, hasNetwork := false, false
	for rows.Next() {
		var kind, assetType, value string
		if err := rows.Scan(&kind, &assetType, &value); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(assetType)) {
		case "app_store", "source_code", "other", "reference", "android", "ios", "hardware", "ai_model":
			continue
		case "cidr", "ip", "network", "ip_address", "range":
			count++
			hasNetwork = true
			continue
		}
		count++
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "network":
			hasNetwork = true
		case "mixed":
			hasWeb, hasNetwork = true, true
		case "web":
			hasWeb = true
		default:
			detected, _, _ := detectAssetKind(value)
			switch detected {
			case "network":
				hasNetwork = true
			case "mixed":
				hasWeb, hasNetwork = true, true
			default:
				hasWeb = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	targetKind := "web"
	switch {
	case hasWeb && hasNetwork:
		targetKind = "mixed"
	case hasNetwork:
		targetKind = "network"
	}
	_, err = exec.ExecContext(ctx, `UPDATE targets SET kind = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, targetKind, targetID)
	return err
}

// parseAssetTime parses a timestamp returned by SQLite. A COALESCE expression
// has no declared column type, so the driver returns a plain string instead of
// time.Time. Scan directly into time.Time fails and silently drops the row.
func parseAssetTime(raw string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (h *Handler) handleListAssets(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	excl, err := scanner.LoadExclusionsE(r.Context(), h.db, id)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to load exclusions")
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, target_id, COALESCE(name,''), value, COALESCE(kind,'web'), COALESCE(asset_type,'domain'),
		 COALESCE(source,'manual'), COALESCE(source_id,''), COALESCE(approval_status,'approved'),
		 COALESCE(initial_import,1), COALESCE(monitor_enabled,1), COALESCE(metadata,'{}'), created_at, COALESCE(updated_at,created_at)
		 FROM assets WHERE target_id = ? ORDER BY created_at ASC`, id)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := make([]models.Asset, 0)
	for rows.Next() {
		var a models.Asset
		var monitor int
		var createdRaw, updatedRaw string
		if err := rows.Scan(&a.ID, &a.TargetID, &a.Name, &a.Value, &a.Kind, &a.AssetType, &a.Source, &a.SourceID,
			&a.ApprovalStatus, &a.InitialImport, &monitor, &a.Metadata, &createdRaw, &updatedRaw); err != nil {
			h.writeError(w, http.StatusInternalServerError, "scan asset row")
			return
		}
		a.CreatedAt = parseAssetTime(createdRaw)
		a.UpdatedAt = parseAssetTime(updatedRaw)
		a.MonitorEnabled = monitor == 1
		a.Excluded = !excl.Empty() && excl.Excludes(scanner.URLHost(a.Value))
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "read assets")
		return
	}
	h.writeSuccess(w, out)
}

func (h *Handler) handleAddAsset(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var req struct {
		Name      string `json:"name"`
		Value     string `json:"value"`
		AssetType string `json:"asset_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Value) == "" {
		h.writeError(w, http.StatusBadRequest, "asset value is required")
		return
	}
	value, err := normalizeAssetValue(req.Value)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind, _, _ := detectAssetKind(value)
	// A watch-only project cannot run a watch round once it has a network
	// asset (the project turns mixed). Refuse it with a clear 400 instead of
	// letting the project stop silently.
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to add asset")
		return
	}
	defer tx.Rollback()
	var watchOnly int
	if err := tx.QueryRowContext(r.Context(), `SELECT COALESCE(watch_only,0) FROM targets WHERE id=?`, id).Scan(&watchOnly); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			h.writeError(w, http.StatusNotFound, "target not found")
		} else {
			h.writeError(w, http.StatusInternalServerError, "failed to add asset")
		}
		return
	}
	if kind == "network" && watchOnly == 1 {
		h.writeError(w, http.StatusBadRequest, "this project runs watch rounds; network assets are not supported")
		return
	}
	assetType := normalizeManualAssetType(req.AssetType, value, kind)
	monitorEnabled := 1
	if watchOnly == 1 {
		monitorEnabled = 0
	}
	aid := uuid.New().String()
	if _, err := tx.ExecContext(r.Context(),
		`INSERT INTO assets (id, target_id, name, value, kind, asset_type, source, approval_status, initial_import, monitor_enabled, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 'manual', 'approved', 0, ?, CURRENT_TIMESTAMP)`,
		aid, id, strings.TrimSpace(req.Name), value, kind, assetType, monitorEnabled); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			h.writeError(w, http.StatusConflict, "that asset already exists on this target")
			return
		}
		h.writeError(w, http.StatusInternalServerError, "failed to add asset")
		return
	}
	if err := syncTargetKind(r.Context(), tx, id); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update target kind")
		return
	}
	if watchOnly == 1 && kind == "web" {
		if _, err := tx.ExecContext(r.Context(), `
			UPDATE targets
			SET watch_next_run = datetime('now'), updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
			  AND COALESCE(watch_only, 0) = 1
			  AND COALESCE(watch_paused, 0) = 0
			  AND watch_next_run IS NOT NULL
			  AND watch_next_run > datetime('now')
		`, id); err != nil {
			h.writeError(w, http.StatusInternalServerError, "failed to update target schedule")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to add asset")
		return
	}
	h.hub.Broadcast("target_updated", map[string]string{"id": id, "target_id": id})
	if watchOnly == 1 && kind == "web" {
		h.sched.NudgeWatch()
	}
	h.writeSuccess(w, models.Asset{ID: aid, TargetID: id, Name: strings.TrimSpace(req.Name), Value: value, Kind: kind, AssetType: assetType, Source: "manual", ApprovalStatus: "approved", MonitorEnabled: watchOnly == 0})
}

func normalizeManualAssetType(explicit, value, kind string) string {
	t := strings.ToLower(strings.TrimSpace(explicit))
	allowed := map[string]bool{"domain": true, "url": true, "page": true, "js": true, "wildcard": true, "api": true, "cidr": true, "ip": true, "source_code": true, "android": true, "ios": true, "hardware": true, "other": true, "app_store": true}
	if allowed[t] {
		return t
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(lower, "*.") || scanner.IsSubdomainWildcardIdentifier(value) {
		return "wildcard"
	}
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if strings.HasSuffix(strings.Split(lower, "?")[0], ".js") {
			return "js"
		}
		return "url"
	}
	if kind == "network" {
		if strings.Contains(lower, "/") {
			return "cidr"
		}
		return "ip"
	}
	return "domain"
}

func (h *Handler) handleUpdateAsset(w http.ResponseWriter, r *http.Request) {
	id, aid := mux.Vars(r)["id"], mux.Vars(r)["aid"]
	var req struct {
		Name      *string `json:"name"`
		Value     *string `json:"value"`
		AssetType *string `json:"asset_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update asset")
		return
	}
	defer tx.Rollback()
	var existing, name, assetType string
	if err := tx.QueryRowContext(r.Context(), `SELECT value,COALESCE(name,''),COALESCE(asset_type,'domain') FROM assets WHERE id=? AND target_id=?`, aid, id).
		Scan(&existing, &name, &assetType); err != nil {
		if err == sql.ErrNoRows {
			h.writeError(w, http.StatusNotFound, "asset not found")
		} else {
			h.writeError(w, http.StatusInternalServerError, "failed to update asset")
		}
		return
	}
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	value, kind := existing, ""
	valueChanged := false
	if req.Value != nil {
		raw := strings.TrimSpace(*req.Value)
		if raw == "" {
			h.writeError(w, http.StatusBadRequest, "asset value cannot be empty")
			return
		}
		v, normalizeErr := normalizeAssetValue(raw)
		if normalizeErr != nil {
			h.writeError(w, http.StatusBadRequest, normalizeErr.Error())
			return
		}
		value, valueChanged = v, v != existing
	}
	kind, _, _ = detectAssetKind(value)
	// Refuse a network value on a watch-only project. Gate on valueChanged so
	// a name-only edit of a legacy network row is still allowed.
	if valueChanged && kind == "network" {
		var watchOnly int
		if err := tx.QueryRowContext(r.Context(), `SELECT COALESCE(watch_only,0) FROM targets WHERE id=?`, id).Scan(&watchOnly); err != nil {
			h.writeError(w, http.StatusNotFound, "target not found")
			return
		}
		if watchOnly == 1 {
			h.writeError(w, http.StatusBadRequest, "this project runs watch rounds; network assets are not supported")
			return
		}
	}
	if req.AssetType != nil {
		assetType = *req.AssetType
	}
	assetType = normalizeManualAssetType(assetType, value, kind)

	// All fields commit together. Previously a conflicting value returned 409
	// after the name had already changed, and omitted fields were erased.
	if valueChanged {
		if _, err := tx.ExecContext(r.Context(), `UPDATE assets SET value=?, kind=?, asset_type=?,
			metadata=json_remove(COALESCE(NULLIF(metadata,''),'{}'),'$.monitor_hash','$.monitor_size','$.monitor_status','$.monitor_title','$.monitor_url','$.monitor_security_snapshot','$.monitor_checked_at'),
			name=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND target_id=?`, value, kind, assetType, name, aid, id); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				h.writeError(w, http.StatusConflict, "another asset already uses that value")
				return
			}
			h.writeError(w, http.StatusInternalServerError, "failed to update asset value")
			return
		}
	} else if _, err := tx.ExecContext(r.Context(), `UPDATE assets SET name=?,kind=?,asset_type=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND target_id=?`,
		name, kind, assetType, aid, id); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update asset")
		return
	}
	if err := syncTargetKind(r.Context(), tx, id); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update target kind")
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update asset")
		return
	}
	h.hub.Broadcast("target_updated", map[string]string{"id": id, "target_id": id})
	h.writeSuccess(w, map[string]string{"message": "updated"})
}

func (h *Handler) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	id, aid := mux.Vars(r)["id"], mux.Vars(r)["aid"]
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to delete asset")
		return
	}
	defer tx.Rollback()
	var approval, assetType, source, sourceID string
	if err := tx.QueryRowContext(r.Context(), `SELECT COALESCE(approval_status,'approved'),COALESCE(asset_type,'domain'),COALESCE(source,''),COALESCE(source_id,'') FROM assets WHERE id=? AND target_id=?`, aid, id).Scan(&approval, &assetType, &source, &sourceID); err != nil {
		if err == sql.ErrNoRows {
			h.writeError(w, http.StatusNotFound, "asset not found")
		} else {
			h.writeError(w, http.StatusInternalServerError, "failed to load asset")
		}
		return
	}
	scannableType := map[string]bool{"domain": true, "wildcard": true, "url": true, "page": true, "js": true, "api": true, "ip": true, "cidr": true}
	if approval == "approved" && scannableType[assetType] {
		var remaining int
		if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM assets WHERE target_id=? AND id<>? AND COALESCE(approval_status,'approved')='approved'
			AND COALESCE(asset_type,'domain') IN ('domain','wildcard','url','page','js','api','ip','cidr')`, id, aid).Scan(&remaining); err != nil {
			h.writeError(w, http.StatusInternalServerError, "failed to validate project scope")
			return
		}
		if remaining == 0 {
			h.writeError(w, http.StatusConflict, "a project must keep at least one approved scannable asset; delete the project instead")
			return
		}
	}
	res, err := tx.ExecContext(r.Context(), `DELETE FROM assets WHERE id=? AND target_id=?`, aid, id)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to delete asset")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		h.writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	if err := syncTargetKind(r.Context(), tx, id); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update target kind")
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to delete asset")
		return
	}
	if strings.HasPrefix(source, "bounty:") && sourceID != "" && h.bounty != nil {
		if err := h.bounty.RecordAssetDeletionDecision(r.Context(), id, sourceID); err != nil && h.logger != nil {
			h.logger.Warn("failed to record asset deletion decision", "target_id", id, "source_id", sourceID, "error", err)
		}
	}
	h.hub.Broadcast("target_updated", map[string]string{"id": id, "target_id": id})
	h.writeSuccess(w, map[string]string{"message": "deleted"})
}

// mutateTargetExclusion applies one add/remove inside a transaction so two
// operators editing different rules cannot overwrite each other's list.
func (h *Handler) mutateTargetExclusion(w http.ResponseWriter, r *http.Request, pattern string, add bool) {
	id := mux.Vars(r)["id"]
	var tokens []string
	if add {
		tokens = scanner.ParseManualExclusionPatterns(pattern)
		if len(tokens) == 0 {
			h.writeError(w, http.StatusBadRequest, "a non-empty pattern is required")
			return
		}
	} else {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || strings.ContainsAny(pattern, "\r\n") {
			h.writeError(w, http.StatusBadRequest, "a single non-empty pattern is required")
			return
		}
	}
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to update out-of-scope rules")
		return
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(r.Context(), `SELECT 1 FROM targets WHERE id=?`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			h.writeError(w, http.StatusNotFound, "target not found")
		} else {
			h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
		}
		return
	}
	rows, err := tx.QueryContext(r.Context(), `SELECT pattern FROM target_exclusions WHERE target_id=? AND source='manual' ORDER BY created_at, rowid`, id)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
		return
	}
	var list []string
	existing := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
			return
		}
		list = append(list, p)
		existing[strings.ToLower(p)] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
		return
	}
	rows.Close()

	changed := false
	if add {
		for _, tok := range tokens {
			key := strings.ToLower(tok)
			if existing[key] {
				continue
			}
			existing[key] = true
			if _, err := tx.ExecContext(r.Context(),
				`INSERT INTO target_exclusions (id, target_id, source, program_id, pattern) VALUES (?, ?, 'manual', '', ?)
				 ON CONFLICT(target_id, source, program_id, pattern) DO NOTHING`,
				uuid.NewString(), id, tok); err != nil {
				h.writeError(w, http.StatusInternalServerError, "failed to save out-of-scope rules")
				return
			}
			list = append(list, tok)
			changed = true
		}
	} else {
		kept := make([]string, 0, len(list))
		for _, p := range list {
			if strings.EqualFold(p, pattern) {
				changed = true
				continue
			}
			kept = append(kept, p)
		}
		list = kept
		if changed {
			if _, err := tx.ExecContext(r.Context(), `DELETE FROM target_exclusions WHERE target_id=? AND source='manual' AND LOWER(pattern)=LOWER(?)`, id, pattern); err != nil {
				h.writeError(w, http.StatusInternalServerError, "failed to save out-of-scope rules")
				return
			}
		}
	}

	if add && changed {
		allRows, err := tx.QueryContext(r.Context(), `SELECT pattern FROM target_exclusions WHERE target_id=?`, id)
		if err != nil {
			h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
			return
		}
		var allPatterns []string
		for allRows.Next() {
			var p string
			if err := allRows.Scan(&p); err != nil {
				allRows.Close()
				h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
				return
			}
			allPatterns = append(allPatterns, p)
		}
		if err := allRows.Err(); err != nil {
			allRows.Close()
			h.writeError(w, http.StatusInternalServerError, "failed to load out-of-scope rules")
			return
		}
		allRows.Close()

		excl := scanner.CompileExclusions(allPatterns)
		if !excl.Empty() {
			assetRows, err := tx.QueryContext(r.Context(), `SELECT id, COALESCE(value,'') FROM assets WHERE target_id=? AND COALESCE(approval_status,'approved') != 'suspended'`, id)
			if err != nil {
				h.writeError(w, http.StatusInternalServerError, "failed to inspect project assets")
				return
			}
			var suspendIDs []string
			for assetRows.Next() {
				var aid, val string
				if err := assetRows.Scan(&aid, &val); err != nil {
					assetRows.Close()
					h.writeError(w, http.StatusInternalServerError, "failed to inspect project assets")
					return
				}
				if excl.Excludes(scanner.URLHost(val)) {
					suspendIDs = append(suspendIDs, aid)
				}
			}
			if err := assetRows.Err(); err != nil {
				assetRows.Close()
				h.writeError(w, http.StatusInternalServerError, "failed to inspect project assets")
				return
			}
			assetRows.Close()

			for _, aid := range suspendIDs {
				if _, err := tx.ExecContext(r.Context(),
					`UPDATE assets SET approval_status='suspended', monitor_enabled=0, updated_at=CURRENT_TIMESTAMP WHERE id=? AND target_id=?`,
					aid, id); err != nil {
					h.writeError(w, http.StatusInternalServerError, "failed to suspend excluded assets")
					return
				}
			}
			if len(suspendIDs) > 0 {
				if err := syncTargetKind(r.Context(), tx, id); err != nil {
					h.writeError(w, http.StatusInternalServerError, "failed to update target kind")
					return
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to save out-of-scope rules")
		return
	}
	if changed {
		h.hub.Broadcast("target_updated", map[string]string{"id": id, "target_id": id})
	}
	h.writeSuccess(w, map[string]any{"exclude_scope": strings.Join(list, "\n"), "changed": changed})
}

func (h *Handler) handleAddTargetExclusion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pattern string `json:"pattern"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	h.mutateTargetExclusion(w, r, req.Pattern, true)
}

func (h *Handler) handleRemoveTargetExclusion(w http.ResponseWriter, r *http.Request) {
	h.mutateTargetExclusion(w, r, r.URL.Query().Get("pattern"), false)
}

// handleScanAsset starts a scan pinned to one approved asset. Historical
// IP/CIDR assets remain readable, but scheduler admission rejects them because
// this build has no network executor.
func (h *Handler) handleScanAsset(w http.ResponseWriter, r *http.Request) {
	id, aid := mux.Vars(r)["id"], mux.Vars(r)["aid"]
	var req struct {
		Modules  []string `json:"modules"`
		Priority int      `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid scan request")
		return
	}
	if req.Priority == 0 {
		req.Priority = 5
	}
	if err := h.requireIDORIdentities(id, req.Modules); err != nil {
		h.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var value, assetType string
	var approval string
	if err := h.db.QueryRowContext(r.Context(), `SELECT value,COALESCE(approval_status,'approved'),COALESCE(asset_type,'domain') FROM assets WHERE id=? AND target_id=?`, aid, id).Scan(&value, &approval, &assetType); err != nil {
		h.writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	if approval != "approved" {
		h.writeError(w, http.StatusConflict, "asset is pending approval or suspended by an upstream scope change")
		return
	}
	scannable := map[string]bool{"domain": true, "wildcard": true, "url": true, "page": true, "js": true, "api": true, "ip": true, "cidr": true}
	if !scannable[assetType] {
		h.writeError(w, http.StatusBadRequest, "this asset type is catalog/reference metadata and has no compatible scan pipeline")
		return
	}
	excl, err := scanner.LoadExclusionsE(r.Context(), h.db, id)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to load exclusions")
		return
	}
	if excl.Excludes(scanner.URLHost(value)) {
		h.writeError(w, http.StatusConflict, "asset is excluded by an out-of-scope rule")
		return
	}
	task, err := h.sched.CreateScopedTask(id, req.Modules, req.Priority, value)
	if err != nil {
		if errors.Is(err, scheduler.ErrInvalidModuleSelection) {
			h.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.writeError(w, http.StatusInternalServerError, "failed to start scan")
		return
	}
	h.writeJSON(w, http.StatusCreated, map[string]any{"data": task, "success": true})
}

// seedAssetsFromScope creates one asset per token of a freshly-created target's
// scope, so a multi-host target starts with a managed asset list.
func (h *Handler) seedAssetsFromScope(targetID, scope string) {
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(scope, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' || r == ';'
	}) {
		tok, err := normalizeAssetValue(tok)
		if err != nil || tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		kind, _, _ := detectAssetKind(tok)
		assetType := normalizeManualAssetType("", tok, kind)
		_, _ = h.db.Exec(`INSERT INTO assets (id, target_id, name, value, kind, asset_type, source, approval_status, initial_import, monitor_enabled, updated_at) VALUES (?, ?, '', ?, ?, ?, 'manual', 'approved', 1, 1, CURRENT_TIMESTAMP)
			ON CONFLICT(target_id, value) DO NOTHING`, uuid.New().String(), targetID, tok, kind, assetType)
	}
}
