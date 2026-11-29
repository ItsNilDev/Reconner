package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/recon-platform/internal/auth"
	"github.com/recon-platform/internal/bounty"
	"github.com/recon-platform/internal/config"
	"github.com/recon-platform/internal/models"
	"github.com/recon-platform/internal/websocket"
)

func coverageRequest(h *Handler, targetID string, adminID int64, body map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("PATCH", "/api/targets/"+targetID, bytes.NewReader(raw))
	req = mux.SetURLVars(req, map[string]string{"id": targetID})
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
	rec := httptest.NewRecorder()
	h.handleUpdateTarget(rec, req)
	return rec
}

func TestCoverageFlipDisablesMonitor(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	_, _ = h.db.Exec(`INSERT INTO targets(id,domain,watch_only,monitor_enabled,watch_stagger_pending,watch_next_run)
		VALUES ('cf-t','example.test',1,1,1,'2026-01-01 00:00:00')`)
	_, _ = h.db.Exec(`INSERT INTO assets(id,target_id,value,asset_type,monitor_enabled)
		VALUES ('cf-a','cf-t','a.example.test','domain',1)`)

	rec := coverageRequest(h, "cf-t", adminID, map[string]any{"watch_only": false, "kind": "web"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var watchOnly, monitor, staggerPending, nextNull, assetMonitor int
	if err := h.db.QueryRow(`SELECT COALESCE(watch_only,-1), COALESCE(monitor_enabled,-1), COALESCE(watch_stagger_pending,-1), CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END FROM targets WHERE id='cf-t'`).Scan(&watchOnly, &monitor, &staggerPending, &nextNull); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRow(`SELECT COALESCE(monitor_enabled,-1) FROM assets WHERE id='cf-a'`).Scan(&assetMonitor); err != nil {
		t.Fatal(err)
	}
	if watchOnly != 0 || monitor != 0 || staggerPending != 0 || nextNull != 1 || assetMonitor != 0 {
		t.Fatalf("flip state watch=%d monitor=%d staggerPending=%d nextNull=%d assetMonitor=%d", watchOnly, monitor, staggerPending, nextNull, assetMonitor)
	}
}

func TestCoverageFlipToBreadthSetsStaggerPending(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,kind,watch_only,monitor_enabled,watch_stagger_pending)
		VALUES ('cb-t','example.test','web',0,1,0)`); err != nil {
		t.Fatal(err)
	}

	rec := coverageRequest(h, "cb-t", adminID, map[string]any{"watch_only": true, "kind": "web"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var watchOnly, staggerPending, nextNull int
	if err := h.db.QueryRow(`SELECT COALESCE(watch_only,-1), COALESCE(watch_stagger_pending,-1), CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END FROM targets WHERE id='cb-t'`).
		Scan(&watchOnly, &staggerPending, &nextNull); err != nil {
		t.Fatal(err)
	}
	if watchOnly != 1 || staggerPending != 1 || nextNull != 0 {
		t.Fatalf("flip-to-breadth state watch=%d staggerPending=%d nextNull=%d, want 1/1/0", watchOnly, staggerPending, nextNull)
	}
}

func TestBulkCoverageSetsAndClearsStaggerPending(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,kind,watch_only,watch_stagger_pending)
		VALUES ('bc-1','one.test','web',0,0), ('bc-2','two.test','web',0,0)`); err != nil {
		t.Fatal(err)
	}

	doBulk := func(watchOnly bool) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{"ids": []string{"bc-1", "bc-2"}, "watch_only": watchOnly})
		req := httptest.NewRequest(http.MethodPost, "/api/targets/bulk/coverage", bytes.NewReader(raw))
		req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
		rec := httptest.NewRecorder()
		h.handleBulkCoverage(rec, req)
		return rec
	}

	if rec := doBulk(true); rec.Code != http.StatusOK {
		t.Fatalf("bulk to breadth status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, id := range []string{"bc-1", "bc-2"} {
		var watchOnly, staggerPending int
		if err := h.db.QueryRow(`SELECT COALESCE(watch_only,-1), COALESCE(watch_stagger_pending,-1) FROM targets WHERE id=?`, id).Scan(&watchOnly, &staggerPending); err != nil {
			t.Fatal(err)
		}
		if watchOnly != 1 || staggerPending != 1 {
			t.Fatalf("%s after bulk to breadth: watch=%d staggerPending=%d, want 1/1", id, watchOnly, staggerPending)
		}
	}

	if rec := doBulk(false); rec.Code != http.StatusOK {
		t.Fatalf("bulk to deep status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, id := range []string{"bc-1", "bc-2"} {
		var watchOnly, staggerPending int
		if err := h.db.QueryRow(`SELECT COALESCE(watch_only,-1), COALESCE(watch_stagger_pending,-1) FROM targets WHERE id=?`, id).Scan(&watchOnly, &staggerPending); err != nil {
			t.Fatal(err)
		}
		if watchOnly != 0 || staggerPending != 0 {
			t.Fatalf("%s after bulk to deep: watch=%d staggerPending=%d, want 0/0", id, watchOnly, staggerPending)
		}
	}
}

func TestUnpauseRestartsWatchRound(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	_, _ = h.db.Exec(`INSERT INTO targets(id,domain,watch_only,watch_paused,watch_fail_count)
		VALUES ('up-t','example.test',1,1,3)`)

	body, _ := json.Marshal(map[string]any{"watch_paused": false})
	req := httptest.NewRequest("PATCH", "/api/targets/up-t", bytes.NewReader(body))
	req = mux.SetURLVars(req, map[string]string{"id": "up-t"})
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
	rec := httptest.NewRecorder()
	h.handleUpdateTarget(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var paused, fails, nextNull int
	if err := h.db.QueryRow(`SELECT COALESCE(watch_paused,-1), COALESCE(watch_fail_count,-1), CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END FROM targets WHERE id='up-t'`).Scan(&paused, &fails, &nextNull); err != nil {
		t.Fatal(err)
	}
	if paused != 0 || fails != 0 || nextNull != 0 {
		t.Fatalf("unpause state paused=%d fails=%d nextNull=%d", paused, fails, nextNull)
	}
}

func TestAlreadyDeepNoOpPreservesMonitorEnabled(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,watch_only,monitor_enabled,watch_paused,watch_next_run)
		VALUES ('ad-t','example.test',0,1,1,'2026-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,value,asset_type,monitor_enabled)
		VALUES ('ad-a','ad-t','a.example.test','domain',1)`); err != nil {
		t.Fatal(err)
	}

	rec := coverageRequest(h, "ad-t", adminID, map[string]any{"watch_only": false, "kind": "web"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var watchOnly, monitor, paused, nextNull, assetMonitor int
	if err := h.db.QueryRow(`SELECT COALESCE(watch_only,-1), COALESCE(monitor_enabled,-1), COALESCE(watch_paused,-1), CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END FROM targets WHERE id='ad-t'`).
		Scan(&watchOnly, &monitor, &paused, &nextNull); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRow(`SELECT COALESCE(monitor_enabled,-1) FROM assets WHERE id='ad-a'`).Scan(&assetMonitor); err != nil {
		t.Fatal(err)
	}
	if watchOnly != 0 || monitor != 1 || paused != 0 || nextNull != 1 || assetMonitor != 1 {
		t.Fatalf("already-deep state watch=%d monitor=%d paused=%d nextNull=%d assetMonitor=%d, want 0/1/0/1/1",
			watchOnly, monitor, paused, nextNull, assetMonitor)
	}
}

func addAssetRequest(h *Handler, targetID string, adminID int64, body map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/targets/"+targetID+"/assets", bytes.NewReader(raw))
	req = mux.SetURLVars(req, map[string]string{"id": targetID})
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
	rec := httptest.NewRecorder()
	h.handleAddAsset(rec, req)
	return rec
}

func TestHandleAddAssetWatchOnlyWildcardAndScheduleNudge(t *testing.T) {
	t.Run("unpaused watch target normalizes scheme wildcard and pulls future schedule forward", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,watch_only,watch_paused,watch_next_run)
			VALUES ('wa-t1','example.com',1,0,datetime('now', '+6 hours'))`); err != nil {
			t.Fatal(err)
		}
		var beforeNext string
		if err := h.db.QueryRow(`SELECT watch_next_run FROM targets WHERE id='wa-t1'`).Scan(&beforeNext); err != nil {
			t.Fatal(err)
		}

		rec := addAssetRequest(h, "wa-t1", adminID, map[string]any{"value": "https://*.example.com/"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var env struct {
			Success bool         `json:"success"`
			Data    models.Asset `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if env.Data.AssetType != "wildcard" || env.Data.MonitorEnabled {
			t.Fatalf("response asset_type=%q monitor_enabled=%v, want wildcard / false", env.Data.AssetType, env.Data.MonitorEnabled)
		}

		var assetType string
		var monitor int
		if err := h.db.QueryRow(`SELECT asset_type, monitor_enabled FROM assets WHERE target_id='wa-t1' AND value='https://*.example.com/'`).Scan(&assetType, &monitor); err != nil {
			t.Fatal(err)
		}
		if assetType != "wildcard" || monitor != 0 {
			t.Fatalf("db asset_type=%q monitor_enabled=%d, want wildcard / 0", assetType, monitor)
		}

		var nudged int
		var afterNext string
		if err := h.db.QueryRow(`SELECT COALESCE(watch_next_run,''), CASE WHEN watch_next_run <= datetime('now', '+5 seconds') AND watch_next_run < ? THEN 1 ELSE 0 END FROM targets WHERE id='wa-t1'`, beforeNext).Scan(&afterNext, &nudged); err != nil {
			t.Fatal(err)
		}
		if nudged != 1 {
			t.Fatalf("future watch_next_run not pulled forward: before=%q after=%q", beforeNext, afterNext)
		}
	})

	t.Run("paused watch target keeps pause and future schedule", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,watch_only,watch_paused,watch_next_run)
			VALUES ('wa-t2','example.com',1,1,'2099-01-01 00:00:00')`); err != nil {
			t.Fatal(err)
		}
		rec := addAssetRequest(h, "wa-t2", adminID, map[string]any{"value": "https://*.paused.example.com/"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var paused int
		var nextRun string
		if err := h.db.QueryRow(`SELECT COALESCE(watch_paused,-1), COALESCE(watch_next_run,'') FROM targets WHERE id='wa-t2'`).Scan(&paused, &nextRun); err != nil {
			t.Fatal(err)
		}
		if paused != 1 || nextRun != "2099-01-01 00:00:00" {
			t.Fatalf("paused target mutated: paused=%d watch_next_run=%q", paused, nextRun)
		}
	})

	t.Run("overdue watch target schedule is not demoted", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,watch_only,watch_paused,watch_next_run)
			VALUES ('wa-t3','example.com',1,0,'2020-01-01 00:00:00')`); err != nil {
			t.Fatal(err)
		}
		rec := addAssetRequest(h, "wa-t3", adminID, map[string]any{"value": "https://*.overdue.example.com/"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var nextRun string
		if err := h.db.QueryRow(`SELECT COALESCE(watch_next_run,'') FROM targets WHERE id='wa-t3'`).Scan(&nextRun); err != nil {
			t.Fatal(err)
		}
		if nextRun != "2020-01-01 00:00:00" {
			t.Fatalf("overdue watch_next_run demoted to %q", nextRun)
		}
	})

	t.Run("null watch schedule is not woken and missing target returns 404", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,watch_only,watch_paused,watch_next_run)
			VALUES ('wa-t4','example.com',1,0,NULL)`); err != nil {
			t.Fatal(err)
		}
		rec := addAssetRequest(h, "wa-t4", adminID, map[string]any{"value": "https://*.nullsched.example.com/"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var isNull int
		if err := h.db.QueryRow(`SELECT CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END FROM targets WHERE id='wa-t4'`).Scan(&isNull); err != nil {
			t.Fatal(err)
		}
		if isNull != 1 {
			t.Fatalf("null watch_next_run was unexpectedly populated")
		}

		missing := addAssetRequest(h, "does-not-exist", adminID, map[string]any{"value": "https://*.missing.example.com/"})
		if missing.Code != http.StatusNotFound {
			t.Fatalf("missing target status=%d, want 404", missing.Code)
		}
	})
}

func TestBountyProgramAndTargetHistoryEndpoints(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.bounty = bounty.NewService(h.db, h.logger)
	h.hub = websocket.NewHub()

	bob, err := h.auth.CreateUser("bob-hist", "bobpassword", auth.RoleMember)
	if err != nil {
		t.Fatal(err)
	}
	adminSID, err := h.auth.Login("admin", config.DefaultAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	bobSID, err := h.auth.Login("bob-hist", "bobpassword")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := h.db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name)
		VALUES ('p-hist','hackerone','ext-hist','acme','Acme Program')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,prev_scope_hash,added_count,removed_count,modified_count,diff_json,recorded_at)
		VALUES ('rev-1','p-hist','hash-2','hash-1',1,0,0,'[{"kind":"added","identifier":"api.example.test","asset_type":"url","in_scope":true,"eligible_submission":true,"eligible_bounty":true}]','2026-06-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,owner_id) VALUES ('t-hist','example.test',?), ('t-unlinked','unlinked.test',?)`, adminID, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO project_programs(target_id,program_id,auto_sync) VALUES ('t-hist','p-hist',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO bounty_scope_events(id,target_id,program_id,event_type,identifier,status,detected_at)
		VALUES ('ev-1','t-hist','p-hist','added','api.example.test','approved','2026-06-01 00:00:01')`); err != nil {
		t.Fatal(err)
	}
	_ = bob

	router := h.Router()

	// 1. Program history endpoint (envelope) + accessible to any authenticated user
	for _, tc := range []struct {
		name string
		sid  string
	}{
		{name: "admin", sid: adminSID},
		{name: "non-linked member", sid: bobSID},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/bounty/programs/p-hist/history", nil)
		req.AddCookie(&http.Cookie{Name: "recon_session", Value: tc.sid})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s program history status=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		var progEnv struct {
			Success bool                   `json:"success"`
			Data    bounty.HistoryEnvelope `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &progEnv); err != nil {
			t.Fatal(err)
		}
		if !progEnv.Success || len(progEnv.Data.Revisions) != 1 || progEnv.Data.Revisions[0].ID != "rev-1" ||
			len(progEnv.Data.Revisions[0].Items) != 1 || progEnv.Data.Revisions[0].Items[0].Identifier != "api.example.test" ||
			progEnv.Data.Total != 1 || progEnv.Data.HasMore || progEnv.Data.Limit != 50 || progEnv.Data.Offset != 0 ||
			progEnv.Data.ProgramNames["p-hist"] != "Acme Program" {
			t.Fatalf("%s unexpected program history payload: %+v", tc.name, progEnv)
		}
	}

	// 2. Target bounty history endpoint (linked)
	req := httptest.NewRequest(http.MethodGet, "/api/targets/t-hist/bounty-history", nil)
	req.AddCookie(&http.Cookie{Name: "recon_session", Value: adminSID})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("target bounty history status=%d body=%s", rec.Code, rec.Body.String())
	}
	var targetEnv struct {
		Success bool                   `json:"success"`
		Data    bounty.HistoryEnvelope `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &targetEnv); err != nil {
		t.Fatal(err)
	}
	if !targetEnv.Success || !targetEnv.Data.HasLinkedProgram || len(targetEnv.Data.Revisions) != 1 || len(targetEnv.Data.Events) != 1 ||
		targetEnv.Data.Total != 1 || targetEnv.Data.HasMore || targetEnv.Data.Limit != 50 || targetEnv.Data.Offset != 0 ||
		targetEnv.Data.ProgramNames["p-hist"] != "Acme Program" {
		t.Fatalf("unexpected target bounty history payload: %+v", targetEnv)
	}

	// 3. Target bounty history endpoint (unlinked)
	req = httptest.NewRequest(http.MethodGet, "/api/targets/t-unlinked/bounty-history", nil)
	req.AddCookie(&http.Cookie{Name: "recon_session", Value: adminSID})
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unlinked target bounty history status=%d body=%s", rec.Code, rec.Body.String())
	}
	var unlinkedEnv struct {
		Success bool                   `json:"success"`
		Data    bounty.HistoryEnvelope `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unlinkedEnv); err != nil {
		t.Fatal(err)
	}
	if unlinkedEnv.Data.HasLinkedProgram || len(unlinkedEnv.Data.Revisions) != 0 || len(unlinkedEnv.Data.Events) != 0 || unlinkedEnv.Data.Total != 0 {
		t.Fatalf("unexpected unlinked target payload: %+v", unlinkedEnv)
	}

	// 4. Per-user isolation on /api/targets/{id}/bounty-history
	req = httptest.NewRequest(http.MethodGet, "/api/targets/t-hist/bounty-history", nil)
	req.AddCookie(&http.Cookie{Name: "recon_session", Value: bobSID})
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-owner bounty history status=%d, want 403", rec.Code)
	}
}

func TestHandleListAssetsMarksExcludedAssets(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,owner_id) VALUES ('la-t','example.test',?)`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,name,value,asset_type,source)
		VALUES ('la-root','la-t','root','example.test','domain','manual'),
		       ('la-cidr','la-t','cidr','https://192.0.2.10/api','url','manual'),
		       ('la-port','la-t','port','https://edge.example.test:8443/v1','url','manual'),
		       ('la-port-ok','la-t','port-ok','https://edge.example.test/v1','url','manual')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO target_exclusions(id,target_id,source,program_id,pattern)
		VALUES ('ex-1','la-t','manual','','192.0.2.0/24'),
		       ('ex-2','la-t','bounty','p1','edge.example.test:8443')`); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/targets/la-t/assets", nil)
	req = mux.SetURLVars(req, map[string]string{"id": "la-t"})
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
	rec := httptest.NewRecorder()
	h.handleListAssets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Success bool           `json:"success"`
		Data    []models.Asset `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	excludedByID := map[string]bool{}
	for _, a := range env.Data {
		excludedByID[a.ID] = a.Excluded
	}
	if len(excludedByID) != 4 {
		t.Fatalf("expected 4 assets, got %d (%v)", len(excludedByID), excludedByID)
	}
	if excludedByID["la-root"] || !excludedByID["la-cidr"] || !excludedByID["la-port"] || excludedByID["la-port-ok"] {
		t.Fatalf("unexpected excluded flags: %+v", excludedByID)
	}
}

func TestHandleAddTargetExclusionSplitsTokensAndSuspendsMatchingAssets(t *testing.T) {
	t.Run("splits multi-token input and suspends matching assets while keeping non-matching", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,kind,owner_id) VALUES ('ex-t1','example.test','mixed',?)`, adminID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,approval_status,monitor_enabled)
			VALUES ('a-admin','ex-t1','admin.example.test','web','domain','manual','approved',1),
			       ('a-stage','ex-t1','https://app.staging.example.test/login','web','url','manual','approved',1),
			       ('a-cidr','ex-t1','192.0.2.10','network','ip','manual','approved',1),
			       ('a-port','ex-t1','https://edge.example.test:8443/api','web','url','manual','approved',1),
			       ('a-port-ok','ex-t1','https://edge.example.test/api','web','url','manual','approved',1),
			       ('a-keep','ex-t1','keep.example.test','web','domain','manual','approved',1)`); err != nil {
			t.Fatal(err)
		}

		body, _ := json.Marshal(map[string]string{
			"pattern": "admin.example.test, *.staging.example.test\n192.0.2.0/24; edge.example.test:8443",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/targets/ex-t1/exclude-scope", bytes.NewReader(body))
		req = mux.SetURLVars(req, map[string]string{"id": "ex-t1"})
		req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
		rec := httptest.NewRecorder()
		h.handleAddTargetExclusion(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}

		var ruleCount int
		if err := h.db.QueryRow(`SELECT COUNT(*) FROM target_exclusions WHERE target_id='ex-t1' AND source='manual'`).Scan(&ruleCount); err != nil {
			t.Fatal(err)
		}
		if ruleCount != 4 {
			t.Fatalf("target_exclusions count=%d, want 4", ruleCount)
		}

		for _, id := range []string{"a-admin", "a-stage", "a-cidr", "a-port"} {
			var status string
			var monitor int
			if err := h.db.QueryRow(`SELECT approval_status, monitor_enabled FROM assets WHERE id=?`, id).Scan(&status, &monitor); err != nil {
				t.Fatal(err)
			}
			if status != "suspended" || monitor != 0 {
				t.Fatalf("asset %s: status=%q monitor=%d, want suspended/0", id, status, monitor)
			}
		}
		for _, id := range []string{"a-port-ok", "a-keep"} {
			var status string
			var monitor int
			if err := h.db.QueryRow(`SELECT approval_status, monitor_enabled FROM assets WHERE id=?`, id).Scan(&status, &monitor); err != nil {
				t.Fatal(err)
			}
			if status != "approved" || monitor != 1 {
				t.Fatalf("asset %s: status=%q monitor=%d, want approved/1", id, status, monitor)
			}
		}
		var kind string
		if err := h.db.QueryRow(`SELECT kind FROM targets WHERE id='ex-t1'`).Scan(&kind); err != nil {
			t.Fatal(err)
		}
		if kind != "web" {
			t.Fatalf("target kind after suspending network asset = %q, want web", kind)
		}
	})

	t.Run("allows compliance suspension down to zero approved assets and rejects empty pattern", func(t *testing.T) {
		h, adminID := newIsoHandler(t)
		h.hub = websocket.NewHub()
		if _, err := h.db.Exec(`INSERT INTO targets(id,domain,kind,owner_id) VALUES ('ex-t2','only.example.test','web',?)`, adminID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,approval_status,monitor_enabled)
			VALUES ('a-only','ex-t2','only.example.test','web','domain','manual','approved',1)`); err != nil {
			t.Fatal(err)
		}

		emptyReq := httptest.NewRequest(http.MethodPost, "/api/targets/ex-t2/exclude-scope", strings.NewReader(`{"pattern":" , \n\t; "}`))
		emptyReq = mux.SetURLVars(emptyReq, map[string]string{"id": "ex-t2"})
		emptyReq = emptyReq.WithContext(context.WithValue(emptyReq.Context(), ctxUserIDKey, adminID))
		emptyRec := httptest.NewRecorder()
		h.handleAddTargetExclusion(emptyRec, emptyReq)
		if emptyRec.Code != http.StatusBadRequest {
			t.Fatalf("empty pattern status=%d, want 400", emptyRec.Code)
		}

		req := httptest.NewRequest(http.MethodPost, "/api/targets/ex-t2/exclude-scope", strings.NewReader(`{"pattern":"only.example.test"}`))
		req = mux.SetURLVars(req, map[string]string{"id": "ex-t2"})
		req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
		rec := httptest.NewRecorder()
		h.handleAddTargetExclusion(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}

		var approved int
		if err := h.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id='ex-t2' AND approval_status='approved'`).Scan(&approved); err != nil {
			t.Fatal(err)
		}
		if approved != 0 {
			t.Fatalf("approved assets=%d, want 0", approved)
		}
	})
}

func TestHandleScanAssetRejectsExcludedAssets(t *testing.T) {
	h, adminID := newIsoHandler(t)
	h.hub = websocket.NewHub()
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,owner_id) VALUES ('sc-t','example.test',?)`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,approval_status)
		VALUES ('sc-cidr','sc-t','https://192.0.2.5/api','web','url','manual','approved'),
		       ('sc-port','sc-t','https://edge.example.test:8443/v1','web','url','manual','approved'),
		       ('sc-host','sc-t','blocked.example.test','web','domain','manual','approved')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO target_exclusions(id,target_id,source,program_id,pattern)
		VALUES ('sx-1','sc-t','manual','','192.0.2.0/24'),
		       ('sx-2','sc-t','manual','','edge.example.test:8443'),
		       ('sx-3','sc-t','bounty','p1','blocked.example.test')`); err != nil {
		t.Fatal(err)
	}

	for _, aid := range []string{"sc-cidr", "sc-port", "sc-host"} {
		req := httptest.NewRequest(http.MethodPost, "/api/targets/sc-t/assets/"+aid+"/scan", strings.NewReader(`{"modules":["http_probe"]}`))
		req = mux.SetURLVars(req, map[string]string{"id": "sc-t", "aid": aid})
		req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, adminID))
		rec := httptest.NewRecorder()
		h.handleScanAsset(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("scan excluded asset %s: status=%d body=%s, want 409", aid, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "asset is excluded by an out-of-scope rule") {
			t.Fatalf("scan excluded asset %s: unexpected body=%s", aid, rec.Body.String())
		}
	}
}

func TestSeedAssetsFromScopeSetsInitialImport(t *testing.T) {
	h, adminID := newIsoHandler(t)
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,owner_id) VALUES ('seed-t','example.test',?)`, adminID); err != nil {
		t.Fatal(err)
	}
	h.seedAssetsFromScope("seed-t", "one.example.test, https://two.example.test/app")

	rows, err := h.db.Query(`SELECT value, initial_import FROM assets WHERE target_id='seed-t' ORDER BY value`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var val string
		var initImport int
		if err := rows.Scan(&val, &initImport); err != nil {
			t.Fatal(err)
		}
		count++
		if initImport != 1 {
			t.Fatalf("seeded asset %q has initial_import=%d, want 1", val, initImport)
		}
	}
	if count != 2 {
		t.Fatalf("seeded %d assets, want 2", count)
	}
}

func TestSyncTargetKindSkipsReferenceAssetTypes(t *testing.T) {
	h, adminID := newIsoHandler(t)
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,kind,owner_id) VALUES ('kind-t','192.0.2.10','network',?)`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,approval_status)
		VALUES ('k-ip','kind-t','192.0.2.10','network','ip','manual','approved'),
		       ('k-app','kind-t','https://apps.apple.com/us/app/id123456','web','app_store','bounty:test','approved'),
		       ('k-src','kind-t','https://github.com/acme/repo','web','source_code','bounty:test','approved'),
		       ('k-ai','kind-t','https://huggingface.co/acme/model','web','ai_model','bounty:test','approved')`); err != nil {
		t.Fatal(err)
	}
	if err := syncTargetKind(context.Background(), h.db, "kind-t"); err != nil {
		t.Fatal(err)
	}
	var kind string
	if err := h.db.QueryRow(`SELECT kind FROM targets WHERE id='kind-t'`).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != "network" {
		t.Fatalf("syncTargetKind flipped network+reference target to %q, want network", kind)
	}
}
