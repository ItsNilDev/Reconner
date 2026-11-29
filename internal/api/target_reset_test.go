package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"github.com/gorilla/mux"
	"github.com/recon-platform/internal/auth"
	"github.com/recon-platform/internal/config"
	"github.com/recon-platform/internal/database"
	"github.com/recon-platform/internal/scheduler"
	"github.com/recon-platform/internal/websocket"
	"github.com/recon-platform/pkg/logger"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type resetFixture struct {
	h         *Handler
	router    http.Handler
	adminID   int64
	memberID  int64
	adminSID  string
	memberSID string
	shotsDir  string
}

func newResetFixture(t *testing.T) *resetFixture {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AdminUsername: "admin", AdminPassword: config.DefaultAdminPassword}
	shotsDir := filepath.Join(t.TempDir(), "shots")
	if err := os.MkdirAll(shotsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfg.ScreenshotsDir = shotsDir
	a := auth.New(db, cfg)
	if err := a.EnsureAdminUser(); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE username='admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	member, err := a.CreateUser("member", "member-password-123", auth.RoleMember)
	if err != nil {
		t.Fatal(err)
	}
	adminSID, err := a.Login("admin", config.DefaultAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	memberSID, err := a.Login("member", "member-password-123")
	if err != nil {
		t.Fatal(err)
	}
	log := logger.New("error")
	hub := websocket.NewHub()
	sched := scheduler.New(db, hub, cfg, log)
	h := &Handler{
		db: db, cfg: cfg, auth: a, logger: log, hub: hub,
		sched: sched, bounty: sched.BountyCatalog(),
	}
	return &resetFixture{
		h: h, router: h.Router(), adminID: adminID, memberID: member.ID,
		adminSID: adminSID, memberSID: memberSID, shotsDir: shotsDir,
	}
}

func (f *resetFixture) target(t *testing.T, id, domain string, ownerID int64, watchOnly, monitorEnabled bool) {
	t.Helper()
	_, err := f.h.db.Exec(`INSERT INTO targets(id,domain,name,owner_id,watch_only,monitor_enabled,scan_status,status)
		VALUES(?,?,?,?,?,?,'idle','idle')`, id, domain, "Project "+id, ownerID, resetBoolInt(watchOnly), resetBoolInt(monitorEnabled))
	if err != nil {
		t.Fatal(err)
	}
}

type resetSeedAsset struct {
	id, identifier, assetType string
	active, inScope, eligible bool
	eligibleBounty            bool
	maxSeverity, instruction  string
	rawHash                   string
}

func (f *resetFixture) program(t *testing.T, programID, provider, scopeHash string, seed []resetSeedAsset, deny []string) {
	t.Helper()
	_, err := f.h.db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name,scope_hash,last_synced_at)
		VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP)`, programID, provider, programID, "handle-"+programID, "Program "+programID, scopeHash)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range seed {
		_, err = f.h.db.Exec(`INSERT INTO bounty_program_assets
			(id,program_id,external_id,identifier,asset_type,in_scope,eligible_submission,eligible_bounty,active,max_severity,instruction,raw_hash)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, a.id, programID, a.id, a.identifier, a.assetType,
			resetBoolInt(a.inScope), resetBoolInt(a.eligible), resetBoolInt(a.eligibleBounty), resetBoolInt(a.active),
			a.maxSeverity, a.instruction, a.rawHash)
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, pattern := range deny {
		_, err = f.h.db.Exec(`INSERT INTO bounty_program_assets
			(id,program_id,external_id,identifier,asset_type,in_scope,eligible_submission,active)
			VALUES(?,?,?,?,'domain',0,1,1)`, "deny-"+programID+"-"+string(rune('a'+i)), programID, "deny-"+string(rune('a'+i)), pattern)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f *resetFixture) linkProgram(t *testing.T, targetID, programID, oldHash string) {
	t.Helper()
	if _, err := f.h.db.Exec(`INSERT INTO project_programs(target_id,program_id,last_scope_hash,last_checked_at)
		VALUES(?,?,?,CURRENT_TIMESTAMP)`, targetID, programID, oldHash); err != nil {
		t.Fatal(err)
	}
}

func resetBoolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

type bulkResetEnvelope struct {
	Success bool `json:"success"`
	Data    struct {
		Results   []resetTargetResult `json:"results"`
		Reset     int                 `json:"reset"`
		Failed    int                 `json:"failed"`
		Requested int                 `json:"requested"`
	} `json:"data"`
	Error string `json:"error"`
}

type singleResetEnvelope struct {
	Success bool `json:"success"`
	Data    struct {
		ID                string `json:"id"`
		Assets            int    `json:"assets"`
		RefreshedPrograms int    `json:"refreshed_programs"`
	} `json:"data"`
	Error string `json:"error"`
}

func (f *resetFixture) bulk(t *testing.T, uid int64, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/targets/bulk/reset", bytes.NewReader(raw))
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, uid))
	rec := httptest.NewRecorder()
	f.h.handleBulkResetTargets(rec, req)
	return rec
}

func (f *resetFixture) bulkResponse(t *testing.T, rec *httptest.ResponseRecorder) bulkResetEnvelope {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env bulkResetEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func (f *resetFixture) single(t *testing.T, uid int64, targetID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/targets/"+targetID+"/reset", bytes.NewReader(raw))
	req = mux.SetURLVars(req, map[string]string{"id": targetID})
	req = req.WithContext(context.WithValue(req.Context(), ctxUserIDKey, uid))
	rec := httptest.NewRecorder()
	f.h.handleResetTarget(rec, req)
	return rec
}

func (f *resetFixture) post(t *testing.T, path, sid string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: "recon_session", Value: sid})
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func countRows(t *testing.T, f *resetFixture, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.h.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestResetRoutesOrderingAndAuth(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-member", "member.example", f.memberID, false, true)

	// The static bulk route must win over /targets/{id}/reset (mux first-match).
	rec := f.post(t, "/api/targets/bulk/reset", f.memberSID, map[string]any{"ids": []string{"t-member"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk route status=%d body=%s (was bulk parsed as {id}?)", rec.Code, rec.Body.String())
	}
	env := bulkResetEnvelope{}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.Reset != 1 || len(env.Data.Results) != 1 || env.Data.Results[0].ID != "t-member" || !env.Data.Results[0].OK {
		t.Fatalf("unexpected bulk response: %+v", env.Data)
	}

	for _, path := range []string{"/api/targets/bulk/reset", "/api/targets/t-member/reset"} {
		unauth := f.post(t, path, "", map[string]any{"ids": []string{"t-member"}})
		if unauth.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s = %d, want 401", path, unauth.Code)
		}
	}
}

func TestResetPerTargetCallerScope(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-admin", "admin.example", f.adminID, false, true)
	f.target(t, "t-member", "member.example", f.memberID, false, true)

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{
		"ids": []string{"t-admin", "t-member"},
	}))
	if len(env.Data.Results) != 2 || env.Data.Reset != 1 || env.Data.Failed != 1 {
		t.Fatalf("bulk counts=%+v results=%+v", env.Data, env.Data.Results)
	}
	if env.Data.Results[0].OK || env.Data.Results[0].Reason != "forbidden" {
		t.Fatalf("foreign target was not refused: %+v", env.Data.Results[0])
	}
	if !env.Data.Results[1].OK {
		t.Fatalf("own target was refused: %+v", env.Data.Results[1])
	}

	// The single route also has the scope middleware applied by the router.
	rec := f.post(t, "/api/targets/t-admin/reset", f.memberSID, map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member single reset of foreign target = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
}

func TestResetRefusesRunningAndPausedScans(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-running", "running.example", f.memberID, false, true)
	f.target(t, "t-paused", "paused.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO tasks(id,target_id,type,status) VALUES
		('task-running','t-running','full_scan','running'),('task-paused','t-paused','full_scan','paused')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES
		('s1','t-running','www.running.example'),('s2','t-paused','www.paused.example')`); err != nil {
		t.Fatal(err)
	}

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{
		"ids": []string{"t-running", "t-paused"},
	}))
	if env.Data.Reset != 0 || env.Data.Failed != 2 {
		t.Fatalf("active scans should both fail: %+v", env.Data)
	}
	for i, res := range env.Data.Results {
		if res.Reason != "scan_active" {
			t.Fatalf("bad scan-active result: %+v", res)
		}
		// Each result must name ITS OWN status. An OR here would let a paused
		// task pass on a message that only mentions "running".
		want := []string{"running", "paused"}[i]
		if !strings.Contains(res.Message, want) {
			t.Fatalf("result %d (%s) message %q does not mention %q", i, res.ID, res.Message, want)
		}
	}
	if countRows(t, f, `SELECT COUNT(*) FROM subdomains`) != 2 || countRows(t, f, `SELECT COUNT(*) FROM tasks`) != 2 {
		t.Fatal("refused reset must not delete recon data or tasks")
	}

	single := f.single(t, f.memberID, "t-running", map[string]any{})
	if single.Code != http.StatusConflict {
		t.Fatalf("single running reset = %d, want 409; body=%s", single.Code, single.Body.String())
	}
}

func TestResetCancelsPendingAndInterruptedTasks(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-pending", "pending.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO tasks(id,target_id,type,status) VALUES
		('queued','t-pending','full_scan','pending'),('stale','t-pending','watch_scan','interrupted')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO task_logs(task_id,message) VALUES('queued','old log')`); err != nil {
		t.Fatal(err)
	}

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{"ids": []string{"t-pending"}}))
	if env.Data.Reset != 1 || !env.Data.Results[0].OK {
		t.Fatalf("pending tasks must not block reset: %+v", env.Data)
	}
	for _, table := range []string{"tasks", "task_logs", "task_phases"} {
		if n := countRows(t, f, `SELECT COUNT(*) FROM `+table); n != 0 {
			t.Errorf("%s left %d row(s) after reset", table, n)
		}
	}
}

func TestResetLinkedProgramRepopulatesFullInitialImport(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-linked", "old.example", f.memberID, false, true)
	seed := []resetSeedAsset{
		{id: "a1", identifier: "example.com", assetType: "domain", active: true, inScope: true, eligible: true, eligibleBounty: true, maxSeverity: "high", instruction: "test", rawHash: "h1"},
		{id: "a2", identifier: "https://app.example.com/login", assetType: "url", active: true, inScope: true, eligible: true, rawHash: "h2"},
		{id: "a3", identifier: "api.example.com", assetType: "api", active: true, inScope: true, eligible: true, rawHash: "h3"},
		{id: "a4", identifier: "10.0.0.1", assetType: "ip", active: true, inScope: true, eligible: true, rawHash: "h4"},
		{id: "a5", identifier: "play.google.com", assetType: "domain", active: true, inScope: true, eligible: true, rawHash: "h5"},
		{id: "a6", identifier: "EXAMPLE.COM", assetType: "domain", active: true, inScope: true, eligible: true, rawHash: "h6"},
		{id: "a7", identifier: "*.wild.example", assetType: "wildcard", active: true, inScope: true, eligible: true, rawHash: "h7"},
	}
	f.program(t, "prog-1", "hackerone", "scope-v2", seed, []string{"excluded.example"})
	f.linkProgram(t, "t-linked", "prog-1", "scope-v1")
	if _, err := f.h.db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,recorded_at) VALUES
		('r1','prog-1','scope-v1',CURRENT_TIMESTAMP),('r2','prog-1','scope-v2',CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO target_exclusions(id,target_id,source,pattern) VALUES('manual-rule','t-linked','manual','keep.out.example')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES('old-sub','t-linked','www.old.example')`); err != nil {
		t.Fatal(err)
	}

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{"ids": []string{"t-linked"}}))
	res := env.Data.Results[0]
	if !res.OK || res.Assets != 5 {
		t.Fatalf("linked reset result=%+v, want 5 assets", res)
	}
	if res.RefreshedPrograms != 0 {
		t.Fatalf("refresh=false must not force a provider fetch: %+v", res)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-linked'`); n != 0 {
		t.Fatalf("old recon rows survived: %d", n)
	}

	rows, err := f.h.db.Query(`SELECT value,kind,asset_type,name,source,source_id,approval_status,
		initial_import,monitor_enabled,metadata,created_at,updated_at
		FROM assets WHERE target_id='t-linked' ORDER BY value`)
	if err != nil {
		t.Fatal(err)
	}
	type assetRow struct {
		value, kind, assetType, name, source, sourceID, approval, metadata string
		initialImport, monitor                                             int
		createdAt, updatedAt                                               sql.NullString
	}
	assets := make(map[string]assetRow)
	for rows.Next() {
		var a assetRow
		if err := rows.Scan(&a.value, &a.kind, &a.assetType, &a.name, &a.source, &a.sourceID,
			&a.approval, &a.initialImport, &a.monitor, &a.metadata, &a.createdAt, &a.updatedAt); err != nil {
			t.Fatal(err)
		}
		assets[a.value] = a
	}
	rows.Close()
	// Every field a fresh program import writes must be reproduced by the
	// reset, for every seeded asset type (web/domain, web/url, web/api,
	// network/ip and web/wildcard) -- not just a subset of the rows.
	wantAssets := []struct {
		value, sourceID, kind, assetType, rawHash string
	}{
		{"example.com", "a1", "web", "domain", "h1"},
		{"https://app.example.com/login", "a2", "web", "url", "h2"},
		{"api.example.com", "a3", "web", "api", "h3"},
		{"10.0.0.1", "a4", "network", "ip", "h4"},
		{"*.wild.example", "a7", "web", "wildcard", "h7"},
	}
	for _, want := range wantAssets {
		a, ok := assets[want.value]
		if !ok {
			t.Fatalf("missing re-populated asset %q; got %+v", want.value, assets)
		}
		if a.name != want.value || a.value != want.value || a.kind != want.kind || a.assetType != want.assetType ||
			a.source != "bounty:hackerone" || a.sourceID != want.sourceID || a.approval != "approved" ||
			a.initialImport != 1 || a.monitor != 1 {
			t.Errorf("asset %q field parity failed: %+v, want sourceID=%s kind=%s type=%s", want.value, a, want.sourceID, want.kind, want.assetType)
		}
		for _, fragment := range []string{
			`"provider":"hackerone"`, `"program":"handle-prog-1"`, `"raw_hash":"` + want.rawHash + `"`,
			`"eligible_bounty":`, `"max_severity":`, `"instruction":`,
		} {
			if !strings.Contains(a.metadata, fragment) {
				t.Errorf("asset %q metadata=%s missing %s", want.value, a.metadata, fragment)
			}
		}
		if !a.createdAt.Valid || !a.updatedAt.Valid || a.createdAt.String == "" || a.updatedAt.String == "" {
			t.Errorf("asset %q timestamps missing: created=%v updated=%v", want.value, a.createdAt, a.updatedAt)
		}
	}
	// The only seeded metadata that carries explicit values is a1; assert the
	// exact payload survived rather than just checking that keys are present.
	if a := assets["example.com"]; !strings.Contains(a.metadata, `"eligible_bounty":true`) ||
		!strings.Contains(a.metadata, `"max_severity":"high"`) || !strings.Contains(a.metadata, `"instruction":"test"`) {
		t.Errorf("asset metadata lost seeded values: %s", a.metadata)
	}
	if len(assets) != len(wantAssets) {
		t.Errorf("re-populated %d assets, want %d: %+v", len(assets), len(wantAssets), assets)
	}
	if _, ok := assets["play.google.com"]; ok {
		t.Error("app-store asset must be dropped")
	}
	if _, ok := assets["EXAMPLE.COM"]; ok {
		t.Error("duplicate identifier must be deduplicated")
	}

	var domain, kind string
	var quiet int
	var quietSet sql.NullString
	if err := f.h.db.QueryRow(`SELECT domain,kind,quiet_until_first_run,quiet_set_at FROM targets WHERE id='t-linked'`).
		Scan(&domain, &kind, &quiet, &quietSet); err != nil {
		t.Fatal(err)
	}
	wantDomain := "*.wild.example,10.0.0.1,api.example.com,example.com,https://app.example.com/login"
	if domain != wantDomain {
		t.Errorf("domain=%q want %q", domain, wantDomain)
	}
	if kind != "mixed" {
		t.Errorf("kind=%q want mixed", kind)
	}
	if quiet != 1 || !quietSet.Valid {
		t.Errorf("quiet flag not set: quiet=%d quiet_set_at=%v", quiet, quietSet)
	}

	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions WHERE target_id='t-linked' AND source='manual'`); n != 0 {
		t.Errorf("manual exclusions survived: %d", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions WHERE target_id='t-linked' AND source='bounty' AND pattern='excluded.example'`); n != 1 {
		t.Errorf("program deny rules missing: %d", n)
	}
	var hash, watermark string
	var resetAt sql.NullString
	if err := f.h.db.QueryRow(`SELECT last_scope_hash,COALESCE(history_reset_rowid,''),history_reset_at
		FROM project_programs WHERE target_id='t-linked' AND program_id='prog-1'`).Scan(&hash, &watermark, &resetAt); err != nil {
		t.Fatal(err)
	}
	if hash != "scope-v2" || watermark == "" || !resetAt.Valid {
		t.Errorf("history state hash=%q watermark=%q reset_at=%v", hash, watermark, resetAt)
	}
}

func TestResetWatchOnlyDropsNetworkAssets(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-watch", "old.example", f.memberID, true, true)
	f.program(t, "prog-watch", "bugcrowd", "scope-v1", []resetSeedAsset{
		{id: "w1", identifier: "web.example", assetType: "domain", active: true, inScope: true, eligible: true},
		{id: "w2", identifier: "192.0.2.0/24", assetType: "cidr", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-watch", "prog-watch", "")

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{"ids": []string{"t-watch"}}))
	if !env.Data.Results[0].OK || env.Data.Results[0].Assets != 1 {
		t.Fatalf("watch-only reset=%+v", env.Data.Results[0])
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM assets WHERE target_id='t-watch' AND kind='network'`); n != 0 {
		t.Fatalf("breadth project kept %d network assets", n)
	}
	var monitor, stagger int
	var next sql.NullString
	if err := f.h.db.QueryRow(`SELECT assets.monitor_enabled,targets.watch_stagger_pending,targets.watch_next_run FROM assets
		JOIN targets ON targets.id=assets.target_id WHERE assets.target_id='t-watch' LIMIT 1`).Scan(&monitor, &stagger, &next); err != nil {
		t.Fatal(err)
	}
	if monitor != 0 || stagger != 1 || !next.Valid {
		t.Errorf("breadth reset monitor=%d stagger=%d next=%v", monitor, stagger, next)
	}
}

func TestResetManualClearsExclusionsAndRebuildsScope(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-manual", "manual.example,CDN.MANUAL.EXAMPLE", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO target_exclusions(id,target_id,source,pattern) VALUES
		('m1','t-manual','manual','out.example')`); err != nil {
		t.Fatal(err)
	}
	// The stale metadata sits on a domain that SURVIVES the rebuild, so the
	// "no monitor_* metadata" assertion below cannot pass just because the old
	// row was deleted along with its value.
	if _, err := f.h.db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,metadata,initial_import)
		VALUES('old','t-manual','manual.example','web','domain','manual',
		'{"monitor_hash":"stale","monitor_last_run":"2026-01-01 00:00:00","monitor_failures":3}',0)`); err != nil {
		t.Fatal(err)
	}

	rec := f.single(t, f.memberID, "t-manual", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("manual reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env singleResetEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if !env.Success || env.Data.Assets != 2 {
		t.Fatalf("manual reset response=%+v body=%s", env, rec.Body.String())
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions WHERE target_id='t-manual'`); n != 0 {
		t.Errorf("manual exclusions survived: %d", n)
	}
	rows, err := f.h.db.Query(`SELECT value,source,initial_import,approval_status,monitor_enabled,metadata,asset_type
		FROM assets WHERE target_id='t-manual' ORDER BY value`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var value, source, approval, metadata, assetType string
		var initial, monitor int
		if err := rows.Scan(&value, &source, &initial, &approval, &monitor, &metadata, &assetType); err != nil {
			t.Fatal(err)
		}
		found[value] = true
		if source != "manual" || initial != 1 || approval != "approved" || monitor != 1 || assetType != "domain" {
			t.Errorf("manual asset %q has bad fields: %s/%d/%s/%d/%s", value, source, initial, approval, monitor, assetType)
		}
		if metadata != "{}" || strings.Contains(metadata, "monitor_") {
			t.Errorf("manual asset %q kept monitor metadata: %s, want a fresh {}", value, metadata)
		}
	}
	if !found["manual.example"] || !found["cdn.manual.example"] {
		t.Fatalf("unexpected rebuilt scope: %+v", found)
	}
}

func TestResetClearsOnlyDerivedIdentityFields(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-identity", "identity.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO identities(id,target_id,headers_json,storage_json,validation_url,validation_signal,
		refresh_strategy,refresh_request,csrf_config,status,last_refreshed,refresh_attempts,last_verified_at,expires_at,captured_at)
		VALUES('id-1','t-identity','{"Cookie":"a=b"}','{"k":"v"}','https://identity.example/check','ok',
		'replay','POST https://identity.example/refresh','{"field":"csrf"}','authenticated',CURRENT_TIMESTAMP,3,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO auth_events(id,target_id,event) VALUES('ev-1','t-identity','refresh')`); err != nil {
		t.Fatal(err)
	}

	if rec := f.single(t, f.memberID, "t-identity", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var headers, storage, validationURL, signal, strategy, request, csrf, status string
	var refreshed, verified, expires, captured sql.NullString
	var attempts int
	if err := f.h.db.QueryRow(`SELECT headers_json,storage_json,validation_url,validation_signal,refresh_strategy,
		refresh_request,csrf_config,status,last_refreshed,refresh_attempts,last_verified_at,expires_at,captured_at
		FROM identities WHERE id='id-1'`).Scan(&headers, &storage, &validationURL, &signal, &strategy, &request, &csrf,
		&status, &refreshed, &attempts, &verified, &expires, &captured); err != nil {
		t.Fatal(err)
	}
	if headers != `{"Cookie":"a=b"}` || storage != `{"k":"v"}` || validationURL != "https://identity.example/check" ||
		signal != "ok" || strategy != "replay" || request != "POST https://identity.example/refresh" || csrf != `{"field":"csrf"}` {
		t.Errorf("identity configuration was destroyed: %q %q %q %q %q %q %q", headers, storage, validationURL, signal, strategy, request, csrf)
	}
	if status != "unknown" || refreshed.Valid || attempts != 0 || verified.Valid || expires.Valid || captured.Valid {
		t.Errorf("derived identity fields survived: status=%s refreshed=%v attempts=%d verified=%v expires=%v captured=%v",
			status, refreshed, attempts, verified, expires, captured)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM auth_events WHERE target_id='t-identity'`); n != 0 {
		t.Errorf("auth_events survived: %d", n)
	}
}

func TestResetBulkPartialRefusal(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-blocked", "blocked.example", f.memberID, false, true)
	f.target(t, "t-good", "good.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`UPDATE targets SET scan_status='running' WHERE id='t-blocked'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES
		('old-good','t-good','www.good.example'),('old-blocked','t-blocked','www.blocked.example')`); err != nil {
		t.Fatal(err)
	}

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{"ids": []string{"t-blocked", "t-good"}}))
	if env.Data.Requested != 2 || env.Data.Reset != 1 || env.Data.Failed != 1 {
		t.Fatalf("partial refusal counts=%+v", env.Data)
	}
	if env.Data.Results[0].Reason != "scan_active" || !env.Data.Results[1].OK {
		t.Fatalf("partial refusal results=%+v", env.Data.Results)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-good'`); n != 0 {
		t.Fatalf("successful target was not wiped: %d", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-blocked'`); n != 1 {
		t.Fatalf("refused target was wiped: %d", n)
	}
}

func TestResetProviderFailureLeavesDataIntact(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-provider", "old.example", f.adminID, false, true)
	// "manual" is not a supported upstream provider: RefreshProgramDetails
	// fails immediately without any network access.
	f.program(t, "prog-fail", "manual", "scope-v1", []resetSeedAsset{
		{id: "p1", identifier: "example.com", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-provider", "prog-fail", "old-hash")
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES('keep','t-provider','www.old.example')`); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO screenshots(id,target_id,url,file_path) VALUES('shot','t-provider','https://x',?)`, outside); err != nil {
		t.Fatal(err)
	}

	env := f.bulkResponse(t, f.bulk(t, f.adminID, map[string]any{
		"ids": []string{"t-provider"}, "refresh_program_cache": true,
	}))
	res := env.Data.Results[0]
	if res.OK || res.Reason != "program_refresh_failed" {
		t.Fatalf("provider failure result=%+v", res)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-provider'`); n != 1 {
		t.Fatalf("provider failure wiped recon data: %d", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM screenshots WHERE target_id='t-provider'`); n != 1 {
		t.Fatalf("provider failure deleted screenshot rows: %d", n)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("provider failure unlinked a screenshot file: %v", err)
	}
	var watermark sql.NullInt64
	if err := f.h.db.QueryRow(`SELECT history_reset_rowid FROM project_programs WHERE target_id='t-provider'`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if watermark.Valid {
		t.Fatal("provider failure must not advance the history watermark")
	}
}

func TestResetProviderRefreshIsAdminOnly(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-nonadmin", "nonadmin.example", f.memberID, false, true)
	f.program(t, "prog-no-refresh", "manual", "scope-v1", []resetSeedAsset{
		{id: "n1", identifier: "example.com", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-nonadmin", "prog-no-refresh", "")

	// A member's forced-refresh flag is ignored rather than blocking the reset.
	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{
		"ids": []string{"t-nonadmin"}, "refresh_program_cache": true,
	}))
	if !env.Data.Results[0].OK || env.Data.Results[0].RefreshedPrograms != 0 {
		t.Fatalf("member refresh flag should be ignored: %+v", env.Data.Results[0])
	}
}

func TestResetDomainUniqueConflictIsClean(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-collide", "old.example", f.adminID, false, true)
	f.target(t, "t-other", "collide.example", f.adminID, false, true)
	f.program(t, "prog-collide", "hackerone", "scope-v1", []resetSeedAsset{
		{id: "c1", identifier: "collide.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-collide", "prog-collide", "")
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES('keep','t-collide','www.old.example')`); err != nil {
		t.Fatal(err)
	}

	rec := f.single(t, f.adminID, "t-collide", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("domain conflict status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "scope matches another existing project") {
		t.Fatalf("domain conflict message=%s", rec.Body.String())
	}
	var domain string
	if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id='t-collide'`).Scan(&domain); err != nil {
		t.Fatal(err)
	}
	if domain != "old.example" {
		t.Fatalf("failed reset changed domain to %q", domain)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-collide'`); n != 1 {
		t.Fatalf("failed reset wiped recon data: %d", n)
	}
}

func TestResetUnlinksScreenshotsOnlyAfterCommitInsideDir(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-shots", "shots.example", f.memberID, false, true)
	inside := filepath.Join(f.shotsDir, "shot.png")
	if err := os.WriteFile(inside, []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO screenshots(id,target_id,url,file_path) VALUES
		('shot-inside','t-shots','https://x',?),
		('shot-outside','t-shots','https://y',?)`, inside, outside); err != nil {
		t.Fatal(err)
	}

	if rec := f.single(t, f.memberID, "t-shots", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(inside); !os.IsNotExist(err) {
		t.Fatalf("inside screenshot was not unlinked: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside path must be left alone: %v", err)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM screenshots WHERE target_id='t-shots'`); n != 0 {
		t.Fatalf("screenshot rows survived: %d", n)
	}
}

// resetRoundTripper is a no-network provider stub installed through the
// bounty service's SetHTTPClient hook.
type resetRoundTripper func(*http.Request) (*http.Response, error)

func (fn resetRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// A forced provider refresh deliberately commits to the shared catalog before
// the destructive, target-scoped transaction starts. When that transaction
// later aborts, the catalog side effects must remain even though the target
// itself is untouched. No external network is used: the provider reply comes
// from an injected http.Client transport.
func TestResetRefreshCommitsCatalogWhenResetFails(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-refresh", "old.example", f.adminID, false, true)
	// The local snapshot starts with an eligible asset; the stubbed provider
	// returns only an out-of-scope one, so repopulation aborts with
	// no_eligible_assets AFTER the refresh has committed its catalog changes.
	f.program(t, "prog-refresh", "hackerone", "scope-v1", []resetSeedAsset{
		{id: "old-scope", identifier: "old.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-refresh", "prog-refresh", "scope-v1")
	// Keep the refresh's effects on the catalog only: no linked-project
	// reconcile is triggered by replaceAssets.
	if _, err := f.h.db.Exec(`UPDATE project_programs SET auto_sync=0
		WHERE target_id='t-refresh' AND program_id='prog-refresh'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES('keep','t-refresh','www.old.example')`); err != nil {
		t.Fatal(err)
	}

	const refreshedIdentifier = "refreshed-only.example"
	calls := 0
	f.h.bounty.SetHTTPClient(&http.Client{Transport: resetRoundTripper(func(_ *http.Request) (*http.Response, error) {
		calls++
		body := `{"data":{"team":{"structured_scopes":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
			{"id":"scope-refreshed","asset_identifier":"` + refreshedIdentifier + `","asset_type":"DOMAIN",
			 "eligible_for_submission":false,"eligible_for_bounty":false}]}}}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})})

	env := f.bulkResponse(t, f.bulk(t, f.adminID, map[string]any{
		"ids": []string{"t-refresh"}, "refresh_program_cache": true,
	}))
	res := env.Data.Results[0]
	if calls == 0 {
		t.Fatal("forced refresh never reached the provider")
	}
	if res.OK || res.Reason != "no_eligible_assets" {
		t.Fatalf("refresh-then-fail result=%+v, want no_eligible_assets", res)
	}

	// The failed reset left the target completely unchanged.
	var domain string
	if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id='t-refresh'`).Scan(&domain); err != nil {
		t.Fatal(err)
	}
	if domain != "old.example" {
		t.Errorf("failed reset changed domain to %q", domain)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-refresh'`); n != 1 {
		t.Errorf("failed reset wiped recon data: %d rows", n)
	}
	var watermark sql.NullInt64
	if err := f.h.db.QueryRow(`SELECT history_reset_rowid FROM project_programs
		WHERE target_id='t-refresh' AND program_id='prog-refresh'`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if watermark.Valid {
		t.Error("failed reset advanced the history watermark")
	}

	// The provider refresh's global catalog changes are still committed.
	var identifier string
	if err := f.h.db.QueryRow(`SELECT identifier FROM bounty_program_assets
		WHERE program_id='prog-refresh' AND active=1`).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	if identifier != refreshedIdentifier {
		t.Errorf("refreshed active asset = %q, want %q", identifier, refreshedIdentifier)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM bounty_program_assets
		WHERE program_id='prog-refresh' AND identifier='old.example' AND active=0`); n != 1 {
		t.Errorf("stale catalog asset was not retired: %d rows", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM bounty_program_revisions WHERE program_id='prog-refresh'`); n != 1 {
		t.Errorf("refreshed scope revision was rolled back: %d rows", n)
	}
	var scopeHash string
	var synced sql.NullString
	if err := f.h.db.QueryRow(`SELECT scope_hash,detail_synced_at FROM bounty_programs WHERE id='prog-refresh'`).
		Scan(&scopeHash, &synced); err != nil {
		t.Fatal(err)
	}
	if scopeHash == "scope-v1" || scopeHash == "" {
		t.Errorf("catalog scope hash was rolled back: %q", scopeHash)
	}
	if !synced.Valid {
		t.Error("catalog detail_synced_at was rolled back")
	}
}

// Global notifications (target_id IS NULL) can point at a target's change row
// through change_id or metadata. Resetting the target must drop those stale
// references while leaving unrelated global notifications alone.
func TestResetCleansGlobalNotificationReferences(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-global", "global.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO monitoring_changes(id,target_id,url,change_type)
		VALUES('target-change','t-global','https://global.example','http_change')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO change_seen(change_id,user_id) VALUES('target-change',?)`, f.memberID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO notifications(id,target_id,type,title,metadata,change_id) VALUES
		('stale-by-id',NULL,'http_change','stale','{}','target-change'),
		('stale-by-meta',NULL,'http_change','stale','{"change_id":"target-change"}',''),
		('unrelated',NULL,'http_change','keep','{"change_id":"other-change"}','other-change')`); err != nil {
		t.Fatal(err)
	}

	if rec := f.single(t, f.memberID, "t-global", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM notifications
		WHERE id IN ('stale-by-id','stale-by-meta')`); n != 0 {
		t.Errorf("stale notification references survived: %d rows", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM notifications WHERE id='unrelated'`); n != 1 {
		t.Errorf("unrelated global notification was removed: %d rows", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM monitoring_changes WHERE id='target-change'`); n != 0 {
		t.Errorf("target change row survived: %d rows", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM change_seen WHERE change_id='target-change'`); n != 0 {
		t.Errorf("stale change_seen row survived: %d rows", n)
	}
}

// Two screenshots of the reset target share one cached file path. Both DB rows
// must go away, but the file stays because a screenshot row of another project
// still references it (collectScreenshotPaths also returns the path twice, so
// this covers the deduplication in unlinkOrphanScreenshots).
func TestResetRetainsScreenshotFileSharedBySurvivingRow(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-shared", "shared.example", f.memberID, false, true)
	f.target(t, "t-keeper", "keeper.example", f.memberID, false, true)
	shared := filepath.Join(f.shotsDir, "shared.png")
	if err := os.WriteFile(shared, []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO screenshots(id,target_id,url,file_path) VALUES
		('shared-1','t-shared','https://x',?),
		('shared-2','t-shared','https://y',?),
		('keeper','t-keeper','https://z',?)`, shared, shared, shared); err != nil {
		t.Fatal(err)
	}

	if rec := f.single(t, f.memberID, "t-shared", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM screenshots WHERE target_id='t-shared'`); n != 0 {
		t.Fatalf("reset target's screenshot rows survived: %d", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM screenshots WHERE id='keeper'`); n != 1 {
		t.Fatalf("other project's screenshot row was removed: %d", n)
	}
	if _, err := os.Stat(shared); err != nil {
		t.Fatalf("shared screenshot file was unlinked while still in use: %v", err)
	}
}

// A failed reset must not destroy the target's queued work. Both the refresh
// failure (before the transaction) and the in-transaction no_eligible_assets
// refusal used to cancel all pending tasks before deciding to abort.
func TestFailedResetKeepsQueuedTasks(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-refresh-fail", "old.example", f.adminID, false, true)
	f.program(t, "prog-fail", "manual", "v1", []resetSeedAsset{
		{id: "a1", identifier: "example.com", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-refresh-fail", "prog-fail", "v0")

	f.target(t, "t-abort", "abort.example", f.adminID, false, true)
	f.program(t, "prog-empty", "hackerone", "v1", nil, nil)
	f.linkProgram(t, "t-abort", "prog-empty", "")

	for _, id := range []string{"t-refresh-fail", "t-abort"} {
		if _, err := f.h.db.Exec(`INSERT INTO tasks(id,target_id,type,status) VALUES
			(?,?,'full_scan','pending'),(?,?,'watch_scan','interrupted')`,
			"queued-"+id, id, "stale-"+id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES(?,?,?)`,
			"keep-"+id, id, "www."+id+".example"); err != nil {
			t.Fatal(err)
		}
	}

	refreshRec := f.single(t, f.adminID, "t-refresh-fail", map[string]any{"refresh_program_cache": true})
	if refreshRec.Code != http.StatusBadGateway {
		t.Fatalf("refresh failure status=%d body=%s", refreshRec.Code, refreshRec.Body.String())
	}
	if !strings.Contains(refreshRec.Body.String(), "upstream program refresh failed") ||
		strings.Contains(refreshRec.Body.String(), "unsupported bounty provider") {
		t.Fatalf("refresh failure leaked an internal error: %s", refreshRec.Body.String())
	}

	abortRec := f.single(t, f.adminID, "t-abort", map[string]any{})
	if abortRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("abort status=%d body=%s", abortRec.Code, abortRec.Body.String())
	}
	if !strings.Contains(abortRec.Body.String(), "no eligible assets") {
		t.Fatalf("abort message=%s", abortRec.Body.String())
	}

	for _, id := range []string{"t-refresh-fail", "t-abort"} {
		if n := countRows(t, f, `SELECT COUNT(*) FROM tasks WHERE target_id=?`, id); n != 2 {
			t.Errorf("failed reset destroyed %s's %d queued tasks (want 2)", id, n)
		}
		if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id=?`, id); n != 1 {
			t.Errorf("failed reset wiped %s's recon data: %d rows", id, n)
		}
	}
}

// An empty change id must not turn the global-notification cleanup predicate
// (metadata LIKE '%id%') into a delete-everything statement.
func TestResetIgnoresEmptyChangeIDsForGlobalNotifications(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-empty-id", "empty.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO monitoring_changes(id,target_id,url,change_type)
		VALUES('','t-empty-id','https://empty.example','http_change')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.db.Exec(`INSERT INTO notifications(id,target_id,type,title,metadata,change_id) VALUES
		('global-by-id',NULL,'http_change','keep','{}',''),
		('global-by-meta',NULL,'http_change','keep','{"change_id":""}','')`); err != nil {
		t.Fatal(err)
	}
	if rec := f.single(t, f.memberID, "t-empty-id", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM notifications
		WHERE id IN ('global-by-id','global-by-meta')`); n != 2 {
		t.Errorf("empty id deleted %d of 2 global notifications", 2-n)
	}
}

// A name loaded before authorization must never be echoed to a different
// tenant, including in bulk results.
func TestBulkForbiddenResultHasNoName(t *testing.T) {
	f := newResetFixture(t)
	const foreignName = "Secret foreign project"
	if _, err := f.h.db.Exec(`INSERT INTO targets(id,domain,name,owner_id,scan_status,status)
		VALUES('foreign','foreign.example',?,?,'idle','idle')`, foreignName, f.adminID); err != nil {
		t.Fatal(err)
	}
	rec := f.bulk(t, f.memberID, map[string]any{"ids": []string{"foreign"}})
	if strings.Contains(rec.Body.String(), foreignName) {
		t.Fatalf("forbidden result leaked another tenant's name: %s", rec.Body.String())
	}
	env := f.bulkResponse(t, rec)
	if len(env.Data.Results) != 1 || env.Data.Results[0].Reason != "forbidden" {
		t.Fatalf("result=%+v", env.Data.Results)
	}
	if env.Data.Results[0].Name != "" {
		t.Fatalf("forbidden result carried name %q", env.Data.Results[0].Name)
	}
}

func TestResetReservationReasonsAreDistinct(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-reserved", "reserved.example", f.memberID, false, true)
	ok, reason := f.h.sched.BeginTargetReset("t-reserved")
	if !ok || reason != "" {
		t.Fatalf("BeginTargetReset=(%v,%q)", ok, reason)
	}
	defer f.h.sched.EndTargetReset("t-reserved")

	rec := f.single(t, f.memberID, "t-reserved", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Another reset is already in progress") {
		t.Fatalf("wrong reason message: %s", rec.Body.String())
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM assets WHERE target_id='t-reserved'`); n != 0 {
		t.Fatalf("refused reset changed the target: %d assets", n)
	}
}

func TestResetHandlersBoundJSONBody(t *testing.T) {
	f := newResetFixture(t)
	oversized := strings.Repeat("x", maxResetBodyBytes+128)
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/api/targets/bulk/reset", map[string]any{"ids": []string{oversized}, "junk": oversized}},
		{"/api/targets/any/reset", map[string]any{"refresh_program_cache": false, "junk": oversized}},
	} {
		rec := f.post(t, tc.path, f.adminSID, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s with %d-byte body = %d, want 400", tc.path, len(oversized), rec.Code)
		}
		if strings.Contains(rec.Body.String(), oversized) {
			t.Errorf("%s echoed the oversized body", tc.path)
		}
	}
}

func TestBulkResetDeduplicatesIDs(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-dedup", "dedup.example", f.memberID, false, true)
	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{
		"ids": []string{"t-dedup", " t-dedup ", "t-dedup"},
	}))
	if env.Data.Requested != 1 || env.Data.Reset != 1 || env.Data.Failed != 0 || len(env.Data.Results) != 1 {
		t.Fatalf("dedup counts=%+v results=%+v", env.Data, env.Data.Results)
	}
}

// Each program gets its own short refresh budget. A slow provider must only
// fail its own refresh (with a clear message) and never wipe the target.
func TestResetRefreshBudgetExhaustedDoesNotWipeTargets(t *testing.T) {
	oldBudget := resetRefreshBudget
	resetRefreshBudget = 80 * time.Millisecond
	defer func() { resetRefreshBudget = oldBudget }()

	f := newResetFixture(t)
	f.target(t, "t-budget-a", "a.example", f.adminID, false, true)
	f.target(t, "t-budget-b", "b.example", f.adminID, false, true)
	for i, id := range []string{"t-budget-a", "t-budget-b"} {
		programID := "prog-budget-" + string(rune('a'+i))
		f.program(t, programID, "hackerone", "v1", []resetSeedAsset{
			{id: "asset-" + id, identifier: id + ".example", assetType: "domain", active: true, inScope: true, eligible: true},
		}, nil)
		f.linkProgram(t, id, programID, "v0")
		if _, err := f.h.db.Exec(`INSERT INTO subdomains(id,target_id,subdomain) VALUES(?,?,?)`,
			"keep-"+id, id, "www."+id); err != nil {
			t.Fatal(err)
		}
	}
	// The provider stub never answers: it waits for its per-program deadline.
	f.h.bounty.SetHTTPClient(&http.Client{Transport: resetRoundTripper(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})})

	env := f.bulkResponse(t, f.bulk(t, f.adminID, map[string]any{
		"ids": []string{"t-budget-a", "t-budget-b"}, "refresh_program_cache": true,
	}))
	if env.Data.Reset != 0 || len(env.Data.Results) != 2 {
		t.Fatalf("budget counts=%+v", env.Data)
	}
	for _, res := range env.Data.Results {
		if res.Reason != "program_refresh_failed" || !strings.Contains(res.Message, "refresh budget exhausted") {
			t.Fatalf("budget result=%+v", res)
		}
	}
	for i, id := range []string{"t-budget-a", "t-budget-b"} {
		if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id=?`, id); n != 1 {
			t.Errorf("budget exhaustion wiped %s: %d subdomains", id, n)
		}
		var domain string
		if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id=?`, id).Scan(&domain); err != nil {
			t.Fatal(err)
		}
		wantDomain := []string{"a.example", "b.example"}[i]
		if domain != wantDomain {
			t.Errorf("budget exhaustion changed %s domain to %q, want %q", id, domain, wantDomain)
		}
	}
}

// Asset monitor parity with a genuine fresh import: watchOnly alone decides
// monitor_enabled on initial asset rows; the project-level switch does not.
func TestResetAssetMonitorMatchesFreshImport(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-manual-off", "manual-off.example", f.memberID, false, false)
	if rec := f.single(t, f.memberID, "t-manual-off", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("manual reset=%d %s", rec.Code, rec.Body.String())
	}
	var manualMonitor int
	if err := f.h.db.QueryRow(`SELECT monitor_enabled FROM assets WHERE target_id='t-manual-off' LIMIT 1`).Scan(&manualMonitor); err != nil {
		t.Fatal(err)
	}
	if manualMonitor != 1 {
		t.Errorf("fresh manual import parity: asset monitor=%d, want 1", manualMonitor)
	}

	f.target(t, "t-linked-off", "linked-off.example", f.memberID, false, false)
	f.program(t, "prog-monitor-off", "hackerone", "v1", []resetSeedAsset{
		{id: "a1", identifier: "linked-off.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-linked-off", "prog-monitor-off", "")
	if rec := f.single(t, f.memberID, "t-linked-off", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("linked reset=%d %s", rec.Code, rec.Body.String())
	}
	var linkedMonitor int
	if err := f.h.db.QueryRow(`SELECT monitor_enabled FROM assets WHERE target_id='t-linked-off' LIMIT 1`).Scan(&linkedMonitor); err != nil {
		t.Fatal(err)
	}
	if linkedMonitor != 1 {
		t.Errorf("fresh program import parity: asset monitor=%d, want 1", linkedMonitor)
	}
}

// Relative and absolute spellings, and a symlinked screenshots directory, must
// all refer to the same cached file for the surviving-reference check.
func TestUnlinkOrphanScreenshotsSymlinkAndRelativePaths(t *testing.T) {
	f := newResetFixture(t)
	realDir := filepath.Join(t.TempDir(), "real-shots")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "link-shots")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	f.h.cfg.ScreenshotsDir = linkDir

	f.target(t, "t-share-relative", "r.example", f.memberID, false, true)
	f.target(t, "t-share-absolute", "a.example", f.memberID, false, true)
	f.target(t, "t-keeper", "k.example", f.memberID, false, true)
	relativeShared := filepath.Join(realDir, "relative-shared.png")
	absoluteShared := filepath.Join(realDir, "absolute-shared.png")
	orphan := filepath.Join(realDir, "orphan.png")
	for _, path := range []string{relativeShared, absoluteShared, orphan} {
		if err := os.WriteFile(path, []byte("png"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.h.db.Exec(`INSERT INTO screenshots(id,target_id,url,file_path) VALUES
		('r','t-share-relative','https://r','relative-shared.png'),
		('a','t-share-absolute','https://a',?),
		('o','t-share-relative','https://o','orphan.png'),
		('keep-r','t-keeper','https://kr',?),
		('keep-a','t-keeper','https://ka','absolute-shared.png')`,
		absoluteShared, relativeShared); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"t-share-relative", "t-share-absolute"} {
		if rec := f.single(t, f.memberID, id, map[string]any{}); rec.Code != http.StatusOK {
			t.Fatalf("reset %s=%d %s", id, rec.Code, rec.Body.String())
		}
	}
	for _, path := range []string{relativeShared, absoluteShared} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("shared file %s was unlinked: %v", path, err)
		}
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("true orphan was not unlinked through symlinked dir: %v", err)
	}
}

// The Target API exposes runtime activity state so the UI can gate Reset.
func TestTargetAPIReportsHasActiveTask(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-active-flag", "flag.example", f.memberID, false, true)

	listReq := httptest.NewRequest(http.MethodGet, "/api/targets", nil)
	listReq.AddCookie(&http.Cookie{Name: "recon_session", Value: f.adminSID})
	listRec := httptest.NewRecorder()
	f.router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status=%d %s", listRec.Code, listRec.Body.String())
	}
	var list struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data) != 1 {
		t.Fatalf("list data=%+v", list.Data)
	}
	flag, present := list.Data[0]["has_active_task"]
	if !present || flag != false {
		t.Fatalf("list has_active_task=%v present=%v", flag, present)
	}

	detailReq := httptest.NewRequest(http.MethodGet, "/api/targets/t-active-flag", nil)
	detailReq.AddCookie(&http.Cookie{Name: "recon_session", Value: f.adminSID})
	detailRec := httptest.NewRecorder()
	f.router.ServeHTTP(detailRec, detailReq)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("detail status=%d %s", detailRec.Code, detailRec.Body.String())
	}
	var detail struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	flag, present = detail.Data["has_active_task"]
	if !present || flag != false {
		t.Fatalf("detail has_active_task=%v present=%v", flag, present)
	}
}

// installResetHackerOneStub points the bounty service's HTTP client at an
// in-process provider reply. No package-level URL global is touched. The
// returned counter is the number of scopedetail fetches the provider saw.
func installResetHackerOneStub(f *resetFixture, body string) *int {
	calls := 0
	transport := resetRoundTripper(func(r *http.Request) (*http.Response, error) {
		var request struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		if strings.Contains(request.Query, "ReconnerProgramScope") {
			calls++
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})
	f.h.bounty.SetHTTPClient(&http.Client{Transport: transport})
	return &calls
}

const resetScopeResponse = `{"data":{"team":{"structured_scopes":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
	{"id":"s-web","asset_identifier":"shared-web.example","asset_type":"DOMAIN","eligible_for_submission":true,"eligible_for_bounty":true},
	{"id":"s-ip","asset_identifier":"10.9.8.7","asset_type":"IP_ADDRESS","eligible_for_submission":true,"eligible_for_bounty":false}
]}}}}`

func disableResetAutoSync(t *testing.T, f *resetFixture, targetIDs ...string) {
	t.Helper()
	for _, id := range targetIDs {
		if _, err := f.h.db.Exec(`UPDATE project_programs SET auto_sync=0 WHERE target_id=?`, id); err != nil {
			t.Fatal(err)
		}
	}
}

// GAP 1: the rowid watermark must be written by the REAL reset handler, not by
// a hand-written UPDATE. Two projects share one program; only one is reset.
// Pre-reset revisions disappear for that project alone, and a revision recorded
// after the reset is still visible to both.
func TestResetHandlerAdvancesHistoryWatermarkPerTarget(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-hist-reset", "hist-reset.example", f.memberID, false, true)
	f.target(t, "t-hist-keep", "hist-keep.example", f.memberID, false, true)
	f.program(t, "prog-hist", "hackerone", "v2", []resetSeedAsset{
		{id: "h1", identifier: "hist-reset.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-hist-reset", "prog-hist", "v1")
	f.linkProgram(t, "t-hist-keep", "prog-hist", "v1")

	// Same timestamp on purpose: a recorded_at comparison cannot distinguish
	// these revisions, only the rowid watermark can.
	if _, err := f.h.db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,recorded_at) VALUES
		('hist-r1','prog-hist','v1','2026-01-02 03:04:05'),
		('hist-r2','prog-hist','v2','2026-01-02 03:04:05')`); err != nil {
		t.Fatal(err)
	}
	if rec := f.single(t, f.memberID, "t-hist-reset", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("real reset status=%d body=%s", rec.Code, rec.Body.String())
	}

	var watermark sql.NullInt64
	if err := f.h.db.QueryRow(`SELECT history_reset_rowid FROM project_programs
		WHERE target_id='t-hist-reset' AND program_id='prog-hist'`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if !watermark.Valid || watermark.Int64 <= 0 {
		t.Fatalf("reset handler did not advance history_reset_rowid: %v", watermark)
	}
	var otherWatermark sql.NullInt64
	if err := f.h.db.QueryRow(`SELECT history_reset_rowid FROM project_programs
		WHERE target_id='t-hist-keep' AND program_id='prog-hist'`).Scan(&otherWatermark); err != nil {
		t.Fatal(err)
	}
	if otherWatermark.Valid {
		t.Fatalf("resetting one project changed the other's watermark: %v", otherWatermark)
	}

	ctx := context.Background()
	if _, err := f.h.db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,recorded_at)
		VALUES('hist-r3','prog-hist','v3','2026-01-03 03:04:05')`); err != nil {
		t.Fatal(err)
	}
	resetEnv, err := f.h.bounty.ListTargetHistoryEnvelope(ctx, "t-hist-reset", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !resetEnv.HasLinkedProgram || resetEnv.Total != 1 || len(resetEnv.Revisions) != 1 || resetEnv.Revisions[0].ID != "hist-r3" {
		t.Fatalf("reset target history: linked=%v total=%d revisions=%+v, want only hist-r3",
			resetEnv.HasLinkedProgram, resetEnv.Total, resetEnv.Revisions)
	}
	otherEnv, err := f.h.bounty.ListTargetHistoryEnvelope(ctx, "t-hist-keep", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !otherEnv.HasLinkedProgram || otherEnv.Total != 3 || len(otherEnv.Revisions) != 3 {
		t.Fatalf("unreset target lost shared history: linked=%v total=%d len=%d, want 3/3",
			otherEnv.HasLinkedProgram, otherEnv.Total, len(otherEnv.Revisions))
	}
}

// GAP 2: two targets linked to the SAME program in one bulk refresh request
// must trigger one provider call, and both results must claim that one refresh.
func TestBulkResetRefreshesSharedProgramOnlyOnce(t *testing.T) {
	f := newResetFixture(t)
	// Distinct post-reset domains: the deep target keeps the network asset,
	// the breadth target drops it, so the UNIQUE(domain) constraint is satisfied.
	f.target(t, "t-shared-deep", "old-deep.example", f.adminID, false, true)
	f.target(t, "t-shared-watch", "old-watch.example", f.adminID, true, true)
	f.program(t, "prog-shared", "hackerone", "v0", nil, nil)
	f.linkProgram(t, "t-shared-deep", "prog-shared", "v0")
	f.linkProgram(t, "t-shared-watch", "prog-shared", "v0")
	disableResetAutoSync(t, f, "t-shared-deep", "t-shared-watch")
	calls := installResetHackerOneStub(f, resetScopeResponse)

	env := f.bulkResponse(t, f.bulk(t, f.adminID, map[string]any{
		"ids": []string{"t-shared-deep", "t-shared-watch"}, "refresh_program_cache": true,
	}))
	if *calls != 1 {
		t.Fatalf("provider was called %d times for one shared program, want 1", *calls)
	}
	if env.Data.Reset != 2 || len(env.Data.Results) != 2 {
		t.Fatalf("shared-program bulk result=%+v", env.Data)
	}
	for _, res := range env.Data.Results {
		if !res.OK || res.RefreshedPrograms != 1 {
			t.Fatalf("shared-program result=%+v, want ok with refreshed_programs=1", res)
		}
	}
	var deepDomain, watchDomain string
	if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id='t-shared-deep'`).Scan(&deepDomain); err != nil {
		t.Fatal(err)
	}
	if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id='t-shared-watch'`).Scan(&watchDomain); err != nil {
		t.Fatal(err)
	}
	if deepDomain != "10.9.8.7,shared-web.example" || watchDomain != "shared-web.example" {
		t.Fatalf("post-reset domains deep=%q watch=%q", deepDomain, watchDomain)
	}
}

// GAP 3: one project linked to two programs with overlapping identifiers must
// dedupe assets case-insensitively and accumulate deny rules from BOTH programs.
func TestResetMultiProgramDeduplicatesAssetsAndAccumulatesDenyRules(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-multi", "old-multi.example", f.memberID, false, true)
	shared := []resetSeedAsset{
		{id: "m1", identifier: "Shared.Example", assetType: "domain", active: true, inScope: true, eligible: true},
		{id: "m2", identifier: "unique1.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}
	f.program(t, "prog-multi-a", "hackerone", "v1", shared, []string{"deny-a.example"})
	f.program(t, "prog-multi-b", "bugcrowd", "v1", []resetSeedAsset{
		{id: "m3", identifier: "shared.example", assetType: "domain", active: true, inScope: true, eligible: true},
		{id: "m4", identifier: "unique2.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, []string{"deny-b.example", "deny-a.example"})
	f.linkProgram(t, "t-multi", "prog-multi-a", "")
	f.linkProgram(t, "t-multi", "prog-multi-b", "")

	env := f.bulkResponse(t, f.bulk(t, f.memberID, map[string]any{"ids": []string{"t-multi"}}))
	if !env.Data.Results[0].OK || env.Data.Results[0].Assets != 3 {
		t.Fatalf("multi-program result=%+v, want 3 unique assets", env.Data.Results[0])
	}
	var values []string
	rows, err := f.h.db.Query(`SELECT value FROM assets WHERE target_id='t-multi' ORDER BY value`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if strings.Join(values, ",") != "shared.example,unique1.example,unique2.example" {
		// The first spelling encountered wins; it must appear exactly once.
		if strings.Join(values, ",") != "Shared.Example,unique1.example,unique2.example" {
			t.Fatalf("multi-program assets=%v, want three unique entries", values)
		}
	}
	// Deny rules are keyed by (target, program, pattern), so a pattern present
	// in both programs is accumulated once per program; asset identifiers, by
	// contrast, are deduplicated globally above.
	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions
		WHERE target_id='t-multi' AND source='bounty' AND pattern='deny-a.example'`); n != 2 {
		t.Errorf("shared deny rule appeared %d times, want one per program", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions
		WHERE target_id='t-multi' AND source='bounty' AND pattern='deny-b.example'`); n != 1 {
		t.Errorf("second program's deny rule appeared %d times, want 1", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM target_exclusions
		WHERE target_id='t-multi' AND source='bounty'`); n != 3 {
		t.Errorf("accumulated deny rules=%d, want 3", n)
	}
}

// GAP 4: seed every table the reset handler claims to clean, then prove the
// dynamic cleanup list really emptied them. Assertions are driven by the same
// resetCleanupTables slice so future tables are covered automatically.
func TestResetCleansEveryDeclaredTable(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-all-tables", "all-tables.example", f.memberID, false, true)
	f.target(t, "t-table-keeper", "table-keeper.example", f.memberID, false, true)
	// Scope-history rows carry FKs to the shared catalog; seed a real program
	// so the dynamic seeder only has to satisfy target-scoped FKs itself.
	f.program(t, "prog-tables", "hackerone", "v1", []resetSeedAsset{
		{id: "asset-tables", identifier: "tables-asset.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)

	seedRow := func(table, targetID string) {
		t.Helper()
		rows, err := f.h.db.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		type column struct {
			name, typ  string
			notNull    int
			hasDefault bool
			pk         int
		}
		var columns []column
		for rows.Next() {
			var cid, notNull, pk int
			var name, typ string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
				rows.Close()
				t.Fatalf("%s column info: %v", table, err)
			}
			columns = append(columns, column{name: name, typ: typ, notNull: notNull, hasDefault: defaultValue.Valid, pk: pk})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("%s column info rows: %v", table, err)
		}
		rows.Close()

		names := make([]string, 0, len(columns)+1)
		values := make([]any, 0, len(columns)+1)
		for _, col := range columns {
			if col.name == "target_id" {
				names = append(names, col.name)
				values = append(values, targetID)
				continue
			}
			if col.pk > 0 {
				// Integer primary keys are autoincrement; text keys need a value.
				if strings.Contains(strings.ToUpper(col.typ), "INT") {
					continue
				}
				names = append(names, col.name)
				values = append(values, "seed-"+table+"-"+targetID)
				continue
			}
			if col.notNull != 1 || col.hasDefault {
				continue
			}
			names = append(names, col.name)
			switch {
			case col.name == "source":
				values = append(values, "manual")
			case col.name == "js_file_id":
				// js_findings.js_file_id REFERENCES js_files(id); use the
				// seeded parent row so the generic seeder satisfies the FK.
				values = append(values, "seed-js_files-"+targetID)
			case col.name == "program_id" && strings.HasPrefix(table, "bounty_scope_"):
				values = append(values, "prog-tables")
			case strings.Contains(strings.ToUpper(col.typ), "INT"),
				strings.Contains(strings.ToUpper(col.typ), "REAL"),
				strings.Contains(strings.ToUpper(col.typ), "NUM") ||
					strings.Contains(strings.ToUpper(col.typ), "FLO"):
				values = append(values, 1)
			default:
				values = append(values, "seed")
			}
		}
		placeholders := make([]string, len(values))
		for i := range placeholders {
			placeholders[i] = "?"
		}
		query := `INSERT INTO ` + table + ` (` + strings.Join(names, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
		if _, err := f.h.db.Exec(query, values...); err != nil {
			t.Fatalf("seeding %s (%v): %v", table, values, err)
		}
	}
	for _, table := range resetCleanupTables {
		seedRow(table, "t-all-tables")
	}
	// A surviving project's row must not be swept up by the target-scoped delete.
	seedRow("subdomains", "t-table-keeper")

	if rec := f.single(t, f.memberID, "t-all-tables", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("full-table reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, table := range resetCleanupTables {
		var query string
		var args []any
		if table == "assets" {
			// A reset intentionally re-populates assets, so verify the seeded
			// row is gone rather than expecting an empty table.
			query = `SELECT COUNT(*) FROM assets WHERE id=?`
			args = []any{"seed-" + table + "-t-all-tables"}
		} else {
			query = `SELECT COUNT(*) FROM ` + table + ` WHERE target_id=?`
			args = []any{"t-all-tables"}
		}
		var n int
		if err := f.h.db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatalf("counting %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s left %d row(s) after reset", table, n)
		}
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM subdomains WHERE target_id='t-table-keeper'`); n != 1 {
		t.Errorf("another target's row was deleted: %d remaining", n)
	}
}

// GAP 6: single-target HTTP status mapping. invalid_scope has no producer in
// the current handler, so its mapping is asserted directly below.
func TestSingleResetErrorStatusMapping(t *testing.T) {
	f := newResetFixture(t)

	missing := f.single(t, f.memberID, "t-does-not-exist", map[string]any{})
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "target not found") {
		t.Fatalf("not_found = %d %s, want 404 with target not found", missing.Code, missing.Body.String())
	}

	f.target(t, "t-502", "refresh-502.example", f.adminID, false, true)
	f.program(t, "prog-502", "manual", "v1", []resetSeedAsset{
		{id: "r1", identifier: "refresh-502.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-502", "prog-502", "")
	badGateway := f.single(t, f.adminID, "t-502", map[string]any{"refresh_program_cache": true})
	if badGateway.Code != http.StatusBadGateway || !strings.Contains(badGateway.Body.String(), "upstream program refresh failed") {
		t.Fatalf("program_refresh_failed = %d %s, want 502", badGateway.Code, badGateway.Body.String())
	}

	f.target(t, "t-422", "empty-422.example", f.adminID, false, true)
	f.program(t, "prog-422", "hackerone", "v1", nil, nil)
	f.linkProgram(t, "t-422", "prog-422", "")
	unprocessable := f.single(t, f.adminID, "t-422", map[string]any{})
	if unprocessable.Code != http.StatusUnprocessableEntity || !strings.Contains(unprocessable.Body.String(), "no eligible assets") {
		t.Fatalf("no_eligible_assets = %d %s, want 422", unprocessable.Code, unprocessable.Body.String())
	}

	f.target(t, "t-409", "conflict-409.example", f.memberID, false, true)
	ok, reason := f.h.sched.BeginTargetReset("t-409")
	if !ok || reason != "" {
		t.Fatalf("BeginTargetReset=(%v,%q)", ok, reason)
	}
	defer f.h.sched.EndTargetReset("t-409")
	conflict := f.single(t, f.memberID, "t-409", map[string]any{})
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "Another reset is already in progress") {
		t.Fatalf("reset_in_progress = %d %s, want 409", conflict.Code, conflict.Body.String())
	}
}

func TestResetFailureStatusMappingIncludesInvalidScope(t *testing.T) {
	for reason, want := range map[string]int{
		"not_found":              http.StatusNotFound,
		"forbidden":              http.StatusForbidden,
		"scan_active":            http.StatusConflict,
		"reset_in_progress":      http.StatusConflict,
		"scope_conflict":         http.StatusConflict,
		"program_refresh_failed": http.StatusBadGateway,
		"no_eligible_assets":     http.StatusUnprocessableEntity,
		"invalid_scope":          http.StatusUnprocessableEntity,
		"reset_failed":           http.StatusInternalServerError,
	} {
		if got := resetFailureStatus(reason); got != want {
			t.Errorf("resetFailureStatus(%q)=%d, want %d", reason, got, want)
		}
	}
}

// GAP 7: every counter and timestamp the reset UPDATE claims to clear must be
// seeded non-zero first, so a stale UPDATE cannot pass by doing nothing.
func TestResetClearsCountersAndTimestamps(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-counters", "counters.example", f.memberID, true, true)
	if _, err := f.h.db.Exec(`UPDATE targets SET
		subdomain_count=42, alive_host_count=17, finding_count=9,
		last_scan_at='2026-01-01 01:02:03', monitor_last_run='2026-01-02 01:02:03',
		watch_last_run='2026-01-03 01:02:03', watch_fail_count=4,
		watch_root_index=5, watch_paused=1, watch_next_run='2099-01-01 00:00:00',
		watch_stagger_pending=0, quiet_until_first_run=0, quiet_set_at=NULL
		WHERE id='t-counters'`); err != nil {
		t.Fatal(err)
	}
	if rec := f.single(t, f.memberID, "t-counters", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var subdomains, alive, findings, fails, rootIndex, paused, stagger, quiet int
	var lastScan, monitorRun, watchRun, quietSet sql.NullString
	var next sql.NullString
	if err := f.h.db.QueryRow(`SELECT subdomain_count,alive_host_count,finding_count,last_scan_at,monitor_last_run,
		watch_last_run,watch_fail_count,watch_root_index,watch_paused,watch_next_run,watch_stagger_pending,
		quiet_until_first_run,quiet_set_at FROM targets WHERE id='t-counters'`).Scan(
		&subdomains, &alive, &findings, &lastScan, &monitorRun, &watchRun, &fails, &rootIndex,
		&paused, &next, &stagger, &quiet, &quietSet); err != nil {
		t.Fatal(err)
	}
	if subdomains != 0 || alive != 0 || findings != 0 || fails != 0 || rootIndex != 0 || paused != 0 || stagger != 1 || quiet != 1 {
		t.Errorf("counters survived reset: subdomains=%d alive=%d findings=%d fails=%d root=%d paused=%d stagger=%d quiet=%d",
			subdomains, alive, findings, fails, rootIndex, paused, stagger, quiet)
	}
	if lastScan.Valid || monitorRun.Valid || watchRun.Valid || !next.Valid {
		t.Errorf("timestamps survived reset: last_scan=%v monitor=%v watch=%v next=%v", lastScan, monitorRun, watchRun, next)
	}
	if !quietSet.Valid {
		t.Error("quiet_set_at was not stamped by the reset")
	}
}

// GAP 8: reset removes only the target's pending/failed Telegram outbox work.
func TestResetDropsTargetTelegramOutboxButKeepsOthers(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-outbox", "outbox.example", f.memberID, false, true)
	f.target(t, "t-outbox-other", "outbox-other.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO telegram_chats(id,chat_id,label) VALUES('chat-1','999001','unit')`); err != nil {
		t.Fatal(err)
	}
	insert := func(id, targetID, status, eventKey string) {
		t.Helper()
		if _, err := f.h.db.Exec(`INSERT INTO telegram_outbox(id,chat_entry_id,event_key,category,message,target_id,status)
			VALUES(?,?,'`+eventKey+`','monitoring','alert',?,?)`, id, "chat-1", targetID, status); err != nil {
			t.Fatal(err)
		}
	}
	insert("out-pending", "t-outbox", "pending", "reset:pending")
	insert("out-failed", "t-outbox", "failed", "reset:failed")
	insert("out-sent", "t-outbox", "sent", "reset:sent")
	insert("out-other", "t-outbox-other", "pending", "reset:other")

	if rec := f.single(t, f.memberID, "t-outbox", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, id := range []string{"out-pending", "out-failed"} {
		if n := countRows(t, f, `SELECT COUNT(*) FROM telegram_outbox WHERE id=?`, id); n != 0 {
			t.Errorf("%s survived reset: %d rows", id, n)
		}
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM telegram_outbox WHERE id='out-sent'`); n != 1 {
		t.Errorf("delivered row was removed: %d rows", n)
	}
	if n := countRows(t, f, `SELECT COUNT(*) FROM telegram_outbox WHERE id='out-other'`); n != 1 {
		t.Errorf("other target's pending row was removed: %d rows", n)
	}
}

// GAP 14: an admin-forced refresh that succeeds reports ok:true with exactly
// one refreshed program in the single-target response.
func TestAdminResetRefreshSuccessReportsOneProgram(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-admin-refresh", "admin-refresh.example", f.adminID, false, true)
	f.program(t, "prog-admin-refresh", "hackerone", "v0", []resetSeedAsset{
		{id: "old", identifier: "stale-admin-refresh.example", assetType: "domain", active: true, inScope: true, eligible: true},
	}, nil)
	f.linkProgram(t, "t-admin-refresh", "prog-admin-refresh", "v0")
	disableResetAutoSync(t, f, "t-admin-refresh")
	calls := installResetHackerOneStub(f, `{"data":{"team":{"structured_scopes":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
		{"id":"fresh","asset_identifier":"admin-refresh.example","asset_type":"DOMAIN","eligible_for_submission":true,"eligible_for_bounty":true}
	]}}}}`)

	rec := f.single(t, f.adminID, "t-admin-refresh", map[string]any{"refresh_program_cache": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin refresh reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			ID                string `json:"id"`
			Assets            int    `json:"assets"`
			RefreshedPrograms int    `json:"refreshed_programs"`
		} `json:"data"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if !env.Success || env.Error != "" || env.Data.ID != "t-admin-refresh" {
		t.Fatalf("unexpected success envelope: %+v body=%s", env, rec.Body.String())
	}
	if env.Data.RefreshedPrograms != 1 {
		t.Fatalf("refreshed_programs=%d, want 1", env.Data.RefreshedPrograms)
	}
	if env.Data.Assets != 1 || *calls != 1 {
		t.Fatalf("assets=%d provider calls=%d, want 1/1", env.Data.Assets, *calls)
	}
	var domain string
	if err := f.h.db.QueryRow(`SELECT domain FROM targets WHERE id='t-admin-refresh'`).Scan(&domain); err != nil {
		t.Fatal(err)
	}
	if domain != "admin-refresh.example" {
		t.Fatalf("domain=%q after refresh, want refreshed scope", domain)
	}
}

// Every field that a fresh bounty import writes must be present on the
// re-populated asset row, not just identifier/kind/type.
func TestResetAssetRowHasEveryFreshImportField(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-fields", "fields.example", f.adminID, false, true)
	f.program(t, "prog-fields", "hackerone", "v1", []resetSeedAsset{
		{id: "field-asset", identifier: "field.example", assetType: "domain",
			active: true, inScope: true, eligible: true, eligibleBounty: true,
			maxSeverity: "high", instruction: "test", rawHash: "hash-1"},
	}, nil)
	f.linkProgram(t, "t-fields", "prog-fields", "v0")
	if rec := f.single(t, f.adminID, "t-fields", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", rec.Code, rec.Body.String())
	}
	var name, value, kind, assetType, source, sourceID, approval, metadata, created, updated string
	var initial, monitor int
	if err := f.h.db.QueryRow(`SELECT name,value,kind,asset_type,source,source_id,approval_status,
		initial_import,monitor_enabled,metadata,created_at,updated_at
		FROM assets WHERE target_id='t-fields'`).Scan(&name, &value, &kind, &assetType, &source, &sourceID,
		&approval, &initial, &monitor, &metadata, &created, &updated); err != nil {
		t.Fatal(err)
	}
	if name != "field.example" || value != "field.example" || kind != "web" || assetType != "domain" ||
		source != "bounty:hackerone" || sourceID != "field-asset" || approval != "approved" ||
		initial != 1 || monitor != 1 || metadata == "" || created == "" || updated == "" {
		t.Fatalf("asset row mismatch: name=%q value=%q kind=%q type=%q source=%q/%q approval=%q initial=%d monitor=%d meta=%q times=%q/%q",
			name, value, kind, assetType, source, sourceID, approval, initial, monitor, metadata, created, updated)
	}
}

// The paused-task rejection must explicitly name the paused status, not rely
// on the word "running" that appears in every message template.
func TestSingleResetPausedTaskReportsPausedStatus(t *testing.T) {
	f := newResetFixture(t)
	f.target(t, "t-paused", "paused.example", f.memberID, false, true)
	if _, err := f.h.db.Exec(`INSERT INTO tasks(id,target_id,type,status) VALUES('paused-task','t-paused','full_scan','paused')`); err != nil {
		t.Fatal(err)
	}
	rec := f.single(t, f.memberID, "t-paused", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "paused") {
		t.Fatalf("paused status not reported: %s", rec.Body.String())
	}
}
