package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestWatchHTTPServicesFromDatabase(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('t1','example.com')`); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO http_services (id, target_id, url, status_code, title, server, technologies)
		VALUES ('h1','t1','https://a.example',403,'Forbidden','nginx','["react","jquery"]')`); err != nil {
		t.Fatalf("insert http service: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO subdomains (id, target_id, subdomain, is_alive)
		VALUES ('s1','t1','a.example',1)`); err != nil {
		t.Fatalf("insert subdomain: %v", err)
	}

	httpSnap, err := batchWatchHTTPServices(ctx, s.db, "t1")
	if err != nil {
		t.Fatalf("batchWatchHTTPServices: %v", err)
	}
	got, ok := httpSnap["a.example"]
	if !ok || got.URL != "https://a.example" || got.StatusCode != 403 || got.Title != "Forbidden" || got.Server != "nginx" || got.Technologies != "jquery, react" {
		t.Fatalf("batch http snapshot = %+v", got)
	}

	svc := watchHTTPServiceForHost(ctx, s.db, "t1", "a.example")
	if svc.URL != "https://a.example" || svc.StatusCode != 403 || svc.Title != "Forbidden" || svc.Technologies != "jquery, react" {
		t.Fatalf("watchHTTPServiceForHost = %+v", svc)
	}
	if unknown := watchHTTPServiceForHost(ctx, s.db, "t1", "unknown.example"); unknown.URL != "" {
		t.Fatalf("unknown host service = %+v, want empty", unknown)
	}
}

func TestPruneWatchChangeRowsUsesGlobalWindow(t *testing.T) {
	s := newTestScheduler(t)
	s.cfg.WatchChangesRetentionDays = 1
	if _, err := s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('t1','example.com')`); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	insert := func(id, detected string) {
		if _, err := s.db.Exec(`INSERT INTO watch_round_changes
			(id,target_id,task_id,url,change_type,old_value,new_value,severity,metadata,detected_at)
			VALUES (?,?,?,?,?,?,?,?,?,?)`, id, "t1", "round-1", "https://a.example",
			"status_change", "old", "new", "medium", "{}", detected); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	insert("old", time.Now().AddDate(0, 0, -10).UTC().Format("2006-01-02 15:04:05"))
	insert("new", time.Now().UTC().Format("2006-01-02 15:04:05"))

	s.pruneWatchChangeRows()

	var ids []string
	rows, err := s.db.Query(`SELECT id FROM watch_round_changes ORDER BY id`)
	if err != nil {
		t.Fatalf("query rows: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan id: %v", err)
		}
		ids = append(ids, id)
	}
	if len(ids) != 1 || ids[0] != "new" {
		t.Fatalf("remaining ids = %v, want [new]", ids)
	}
}

func TestEmitWatchNewHostsBaselineMarksWithoutFeedRows(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('t1','example.com')`); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	stmts := []string{
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','a.example','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','b.example','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at) VALUES ('t1','never-alive.example','2026-01-01 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-a','t1','a.example',1)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-b','t1','b.example',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}

	// No other finished watch_scan task: this round is the baseline.
	got := s.emitWatchNewHosts(ctx, "round-1", "t1")
	if len(got) != 0 {
		t.Fatalf("baseline emitted %+v, want no events", got)
	}

	var pending int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='t1'
		AND first_alive_at IS NOT NULL AND announced_at IS NULL`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending alive hosts = %d, err = %v, want 0", pending, err)
	}
	var marked int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='t1'
		AND host='never-alive.example' AND announced_at IS NOT NULL`).Scan(&marked); err != nil || marked != 0 {
		t.Fatalf("baseline marked never-alive host: count = %d, err = %v", marked, err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_round_changes`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("baseline feed rows = %d, err = %v, want 0", rows, err)
	}
}

func TestEmitWatchNewHostsEmitsOnceAndMarksAnnounced(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('t1','example.test')`,
		// A previous finished round makes the current round a non-baseline.
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','t1','watch_scan','finished',1,'[]',1)`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','a.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','never-alive.example.test','2026-01-01 00:00:00',NULL)`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','offline.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at,announced_at) VALUES ('t1','announced.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00','2026-01-03 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-a','t1','a.example.test',1)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-never','t1','never-alive.example.test',1)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-offline','t1','offline.example.test',0)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-announced','t1','announced.example.test',1)`,
		`INSERT INTO http_services (id,target_id,url,status_code,title,server,technologies)
			VALUES ('h1','t1','https://a.example.test',200,'OK','nginx','["react"]')`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-1", "t1")
	if len(got) != 1 {
		t.Fatalf("emitted %d events, want 1: %+v", len(got), got)
	}
	c := got[0]
	if c.ChangeType != "new_subdomain" || c.NewValue != "1 new host(s)" || c.Severity != "medium" {
		t.Fatalf("event = %+v, want medium new_subdomain for 1 new host", c)
	}
	if c.URL != "" {
		t.Errorf("event url = %q, want empty on consolidated row", c.URL)
	}
	var meta struct {
		Hosts   []string               `json:"hosts"`
		Source  string                 `json:"source"`
		Total   int                    `json:"total"`
		Entries []newHostMetadataEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(c.Metadata), &meta); err != nil {
		t.Fatalf("metadata is not JSON: %v", err)
	}
	if len(meta.Hosts) != 1 || meta.Hosts[0] != "a.example.test" {
		t.Errorf("metadata hosts = %+v, want [a.example.test]", meta)
	}
	if meta.Source != "watch" || meta.Total != 1 || len(meta.Entries) != 1 {
		t.Fatalf("metadata = %+v, want source=watch total=1 entries=1", meta)
	}
	if meta.Entries[0].Status != 200 || meta.Entries[0].Severity != "medium" || meta.Entries[0].URL != "https://a.example.test" {
		t.Errorf("entry = %+v, want status=200 severity=medium url=https://a.example.test", meta.Entries[0])
	}
	// The event row and the announced marker are written together.
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_round_changes WHERE target_id='t1'
		AND task_id='round-1' AND change_type='new_subdomain'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("feed rows = %d, err = %v, want 1", count, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='t1'
		AND host='a.example.test' AND announced_at IS NOT NULL`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("announced live host count = %d, err = %v, want 1", count, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='t1'
		AND host='offline.example.test' AND announced_at IS NULL`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("offline host unannounced count = %d, err = %v, want 1", count, err)
	}

	// A second round must not announce the same host twice.
	again := s.emitWatchNewHosts(ctx, "round-2", "t1")
	if len(again) != 0 {
		t.Fatalf("second round emitted %+v, want no events", again)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_round_changes WHERE target_id='t1'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("feed rows after second round = %d, err = %v, want 1", count, err)
	}
}

func TestEmitWatchNewHostsSkipsWildcardScopePatterns(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('t1','example.test')`,
		`INSERT INTO bounty_programs (id, provider, external_id, handle, name) VALUES ('p1','hackerone','p1','p1','P1')`,
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','t1','watch_scan','finished',1,'[]',1)`,
		// The bad row a wildcard asset used to create in the seed loop.
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','*.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-wild','t1','*.example.test',1)`,
		// A real host must still be announced.
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','a.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-a','t1','a.example.test',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-1", "t1")
	if len(got) != 1 || got[0].NewValue != "1 new host(s)" {
		t.Fatalf("emitted %+v, want one consolidated event for a.example.test", got)
	}
	var feedRows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_round_changes WHERE target_id='t1'
		AND (new_value LIKE '%*%' OR metadata LIKE '%*.example.test%')`).Scan(&feedRows); err != nil || feedRows != 0 {
		t.Fatalf("wildcard feed rows = %d, err = %v, want 0", feedRows, err)
	}
	var wildcardPending int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='t1'
		AND host='*.example.test' AND announced_at IS NULL`).Scan(&wildcardPending); err != nil || wildcardPending != 0 {
		t.Fatalf("wildcard row left pending = %d, err = %v, want 0", wildcardPending, err)
	}
}

func TestEmitWatchNewHostsGroupsIdenticalFingerprints(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('t1','example.test')`,
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','t1','watch_scan','finished',1,'[]',1)`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','a.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES ('t1','b.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-a','t1','a.example.test',1)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-b','t1','b.example.test',1)`,
		`INSERT INTO http_services (id,target_id,url,status_code,title,server)
			VALUES ('h1','t1','https://a.example.test',200,'OK','nginx')`,
		`INSERT INTO http_services (id,target_id,url,status_code,title,server)
			VALUES ('h2','t1','https://b.example.test',403,'Forbidden','cloudflare')`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-1", "t1")
	if len(got) != 1 {
		t.Fatalf("emitted %d events, want one consolidated event: %+v", len(got), got)
	}
	var meta struct {
		Hosts   []string               `json:"hosts"`
		Total   int                    `json:"total"`
		Entries []newHostMetadataEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(got[0].Metadata), &meta); err != nil {
		t.Fatalf("metadata is not JSON: %v", err)
	}
	if len(meta.Hosts) != 2 || meta.Hosts[0] != "a.example.test" || meta.Hosts[1] != "b.example.test" || meta.Total != 2 {
		t.Fatalf("grouped hosts = %+v, want [a.example.test b.example.test] with total 2", meta)
	}
	if len(meta.Entries) != 2 || meta.Entries[0].Status != 200 || meta.Entries[1].Status != 403 {
		t.Fatalf("entries = %+v, want [a.example.test:200, b.example.test:403]", meta.Entries)
	}
}

func TestPruneOrphanChangeSeen(t *testing.T) {
	s := newTestScheduler(t)
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('t1','example.com')`,
		`INSERT INTO bounty_programs (id, provider, external_id, handle, name) VALUES ('p1','hackerone','p1','p1','P1')`,
		`INSERT INTO tasks (id, target_id, type, status, priority, modules, total)
			VALUES ('round-1','t1','watch_scan','finished',1,'[]',2)`,
		`INSERT INTO monitoring_changes (id,target_id,url,change_type,detected_at)
			VALUES ('mc-1','t1','https://a.example','status_change','` + now + `')`,
		`INSERT INTO watch_round_changes
			(id,target_id,task_id,url,change_type,old_value,new_value,severity,metadata,detected_at)
			VALUES ('wc-1','t1','round-1','https://a.example','new_subdomain','','a.example','medium','{}','` + now + `')`,
		`INSERT INTO watch_scope_events (id,target_id,identifier,event_type,detected_at)
			VALUES ('we-1','t1','a.example','landed','` + now + `')`,
		`INSERT INTO bounty_scope_events (id,target_id,program_id,event_type,identifier,detected_at)
			VALUES ('be-1','t1','p1','rule_added','a.example','` + now + `')`,
		`INSERT INTO notifications (id,target_id,type,title,created_at)
			VALUES ('n-1','t1','watch_failed','Round failed','` + now + `')`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	for _, id := range []string{"mc-1", "wc-1", "we-1", "be-1", "n-1", "dead-1"} {
		if _, err := s.db.Exec(`INSERT INTO change_seen (change_id,user_id,seen_at) VALUES (?,1,?)`, id, now); err != nil {
			t.Fatalf("insert seen %s: %v", id, err)
		}
	}

	s.pruneOrphanChangeSeen()

	var ids []string
	rows, err := s.db.Query(`SELECT change_id FROM change_seen ORDER BY change_id`)
	if err != nil {
		t.Fatalf("query seen: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan seen: %v", err)
		}
		ids = append(ids, id)
	}
	want := []string{"be-1", "mc-1", "n-1", "wc-1", "we-1"}
	if len(ids) != len(want) {
		t.Fatalf("remaining ids = %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("remaining ids = %v, want %v", ids, want)
		}
	}
}

func TestFinishPhaseCancelsPhaseContext(t *testing.T) {
	s := newTestScheduler(t)
	modCtx, finish := s.beginPhase(context.Background(), "task-phase-cancel", time.Minute)
	if err := modCtx.Err(); err != nil {
		t.Fatalf("phase context already done before finish: %v", err)
	}
	_, _ = finish()
	if err := modCtx.Err(); err == nil {
		t.Fatal("finishPhase must cancel the phase context")
	}
}

func TestShouldWriteWatchDiffGates(t *testing.T) {
	if !shouldWriteWatchDiff(watchScanType, false, false, nil, nil, true) {
		t.Fatal("clean watch phase must write a diff")
	}
	// Reading modCtx.Err() after finishPhase returns context.Canceled. The gate
	// must reject that value so it never silently drops a clean diff.
	if shouldWriteWatchDiff(watchScanType, false, false, nil, context.Canceled, true) {
		t.Fatal("cancelled phase context must not write a diff")
	}
	if shouldWriteWatchDiff("monitor_watch", false, false, nil, nil, true) {
		t.Fatal("monitor_watch must not write a watch diff")
	}
	if shouldWriteWatchDiff(watchScanType, true, false, nil, nil, true) {
		t.Fatal("skipped phase must not write a diff")
	}
	if shouldWriteWatchDiff(watchScanType, false, true, nil, nil, true) {
		t.Fatal("timed-out phase must not write a diff")
	}
	if shouldWriteWatchDiff(watchScanType, false, false, context.Canceled, nil, true) {
		t.Fatal("failed phase must not write a diff")
	}
	if shouldWriteWatchDiff(watchScanType, false, false, nil, nil, false) {
		t.Fatal("missing snapshots must not write a diff")
	}
}

func TestWatchHTTPServiceForHostMatchesExactHost(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	_, _ = s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('exact-t','example.test')`)
	_, _ = s.db.Exec(`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
		('s-a','exact-t','a.example.test',1), ('s-b','exact-t','a.example.test.evil.test',1)`)
	_, _ = s.db.Exec(`INSERT INTO http_services (id,target_id,subdomain_id,url,status_code,title)
		VALUES ('h-a','exact-t','s-a','https://a.example.test/',200,'Good'),
		       ('h-b','exact-t','s-b','https://a.example.test.evil.test/',403,'Impostor')`)

	got := watchHTTPServiceForHost(ctx, s.db, "exact-t", "a.example.test")
	if got.URL != "https://a.example.test/" || got.StatusCode != 200 || got.Title != "Good" {
		t.Fatalf("service = %+v, want the exact host's service", got)
	}
	other := watchHTTPServiceForHost(ctx, s.db, "exact-t", "a.example.test.evil.test")
	if other.URL != "https://a.example.test.evil.test/" || other.StatusCode != 403 {
		t.Fatalf("service = %+v, want the overlapping host's own service", other)
	}
}

func TestEmitWatchNewHostsManualProjectUsesProjectScope(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('manual-t','example.test')`,
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','manual-t','watch_scan','finished',1,'[]',1)`,
		`INSERT INTO assets (id,target_id,value,asset_type,approval_status) VALUES ('a-in','manual-t','in.example.test','domain','approved')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES
			('manual-t','in.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00'),
			('manual-t','out.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('s-in','manual-t','in.example.test',1), ('s-out','manual-t','out.example.test',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-2", "manual-t")
	if len(got) != 1 {
		t.Fatalf("events = %+v, want one consolidated event", got)
	}
	var meta struct {
		Hosts   []string               `json:"hosts"`
		Entries []newHostMetadataEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(got[0].Metadata), &meta); err != nil {
		t.Fatal(err)
	}
	if len(meta.Hosts) != 1 || meta.Hosts[0] != "in.example.test" || len(meta.Entries) != 1 {
		t.Fatalf("metadata = %+v, want only in-scope host in.example.test", meta)
	}
	var outAnnounced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='manual-t' AND host='out.example.test' AND announced_at IS NOT NULL`).Scan(&outAnnounced); err != nil || outAnnounced != 1 {
		t.Fatalf("out-of-scope host announced_at count=%d err=%v, want 1", outAnnounced, err)
	}
}

func TestWatchHTTPServiceSkipsStatusZeroAndPrefersHTTPS(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	_, _ = s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('svc-t','example.test')`)
	_, _ = s.db.Exec(`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES ('s-svc','svc-t','a.example.test',1)`)
	_, _ = s.db.Exec(`INSERT INTO http_services (id,target_id,subdomain_id,url,status_code,title)
		VALUES ('h-zero','svc-t','s-svc','https://a.example.test/old',0,'Seed'),
		       ('h-plain','svc-t',NULL,'http://a.example.test/',200,'HTTP'),
		       ('h-secure','svc-t',NULL,'https://a.example.test/',200,'HTTPS')`)
	got := watchHTTPServiceForHost(ctx, s.db, "svc-t", "a.example.test")
	if got.URL != "https://a.example.test/" || got.Title != "HTTPS" {
		t.Fatalf("service = %+v, want the https 200 row", got)
	}
}

func TestBatchWatchHTTPServicesExactHostAndHTTPSPreference(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('batch-t','example.test')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('s-a','batch-t','a.example.test',1),
			('s-b','batch-t','a.example.test.evil.test',1)`,
		`INSERT INTO http_services (id,target_id,subdomain_id,url,status_code,title,technologies) VALUES
			('h-zero','batch-t','s-a','https://a.example.test/old',0,'Seed','[]'),
			('h-plain','batch-t','s-a','http://a.example.test/',200,'HTTP','["nginx"]'),
			('h-secure','batch-t',NULL,'https://a.example.test:8443/',200,'HTTPS','["react","jquery"]'),
			('h-evil','batch-t','s-b','https://a.example.test.evil.test/',403,'Impostor','[]')`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got, err := batchWatchHTTPServices(ctx, s.db, "batch-t")
	if err != nil {
		t.Fatalf("batchWatchHTTPServices: %v", err)
	}
	a := got["a.example.test"]
	if a.URL != "https://a.example.test:8443/" || a.Title != "HTTPS" || a.Technologies != "jquery, react" {
		t.Fatalf("a.example.test service = %+v, want https 200 row", a)
	}
	evil := got["a.example.test.evil.test"]
	if evil.URL != "https://a.example.test.evil.test/" || evil.StatusCode != 403 || evil.Title != "Impostor" {
		t.Fatalf("a.example.test.evil.test service = %+v, want impostor 403 row", evil)
	}
	if _, ok := got["missing.example.test"]; ok {
		t.Fatalf("unexpected entry for missing host")
	}
}

func TestEmitWatchNewHostsSkipsDeadHosts(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('dead-t','example.test')`,
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','dead-t','watch_scan','finished',1,'[]',1)`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES
			('dead-t','dead.example.test','2026-01-01 00:00:00',CURRENT_TIMESTAMP),
			('dead-t','live.example.test','2026-01-01 00:00:00',CURRENT_TIMESTAMP)`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('s-dead','dead-t','dead.example.test',0),
			('s-live','dead-t','live.example.test',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	got := s.emitWatchNewHosts(ctx, "round-1", "dead-t")
	if len(got) != 1 || got[0].NewValue != "1 new host(s)" {
		t.Fatalf("events = %+v, want consolidated event for live.example.test", got)
	}
	var liveAnnounced, deadUnannounced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='dead-t' AND host='live.example.test' AND announced_at IS NOT NULL`).Scan(&liveAnnounced); err != nil {
		t.Fatal(err)
	}
	if liveAnnounced != 1 {
		t.Fatalf("live host announced = %d, want 1", liveAnnounced)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='dead-t' AND host='dead.example.test' AND announced_at IS NULL`).Scan(&deadUnannounced); err != nil {
		t.Fatal(err)
	}
	if deadUnannounced != 1 {
		t.Fatalf("dead host unannounced = %d, want 1 (must remain NULL)", deadUnannounced)
	}
}

func TestEmitWatchNewHostsBaselineFallbackAfterTaskPrune(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('prune-t','example.test')`,
		// No finished tasks remain (e.g. pruned after 90 days), but prior
		// watch_hosts already have announced_at set from earlier rounds.
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at,announced_at) VALUES
			('prune-t','old.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00','2026-01-03 00:00:00')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES
			('prune-t','new.example.test','2026-04-01 00:00:00','2026-04-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('s-old','prune-t','old.example.test',1),
			('s-new','prune-t','new.example.test',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-after-prune", "prune-t")
	if len(got) != 1 || got[0].NewValue != "1 new host(s)" {
		t.Fatalf("events = %+v, want one consolidated event for new.example.test", got)
	}
	var announced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='prune-t' AND host='new.example.test' AND announced_at IS NOT NULL`).Scan(&announced); err != nil {
		t.Fatal(err)
	}
	if announced != 1 {
		t.Fatalf("announced new.example.test = %d, want 1", announced)
	}
}

func TestEmitWatchNewHostsRanksInScopeAheadOfOutOfScope(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO targets (id, domain) VALUES ('rank-t','example.test')`); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
		VALUES ('round-0','rank-t','watch_scan','finished',1,'[]',1)`); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO assets (id,target_id,value,asset_type,approval_status)
		VALUES ('a-in','rank-t','in.example.test','domain','approved')`); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	// 20 out-of-scope hosts with rich 200-OK HTTP services (high score, unique fingerprints).
	for i := 1; i <= 20; i++ {
		host := fmt.Sprintf("out-%02d.example.test", i)
		if _, err := s.db.Exec(`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at)
			VALUES ('rank-t',?,'2026-01-01 00:00:00','2026-01-02 00:00:00')`, host); err != nil {
			t.Fatalf("insert out watch_host %d: %v", i, err)
		}
		if _, err := s.db.Exec(`INSERT INTO subdomains (id,target_id,subdomain,is_alive)
			VALUES (?,'rank-t',?,1)`, fmt.Sprintf("s-out-%02d", i), host); err != nil {
			t.Fatalf("insert out subdomain %d: %v", i, err)
		}
		if _, err := s.db.Exec(`INSERT INTO http_services (id,target_id,url,status_code,title,server,technologies)
			VALUES (?,'rank-t',?,200,?,'nginx','["react"]')`,
			fmt.Sprintf("h-out-%02d", i), "https://"+host, fmt.Sprintf("Out Title %02d", i)); err != nil {
			t.Fatalf("insert out http_service %d: %v", i, err)
		}
	}
	// 1 in-scope host with no HTTP service (lower raw score than the 20 out-of-scope hosts).
	if _, err := s.db.Exec(`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at)
		VALUES ('rank-t','in.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`); err != nil {
		t.Fatalf("insert in watch_host: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO subdomains (id,target_id,subdomain,is_alive)
		VALUES ('s-in','rank-t','in.example.test',1)`); err != nil {
		t.Fatalf("insert in subdomain: %v", err)
	}

	got := s.emitWatchNewHosts(ctx, "round-1", "rank-t")
	if len(got) != 1 {
		t.Fatalf("events count = %d, want 1 consolidated event for in-scope host only", len(got))
	}
	var meta struct {
		Hosts []string `json:"hosts"`
		Total int      `json:"total"`
	}
	if err := json.Unmarshal([]byte(got[0].Metadata), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Total != 1 || len(meta.Hosts) != 1 || meta.Hosts[0] != "in.example.test" {
		t.Fatalf("metadata = %+v, want only in.example.test", meta)
	}
	var unannounced int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_hosts WHERE target_id='rank-t' AND announced_at IS NULL`).Scan(&unannounced); err != nil || unannounced != 0 {
		t.Fatalf("unannounced watch_hosts=%d err=%v, want 0 (out-of-scope rows must also be marked announced)", unannounced, err)
	}
}

func TestEmitWatchNewHostsNotificationMetadata(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	stmts := []string{
		`INSERT INTO targets (id, domain) VALUES ('meta-t','example.test')`,
		`INSERT INTO tasks (id,target_id,type,status,priority,modules,total)
			VALUES ('round-0','meta-t','watch_scan','finished',1,'[]',1)`,
		`INSERT INTO assets (id,target_id,value,asset_type,approval_status)
			VALUES ('a-1','meta-t','app.example.test','domain','approved')`,
		`INSERT INTO watch_hosts (target_id,host,first_seen_at,first_alive_at) VALUES
			('meta-t','app.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00'),
			('meta-t','other.example.test','2026-01-01 00:00:00','2026-01-02 00:00:00')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('s-app','meta-t','app.example.test',1),
			('s-other','meta-t','other.example.test',1)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	got := s.emitWatchNewHosts(ctx, "round-meta", "meta-t")
	if len(got) == 0 {
		t.Fatal("expected watch new_host events")
	}

	var metaRaw, severity, changeID, title string
	if err := s.db.QueryRow(`SELECT COALESCE(metadata,''), COALESCE(severity,''), COALESCE(change_id,''), COALESCE(title,'')
		FROM notifications WHERE target_id='meta-t' AND type='new_host'`).Scan(&metaRaw, &severity, &changeID, &title); err != nil {
		t.Fatalf("query new_host notification: %v", err)
	}
	if severity != "low" || title != "New hosts" || changeID == "" {
		t.Fatalf("notification severity=%q title=%q change_id=%q, want low / New hosts / non-empty", severity, title, changeID)
	}
	var meta struct {
		Source   string                 `json:"source"`
		ChangeID string                 `json:"change_id"`
		Hosts    []string               `json:"hosts"`
		Total    int                    `json:"total"`
		TaskID   string                 `json:"task_id"`
		Entries  []newHostMetadataEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(metaRaw), &meta); err != nil {
		t.Fatalf("unmarshal metadata %q: %v", metaRaw, err)
	}
	if meta.Source != "watch" || meta.ChangeID != changeID {
		t.Errorf("metadata.source=%q change_id=%q, want watch / %q", meta.Source, meta.ChangeID, changeID)
	}
	if len(meta.Hosts) != 1 || meta.Hosts[0] != "app.example.test" || len(meta.Entries) != 1 {
		t.Errorf("metadata.hosts/entries = %+v, want [app.example.test]", meta)
	}
	if meta.Total != 1 || meta.TaskID != "round-meta" {
		t.Errorf("metadata total/task_id = %d/%q, want 1/round-meta", meta.Total, meta.TaskID)
	}
}

func TestEmitDeepNewHostsConsolidated(t *testing.T) {
	s := newTestScheduler(t)
	ctx := context.Background()
	for _, stmt := range []string{
		`INSERT INTO targets (id, domain, name) VALUES ('deep-t','example.test','Example Prog')`,
		`INSERT INTO subdomains (id,target_id,subdomain,is_alive) VALUES
			('sd-old','deep-t','old.example.test',1),
			('sd-1','deep-t','api.example.test',1),
			('sd-2','deep-t','cdn.example.test',1)`,
		`INSERT INTO http_services (id,target_id,subdomain_id,url,status_code,title,server) VALUES
			('hs-1','deep-t','sd-1','https://api.example.test',200,'API','envoy'),
			('hs-2','deep-t','sd-2','https://cdn.example.test',403,'Blocked','cloudflare')`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}

	s.emitDeepNewHosts(ctx, "deep-task-1", "deep-t", "Example Prog", map[string]bool{"old.example.test": true})

	var id, changeID, title, body, severity, metaRaw string
	if err := s.db.QueryRow(`SELECT id, COALESCE(change_id,''), title, body, severity, COALESCE(metadata,'')
		FROM notifications WHERE target_id='deep-t' AND type='new_host'`).Scan(&id, &changeID, &title, &body, &severity, &metaRaw); err != nil {
		t.Fatalf("query deep new_host notification: %v", err)
	}
	if id == "" || changeID != id || title != "New hosts" || severity != "medium" {
		t.Fatalf("notif id=%q change_id=%q title=%q severity=%q", id, changeID, title, severity)
	}
	var meta struct {
		Source   string                 `json:"source"`
		ChangeID string                 `json:"change_id"`
		TaskID   string                 `json:"task_id"`
		Total    int                    `json:"total"`
		Hosts    []string               `json:"hosts"`
		Entries  []newHostMetadataEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(metaRaw), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Source != "deep" || meta.ChangeID != id || meta.TaskID != "deep-task-1" || meta.Total != 2 {
		t.Fatalf("meta = %+v, want source=deep change_id=%q task_id=deep-task-1 total=2", meta, id)
	}
	if len(meta.Entries) != 2 || meta.Entries[0].Host != "api.example.test" || meta.Entries[0].Status != 200 || meta.Entries[1].Host != "cdn.example.test" || meta.Entries[1].Status != 403 {
		t.Fatalf("entries = %+v, want api(200) then cdn(403)", meta.Entries)
	}
}
