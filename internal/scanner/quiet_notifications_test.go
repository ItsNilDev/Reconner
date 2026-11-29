package scanner

import (
	"context"
	"testing"
)

// A quiet target records discoveries but persists no bell row. Once the flag
// is cleared the same insert path is normal.
func TestNotifyWithIdentitySuppressesBellWhenQuiet(t *testing.T) {
	db := newMonitorTestDB(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('quiet-n','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}

	id := notifyWithIdentity(db, "quiet-n", "new_host", "title", "body", "/targets/quiet-n", "medium", "{}", "change-1", "", "body")
	if id != "" {
		t.Fatalf("quiet insert returned id %q, want empty", id)
	}
	var notifCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-n'`).Scan(&notifCount)
	if notifCount != 0 {
		t.Fatalf("quiet target has %d notifications, want 0", notifCount)
	}

	if _, err := db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='quiet-n'`); err != nil {
		t.Fatal(err)
	}
	InvalidateQuietCache("quiet-n")
	id = notifyWithIdentity(db, "quiet-n", "new_host", "title", "body", "/targets/quiet-n", "medium", "{}", "change-2", "", "body")
	if id == "" {
		t.Fatal("notification after quiet was cleared")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-n'`).Scan(&notifCount)
	if notifCount != 1 {
		t.Fatalf("post-quiet notification count = %d, want 1", notifCount)
	}
}

// The 24h TTL is the fallback for projects that never run an automatic round.

// A monitoring change is still recorded during a quiet round; only its bell
// row and notification_created broadcast are suppressed.
func TestInsertChangeTxQuietSuppressesBellButKeepsChange(t *testing.T) {
	db := newMonitorTestDB(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('quiet-m','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := insertChangeTx(ctx, tx, "quiet-m", "https://example.test/a", "http_change",
		"status=403 title=old", "status=200 title=new", "medium")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !rec.alertable || rec.notified {
		t.Fatalf("rec = %+v, want alertable change with notified=false", rec)
	}
	var changes, notifs int
	_ = db.QueryRow(`SELECT COUNT(*) FROM monitoring_changes WHERE target_id='quiet-m'`).Scan(&changes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-m'`).Scan(&notifs)
	if changes != 1 || notifs != 0 {
		t.Fatalf("changes=%d notifications=%d, want 1/0", changes, notifs)
	}
	var broadcasts []string
	s := &MonitorScanner{db: db, broadcast: func(event string, _ any) { broadcasts = append(broadcasts, event) }}
	s.broadcastRecordedChanges("quiet-m", []monitorRecordedChange{rec})
	for _, event := range broadcasts {
		if event == "notification_created" {
			t.Fatalf("quiet round broadcast %q", event)
		}
	}
}

// The subdomain new-host path follows the same rule as the monitor paths: the
// discovered host stays in the DB, but neither the bell row nor the
// notification_created feed event is emitted while the reset quiet window is
// active. The positive control proves the hook really emits once quiet clears.
func TestSubdomainNewHostQuietSuppressesBellButKeepsSubdomain(t *testing.T) {
	db := newMonitorTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('quiet-sub','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ id, name string }{
		{"known-host", "older.example.test"},
		{"new-host", "new.example.test"},
	} {
		if _, err := db.Exec(`INSERT INTO subdomains(id,target_id,subdomain,source)
			VALUES(?,?,?,'dns')`, row.id, "quiet-sub", row.name); err != nil {
			t.Fatal(err)
		}
	}
	before := map[string]bool{"older.example.test": true}

	var broadcasts []string
	var payloads []map[string]any
	s := &SubdomainScanner{db: db, broadcast: func(event string, data any) {
		broadcasts = append(broadcasts, event)
		if m, ok := data.(map[string]any); ok {
			payloads = append(payloads, m)
		}
	}}

	if !NotificationsQuiet(ctx, db, "quiet-sub") {
		t.Fatal("expected an active quiet window")
	}
	s.notifyNewHosts(ctx, "quiet-sub", "example.test", before)

	var notifs int
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-sub'`).Scan(&notifs)
	if notifs != 0 {
		t.Fatalf("quiet new-host round wrote %d notifications, want 0", notifs)
	}
	for _, event := range broadcasts {
		if event == "notification_created" {
			t.Fatal("quiet new-host round broadcast notification_created")
		}
	}
	var kept int
	_ = db.QueryRow(`SELECT COUNT(*) FROM subdomains WHERE target_id='quiet-sub' AND subdomain='new.example.test'`).Scan(&kept)
	if kept != 1 {
		t.Fatalf("quiet round dropped its discovered subdomain row: rows=%d", kept)
	}

	// Once the flag is cleared, the same path raises a bell row and one feed
	// event so a suppressed hook cannot pass by being a no-op.
	if _, err := db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='quiet-sub'`); err != nil {
		t.Fatal(err)
	}
	InvalidateQuietCache("quiet-sub")
	if _, err := db.Exec(`INSERT INTO subdomains(id,target_id,subdomain,source)
		VALUES('new-host-2','quiet-sub','second.example.test','dns')`); err != nil {
		t.Fatal(err)
	}
	broadcasts, payloads = nil, nil
	s.notifyNewHosts(ctx, "quiet-sub", "example.test", before)

	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-sub' AND type='new_host'`).Scan(&notifs)
	if notifs != 1 {
		t.Fatalf("post-quiet new_host notifications = %d, want 1", notifs)
	}
	newHostBroadcasts := 0
	for i, event := range broadcasts {
		if event != "notification_created" {
			continue
		}
		newHostBroadcasts++
		if payloads[i]["type"] != "new_host" {
			t.Fatalf("post-quiet broadcast payload = %v, want new_host", payloads[i])
		}
	}
	if newHostBroadcasts != 1 {
		t.Fatalf("post-quiet notification_created broadcasts = %d, want 1", newHostBroadcasts)
	}
}

// The HTTP observation path follows the same rule: baseline and change rows
// advance, but no bell row and no notification_created event are emitted.
func TestRecordObservationQuietSuppressesBellButKeepsChange(t *testing.T) {
	db := newMonitorTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('quiet-h','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	serviceURL := "https://example.test/admin"
	if err := upsertObservationBaseline(ctx, db, "quiet-h", serviceURL, ObservationDeep,
		200, "Old", "srv", "[]", "", "old-hash"); err != nil {
		t.Fatal(err)
	}
	var broadcasts []string
	s := &HTTPScanner{db: db, broadcast: func(event string, _ any) { broadcasts = append(broadcasts, event) }}
	if _, err := s.recordObservationWithEffectiveStatus(ctx, HTTPObservation{
		TargetID: "quiet-h", URL: serviceURL, Type: ObservationDeep,
		StatusCode: 403, Title: "New", Server: "srv", Technologies: "[]", BodyHash: "new-hash",
	}); err != nil {
		t.Fatal(err)
	}
	var changes, notifs int
	_ = db.QueryRow(`SELECT COUNT(*) FROM monitoring_changes WHERE target_id='quiet-h'`).Scan(&changes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='quiet-h'`).Scan(&notifs)
	if changes == 0 || notifs != 0 {
		t.Fatalf("changes=%d notifications=%d, want >=1/0", changes, notifs)
	}
	for _, event := range broadcasts {
		if event == "notification_created" {
			t.Fatalf("quiet observation broadcast %q", event)
		}
	}
}

// A failed suppression lookup must fail open: an extra alert is preferable to
// silently dropping a real finding when the database is unavailable.
