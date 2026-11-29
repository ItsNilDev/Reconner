package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/recon-platform/internal/bounty"
	"github.com/recon-platform/internal/scanner"
)

// monitorNotifier records the two notification paths broadcastAndScore can
// reach for a non-finding event. It keeps the rest of the Notifier interface as
// no-ops so the tests exercise only the scheduler's decision.
type monitorNotifier struct {
	monitorChanges int
	httpStatuses   int
	newVulns       int
}

func (n *monitorNotifier) NotifyScanStarted(string, string, string) {}
func (n *monitorNotifier) NotifyPhaseFinished(string, string, string, string, string, time.Duration, int, int) {
}
func (n *monitorNotifier) NotifyScanFinished(string, string, string, string, time.Duration, map[string]int) {
}
func (n *monitorNotifier) NotifyNewVuln(string, string, string, string, string, string, string) {
	n.newVulns++
}
func (n *monitorNotifier) NotifyMonitorChange(string, string, string, string, string, string, string, ...string) {
	n.monitorChanges++
}
func (n *monitorNotifier) NotifyHTTPStatus(string, string, string, string, string, string, string, string) {
	n.httpStatuses++
}
func (n *monitorNotifier) NotifyProgramScope(string, string, string, string, string, string) {}
func (n *monitorNotifier) NotifyWatchScanStarted(string, string, string)                     {}
func (n *monitorNotifier) NotifyWatchScanFinished(string, string, string, string, time.Duration, map[string]int, string) {
}
func (n *monitorNotifier) NotifyNewHosts(string, string, []string, string) {}

// broadcastAndScore is the single scheduler fan-out point. During a reset's
// quiet window it must still broadcast to the UI but must NOT enqueue Telegram
// work for a notification_created event (and must not derive a second event
// from a finding). clearTargetQuiet restores both paths.
func TestBroadcastAndScoreQuietSuppressesNotificationFanout(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('sched-quiet','quiet.example',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	n := &monitorNotifier{}
	s.SetNotifier(n)

	event := map[string]any{
		"target_id": "sched-quiet", "type": "http_change", "change_id": "quiet-change",
		"old_value": "old", "new_value": "new", "url": "https://quiet.example",
	}
	s.broadcastAndScore("notification_created", event)
	if n.monitorChanges != 0 || n.httpStatuses != 0 {
		t.Fatalf("quiet notification_created reached Telegram: monitor=%d status=%d", n.monitorChanges, n.httpStatuses)
	}

	// The finding path is quiet too: no derived bell row and no Telegram alert.
	if _, err := s.db.Exec(`INSERT INTO vuln_findings(id,target_id,type,url,severity)
		VALUES('quiet-finding','sched-quiet','xss','https://quiet.example','high')`); err != nil {
		t.Fatal(err)
	}
	s.broadcastAndScore("new_vuln_finding", map[string]any{
		"target_id": "sched-quiet", "type": "xss", "url": "https://quiet.example", "finding_id": "quiet-finding",
	})
	if n.newVulns != 0 {
		t.Fatalf("quiet finding reached Telegram %d times", n.newVulns)
	}
	if count := scalarInt(t, s, `SELECT COUNT(*) FROM notifications WHERE target_id='sched-quiet'`); count != 0 {
		t.Fatalf("quiet finding wrote %d durable bell rows", count)
	}

	// clearTargetQuiet flips the DB flag and both caches; the very next calls
	// must reach Telegram without a manual invalidation by the test.
	s.clearTargetQuiet("sched-quiet")
	s.broadcastAndScore("notification_created", event)
	if n.monitorChanges != 1 {
		t.Fatalf("post-quiet notification_created enqueues=%d, want 1", n.monitorChanges)
	}
	s.broadcastAndScore("new_vuln_finding", map[string]any{
		"target_id": "sched-quiet", "type": "xss", "url": "https://quiet.example", "finding_id": "quiet-finding",
	})
	if n.newVulns != 1 {
		t.Fatalf("post-quiet finding enqueues=%d, want 1", n.newVulns)
	}
}

func scalarInt(t *testing.T, s *Scheduler, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

// checkTargetFullyBlocked is called from inside a running scan. Its operator
// alert must obey the same quiet window: the scan still pauses (nothing is
// lost) but no bell row is written while quiet is active.
func TestCheckTargetFullyBlockedRespectsQuiet(t *testing.T) {
	s := newTestScheduler(t)
	logFn := func(string, string, string) {}
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('quiet-block','block.example',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
		VALUES('quiet-block-task','quiet-block','full_scan','running','[]',0)`); err != nil {
		t.Fatal(err)
	}
	host := "quiet-block-unique.example"
	if _, err := s.db.Exec(`INSERT INTO http_services(id,target_id,url) VALUES('quiet-block-svc','quiet-block',?)`,
		"https://"+host+"/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		scanner.ObserveHostUnreachable(host)
	}
	if !scanner.AllKnownHostsUnreachable([]string{host}) {
		t.Fatal("fixture: host did not read unreachable")
	}
	s.checkTargetFullyBlocked("quiet-block", "quiet-block-task", "block.example", logFn)

	var status string
	if err := s.db.QueryRow(`SELECT status FROM tasks WHERE id='quiet-block-task'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "paused" {
		t.Fatalf("quiet scan status=%q, want paused", status)
	}
	if n := scalarInt(t, s, `SELECT COUNT(*) FROM notifications
		WHERE target_id='quiet-block' AND type='scan_auto_paused'`); n != 0 {
		t.Fatalf("quiet auto-pause wrote %d bell rows", n)
	}

	// Positive control: a different target outside quiet still gets its bell.
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain) VALUES('loud-block','loud.example')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
		VALUES('loud-block-task','loud-block','full_scan','running','[]',0)`); err != nil {
		t.Fatal(err)
	}
	loudHost := "loud-block-unique.example"
	if _, err := s.db.Exec(`INSERT INTO http_services(id,target_id,url) VALUES('loud-block-svc','loud-block',?)`,
		"https://"+loudHost+"/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		scanner.ObserveHostUnreachable(loudHost)
	}
	s.checkTargetFullyBlocked("loud-block", "loud-block-task", "loud.example", logFn)
	if n := scalarInt(t, s, `SELECT COUNT(*) FROM notifications
		WHERE target_id='loud-block' AND type='scan_auto_paused'`); n != 1 {
		t.Fatalf("non-quiet auto-pause bell rows=%d, want 1", n)
	}
}

// Cancelling an automatic task while a reset holds the reservation must NOT
// consume the quiet window: the reset reopens a fresh quiet round instead.
// Releasing the reservation and cancelling again does end the window.
func TestCancelTaskDoesNotConsumeQuietUnderReservation(t *testing.T) {
	s := newTestScheduler(t)
	newQuietTask := func(id, targetID string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
			VALUES(?,?,'watch_scan','pending','[]',0)`, id, targetID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('cancel-quiet','cancel.example',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	newQuietTask("cancel-task-1", "cancel-quiet")
	if ok, reason := s.BeginTargetReset("cancel-quiet"); !ok || reason != "" {
		t.Fatalf("BeginTargetReset=(%v,%q)", ok, reason)
	}
	if err := s.CancelTask("cancel-task-1"); err != nil {
		t.Fatalf("CancelTask under reservation: %v", err)
	}
	if !quietFlagActive(t, s, "cancel-quiet") {
		t.Fatal("cancelling during a reset consumed the quiet window")
	}
	if scanner.NotificationsQuiet(context.Background(), s.db, "cancel-quiet") != true {
		t.Fatal("scanner cache returned stale quiet state after cancellation")
	}
	if q, err := bounty.TargetNotificationsQuiet(context.Background(), s.db, "cancel-quiet"); err != nil || !q {
		t.Fatalf("bounty quiet after cancellation=(%v,%v), want true/nil", q, err)
	}
	s.EndTargetReset("cancel-quiet")

	newQuietTask("cancel-task-2", "cancel-quiet")
	if err := s.CancelTask("cancel-task-2"); err != nil {
		t.Fatalf("CancelTask after reservation: %v", err)
	}
	if quietFlagActive(t, s, "cancel-quiet") {
		t.Fatal("a cancelled automatic chain outside a reset left the target quiet")
	}
	if scanner.NotificationsQuiet(context.Background(), s.db, "cancel-quiet") ||
		func() bool {
			q, _ := bounty.TargetNotificationsQuiet(context.Background(), s.db, "cancel-quiet")
			return q
		}() {
		t.Fatal("stale quiet cache survived clearTargetQuiet")
	}
}

// clearTargetQuiet is the shared exit from the post-reset window; assert the
// durable flag AND both one-second suppression caches are cleared together.
func TestClearTargetQuietClearsFlagAndBothCaches(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('clear-quiet','clear.example',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if !scanner.NotificationsQuiet(ctx, s.db, "clear-quiet") {
		t.Fatal("fixture: scanner did not see the quiet flag")
	}
	if q, err := bounty.TargetNotificationsQuiet(ctx, s.db, "clear-quiet"); err != nil || !q {
		t.Fatalf("fixture: bounty quiet=(%v,%v)", q, err)
	}
	s.clearTargetQuiet("clear-quiet")
	if quietFlagActive(t, s, "clear-quiet") {
		t.Fatal("clearTargetQuiet left the DB flag set")
	}
	if scanner.NotificationsQuiet(ctx, s.db, "clear-quiet") {
		t.Fatal("clearTargetQuiet left a stale scanner cache entry")
	}
	if q, err := bounty.TargetNotificationsQuiet(ctx, s.db, "clear-quiet"); err != nil || q {
		t.Fatalf("clearTargetQuiet left a stale bounty cache entry: (%v,%v)", q, err)
	}
}
