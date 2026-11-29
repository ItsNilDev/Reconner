package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A reset reserves a target against BOTH a second reset and a running task,
// and task admission refuses while the reservation is held.
func TestTargetResetReservationBlocksAdmissionAndActiveScan(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain) VALUES('reserve-t','example.com')`); err != nil {
		t.Fatal(err)
	}
	if ok, reason := s.BeginTargetReset("reserve-t"); !ok || reason != "" {
		t.Fatalf("first BeginTargetReset = (%v,%q), want (true,\"\")", ok, reason)
	}
	if ok, reason := s.BeginTargetReset("reserve-t"); ok || reason != "reset_in_progress" {
		t.Fatalf("overlapping BeginTargetReset = (%v,%q), want (false,\"reset_in_progress\")", ok, reason)
	}
	if _, err := s.CreateTask("reserve-t", []string{ModuleVerify}, 1); !errors.Is(err, ErrTargetResetInProgress) {
		t.Fatalf("CreateTask during reset = %v, want ErrTargetResetInProgress", err)
	}

	// An admitted task makes the target non-resettable.
	s.mu.Lock()
	s.running["live-task"] = true
	s.taskTargets["live-task"] = "reserve-t"
	s.mu.Unlock()
	if !s.HasActiveTask("reserve-t") {
		t.Fatal("HasActiveTask missed an admitted task")
	}
	if ok, reason := s.BeginTargetReset("reserve-t"); ok || reason != "scan_active" {
		t.Fatalf("BeginTargetReset with active task = (%v,%q), want (false,\"scan_active\")", ok, reason)
	}
	s.mu.Lock()
	delete(s.running, "live-task")
	delete(s.taskTargets, "live-task")
	s.mu.Unlock()

	s.EndTargetReset("reserve-t")
	if _, err := s.CreateTask("reserve-t", []string{ModuleVerify}, 1); err != nil {
		t.Fatalf("CreateTask after EndTargetReset: %v", err)
	}
	s.EndTargetReset("reserve-t") // idempotent
}

// A queued task whose DB row has been cancelled must not be started even if its
// id is still sitting in the in-memory queue.
func TestTryStartTaskDefersDuringResetReservation(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain) VALUES('defer-t','example.com')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
		VALUES('defer-task','defer-t','full_scan','pending','[]',0)`); err != nil {
		t.Fatal(err)
	}
	s.queue <- "defer-task"
	if ok, reason := s.BeginTargetReset("defer-t"); !ok || reason != "" {
		t.Fatalf("BeginTargetReset = (%v,%q), want (true,\"\")", ok, reason)
	}
	s.tryStartTask("defer-task")

	var status string
	_ = s.db.QueryRow(`SELECT status FROM tasks WHERE id='defer-task'`).Scan(&status)
	if status != "pending" {
		t.Fatalf("task status = %q, want pending (reset must defer start)", status)
	}
	s.mu.RLock()
	admitted := s.running["defer-task"]
	cancelled := s.cancelMap["defer-task"] != nil
	s.mu.RUnlock()
	if admitted || cancelled {
		t.Fatal("reserved target's task was admitted or given a live context")
	}
}

// The queue drain removes reset-target ids from BOTH the channel and the DB,
// leaving other targets' queued work intact.
func TestCancelQueuedTasksForTargetDrainsQueueAndDatabase(t *testing.T) {
	s := newTestScheduler(t)
	for _, id := range []string{"drain-a", "drain-b"} {
		if _, err := s.db.Exec(`INSERT INTO targets(id,domain) VALUES(?,?)`, id, id+".example.com"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ id, target string }{
		{"task-a1", "drain-a"}, {"task-a2", "drain-a"},
		{"task-b", "drain-b"}, {"task-b2", "drain-b"},
	} {
		if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
			VALUES(?,?,'full_scan','pending','[]',0)`, tc.id, tc.target); err != nil {
			t.Fatal(err)
		}
		s.queue <- tc.id
	}
	if ok, reason := s.BeginTargetReset("drain-a"); !ok || reason != "" {
		t.Fatalf("BeginTargetReset = (%v,%q), want (true,\"\")", ok, reason)
	}
	if err := s.CancelQueuedTasksForTarget("drain-a"); err != nil {
		t.Fatalf("CancelQueuedTasksForTarget: %v", err)
	}
	s.EndTargetReset("drain-a")

	for _, id := range []string{"task-a1", "task-a2"} {
		var status string
		_ = s.db.QueryRow(`SELECT status FROM tasks WHERE id=?`, id).Scan(&status)
		if status != "cancelled" {
			t.Errorf("%s status = %q, want cancelled", id, status)
		}
	}
	var bStatus string
	_ = s.db.QueryRow(`SELECT status FROM tasks WHERE id='task-b'`).Scan(&bStatus)
	if bStatus != "pending" {
		t.Fatalf("unrelated task status = %q, want pending", bStatus)
	}
	var remaining []string
	queuedLen := len(s.queue)
	for i := 0; i < queuedLen; i++ {
		remaining = append(remaining, <-s.queue)
	}
	if len(remaining) != 2 || remaining[0] != "task-b" || remaining[1] != "task-b2" {
		t.Fatalf("queue after drain = %v, want [task-b task-b2]", remaining)
	}
}

// A monitor_watch that queued an escalation must not consume the quiet state;
// the escalation is part of the same automatic chain.
func TestQuietClearsOnlyAfterEscalationChainTerminates(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,subdomain_count,quiet_until_first_run,quiet_set_at)
		VALUES('chain-t','example.com',10,1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO monitoring_changes(id,target_id,url,change_type,detected_at)
		VALUES('chain-change','chain-t','https://example.com','http_change',CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	s.escalateIfChanged("chain-t", "example.com", 10, time.Now().Add(-time.Minute))

	s.clearQuietIfAutomaticChainDone("chain-t")
	if !quietFlagActive(t, s, "chain-t") {
		t.Fatal("quiet flag cleared while a monitor_escalation was still pending")
	}

	if _, err := s.db.Exec(`UPDATE tasks SET status='finished' WHERE target_id='chain-t' AND type=?`, monitorEscalationType); err != nil {
		t.Fatal(err)
	}
	s.clearQuietIfAutomaticChainDone("chain-t")
	if quietFlagActive(t, s, "chain-t") {
		t.Fatal("quiet flag survived the whole automatic chain")
	}
}

func quietFlagActive(t *testing.T, s *Scheduler, targetID string) bool {
	t.Helper()
	var active int
	if err := s.db.QueryRow(`SELECT COALESCE(quiet_until_first_run,0) FROM targets WHERE id=?`, targetID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	return active == 1
}

// A manual task start must make the scan normal: it clears the quiet state
// before any notification could be raised by its modules.
func TestManualTaskStartConsumesQuietState(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('manual-t','example.com',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
		VALUES('manual-task','manual-t','full_scan','pending','[]',0)`); err != nil {
		t.Fatal(err)
	}
	// No modules, no network: executeTask only loads scope, flips the status and
	// runs its terminal bookkeeping.
	s.executeTask(context.Background(), "manual-task")
	if quietFlagActive(t, s, "manual-t") {
		t.Fatal("a manually started scan left the target quiet")
	}
	var status string
	_ = s.db.QueryRow(`SELECT status FROM tasks WHERE id='manual-task'`).Scan(&status)
	if status != "finished" {
		t.Fatalf("manual task status = %q, want finished", status)
	}
}
