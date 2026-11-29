package scheduler

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Regression for the scheduler deadlock: the old drain took s.mu and then did
// blocking <-s.queue receives. processQueue consumes from s.queue WITHOUT the
// lock and then blocks on s.mu in tryStartTask, so once a consumer took the last
// queued item the drain and consumer waited on each other forever. This test
// races real consumers with the drain and requires both sides to finish.
func TestCancelQueuedTasksForTargetNoDeadlockWithConsumer(t *testing.T) {
	s := newTestScheduler(t)
	for _, id := range []string{"dl-a", "dl-b"} {
		if _, err := s.db.Exec(`INSERT INTO targets(id,domain) VALUES(?,?)`, id, id+".example.com"); err != nil {
			t.Fatal(err)
		}
	}
	const taskCount = 8
	taskIDs := make([]string, 0, taskCount)
	for i := 0; i < taskCount; i++ {
		target := "dl-b"
		if i%2 == 0 {
			target = "dl-a"
		}
		id := fmt.Sprintf("dl-task-%d", i)
		if _, err := s.db.Exec(`INSERT INTO tasks(id,target_id,type,status,modules,total)
			VALUES(?,?,'full_scan','pending','[]',0)`, id, target); err != nil {
			t.Fatal(err)
		}
		s.queue <- id
		taskIDs = append(taskIDs, id)
	}

	// Consumers mirror processQueue: take an id from the channel, then contend
	// on s.mu as tryStartTask does before deciding to admit the task.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < taskCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			// The drain may have emptied the channel first; do not block on an
			// item that will never arrive. On the broken code these consumers
			// take every queued id and then block on mu, which is the deadlock.
			deadline := time.Now().Add(500 * time.Millisecond)
			gotItem := false
			for time.Now().Before(deadline) {
				select {
				case <-s.queue:
					gotItem = true
				default:
					runtime.Gosched()
				}
				if gotItem {
					break
				}
			}
			if !gotItem {
				return
			}
			s.mu.Lock()
			time.Sleep(time.Millisecond)
			s.mu.Unlock()
		}()
	}
	consumersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(consumersDone)
	}()

	drainDone := make(chan error, 1)
	go func() { drainDone <- s.CancelQueuedTasksForTarget("dl-a") }()

	// Give the drain a chance to take the lock before releasing the consumers.
	// On the broken code it holds the lock while blocked on the channel, so this
	// probe fails immediately and the consumers then drain the queue out from
	// under it. On the fixed code the probe may miss the short critical section;
	// the timeout below still proves there is no deadlock.
	probeDeadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(probeDeadline) {
		if !s.mu.TryLock() {
			break
		}
		s.mu.Unlock()
		runtime.Gosched()
	}
	close(start)

	select {
	case err := <-drainDone:
		if err != nil {
			t.Fatalf("CancelQueuedTasksForTarget: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CancelQueuedTasksForTarget deadlocked with a queue consumer")
	}
	select {
	case <-consumersDone:
	case <-time.After(3 * time.Second):
		t.Fatal("queue consumers deadlocked with the target reset drain")
	}

	for _, id := range taskIDs {
		var status string
		if err := s.db.QueryRow(`SELECT status FROM tasks WHERE id=?`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		want := "pending"
		if id == "dl-task-0" || id == "dl-task-2" || id == "dl-task-4" || id == "dl-task-6" {
			want = "cancelled"
		}
		if status != want {
			t.Errorf("task %s status = %q, want %q", id, status, want)
		}
	}
}
