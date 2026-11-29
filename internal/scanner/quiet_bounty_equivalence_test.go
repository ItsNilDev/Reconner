package scanner_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/recon-platform/internal/bounty"
	"github.com/recon-platform/internal/database"
	"github.com/recon-platform/internal/scanner"
)

// scanner cannot import bounty (bounty imports scanner), so the shared quiet
// check duplicates bounty.TargetNotificationsQuiet's SQL. This test keeps the
// two implementations in lockstep for active, expired, cleared and missing
// targets — including the 24h TTL boundary logic.
func TestNotificationsQuietMatchesBountyHelper(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "quiet-equivalence.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		setAt string
	}{
		{"active", "CURRENT_TIMESTAMP"},
		{"expired", "datetime('now','-25 hours')"},
		{"cleared", "NULL"},
	} {
		if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
			VALUES(?,?,1,`+tc.setAt+`)`, tc.name, tc.name+".example.test"); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for _, id := range []string{"active", "expired", "cleared", "missing"} {
		got := scanner.NotificationsQuiet(ctx, db, id)
		want, err := bounty.TargetNotificationsQuiet(ctx, db, id)
		if err != nil {
			t.Fatalf("bounty.TargetNotificationsQuiet(%s): %v", id, err)
		}
		if got != want {
			t.Fatalf("target %s: scanner=%v bounty=%v", id, got, want)
		}
	}

	// Both helpers cache lookups for a second. After a state change the caller
	// must invalidate both caches; parity is required after invalidation too.
	if _, err := db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='active'`); err != nil {
		t.Fatal(err)
	}
	scanner.InvalidateQuietCache("active")
	bounty.InvalidateQuietCache("active")
	if got := scanner.NotificationsQuiet(ctx, db, "active"); got {
		t.Fatalf("scanner kept a stale quiet result after invalidation: %v", got)
	}
	if want, err := bounty.TargetNotificationsQuiet(ctx, db, "active"); err != nil || want {
		t.Fatalf("bounty kept a stale quiet result after invalidation: %v,%v", want, err)
	}
}
