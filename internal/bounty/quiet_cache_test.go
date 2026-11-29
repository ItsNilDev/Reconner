package bounty

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/recon-platform/internal/database"
)

type countingQuietQuerier struct {
	db    *database.DB
	calls int
	query string
}

func (q *countingQuietQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	q.calls++
	q.query = query
	return q.db.QueryRowContext(ctx, query, args...)
}

// TargetNotificationsQuiet is called for every scope change during a bulk
// reconcile, so it caches for a second and must support immediate invalidation
// after the reset handler flips the flag.
func TestTargetNotificationsQuietCacheAndInvalidation(t *testing.T) {
	_, db := testCatalog(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('bounty-cache','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	q := &countingQuietQuerier{db: db}
	ctx := context.Background()
	quiet, err := TargetNotificationsQuiet(ctx, q, "bounty-cache")
	if err != nil || !quiet || q.calls != 1 {
		t.Fatalf("first lookup = (%v,%v) with %d queries, want (true,nil)/1", quiet, err, q.calls)
	}
	for i := 0; i < 5; i++ {
		quiet, err = TargetNotificationsQuiet(ctx, q, "bounty-cache")
		if err != nil || !quiet {
			t.Fatalf("cached lookup = (%v,%v), want (true,nil)", quiet, err)
		}
	}
	if q.calls != 1 {
		t.Fatalf("cache missed: %d queries for 6 lookups", q.calls)
	}

	InvalidateQuietCache("bounty-cache")
	if _, err := TargetNotificationsQuiet(ctx, q, "bounty-cache"); err != nil || q.calls != 2 {
		t.Fatalf("post-invalidate lookup did not re-query: err=%v calls=%d", err, q.calls)
	}
	if _, err := db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='bounty-cache'`); err != nil {
		t.Fatal(err)
	}
	InvalidateQuietCache("bounty-cache")
	quiet, err = TargetNotificationsQuiet(ctx, q, "bounty-cache")
	if err != nil || quiet || q.calls != 3 {
		t.Fatalf("stale quiet survived invalidation: (%v,%v) calls=%d", quiet, err, q.calls)
	}

	want := `SELECT 1 FROM targets WHERE id=? AND COALESCE(quiet_until_first_run,0)=1
		AND quiet_set_at > datetime('now','-24 hours')`
	if q.query != want {
		t.Fatalf("quiet SQL = %q, want %q", q.query, want)
	}
}

// The TTL is a fallback for state changes made by another process, and a
// failed lookup fails open without being cached.
func TestTargetNotificationsQuietCacheTTLAndFailOpen(t *testing.T) {
	_, db := testCatalog(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('bounty-ttl','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	q := &countingQuietQuerier{db: db}
	ctx := context.Background()
	TargetNotificationsQuiet(ctx, q, "bounty-ttl")
	TargetNotificationsQuiet(ctx, q, "bounty-ttl")
	if q.calls != 1 {
		t.Fatalf("cached lookups issued %d queries, want 1", q.calls)
	}
	time.Sleep(quietCacheTTL + 50*time.Millisecond)
	TargetNotificationsQuiet(ctx, q, "bounty-ttl")
	if q.calls != 2 {
		t.Fatalf("expired cache did not re-query: calls=%d", q.calls)
	}
	InvalidateQuietCache("bounty-ttl")

	failing := &failingQuietQuerier{db: db}
	for i := 1; i <= 2; i++ {
		quiet, err := TargetNotificationsQuiet(ctx, failing, "bounty-fail")
		if err == nil || quiet {
			t.Fatalf("failed lookup #%d = (%v,%v), want (false,error)", i, quiet, err)
		}
	}
	if failing.calls != 2 {
		t.Fatalf("failed lookups issued %d queries, want 2", failing.calls)
	}
}

// Explicit fail-open contract for the bounty catalog's per-target quiet check:
// a broken lookup returns an error and false, never "suppress everything".

type failingQuietQuerier struct {
	db    *database.DB
	calls int
}

func (q *failingQuietQuerier) QueryRowContext(ctx context.Context, _ string, _ ...any) *sql.Row {
	q.calls++
	return q.db.QueryRowContext(ctx, `SELECT 1 FROM missing_quiet_table`)
}
