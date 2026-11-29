package scanner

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

// The hot-path lookup is cached for a second and can be invalidated on demand
// when the reset handler flips the flag.
func TestNotificationsQuietCacheAndInvalidation(t *testing.T) {
	db := newMonitorTestDB(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('cache-t','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	q := &countingQuietQuerier{db: db}
	ctx := context.Background()
	if !NotificationsQuiet(ctx, q, "cache-t") || q.calls != 1 {
		t.Fatalf("first lookup = %v with %d queries, want true/1", NotificationsQuiet(ctx, q, "cache-t"), q.calls)
	}
	for i := 0; i < 5; i++ {
		if !NotificationsQuiet(ctx, q, "cache-t") {
			t.Fatal("cached quiet lookup changed")
		}
	}
	if q.calls != 1 {
		t.Fatalf("cache missed: %d queries for 6 lookups", q.calls)
	}

	InvalidateQuietCache("cache-t")
	if !NotificationsQuiet(ctx, q, "cache-t") || q.calls != 2 {
		t.Fatalf("post-invalidate lookup did not re-query: calls=%d", q.calls)
	}
	if _, err := db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='cache-t'`); err != nil {
		t.Fatal(err)
	}
	InvalidateQuietCache("cache-t")
	if NotificationsQuiet(ctx, q, "cache-t") {
		t.Fatal("stale quiet state survived invalidation")
	}
	if q.calls != 3 {
		t.Fatalf("invalidated lookup did not re-query: calls=%d", q.calls)
	}

	// The cached SQL must stay the documented 24h-window query.
	want := `SELECT 1 FROM targets WHERE id=? AND COALESCE(quiet_until_first_run,0)=1
		AND quiet_set_at > datetime('now','-24 hours')`
	if q.query != want {
		t.Fatalf("quiet SQL = %q, want %q", q.query, want)
	}
}

// A short TTL is the fallback for callers that cannot invalidate (for example
// a flag changed by another process).
func TestNotificationsQuietCacheExpires(t *testing.T) {
	db := newMonitorTestDB(t)
	if _, err := db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('cache-expire','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	q := &countingQuietQuerier{db: db}
	ctx := context.Background()
	NotificationsQuiet(ctx, q, "cache-expire")
	NotificationsQuiet(ctx, q, "cache-expire")
	if q.calls != 1 {
		t.Fatalf("cached lookups issued %d queries, want 1", q.calls)
	}
	time.Sleep(quietCacheTTL + 50*time.Millisecond)
	NotificationsQuiet(ctx, q, "cache-expire")
	if q.calls != 2 {
		t.Fatalf("expired cache did not re-query: calls=%d", q.calls)
	}
	InvalidateQuietCache("cache-expire")
}

// A failed lookup fails open and is not cached, so a transient error cannot
// extend suppression past the next call.
func TestNotificationsQuietFailOpenIsNotCached(t *testing.T) {
	db := newMonitorTestDB(t)
	ctx := context.Background()
	failing := &failQuietQuerier{db: db}
	if NotificationsQuiet(ctx, failing, "fail-open") {
		t.Fatal("failed lookup suppressed notifications")
	}
	if NotificationsQuiet(ctx, failing, "fail-open") {
		t.Fatal("cached fail-open result suppressed notifications")
	}
	if failing.calls != 2 {
		t.Fatalf("failed lookups issued %d queries, want 2", failing.calls)
	}
}

// A lookup error must fail OPEN: losing the quiet state may send one extra
// alert, but must never silently drop a real finding/change notification.

type failQuietQuerier struct {
	db    *database.DB
	calls int
}

func (q *failQuietQuerier) QueryRowContext(ctx context.Context, _ string, _ ...any) *sql.Row {
	q.calls++
	return q.db.QueryRowContext(ctx, `SELECT 1 FROM missing_quiet_table`)
}
