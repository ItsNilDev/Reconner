package scanner

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/recon-platform/internal/database"
)

// QuietStatusQuerier is the minimal database surface needed to check whether a
// target is inside the post-reset quiet window. It mirrors
// bounty.QuietStatusQuerier; scanner cannot import bounty (bounty imports
// scanner), so the SQL below must stay identical to bounty.TargetNotificationsQuiet.
type QuietStatusQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// quietCacheTTL bounds how long a suppression lookup is reused. Every scan
// phase calls NotificationsQuiet; without a cache those hot paths issue the same
// SQLite query dozens of times per second. One second is long enough to absorb
// a burst and short enough that a missed invalidation heals quickly.
const quietCacheTTL = time.Second

type quietCacheEntry struct {
	quiet   bool
	expires time.Time
}

var (
	quietCacheMu sync.Mutex
	quietCache   = make(map[string]quietCacheEntry)
)

// InvalidateQuietCache drops every cached suppression lookup for targetID.
// Call it immediately after setting or clearing quiet_until_first_run so the
// next notification path observes the new state rather than the short TTL.
func InvalidateQuietCache(targetID string) {
	if targetID == "" {
		return
	}
	quietCacheMu.Lock()
	delete(quietCache, targetID)
	quietCacheMu.Unlock()
}

// NotificationsQuiet reports whether notifications for targetID must stay
// silent: the reset flag is set and was set within the last 24 hours (the TTL
// fallback for projects that never get an automatic round). Lookup errors fail
// open — a dropped alert is worse than an extra one.
//
// A short lived, target-keyed cache sits in front of the query. Database
// errors are never cached so a transient failure cannot extend suppression.
//
// This is the single suppression check used by every notification insert,
// broadcast and Telegram enqueue path. Its query is deliberately the same as
// bounty.TargetNotificationsQuiet; a scanner_test equivalence test guards
// against drift without introducing an import cycle.
func NotificationsQuiet(ctx context.Context, q QuietStatusQuerier, targetID string) bool {
	if q == nil || targetID == "" {
		return false
	}
	quietCacheMu.Lock()
	entry, ok := quietCache[targetID]
	quietCacheMu.Unlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.quiet
	}

	var active int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM targets WHERE id=? AND COALESCE(quiet_until_first_run,0)=1
		AND quiet_set_at > datetime('now','-24 hours')`, targetID).Scan(&active)
	if err != nil {
		return false
	}
	quiet := active == 1
	quietCacheMu.Lock()
	quietCache[targetID] = quietCacheEntry{quiet: quiet, expires: time.Now().Add(quietCacheTTL)}
	quietCacheMu.Unlock()
	return quiet
}

// statusCodeFromValue extracts the numeric HTTP code from a stored change
// value of the form "status=NNN title=...". It returns 0 when no code is
// present. Callers use the code to carry an exact old/new transition through
// the broadcast and into the Telegram alert.
func statusCodeFromValue(value string) int {
	const prefix = "status="
	if !strings.HasPrefix(value, prefix) {
		return 0
	}
	rest := value[len(prefix):]
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 100 || n > 599 {
		return 0
	}
	return n
}

// notify persists an operator-facing notification (rendered in the bell menu).
// Best-effort: a failed insert never breaks the scan that raised it. Callers are
// responsible for only raising HIGH-SIGNAL events (a real, deduped change) so the
// bell stays free of false positives.
func notify(db *database.DB, targetID, typ, title, body, url, severity string) {
	notifyWithMetadata(db, targetID, typ, title, body, url, severity, "{}")
}

// notifyWithMetadata persists an operator-facing notification together with a
// JSON metadata blob. Callers that need to keep structured details (for example
// the list of new subdomain host names) use this variant; the bell body stays a
// short human-readable summary. Best-effort: a failed insert never breaks the
// scan that raised it.
func notifyWithMetadata(db *database.DB, targetID, typ, title, body, url, severity, metadata string) {
	notifyWithIdentity(db, targetID, typ, title, body, url, severity, metadata, "", "", "")
}

// notifyWithIdentity persists a notification together with the identity and
// structured values of the underlying change. The identity is the change id,
// so downstream alerts can point at one event without re-querying by type and
// time. The generated notification id is returned for callers that need it.
func notifyWithIdentity(db *database.DB, targetID, typ, title, body, url, severity, metadata, changeID, oldValue, newValue string) string {
	// A reset target's first automatic round records results but stays silent.
	// Returning no id also tells callers there is no bell row to broadcast.
	if NotificationsQuiet(context.Background(), db, targetID) {
		return ""
	}
	if severity == "" {
		severity = "info"
	}
	if metadata == "" {
		metadata = "{}"
	}
	id := uuid.New().String()
	_, _ = db.Exec(`
		INSERT INTO notifications (id, target_id, type, title, body, url, severity, is_read, metadata, change_id, old_value, new_value, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		id, targetID, typ, title, body, url, severity, metadata, changeID, oldValue, newValue)
	return id
}
