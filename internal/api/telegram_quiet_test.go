package api

import (
	"context"
	"testing"
	"time"

	"github.com/recon-platform/internal/bounty"
	"github.com/recon-platform/internal/scanner"
)

func setupQuietTelegram(t *testing.T) (*Handler, *TelegramBot, *[]map[string]any) {
	t.Helper()
	h, _ := newIsoHandler(t)
	h.cfg.SessionSecret = "unit-test-session-secret"
	bot := NewTelegramBot(h)
	bot.coalesceWindow = 0
	var messages []map[string]any
	server := telegramAPIMock(t, &messages)
	t.Cleanup(server.Close)
	bot.apiBase = server.URL
	token := "123456789:" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghi"
	enabled := true
	if err := bot.Configure(context.Background(), &token, &enabled); err != nil {
		t.Fatal(err)
	}
	if _, err := bot.AddChat(context.Background(), TelegramChat{ChatID: "1001", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('tg-quiet','example.test',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	return h, bot, &messages
}

// quietRowCount fails the test on a broken query instead of silently treating
// a database error as "zero rows" (which made quiet assertions vacuous).
func quietRowCount(t *testing.T, h *Handler, query string, args ...any) int {
	t.Helper()
	var n int
	if err := h.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

// Telegram enqueue must not create outbox work for a quiet target, and a
// queued row must be dropped at delivery time if quiet was set after enqueue.
func TestTelegramQuietSuppressesEnqueueAndDelivery(t *testing.T) {
	h, bot, messages := setupQuietTelegram(t)

	// Scan start/finish use the unbatched enqueue path; it must carry targetID
	// through to the quiet check too.
	bot.NotifyScanStarted("task-quiet", "tg-quiet", "example.test")
	bot.NotifyMonitorChange("tg-quiet", "example.test", "http_change", "change", "https://example.test", "old", "new", "change-1")
	queued := quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE target_id='tg-quiet'`)
	if queued != 0 {
		t.Fatalf("quiet target enqueued %d Telegram rows, want 0", queued)
	}

	// Simulate a row queued just before the reset flag was set.
	if _, err := h.db.Exec(`INSERT INTO telegram_outbox(id,chat_entry_id,event_key,category,message,target_id,status,next_attempt_at)
		SELECT 'queued-before-reset',id,'monitoring:old','monitoring','old alert','tg-quiet','pending',CURRENT_TIMESTAMP
		FROM telegram_chats WHERE chat_id='1001'`); err != nil {
		t.Fatal(err)
	}
	bot.drainOutbox(context.Background())
	if len(*messages) != 0 {
		t.Fatalf("delivered %d messages for a quiet target, want 0", len(*messages))
	}
	var status, lastError string
	if err := h.db.QueryRow(`SELECT status,COALESCE(last_error,'') FROM telegram_outbox WHERE id='queued-before-reset'`).
		Scan(&status, &lastError); err != nil {
		t.Fatal(err)
	}
	if status != "sent" || lastError == "" {
		t.Fatalf("suppressed row = (%q,%q), want sent with a reason", status, lastError)
	}

	// Quiet expiry returns Telegram to normal. Anything that clears the flag
	// must invalidate the 1s suppression caches too (the API reset path and
	// scheduler do this; a direct test UPDATE has to do it explicitly).
	if _, err := h.db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='tg-quiet'`); err != nil {
		t.Fatal(err)
	}
	scanner.InvalidateQuietCache("tg-quiet")
	bounty.InvalidateQuietCache("tg-quiet")
	bot.NotifyMonitorChange("tg-quiet", "example.test", "http_change", "change", "https://example.test", "old", "new", "change-2")
	queued = quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE target_id='tg-quiet' AND status='pending'`)
	if queued != 1 {
		t.Fatalf("post-quiet pending enqueues = %d, want 1", queued)
	}
	bot.drainOutbox(context.Background())
	if len(*messages) != 1 {
		t.Fatalf("post-quiet deliveries = %d, want 1", len(*messages))
	}
}

// The quiet window really expires after 24 hours. Drive the boundary with SQL
// timestamps that bracket the 24h cutoff instead of manually clearing the flag,
// so a wrong comparison operator or timezone handling is caught.
func TestTelegramQuietTTLFollowsSQLTimestampBoundary(t *testing.T) {
	h, bot, _ := setupQuietTelegram(t)
	setQuietAt := func(modifiers string) {
		t.Helper()
		query := `UPDATE targets SET quiet_until_first_run=1, quiet_set_at=datetime('now',` + modifiers + `)
			WHERE id='tg-quiet'`
		if _, err := h.db.Exec(query); err != nil {
			t.Fatal(err)
		}
		scanner.InvalidateQuietCache("tg-quiet")
		bounty.InvalidateQuietCache("tg-quiet")
	}
	notify := func(changeID string) {
		t.Helper()
		bot.NotifyMonitorChange("tg-quiet", "example.test", "http_change", "change",
			"https://example.test", "old", "new", changeID)
	}
	// 23h59m old is still inside the window: no outbox row may be created.
	setQuietAt(`'-24 hours','+1 minute'`)
	notify("ttl-active")
	if n := quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE target_id='tg-quiet'`); n != 0 {
		t.Fatalf("quiet window 23h59m old allowed %d enqueues, want 0", n)
	}
	// One minute past the TTL: the same enqueue path must work again.
	setQuietAt(`'-24 hours','-1 minute'`)
	notify("ttl-expired")
	if n := quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE target_id='tg-quiet' AND status='pending'`); n != 1 {
		t.Fatalf("quiet window 24h01m old left %d enqueues, want 1", n)
	}
}

// If the database refuses the suppression UPDATE, the row must still be
// retired: a retry or DELETE is attempted and the in-process suppression map
// prevents redelivery even if no DB statement could succeed.
func TestQuietSuppressionSurvivesDBWriteError(t *testing.T) {
	h, bot, messages := setupQuietTelegram(t)
	scanner.InvalidateQuietCache("tg-quiet")
	if _, err := h.db.Exec(`INSERT INTO telegram_outbox(id,chat_entry_id,event_key,category,message,target_id,status,next_attempt_at)
		SELECT 'quiet-db-error',id,'monitoring:db-error','monitoring','old alert','tg-quiet','pending',CURRENT_TIMESTAMP
		FROM telegram_chats WHERE chat_id='1001'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(`CREATE TRIGGER fail_quiet_update BEFORE UPDATE ON telegram_outbox
		WHEN OLD.id='quiet-db-error' BEGIN SELECT RAISE(ABORT,'forced db error'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.db.Exec(`DROP TRIGGER IF EXISTS fail_quiet_update`) })

	bot.drainOutbox(context.Background())
	if len(*messages) != 0 {
		t.Fatalf("delivered %d messages for a quiet row with a DB error", len(*messages))
	}
	var status string
	err := h.db.QueryRow(`SELECT status FROM telegram_outbox WHERE id='quiet-db-error'`).Scan(&status)
	if err == nil && status == "pending" {
		t.Fatal("suppressed row was left pending for redelivery")
	}
}

// A promoted finding discovered during a quiet round must NOT get its
// first_verified_notified marker while Telegram refused to enqueue it, or it
// would be silently lost forever. The next sweep after quiet clears retries it.
func TestPromotedFindingMarkerWaitsForQuietToClear(t *testing.T) {
	h, bot, _ := setupQuietTelegram(t)
	scanner.InvalidateQuietCache("tg-quiet")
	if _, err := h.db.Exec(`INSERT INTO vuln_findings(id,target_id,type,severity,url,status,triage,verified_at,first_verified_notified)
		VALUES('promoted','tg-quiet','xss','high','https://example.test/p','finding','',CURRENT_TIMESTAMP,0)`); err != nil {
		t.Fatal(err)
	}

	since := time.Now().Add(-time.Hour)
	bot.enqueueValidFindingsSince("tg-quiet", since)
	var marker int
	if err := h.db.QueryRow(`SELECT first_verified_notified FROM vuln_findings WHERE id='promoted'`).Scan(&marker); err != nil {
		t.Fatal(err)
	}
	if marker != 0 {
		t.Fatalf("quiet sweep set promoted marker=%d, want 0", marker)
	}
	var queued int
	queued = quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE event_key='finding:promoted'`)
	if queued != 0 {
		t.Fatalf("quiet sweep enqueued %d rows, want 0", queued)
	}

	if _, err := h.db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='tg-quiet'`); err != nil {
		t.Fatal(err)
	}
	scanner.InvalidateQuietCache("tg-quiet")
	bounty.InvalidateQuietCache("tg-quiet")
	// A future `since` proves the unnotified promotion stays retryable even
	// though it falls outside the normal sweep window.
	bot.enqueueValidFindingsSince("tg-quiet", time.Now().Add(time.Hour))
	if err := h.db.QueryRow(`SELECT first_verified_notified FROM vuln_findings WHERE id='promoted'`).Scan(&marker); err != nil {
		t.Fatal(err)
	}
	if marker != 1 {
		t.Fatalf("post-quiet marker=%d, want 1", marker)
	}
	queued = quietRowCount(t, h, `SELECT COUNT(*) FROM telegram_outbox WHERE event_key='finding:promoted'`)
	if queued != 1 {
		t.Fatalf("post-quiet enqueues=%d, want 1", queued)
	}
}
