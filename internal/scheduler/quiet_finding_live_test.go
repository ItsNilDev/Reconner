package scheduler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/recon-platform/internal/scanner"
)

// countingNotifier implements Notifier with only the vuln counter populated;
// it proves whether a quiet round reached the Telegram enqueue path.
type countingNotifier struct {
	newVulns int
}

func (n *countingNotifier) NotifyScanStarted(string, string, string) {}
func (n *countingNotifier) NotifyPhaseFinished(string, string, string, string, string, time.Duration, int, int) {
}
func (n *countingNotifier) NotifyScanFinished(string, string, string, string, time.Duration, map[string]int) {
}
func (n *countingNotifier) NotifyNewVuln(string, string, string, string, string, string, string) {
	n.newVulns++
}
func (n *countingNotifier) NotifyMonitorChange(string, string, string, string, string, string, string, ...string) {
}
func (n *countingNotifier) NotifyHTTPStatus(string, string, string, string, string, string, string, string) {
}
func (n *countingNotifier) NotifyProgramScope(string, string, string, string, string, string) {}
func (n *countingNotifier) NotifyWatchScanStarted(string, string, string)                     {}
func (n *countingNotifier) NotifyWatchScanFinished(string, string, string, string, time.Duration, map[string]int, string) {
}
func (n *countingNotifier) NotifyNewHosts(string, string, []string, string) {}

// A reset's quiet round must still paint findings in the live UI: only the
// durable bell row, notification_created fan-out and Telegram enqueue are
// suppressed. The finding itself stays in the database.
func TestQuietFindingStillBroadcastsToLiveFeed(t *testing.T) {
	s := newTestScheduler(t)
	if _, err := s.db.Exec(`INSERT INTO targets(id,domain,quiet_until_first_run,quiet_set_at)
		VALUES('live-t','example.com',1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO vuln_findings(id,target_id,type,url,severity,parameter)
		VALUES('live-f','live-t','sqli','https://example.com/?id=1','high','')`); err != nil {
		t.Fatal(err)
	}
	notifier := &countingNotifier{}
	s.SetNotifier(notifier)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hub.ServeWS(w, r, 1, true)
	}))
	defer server.Close()
	connect := func() *websocket.Conn {
		t.Helper()
		initial := s.hub.ClientCount()
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for s.hub.ClientCount() <= initial && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if s.hub.ClientCount() <= initial {
			t.Fatal("test websocket client was not registered")
		}
		return conn
	}

	finding := map[string]any{
		"target_id": "live-t", "type": "sqli",
		"url": "https://example.com/?id=1", "parameter": "", "finding_id": "live-f",
	}
	quietConn := connect()
	s.broadcastAndScore("new_vuln_finding", finding)
	if event, ok := readWSEvent(t, quietConn, time.Second); !ok || event != "new_vuln_finding" {
		t.Fatalf("quiet round live event = (%q,%v), want new_vuln_finding", event, ok)
	}
	// No second (notification_created) event may be derived from the finding.
	if event, ok := readWSEvent(t, quietConn, 150*time.Millisecond); ok {
		t.Fatalf("quiet round broadcast an extra event %q", event)
	}
	quietConn.Close()
	// Let the hub process the unregister before opening the control connection.
	time.Sleep(25 * time.Millisecond)

	var notifications int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id='live-t'`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 0 {
		t.Fatalf("quiet round inserted %d durable notifications, want 0", notifications)
	}
	if notifier.newVulns != 0 {
		t.Fatalf("quiet round enqueued %d Telegram alerts, want 0", notifier.newVulns)
	}
	var findings int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vuln_findings WHERE id='live-f' AND COALESCE(status,'finding')='finding'`).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if findings != 1 {
		t.Fatalf("quiet round lost its finding row: %d", findings)
	}

	// Positive control: once the flag is cleared (and the cache invalidated),
	// the same finding also raises the durable bell and a Telegram alert.
	if _, err := s.db.Exec(`UPDATE targets SET quiet_until_first_run=0, quiet_set_at=NULL WHERE id='live-t'`); err != nil {
		t.Fatal(err)
	}
	scanner.InvalidateQuietCache("live-t")
	normalConn := connect()
	defer normalConn.Close()
	s.broadcastAndScore("new_vuln_finding", finding)
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		event, ok := readWSEvent(t, normalConn, time.Second)
		if !ok {
			t.Fatalf("post-quiet websocket event #%d missing, got %v", i, seen)
		}
		seen[event] = true
	}
	for _, event := range []string{"new_vuln_finding", "notification_created"} {
		if !seen[event] {
			t.Errorf("post-quiet websocket events %v missing %s", seen, event)
		}
	}
	if notifier.newVulns != 1 {
		t.Fatalf("post-quiet Telegram alerts = %d, want 1", notifier.newVulns)
	}
}

// readWSEvent reads one websocket frame. A read timeout is reported as ok=false;
// note that a timed-out gorilla connection cannot be reused afterwards.
func readWSEvent(t *testing.T, conn *websocket.Conn, timeout time.Duration) (string, bool) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(timeout))
	_, data, err := conn.ReadMessage()
	if err != nil {
		return "", false
	}
	var msg struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("decode websocket message: %v", err)
	}
	return msg.Type, true
}
