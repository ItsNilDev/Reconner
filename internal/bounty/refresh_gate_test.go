package bounty

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// RefreshProgramDetails and EnsureDetails share one context-aware gate per
// program. A second forced refresh must be released by its own deadline while
// the first is still talking to the provider — a plain sync.Mutex wait would
// ignore the deadline entirely.
func TestRefreshProgramDetailsPerProgramGateHonorsDeadline(t *testing.T) {
	svc, _ := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "gate-1", Handle: "gate-1",
		Name: "Gate Program", Status: "live",
		Assets: []Asset{{ExternalID: "s1", Identifier: "gate.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true}},
	}
	storeTestProgram(t, svc, &p)

	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var request struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		if strings.Contains(request.Query, "ReconnerProgramScope") {
			detailCalls.Add(1)
			select {
			case arrived <- struct{}{}:
			default:
			}
			<-release
			_, _ = w.Write([]byte(`{"data":{"team":{"structured_scopes":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
				{"id":"s1","asset_identifier":"gate.test","asset_type":"DOMAIN","eligible_for_submission":true}
			]}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"teams":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[]}}}`))
	}))
	defer server.Close()
	if err := useProviderServer(svc, server.URL); err != nil {
		t.Fatal(err)
	}

	firstDone := make(chan error, 1)
	go func() {
		firstCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := svc.RefreshProgramDetails(firstCtx, p.ID)
		firstDone <- err
	}()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("first refresh never reached the provider")
	}

	secondCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	_, err := svc.RefreshProgramDetails(secondCtx, p.ID)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second refresh error = %v, want deadline exceeded", err)
	}
	if got := detailCalls.Load(); got != 1 {
		t.Fatalf("provider detail calls = %d, want 1 (gate let a second fetch through)", got)
	}

	releaseAll()
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first refresh failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first refresh did not finish after the provider was released")
	}
}
