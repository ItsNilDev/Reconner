package bounty

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/recon-platform/internal/database"
)

func testCatalog(t *testing.T) (*Service, *database.DB) {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	return NewService(db, nil), db
}

func storeTestProgram(t *testing.T, svc *Service, p *Program) {
	t.Helper()
	finalizeProgramAssets(p)
	if err := svc.upsertProgram(context.Background(), p, p); err != nil {
		t.Fatal(err)
	}
	if err := svc.replaceAssets(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogFiltersAndProjectScopeLifecycle(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider:       "hackerone",
		ExternalID:     "team-1",
		Handle:         "acme",
		Name:           "Acme",
		URL:            "https://hackerone.com/acme",
		Status:         "live",
		ProgramType:    "bug_bounty",
		Industry:       "software",
		OffersBounties: true,
		SafeHarbor:     "full",
		MaxRewardCents: 500000,
		Assets: []Asset{
			{ExternalID: "scope-1", Identifier: "*.acme.test", AssetType: "WILDCARD", InScope: true, EligibleSubmission: true, EligibleBounty: true, Active: true},
			{ExternalID: "scope-out", Identifier: "old.acme.test", AssetType: "DOMAIN", InScope: false, EligibleSubmission: false, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)

	yes := true
	result, err := svc.ListPrograms(context.Background(), ListOptions{
		Provider: "hackerone", SafeHarbor: "full", HasWildcard: &yes, OffersBounties: &yes,
		MinAssets: 1, MaxAssets: 1, MinRewardCents: 100000, AssetType: "wildcard",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 1 || len(result.Programs) != 1 || result.Programs[0].Handle != "acme" {
		t.Fatalf("catalog filters did not preserve the expected program: %#v", result)
	}

	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Acme monitored", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true, MonitorIntervalHours: 6,
	})
	if err != nil {
		t.Fatal(err)
	}
	var imported, enabled int
	if err := db.QueryRow(`SELECT COUNT(*),COALESCE(SUM(monitor_enabled),0) FROM assets WHERE target_id=? AND approval_status='approved'`, projectID).Scan(&imported, &enabled); err != nil {
		t.Fatal(err)
	}
	if imported != 1 || enabled != 1 {
		t.Fatalf("project import=%d enabled=%d, want 1/1", imported, enabled)
	}

	// A provider-side addition becomes a pending review event; it must not be
	// inserted into the project's active assets until explicitly approved.
	p.Assets = append(p.Assets, Asset{ExternalID: "scope-2", Identifier: "api.acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true})
	storeTestProgram(t, svc, &p)
	var eventID string
	if err := db.QueryRow(`SELECT id FROM bounty_scope_events WHERE target_id=? AND event_type='added' AND status='pending'`, projectID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=?`, projectID).Scan(&imported); err != nil {
		t.Fatal(err)
	}
	if imported != 1 {
		t.Fatalf("new upstream scope was activated without approval: %d assets", imported)
	}
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "approve"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND approval_status='approved'`, projectID).Scan(&imported); err != nil {
		t.Fatal(err)
	}
	if imported != 2 {
		t.Fatalf("approved addition was not imported: %d assets", imported)
	}

	// Removal is fail-safe: the old asset is suspended immediately, even before
	// the operator resolves the informational removal event.
	p.Assets = p.Assets[1:]
	storeTestProgram(t, svc, &p)
	var status string
	var monitor int
	if err := db.QueryRow(`SELECT approval_status,monitor_enabled FROM assets WHERE target_id=? AND value='*.acme.test'`, projectID).Scan(&status, &monitor); err != nil {
		t.Fatal(err)
	}
	if status != "suspended" || monitor != 0 {
		t.Fatalf("removed scope remained active: status=%s monitor=%d", status, monitor)
	}

	// If a formerly public program disappears from a successful provider
	// listing, preserve the project but suspend every remaining linked asset.
	if err := svc.markMissingPrograms(context.Background(), "hackerone", map[string]bool{"some-other-public-program": true}); err != nil {
		t.Fatal(err)
	}
	var programStatus string
	if err := db.QueryRow(`SELECT status FROM bounty_programs WHERE id=?`, p.ID).Scan(&programStatus); err != nil {
		t.Fatal(err)
	}
	if programStatus != "unavailable" {
		t.Fatalf("missing program status=%q, want unavailable", programStatus)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND approval_status='approved'`, projectID).Scan(&imported); err != nil {
		t.Fatal(err)
	}
	if imported != 0 {
		t.Fatalf("missing public program left %d approved assets", imported)
	}
}

func TestResolveRejectsAssetThatBecameIneligible(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{Provider: "hackerone", ExternalID: "t2", Handle: "safe", Name: "Safe", Status: "live", Assets: []Asset{
		{ExternalID: "one", Identifier: "safe.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
	}}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{AssetIDs: []string{p.Assets[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	p.Assets = append(p.Assets, Asset{ExternalID: "two", Identifier: "new.safe.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true})
	storeTestProgram(t, svc, &p)
	var eventID, programAssetID string
	if err := db.QueryRow(`SELECT id,program_asset_id FROM bounty_scope_events WHERE target_id=? AND event_type='added' AND status='pending'`, projectID).Scan(&eventID, &programAssetID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE bounty_program_assets SET active=0,in_scope=0,eligible_submission=0 WHERE id=?`, programAssetID); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "approve"); err == nil || !strings.Contains(err.Error(), "no longer active") {
		t.Fatalf("stale scope approval should fail closed, got %v", err)
	}
}

func TestRejectedScopeDecisionsSuppressReappearance(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "decision-1", Handle: "decide", Name: "Decide", Status: "live",
		Assets: []Asset{
			{ExternalID: "one", Identifier: "one.decide.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true, RawHash: "v1"},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{AssetIDs: []string{p.Assets[0].ID}})
	if err != nil {
		t.Fatal(err)
	}

	p.Assets = append(p.Assets, Asset{ExternalID: "two", Identifier: "two.decide.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true, RawHash: "v1"})
	storeTestProgram(t, svc, &p)
	var eventID string
	if err := db.QueryRow(`SELECT id FROM bounty_scope_events WHERE target_id=? AND event_type='added' AND status='pending'`, projectID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "reject"); err != nil {
		t.Fatal(err)
	}

	var decisions, pending int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_decisions WHERE target_id=?`, projectID).Scan(&decisions); err != nil {
		t.Fatal(err)
	}
	if decisions != 1 {
		t.Fatalf("reject did not store a decision: got %d", decisions)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=? AND status='pending'`, projectID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("rejected event still pending: got %d", pending)
	}

	// A resync with the same program state must not recreate the event.
	storeTestProgram(t, svc, &p)
	var added int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=? AND event_type='added'`, projectID).Scan(&added); err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Fatalf("rejected addition reappeared: got %d added events", added)
	}

	// A rejected event can be approved later. The decision flips and the asset lands.
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "approve"); err != nil {
		t.Fatal(err)
	}
	var status, decision string
	if err := db.QueryRow(`SELECT status FROM bounty_scope_events WHERE id=?`, eventID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "approved" {
		t.Fatalf("reopened event status=%q, want approved", status)
	}
	if err := db.QueryRow(`SELECT decision FROM bounty_scope_decisions WHERE target_id=? AND event_type='added'`, projectID).Scan(&decision); err != nil {
		t.Fatal(err)
	}
	if decision != "approve" {
		t.Fatalf("stored decision=%q, want approve", decision)
	}
	var assets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND approval_status='approved'`, projectID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if assets != 2 {
		t.Fatalf("approved addition did not land: got %d assets", assets)
	}

	// A genuine later change has a new fingerprint and is reported again.
	p.Assets[1].RawHash = "v2"
	storeTestProgram(t, svc, &p)
	var modified int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=? AND event_type='modified' AND status='pending'`, projectID).Scan(&modified); err != nil {
		t.Fatal(err)
	}
	if modified != 1 {
		t.Fatalf("genuine scope modification was suppressed: got %d events", modified)
	}
}

func TestHackerOneProviderContract(t *testing.T) {
	svc, db := testCatalog(t)
	detailCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var request struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		if strings.Contains(request.Query, "ReconnerProgramScope") {
			detailCalls++
			_, _ = w.Write([]byte(`{"data":{"team":{"structured_scopes":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
				{"id":"scope","asset_identifier":"*.demo.test","asset_type":"WILDCARD","eligible_for_submission":true,"eligible_for_bounty":true}
			]}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"teams":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[{"node":{
			"id":"team","handle":"demo","name":"Demo","state":"public_mode","type":"BugBountyProgram",
			"offers_bounties":true,"launched_at":"2026-01-02T03:04:05Z","last_updated_at":"2026-02-02T03:04:05Z","currency":"usd",
			"declarative_policy":{"protected_by_gold_standard_safe_harbor":true}}}]}}}`))
	}))
	defer server.Close()
	old := hackerOneGraphQLURL
	hackerOneGraphQLURL = server.URL
	t.Cleanup(func() { hackerOneGraphQLURL = old })

	if err := svc.syncHackerOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count, wildcards, eagerAssets int
	var safe string
	if err := db.QueryRow(`SELECT COUNT(*),MAX(wildcard_count),MAX(safe_harbor) FROM bounty_programs WHERE provider='hackerone'`).Scan(&count, &wildcards, &safe); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets`).Scan(&eagerAssets); err != nil {
		t.Fatal(err)
	}
	if count != 1 || wildcards != 0 || safe != "full" || eagerAssets != 0 || detailCalls != 0 {
		t.Fatalf("unexpected HackerOne list/lazy contract: count=%d wildcards=%d safe=%q eager=%d detail_calls=%d", count, wildcards, safe, eagerAssets, detailCalls)
	}
	var programID string
	if err := db.QueryRow(`SELECT id FROM bounty_programs WHERE provider='hackerone'`).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	wildcard := true
	indexed, err := svc.ListPrograms(context.Background(), ListOptions{HasWildcard: &wildcard})
	if err != nil {
		t.Fatal(err)
	}
	if !indexed.DetailIndex.Running || indexed.DetailIndex.Total != 1 {
		t.Fatalf("scope-derived filter must start the unopened-program index, got %+v", indexed.DetailIndex)
	}
	deadline := time.Now().Add(2 * time.Second)
	for svc.DetailIndexStatus().Running && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	indexed, err = svc.ListPrograms(context.Background(), ListOptions{HasWildcard: &wildcard})
	if err != nil {
		t.Fatal(err)
	}
	if indexed.Total != 1 || len(indexed.Programs) != 1 || !indexed.Programs[0].DetailsLoaded {
		t.Fatalf("wildcard filter must include unopened catalog programs after indexing: %+v", indexed)
	}
	p, err := svc.GetProgram(context.Background(), programID)
	if err != nil {
		t.Fatal(err)
	}
	if p.WildcardCount != 1 || len(p.Assets) != 1 || detailCalls != 1 {
		t.Fatalf("unexpected normalized HackerOne detail: wildcards=%d assets=%d calls=%d", p.WildcardCount, len(p.Assets), detailCalls)
	}
}

func TestBugcrowdProviderContractAndRelativeBriefURL(t *testing.T) {
	svc, db := testCatalog(t)
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/engagement_listings":
			w.Header().Set("Content-Type", "application/json")
			level := r.URL.Query().Get("safe_harbor_status")
			engagements := "[]"
			total := 0
			if level == "" || level == "full" {
				engagements = `[{"name":"Acme","briefUrl":"` + server.URL + `/engagements/acme","scopeRank":4,"accessStatus":"open","industryName":"Software","rewardSummary":{"minReward":"$100","maxReward":"$5,000"}}]`
				total = 1
			}
			_, _ = w.Write([]byte(`{"engagements":` + engagements + `,"paginationMeta":{"totalCount":` + string(rune('0'+total)) + `,"limit":24}}`))
		case "/engagements/acme":
			_, _ = w.Write([]byte(`<script>{"getBriefVersionDocument":"/brief/acme"}</script>`))
		case "/brief/acme.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engagementId":"e1","publishedAt":"2026-01-01T00:00:00Z","statusLabel":"In progress","data":{
				"engagement":{"startsAt":"2026-01-01T00:00:00Z"},"scope":[{"id":"g1","name":"Web","inScope":true,
				"targets":[{"id":"a1","uri":"*.acme.test","category":"website"}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := bugcrowdBaseURL
	bugcrowdBaseURL = server.URL
	t.Cleanup(func() { bugcrowdBaseURL = old })

	if err := svc.syncBugcrowd(context.Background()); err != nil {
		t.Fatal(err)
	}
	var before int
	_ = db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets`).Scan(&before)
	if before != 0 {
		t.Fatalf("Bugcrowd catalog sync must be list-only, got %d eager assets", before)
	}
	var programID string
	if err := db.QueryRow(`SELECT id FROM bounty_programs WHERE provider='bugcrowd'`).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetProgram(context.Background(), programID); err != nil {
		t.Fatal(err)
	}
	var count, wildcards int
	var safe string
	var status string
	if err := db.QueryRow(`SELECT COUNT(*),MAX(wildcard_count),MAX(safe_harbor),MAX(status) FROM bounty_programs WHERE provider='bugcrowd'`).Scan(&count, &wildcards, &safe, &status); err != nil {
		t.Fatal(err)
	}
	if count != 1 || wildcards != 1 || safe != "full" || status != "live" {
		t.Fatalf("unexpected normalized Bugcrowd contract: count=%d wildcards=%d safe=%q status=%q", count, wildcards, safe, status)
	}
}

func TestIntigritiProviderIsListFirstAndScopeLazy(t *testing.T) {
	svc, db := testCatalog(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/core/public/programs":
			_, _ = w.Write([]byte(`[{"programId":"i1","status":3,"confidentialityLevel":4,"companyHandle":"acme","handle":"bbp","name":"Acme","description":"Public program","industry":"software","minBounty":{"value":50,"currency":"EUR"},"maxBounty":{"value":5000,"currency":"EUR"},"createdAt":1760000000,"lastUpdatedAt":1761000000},{"programId":"private","status":3,"confidentialityLevel":2,"companyHandle":"private","handle":"apply","name":"Apply"}]`))
		case "/api/core/public/programs/acme/bbp":
			_, _ = w.Write([]byte(`{"programId":"i1","status":3,"confidentialityLevel":4,"assetsCollection":[{"createdAt":1761000000,"content":{"assetsAndGroups":[{"discriminator":1,"id":"a1","companyAssetId":"stable-a1","typeId":7,"name":"*.acme.test","bountyTierId":3},{"discriminator":2,"id":"g1","name":"Out of scope","assets":[{"discriminator":1,"id":"a2","companyAssetId":"stable-a2","typeId":1,"name":"old.acme.test","bountyTierId":5}]}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := intigritiCoreURL
	intigritiCoreURL = server.URL + "/api/core"
	t.Cleanup(func() { intigritiCoreURL = old })

	if err := svc.syncIntigriti(context.Background()); err != nil {
		t.Fatal(err)
	}
	var programID string
	var programs, eager int
	_ = db.QueryRow(`SELECT COUNT(*),MIN(id) FROM bounty_programs WHERE provider='intigriti'`).Scan(&programs, &programID)
	_ = db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets`).Scan(&eager)
	if programs != 1 || eager != 0 {
		t.Fatalf("Intigriti list normalization/lazy boundary: programs=%d eager_assets=%d", programs, eager)
	}
	p, err := svc.GetProgram(context.Background(), programID)
	if err != nil {
		t.Fatal(err)
	}
	if p.AssetCount != 2 || p.InScopeCount != 1 || p.WildcardCount != 1 {
		t.Fatalf("unexpected Intigriti scope normalization: %+v", p)
	}
}

func TestYesWeHackProviderIsListFirstAndScopeLazy(t *testing.T) {
	svc, db := testCatalog(t)
	detailCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/programs" && r.URL.Query().Get("page") == "1":
			_, _ = w.Write([]byte(`{"items":[{"title":"Acme","slug":"acme","activity_area":"Tech","type":"bug-bounty","status":"V","public":true,"bounty":true,"bounty_reward_min":100,"bounty_reward_max":4000,"scopes_count":2,"last_update_at":"2026-01-02T03:04:05Z","thumbnail":{"url":"https://cdn.test/acme.png"},"business_unit":{"currency":"EUR","description":"Acme public program"}}],"pagination":{"page":1,"nb_pages":1}}`))
		case r.URL.Path == "/programs/acme":
			detailCalls++
			_, _ = w.Write([]byte(`{"title":"Acme","slug":"acme","type":"bug-bounty","status":"V","public":true,"bounty":true,"business_unit":{"currency":"EUR"},"scopes":[{"scope":"https://app.acme.test/","scope_type":"web-application","scope_type_name":"Web application","asset_value":"HIGH"},{"scope":"api.acme.test","scope_type":"api","scope_type_name":"API","asset_value":"CRITICAL"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := yesWeHackAPIURL
	yesWeHackAPIURL = server.URL
	t.Cleanup(func() { yesWeHackAPIURL = old })

	if err := svc.syncYesWeHack(context.Background()); err != nil {
		t.Fatal(err)
	}
	var programID string
	_ = db.QueryRow(`SELECT id FROM bounty_programs WHERE provider='yeswehack'`).Scan(&programID)
	if detailCalls != 0 {
		t.Fatalf("YesWeHack detail fetched eagerly %d time(s)", detailCalls)
	}
	p, err := svc.GetProgram(context.Background(), programID)
	if err != nil {
		t.Fatal(err)
	}
	if p.InScopeCount != 2 || detailCalls != 1 {
		t.Fatalf("YesWeHack lazy detail mismatch: assets=%d calls=%d", p.InScopeCount, detailCalls)
	}
	if _, err := svc.GetProgram(context.Background(), programID); err != nil || detailCalls != 1 {
		t.Fatalf("cached detail was refetched: err=%v calls=%d", err, detailCalls)
	}
}

// Opt-in contract check against the public provider catalogs. CI stays fully
// deterministic; maintainers can run this before a release to catch an upstream
// schema change that fixture tests cannot predict.
func TestLivePublicCatalogContracts(t *testing.T) {
	if os.Getenv("RECONNER_LIVE_CATALOG_TEST") != "1" {
		t.Skip("set RECONNER_LIVE_CATALOG_TEST=1 to query public provider catalogs")
	}
	svc, db := testCatalog(t)
	if err := svc.syncHackerOne(context.Background()); err != nil {
		t.Fatalf("live HackerOne contract: %v", err)
	}
	if err := svc.syncBugcrowd(context.Background()); err != nil {
		t.Fatalf("live Bugcrowd contract: %v", err)
	}
	if err := svc.syncIntigriti(context.Background()); err != nil {
		t.Fatalf("live Intigriti contract: %v", err)
	}
	if err := svc.syncYesWeHack(context.Background()); err != nil {
		t.Fatalf("live YesWeHack contract: %v", err)
	}
	for _, provider := range []string{"hackerone", "bugcrowd", "intigriti", "yeswehack"} {
		var programs, assets int
		if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_programs WHERE provider=?`, provider).Scan(&programs); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets a JOIN bounty_programs p ON p.id=a.program_id WHERE p.provider=? AND a.active=1`, provider).Scan(&assets); err != nil {
			t.Fatal(err)
		}
		if programs > 0 && assets == 0 {
			rows, _ := db.Query(`SELECT id FROM bounty_programs WHERE provider=? AND status='live' LIMIT 8`, provider)
			var ids []string
			for rows != nil && rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			if rows != nil {
				rows.Close()
			}
			for _, id := range ids {
				if _, err := svc.GetProgram(context.Background(), id); err != nil {
					continue
				}
				_ = db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets a JOIN bounty_programs p ON p.id=a.program_id WHERE p.provider=? AND a.active=1`, provider).Scan(&assets)
				if assets > 0 {
					break
				}
			}
		}
		if programs == 0 || assets == 0 {
			t.Fatalf("%s live catalog normalized programs=%d assets=%d", provider, programs, assets)
		}
		t.Logf("%s: %d programs, %d active declared assets", provider, programs, assets)
	}
}

func TestCreateProjectWithOnlyAppStoreAssets(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "only-store", Handle: "only-store", Name: "Only Store",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "os1", Identifier: "https://play.google.com/store/apps/details?id=com.example", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "os2", Identifier: "https://apps.apple.com/us/app/example/id123456789", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "os3", Identifier: "https://marketplace.atlassian.com/apps/1212096/x", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "os4", Identifier: "Third Party Marketplace Apps", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	ids := []string{p.Assets[0].ID, p.Assets[1].ID, p.Assets[2].ID, p.Assets[3].ID}

	if _, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{AssetIDs: ids, WatchOnly: true}); err == nil {
		t.Fatal("breadth create with only store assets must fail")
	} else if !strings.Contains(err.Error(), "no web assets") {
		t.Fatalf("error=%q, want a no-web-assets error", err.Error())
	}

	var targets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM targets`).Scan(&targets); err != nil {
		t.Fatal(err)
	}
	if targets != 0 {
		t.Fatalf("failed create left %d targets, want 0", targets)
	}
}

func TestReconcileSkipsNonScannableScopeEvents(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "bell-1", Handle: "bell", Name: "Bell",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "scope-1", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Bell", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	p.Assets = append(p.Assets,
		Asset{ExternalID: "s2", Identifier: "https://play.google.com/store/apps/details?id=com.example", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "s3", Identifier: "com.example.app", AssetType: "ANDROID", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "s4", Identifier: "Third Party Marketplace Apps", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "s5", Identifier: "www.acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "s6", Identifier: "192.0.2.10", AssetType: "IP", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "s7", Identifier: "All IPs owned by Acme", AssetType: "DESCRIPTION", InScope: true, EligibleSubmission: true, Active: true},
	)
	storeTestProgram(t, svc, &p)

	want := map[string]bool{"www.acme.test": true, "192.0.2.10": true}
	rows, err := db.Query(`SELECT identifier,event_type FROM bounty_scope_events WHERE target_id=?`, projectID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var identifier, eventType string
		if err := rows.Scan(&identifier, &eventType); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if eventType != "added" {
			t.Errorf("event %q has type %q, want added", identifier, eventType)
		}
		if !want[identifier] {
			t.Errorf("unexpected scope event for %q", identifier)
			continue
		}
		delete(want, identifier)
	}
	rows.Close()
	if len(want) != 0 {
		t.Errorf("missing scope events for: %v", want)
	}

	var notifications int
	if err := db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id=? AND type='bounty_scope_change'`, projectID).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 {
		t.Errorf("scope-change bell rows=%d, want 1", notifications)
	}

	var approved int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND approval_status='approved'`, projectID).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	if approved != 1 {
		t.Errorf("approved assets=%d, want 1 (new scope stays pending)", approved)
	}
}

func TestReconcileSuspendsStaleNonWebAsset(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "bell-2", Handle: "bell2", Name: "Bell 2",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "scope-1", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "scope-store", Identifier: "https://play.google.com/store/apps/details?id=com.example", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Bell 2", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	storeAssetID := p.Assets[1].ID
	storeIdentifier := p.Assets[1].Identifier
	_, err = db.Exec(`INSERT INTO assets(id,target_id,name,value,kind,asset_type,source,source_id,approval_status,monitor_enabled,metadata,updated_at)
		VALUES(?,?,?,?,?,?,'bounty:catalog',?,'approved',1,'{}',CURRENT_TIMESTAMP)`,
		"legacy-store", projectID, storeIdentifier, storeIdentifier, "web", "app_store", storeAssetID)
	if err != nil {
		t.Fatal(err)
	}

	p.Assets = p.Assets[:1]
	storeTestProgram(t, svc, &p)

	var status string
	if err := db.QueryRow(`SELECT approval_status FROM assets WHERE id='legacy-store'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "suspended" {
		t.Fatalf("stale store asset status=%q, want suspended", status)
	}
	var events, notifications int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=?`, projectID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id=? AND type='bounty_scope_change'`, projectID).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if events != 0 || notifications != 0 {
		t.Fatalf("stale cleanup created events=%d bell rows=%d, want 0/0", events, notifications)
	}
}

// TestReconcileRefreshesProgramDenySnapshot proves that a sync replaces only
// the typed bounty deny rules it owns. Manual rules and sibling-program rules
// survive, stale rules disappear, and newly excluded descendants are added to
// target_exclusions.
func TestReconcileRefreshesProgramDenySnapshot(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "deny-1", Handle: "deny1", Name: "Deny 1",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "scope-in", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "scope-out", Identifier: "old.acme.test", AssetType: "DOMAIN", InScope: false, EligibleSubmission: false, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Deny 1", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var legacyRaw string
	if err := db.QueryRow(`SELECT COALESCE(exclude_scope,'') FROM targets WHERE id=?`, projectID).Scan(&legacyRaw); err != nil {
		t.Fatal(err)
	}
	if legacyRaw != "" {
		t.Fatalf("import targets.exclude_scope=%q, want empty", legacyRaw)
	}

	loadExclusions := func() map[string]bool {
		t.Helper()
		rows, err := db.Query(`SELECT source, program_id, pattern FROM target_exclusions WHERE target_id=?`, projectID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]bool{}
		for rows.Next() {
			var source, programID, pattern string
			if err := rows.Scan(&source, &programID, &pattern); err != nil {
				t.Fatal(err)
			}
			got[source+"|"+programID+"|"+pattern] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}

	initial := loadExclusions()
	if !initial["bounty|"+p.ID+"|old.acme.test"] {
		t.Fatalf("import target_exclusions=%v, want bounty rule for old.acme.test", initial)
	}
	if _, err := db.Exec(`INSERT INTO target_exclusions(id,target_id,source,program_id,pattern) VALUES('manual-1',?,'manual','','manual.example.test')`, projectID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO target_exclusions(id,target_id,source,program_id,pattern) VALUES('sibling-1',?,'bounty','sibling-program','sibling.acme.test')`, projectID); err != nil {
		t.Fatal(err)
	}

	// The program now permits old.acme.test and denies new.acme.test.
	p.Assets = []Asset{
		{ExternalID: "scope-in", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		{ExternalID: "scope-out", Identifier: "old.acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		{ExternalID: "scope-out2", Identifier: "new.acme.test", AssetType: "DOMAIN", InScope: false, EligibleSubmission: false, Active: true},
	}
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	after := loadExclusions()
	if after["bounty|"+p.ID+"|old.acme.test"] {
		t.Fatalf("stale program rule survived sync: %v", after)
	}
	if !after["bounty|"+p.ID+"|new.acme.test"] {
		t.Fatalf("new program deny rule missing: %v", after)
	}
	if !after["manual||manual.example.test"] {
		t.Fatalf("manual rule was removed by sync: %v", after)
	}
	if !after["bounty|sibling-program|sibling.acme.test"] {
		t.Fatalf("sibling program rule was removed by sync: %v", after)
	}
}

// A deny rule can change without any asset row. Sync records the rule edit
// itself, and a repeated sync of the same rules adds no duplicate event.
func TestReconcileRecordsDenyRuleEvents(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "deny-rule-1", Handle: "denyrule", Name: "Deny Rule",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "scope-in", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Deny Rule", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	countRules := func(eventType string) int {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=? AND event_type=?`, projectID, eventType).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	p.Assets = append(p.Assets, Asset{
		ExternalID: "scope-out", Identifier: "admin.acme.test", AssetType: "DOMAIN",
		InScope: false, EligibleSubmission: false, Active: true,
	})
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	if countRules("rule_added") != 1 {
		t.Fatalf("rule_added events=%d, want 1", countRules("rule_added"))
	}
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	if countRules("rule_added") != 1 {
		t.Fatalf("repeat sync added rule event: %d", countRules("rule_added"))
	}

	p.Assets = p.Assets[:1]
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	if countRules("rule_removed") != 1 {
		t.Fatalf("rule_removed events=%d, want 1", countRules("rule_removed"))
	}

	// Restore then withdraw the same rule again. A genuine second change must
	// not be suppressed by an older decision on the same identifier.
	p.Assets = append(p.Assets, Asset{
		ExternalID: "scope-out", Identifier: "admin.acme.test", AssetType: "DOMAIN",
		InScope: false, EligibleSubmission: false, Active: true,
	})
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	p.Assets = p.Assets[:1]
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	if countRules("rule_removed") != 2 {
		t.Fatalf("rule_removed events=%d after second withdraw, want 2", countRules("rule_removed"))
	}
}

func TestListScopeEventsHidesNonWebHistory(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "bell-3", Handle: "bell3", Name: "Bell 3",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "scope-1", Identifier: "acme.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "scope-store", Identifier: "https://play.google.com/store/apps/details?id=com.example", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name: "Bell 3", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ id, assetID, identifier string }{
		{"evt-store", p.Assets[1].ID, p.Assets[1].Identifier},
		{"evt-web", p.Assets[0].ID, p.Assets[0].Identifier},
	} {
		_, err := db.Exec(`INSERT INTO bounty_scope_events(id,target_id,program_id,program_asset_id,event_type,identifier,old_json,new_json,status)
			VALUES(?,?,?,?,'added',?,'{}','{}','pending')`, row.id, projectID, p.ID, row.assetID, row.identifier)
		if err != nil {
			t.Fatal(err)
		}
	}
	events, err := svc.ListScopeEvents(context.Background(), projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != "evt-web" {
		t.Fatalf("scope events=%+v, want only evt-web", events)
	}
}

func TestReplaceAssetsRefusesEmptyScrape(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider: "hackerone", ExternalID: "empty-1", Handle: "empty", Name: "Empty",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{{ExternalID: "a1", Identifier: "app.example.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true}},
	}
	storeTestProgram(t, svc, &p)
	p.Assets = nil
	if err := svc.replaceAssets(context.Background(), &p); err == nil {
		t.Fatal("empty scrape must refuse to wipe active scope")
	}
	var active int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_assets WHERE program_id=? AND active=1`, p.ID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active == 0 {
		t.Fatal("active scope was wiped by an empty scrape")
	}
}

func TestProgramDenyRulesDeduplicatesAndKeepsMultiWordRules(t *testing.T) {
	p := Program{
		ID: "p1",
		Assets: []Asset{
			{Identifier: "  *.api.example.com, staging.example.com  ", Active: true, InScope: false, EligibleSubmission: false},
			{Identifier: "*.api.example.com, staging.example.com", Active: true, InScope: false, EligibleSubmission: false},
			{Identifier: "in.example.com", Active: true, InScope: true, EligibleSubmission: true},
			{Identifier: "inactive.example.com", Active: false, InScope: false, EligibleSubmission: false},
			{Identifier: "   ", Active: true, InScope: false, EligibleSubmission: false},
			{Identifier: "ineligible.example.com", Active: true, InScope: true, EligibleSubmission: false},
		},
	}
	got := programDenyRules(p)
	if len(got) != 2 || got[0] != "*.api.example.com, staging.example.com" || got[1] != "ineligible.example.com" {
		t.Fatalf("programDenyRules = %v", got)
	}
}

func TestDenyRuleEventHasCleanIdentifierAndNotifies(t *testing.T) {
	svc, db := testCatalog(t)
	var got []string
	svc.SetScopeEventNotify(func(_ context.Context, _, _, _, eventType, identifier string) {
		got = append(got, eventType+":"+identifier)
	})
	p := Program{
		Provider: "hackerone", ExternalID: "rule-1", Handle: "rule", Name: "Rule",
		Status: "live", ProgramType: "bug_bounty",
		Assets: []Asset{
			{ExternalID: "in", Identifier: "app.example.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{Name: "Rule", AssetIDs: []string{p.Assets[0].ID}, MonitorEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	got = nil

	p.Assets = append(p.Assets, Asset{
		ExternalID: "out", Identifier: "admin.example.test", AssetType: "DOMAIN",
		InScope: false, EligibleSubmission: false, Active: true,
	})
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}

	assertRuleJSON := func(raw string, wantIdentifier string) {
		t.Helper()
		var payload map[string]any
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatalf("rule event payload is not valid JSON (%q): %v", raw, err)
		}
		if payload["identifier"] != wantIdentifier || payload["rule"] != wantIdentifier || payload["in_scope"] != false {
			t.Fatalf("unexpected rule event payload %v", payload)
		}
	}

	var identifier, oldJSON, newJSON string
	if err := db.QueryRow(`SELECT identifier, old_json, new_json FROM bounty_scope_events WHERE target_id=? AND event_type='rule_added'`, projectID).Scan(&identifier, &oldJSON, &newJSON); err != nil {
		t.Fatal(err)
	}
	if identifier != "admin.example.test" || strings.Contains(identifier, "#bounty:") || strings.Contains(identifier, "|") {
		t.Fatalf("rule_added identifier is not clean: %q", identifier)
	}
	if oldJSON != "{}" {
		t.Fatalf("rule_added old_json = %q, want {}", oldJSON)
	}
	assertRuleJSON(newJSON, "admin.example.test")

	found := false
	for _, v := range got {
		if v == "rule_added:admin.example.test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("onScopeEvent callback missing rule_added:admin.example.test, got %v", got)
	}

	got = nil
	p.Assets = p.Assets[:1]
	storeTestProgram(t, svc, &p)
	if err := svc.reconcileProject(context.Background(), projectID, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT identifier, old_json, new_json FROM bounty_scope_events WHERE target_id=? AND event_type='rule_removed'`, projectID).Scan(&identifier, &oldJSON, &newJSON); err != nil {
		t.Fatal(err)
	}
	if identifier != "admin.example.test" || strings.Contains(identifier, "#bounty:") || strings.Contains(identifier, "|") {
		t.Fatalf("rule_removed identifier is not clean: %q", identifier)
	}
	assertRuleJSON(oldJSON, "admin.example.test")
	if newJSON != "{}" {
		t.Fatalf("rule_removed new_json = %q, want {}", newJSON)
	}
	found = false
	for _, v := range got {
		if v == "rule_removed:admin.example.test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("onScopeEvent callback missing rule_removed:admin.example.test, got %v", got)
	}
}

func TestApproveRenameKeepsNewAssetAndDropsOld(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{Provider: "hackerone", ExternalID: "rename-1", Handle: "rename", Name: "Rename", Status: "live", Assets: []Asset{
		{ExternalID: "a1", Identifier: "old.rename.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true, RawHash: "v1"},
	}}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{AssetIDs: []string{p.Assets[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	p.Assets[0].Identifier = "new.rename.test"
	p.Assets[0].RawHash = "v2"
	storeTestProgram(t, svc, &p)
	var eventID string
	if err := db.QueryRow(`SELECT id FROM bounty_scope_events WHERE target_id=? AND event_type='modified' AND status='pending'`, projectID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "approve"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='new.rename.test'`, projectID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("new asset row missing: n=%d err=%v", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='old.rename.test'`, projectID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("old asset row survived: n=%d err=%v", n, err)
	}
}

func TestRejectScopeEventDoesNotReenterHook(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{Provider: "hackerone", ExternalID: "reject-hook-1", Handle: "rejecthook", Name: "RejectHook", Status: "live", Assets: []Asset{
		{ExternalID: "one", Identifier: "one.rejecthook.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
	}}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{AssetIDs: []string{p.Assets[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	p.Assets = append(p.Assets, Asset{ExternalID: "two", Identifier: "two.rejecthook.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true})
	storeTestProgram(t, svc, &p)
	var eventID string
	if err := db.QueryRow(`SELECT id FROM bounty_scope_events WHERE target_id=? AND event_type='added' AND status='pending'`, projectID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	calls := 0
	svc.SetScopeEventNotify(func(_ context.Context, _, _, _, _ string, _ string) { calls++ })
	if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "reject"); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("reject reached scope-event hook %d time(s)", calls)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM bounty_scope_events WHERE id=?`, eventID).Scan(&status); err != nil || status != "rejected" {
		t.Fatalf("event was not rejected: status=%q err=%v", status, err)
	}
}

func TestSchemePrefixedWildcardNormalization(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider:   "hackerone",
		ExternalID: "scheme-wild-1",
		Handle:     "schemewild",
		Name:       "SchemeWild",
		Status:     "live",
		Assets: []Asset{
			{ExternalID: "a1", Identifier: "https://*.example.com/", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "a2", Identifier: "http://*.sub.example.com:8443/", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "a3", Identifier: "https://exact.example.com/", AssetType: "URL", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)

	if p.WildcardCount != 2 {
		t.Fatalf("WildcardCount = %d, want 2", p.WildcardCount)
	}
	for _, tc := range []struct {
		ident        string
		wantType     string
		wantWildcard int
	}{
		{"https://*.example.com/", "wildcard", 1},
		{"http://*.sub.example.com:8443/", "wildcard", 1},
		{"https://exact.example.com/", "url", 0},
	} {
		var assetType string
		var isWildcard int
		if err := db.QueryRow(`SELECT asset_type, is_wildcard FROM bounty_program_assets WHERE program_id=? AND identifier=?`, p.ID, tc.ident).Scan(&assetType, &isWildcard); err != nil {
			t.Fatalf("query %s: %v", tc.ident, err)
		}
		if assetType != tc.wantType || isWildcard != tc.wantWildcard {
			t.Fatalf("%s: got asset_type=%q is_wildcard=%d, want %q / %d", tc.ident, assetType, isWildcard, tc.wantType, tc.wantWildcard)
		}
	}

	// Intigriti type 1 (URL/domain) also classifies scheme-prefixed subdomain wildcards
	// as wildcard without turning path wildcards into subdomain wildcards.
	if got := normalizeAssetType("intigriti", "intigriti:1", "https://*.example.com/"); got != "wildcard" {
		t.Fatalf("intigriti:1 scheme wildcard = %q, want wildcard", got)
	}
	if got := normalizeAssetType("intigriti", "intigriti:1", "https://example.com/*"); got != "url" {
		t.Fatalf("intigriti:1 path wildcard = %q, want url", got)
	}
}

func TestResolveScopeEventWatchOnlyMonitorAndScheduleNudge(t *testing.T) {
	cases := []struct {
		name         string
		setupSQL     string
		wantNudged   bool
		wantNextRun  string // exact expected value when non-empty
		wantNextNull bool
		wantPaused   int
	}{
		{
			name:       "future watch_next_run pulled forward",
			setupSQL:   `UPDATE targets SET watch_paused=0, watch_next_run=datetime('now', '+6 hours') WHERE id=?`,
			wantNudged: true,
			wantPaused: 0,
		},
		{
			name:        "overdue watch_next_run preserved",
			setupSQL:    `UPDATE targets SET watch_paused=0, watch_next_run='2020-01-01 00:00:00' WHERE id=?`,
			wantNextRun: "2020-01-01 00:00:00",
			wantPaused:  0,
		},
		{
			name:         "null watch_next_run not woken",
			setupSQL:     `UPDATE targets SET watch_paused=0, watch_next_run=NULL WHERE id=?`,
			wantNextNull: true,
			wantPaused:   0,
		},
		{
			name:        "paused watch target untouched",
			setupSQL:    `UPDATE targets SET watch_paused=1, watch_next_run='2099-01-01 00:00:00' WHERE id=?`,
			wantNextRun: "2099-01-01 00:00:00",
			wantPaused:  1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, db := testCatalog(t)
			p := Program{
				Provider:   "hackerone",
				ExternalID: "watch-nudge-" + tc.name,
				Handle:     "watchnudge",
				Name:       "WatchNudge",
				Status:     "live",
				Assets: []Asset{
					{ExternalID: "s1", Identifier: "exact.nudge.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
				},
			}
			storeTestProgram(t, svc, &p)
			projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
				Name:      "WatchNudge",
				AssetIDs:  []string{p.Assets[0].ID},
				WatchOnly: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(tc.setupSQL, projectID); err != nil {
				t.Fatal(err)
			}
			var beforeNext string
			if !tc.wantNextNull {
				if err := db.QueryRow(`SELECT COALESCE(watch_next_run,'') FROM targets WHERE id=?`, projectID).Scan(&beforeNext); err != nil {
					t.Fatal(err)
				}
			}

			// Add a new wildcard asset upstream; Breadth auto-approves it and nudges watch_next_run.
			p.Assets = append(p.Assets, Asset{
				ExternalID: "s2", Identifier: "*.nudge.test", AssetType: "WILDCARD", InScope: true, EligibleSubmission: true, Active: true,
			})
			storeTestProgram(t, svc, &p)
			var eventID string
			if err := db.QueryRow(`SELECT id FROM bounty_scope_events WHERE target_id=? AND event_type='added' AND status='approved'`, projectID).Scan(&eventID); err != nil {
				t.Fatal(err)
			}
			var monitorEnabled int
			var assetType, approval string
			if err := db.QueryRow(`SELECT monitor_enabled, asset_type, approval_status FROM assets WHERE target_id=? AND value='*.nudge.test'`, projectID).Scan(&monitorEnabled, &assetType, &approval); err != nil {
				t.Fatal(err)
			}
			if monitorEnabled != 0 || assetType != "wildcard" || approval != "approved" {
				t.Fatalf("approved asset monitor=%d type=%q approval=%q, want 0 / wildcard / approved", monitorEnabled, assetType, approval)
			}

			var paused, isNull int
			var afterNext string
			if err := db.QueryRow(`SELECT COALESCE(watch_paused,-1), CASE WHEN watch_next_run IS NULL THEN 1 ELSE 0 END, COALESCE(watch_next_run,'') FROM targets WHERE id=?`, projectID).Scan(&paused, &isNull, &afterNext); err != nil {
				t.Fatal(err)
			}
			if paused != tc.wantPaused {
				t.Fatalf("watch_paused = %d, want %d", paused, tc.wantPaused)
			}
			if tc.wantNextNull {
				if isNull != 1 {
					t.Fatalf("watch_next_run = %q, want NULL", afterNext)
				}
				return
			}
			if tc.wantNextRun != "" && afterNext != tc.wantNextRun {
				t.Fatalf("watch_next_run = %q, want %q", afterNext, tc.wantNextRun)
			}
			if tc.wantNudged {
				var dueNow int
				if err := db.QueryRow(`SELECT CASE WHEN watch_next_run <= datetime('now', '+5 seconds') AND watch_next_run < ? THEN 1 ELSE 0 END FROM targets WHERE id=?`, beforeNext, projectID).Scan(&dueNow); err != nil {
					t.Fatal(err)
				}
				if dueNow != 1 {
					t.Fatalf("future watch_next_run was not pulled forward: before=%q after=%q", beforeNext, afterNext)
				}
			}

			// Also verify manual ResolveScopeEvent on a rejected Breadth event applies the same nudge rules.
			if _, err := db.Exec(`UPDATE bounty_scope_events SET status='rejected' WHERE id=?`, eventID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(tc.setupSQL, projectID); err != nil {
				t.Fatal(err)
			}
			if err := svc.ResolveScopeEvent(context.Background(), projectID, eventID, "approve"); err != nil {
				t.Fatal(err)
			}
			if tc.wantNudged {
				var dueNow int
				if err := db.QueryRow(`SELECT CASE WHEN watch_next_run <= datetime('now', '+5 seconds') AND watch_next_run < ? THEN 1 ELSE 0 END FROM targets WHERE id=?`, beforeNext, projectID).Scan(&dueNow); err != nil {
					t.Fatal(err)
				}
				if dueNow != 1 {
					t.Fatalf("ResolveScopeEvent did not pull future watch_next_run forward")
				}
			}
		})
	}
}

func TestReconcileProjectInvokesScopeNotificationCallbackAfterInsert(t *testing.T) {
	svc, db := testCatalog(t)
	p := Program{
		Provider:   "hackerone",
		ExternalID: "scope-notif-1",
		Handle:     "scopenotif",
		Name:       "ScopeNotif",
		Status:     "live",
		Assets: []Asset{
			{ExternalID: "a1", Identifier: "one.scopenotif.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)
	projectID, err := svc.CreateProject(context.Background(), 0, p.ID, CreateProjectRequest{
		Name:     "ScopeNotif",
		AssetIDs: []string{p.Assets[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	type call struct {
		targetID string
		typ      string
		severity string
		rowCount int
	}
	var calls []call
	svc.SetScopeNotificationCallback(func(targetID, typ, severity string) {
		var cnt int
		_ = db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE target_id=? AND type=?`, targetID, typ).Scan(&cnt)
		calls = append(calls, call{targetID: targetID, typ: typ, severity: severity, rowCount: cnt})
	})

	// Add a new asset upstream so reconcileProject records a scope change and inserts a notification.
	p.Assets = append(p.Assets, Asset{
		ExternalID: "a2", Identifier: "two.scopenotif.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true,
	})
	storeTestProgram(t, svc, &p)

	if len(calls) != 1 {
		t.Fatalf("onScopeNotification calls = %d, want 1 (%+v)", len(calls), calls)
	}
	got := calls[0]
	if got.targetID != projectID || got.typ != "bounty_scope_change" || got.severity != "medium" {
		t.Fatalf("callback args = %+v, want target=%s type=bounty_scope_change severity=medium", got, projectID)
	}
	if got.rowCount != 1 {
		t.Fatalf("notification row count at callback time = %d, want 1 (must fire after INSERT)", got.rowCount)
	}

	// A no-op refresh with no scope delta must not fire the callback again.
	storeTestProgram(t, svc, &p)
	if len(calls) != 1 {
		t.Fatalf("no-op reconcile fired onScopeNotification %d extra time(s), want 1 total (%+v)", len(calls)-1, calls)
	}
}

func TestProgramRevisionDiffsOnReplaceAssets(t *testing.T) {
	svc, db := testCatalog(t)
	ctx := context.Background()

	p := Program{
		Provider:   "yeswehack",
		ExternalID: "ywh-1",
		Handle:     "ywh-acme",
		Name:       "YWH Acme",
		Status:     "live",
		Assets: []Asset{
			{
				ExternalID:         hashJSON([]string{"app.ywh.test", "web-application"}),
				Identifier:         "app.ywh.test",
				AssetType:          "web-application",
				InScope:            true,
				EligibleSubmission: true,
				EligibleBounty:     true,
				MaxSeverity:        "high",
				Active:             true,
			},
			{
				ExternalID:         "legacy-drop",
				Identifier:         "drop.ywh.test",
				AssetType:          "domain",
				InScope:            true,
				EligibleSubmission: true,
				Active:             true,
			},
			{
				ExternalID:         "oos-1",
				Identifier:         "staging.ywh.test",
				AssetType:          "domain",
				InScope:            false,
				EligibleSubmission: false,
				Active:             true,
			},
		},
	}
	storeTestProgram(t, svc, &p)

	var revCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_revisions WHERE program_id=?`, p.ID).Scan(&revCount); err != nil {
		t.Fatal(err)
	}
	if revCount != 1 {
		t.Fatalf("initial program store recorded %d revisions, want 1 (baseline)", revCount)
	}

	// Pure out-of-scope change must NOT record a revision.
	p.Assets = append(p.Assets, Asset{
		ExternalID:         "oos-2",
		Identifier:         "dev.ywh.test",
		AssetType:          "domain",
		InScope:            false,
		EligibleSubmission: false,
		Active:             true,
	})
	storeTestProgram(t, svc, &p)
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_revisions WHERE program_id=?`, p.ID).Scan(&revCount); err != nil {
		t.Fatal(err)
	}
	if revCount != 1 {
		t.Fatalf("pure out-of-scope change recorded %d revisions, want 1 (baseline only)", revCount)
	}

	// Scope change: YesWeHack scope_type change (different ExternalID, same Identifier),
	// one addition, and one removal.
	p.Assets = []Asset{
		{
			ExternalID:         hashJSON([]string{"app.ywh.test", "api"}),
			Identifier:         "app.ywh.test",
			AssetType:          "api",
			InScope:            true,
			EligibleSubmission: true,
			EligibleBounty:     true,
			MaxSeverity:        "critical",
			Active:             true,
		},
		{
			ExternalID:         "new-1",
			Identifier:         "new.ywh.test",
			AssetType:          "domain",
			InScope:            true,
			EligibleSubmission: true,
			Active:             true,
		},
		{
			ExternalID:         "oos-1",
			Identifier:         "staging.ywh.test",
			AssetType:          "domain",
			InScope:            false,
			EligibleSubmission: false,
			Active:             true,
		},
	}
	storeTestProgram(t, svc, &p)

	revs, err := svc.ListProgramHistory(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 2 {
		t.Fatalf("revisions = %d, want 2 (baseline + scope change)", len(revs))
	}
	rev := revs[0]
	if rev.AddedCount != 1 || rev.ModifiedCount != 1 || rev.RemovedCount != 1 {
		t.Fatalf("counts = +%d ~%d -%d, want +1 ~1 -1", rev.AddedCount, rev.ModifiedCount, rev.RemovedCount)
	}
	if rev.ProgramName != "YWH Acme" || rev.Provider != "yeswehack" {
		t.Fatalf("metadata = %q / %q, want YWH Acme / yeswehack", rev.ProgramName, rev.Provider)
	}
	if len(rev.Items) != 3 {
		t.Fatalf("items = %d, want 3 (%+v)", len(rev.Items), rev.Items)
	}
	if rev.Items[0].Kind != "added" || rev.Items[0].Identifier != "new.ywh.test" {
		t.Fatalf("item[0] = %+v, want added new.ywh.test", rev.Items[0])
	}
	if rev.Items[1].Kind != "modified" || rev.Items[1].Identifier != "app.ywh.test" {
		t.Fatalf("item[1] = %+v, want modified app.ywh.test", rev.Items[1])
	}
	if len(rev.Items[1].Fields) != 2 || rev.Items[1].Fields[0].Field != "asset_type" || rev.Items[1].Fields[1].Field != "max_severity" {
		t.Fatalf("modified fields = %+v, want asset_type + max_severity", rev.Items[1].Fields)
	}
	if rev.Items[2].Kind != "removed" || rev.Items[2].Identifier != "drop.ywh.test" {
		t.Fatalf("item[2] = %+v, want removed drop.ywh.test", rev.Items[2])
	}
}

func TestBreadthAutoApprovesWebWhileDeepKeepsPending(t *testing.T) {
	svc, db := testCatalog(t)
	ctx := context.Background()

	p := Program{
		Provider:   "hackerone",
		ExternalID: "tier-diff-1",
		Handle:     "tierdiff",
		Name:       "TierDiff",
		Status:     "live",
		Assets: []Asset{
			{ExternalID: "a1", Identifier: "one.tier.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, MaxSeverity: "high", Active: true, RawHash: "h1"},
		},
	}
	storeTestProgram(t, svc, &p)

	breadthID, err := svc.CreateProject(ctx, 0, p.ID, CreateProjectRequest{
		Name:      "Breadth Tier",
		AssetIDs:  []string{p.Assets[0].ID},
		WatchOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// targets.domain is UNIQUE and derived from program scope. The deep tier
	// intentionally shares the seed host with the breadth project, so create it
	// directly with a distinct domain (CreateProject cannot accept two projects
	// with the same derived domain).
	deepID := "deep-tier-project"
	if _, err := db.ExecContext(ctx, `INSERT INTO targets(id,domain,name,description,priority,notes,kind,exclude_scope,owner_id,monitor_enabled,monitor_interval_hours,watch_only,watch_next_run,watch_paused,watch_fail_count,watch_root_index,watch_stagger_pending)
		VALUES(?,?,?,?,?,?,?,'',?,?,?,?,NULL,0,0,0,0)`, deepID, "deep-tier.tier.test", "Deep Tier", "", "medium", "", "web", 0, 0, 12, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO project_programs(target_id,program_id,auto_sync,last_scope_hash,last_checked_at) VALUES(?,?,1,?,CURRENT_TIMESTAMP)`, deepID, p.ID, p.ScopeHash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO assets(id,target_id,name,value,kind,asset_type,source,source_id,approval_status,monitor_enabled,metadata,updated_at)
		VALUES(?,?,?,?,?,?,?,?,'approved',1,?,CURRENT_TIMESTAMP)`, "deep-tier-asset", deepID, "one.tier.test", "one.tier.test", "web", "DOMAIN", "bounty:hackerone", p.Assets[0].ID, `{"raw_hash":"h1"}`); err != nil {
		t.Fatal(err)
	}

	var notified []string
	svc.SetScopeEventNotify(func(_ context.Context, targetID, _, _, eventType, identifier string) {
		notified = append(notified, targetID+":"+eventType+":"+identifier)
	})

	// Add a new web domain and a network IP, and modify the initial domain.
	p.Assets[0].MaxSeverity = "critical"
	p.Assets[0].RawHash = "h2"
	p.Assets = append(p.Assets,
		Asset{ExternalID: "a2", Identifier: "two.tier.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true, RawHash: "n1"},
		Asset{ExternalID: "a3", Identifier: "192.0.2.50", AssetType: "IP", InScope: true, EligibleSubmission: true, Active: true, RawHash: "ip1"},
	)
	storeTestProgram(t, svc, &p)

	// Breadth auto-approves the new web domain with monitor_enabled=0, updates the modified
	// web asset in place, and leaves the network IP pending.
	var breadthStatus, breadthMaxSev string
	var breadthMonitor int
	if err := db.QueryRow(`SELECT approval_status, monitor_enabled FROM assets WHERE target_id=? AND value='two.tier.test'`, breadthID).
		Scan(&breadthStatus, &breadthMonitor); err != nil {
		t.Fatalf("breadth auto-approved asset missing: %v", err)
	}
	if breadthStatus != "approved" || breadthMonitor != 0 {
		t.Fatalf("breadth two.tier.test = status=%q monitor=%d, want approved/0", breadthStatus, breadthMonitor)
	}
	var metaJSON string
	if err := db.QueryRow(`SELECT metadata FROM assets WHERE target_id=? AND value='one.tier.test'`, breadthID).Scan(&metaJSON); err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	_ = json.Unmarshal([]byte(metaJSON), &meta)
	breadthMaxSev, _ = meta["max_severity"].(string)
	if breadthMaxSev != "critical" {
		t.Fatalf("breadth modified metadata max_severity=%q, want critical", breadthMaxSev)
	}
	var breadthEventStatus string
	if err := db.QueryRow(`SELECT status FROM bounty_scope_events WHERE target_id=? AND identifier='two.tier.test' AND event_type='added'`, breadthID).Scan(&breadthEventStatus); err != nil {
		t.Fatal(err)
	}
	if breadthEventStatus != "approved" {
		t.Fatalf("breadth added event status=%q, want approved", breadthEventStatus)
	}
	var breadthIPStatus string
	if err := db.QueryRow(`SELECT status FROM bounty_scope_events WHERE target_id=? AND identifier='192.0.2.50' AND event_type='added'`, breadthID).Scan(&breadthIPStatus); err != nil {
		t.Fatal(err)
	}
	if breadthIPStatus != "pending" {
		t.Fatalf("breadth network IP event status=%q, want pending", breadthIPStatus)
	}

	// Deep keeps additions and modifications pending.
	var deepTwoCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='two.tier.test'`, deepID).Scan(&deepTwoCount); err != nil {
		t.Fatal(err)
	}
	if deepTwoCount != 0 {
		t.Fatalf("deep unexpectedly auto-approved two.tier.test: count=%d", deepTwoCount)
	}
	var deepPending int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_scope_events WHERE target_id=? AND status='pending'`, deepID).Scan(&deepPending); err != nil {
		t.Fatal(err)
	}
	if deepPending != 3 {
		t.Fatalf("deep pending events=%d, want 3", deepPending)
	}
	if len(notified) == 0 {
		t.Fatal("expected scope-event notifications to fire")
	}

	// Suspend two.tier.test on Breadth, age its created_at, then restore it and verify created_at refreshes.
	if _, err := db.Exec(`UPDATE assets SET created_at='2020-01-01 00:00:00' WHERE target_id=? AND value='two.tier.test'`, breadthID); err != nil {
		t.Fatal(err)
	}
	p.Assets = p.Assets[:1]
	storeTestProgram(t, svc, &p)
	p.Assets = append(p.Assets, Asset{ExternalID: "a2", Identifier: "two.tier.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true, RawHash: "n1"})
	storeTestProgram(t, svc, &p)
	var refreshedCreated string
	if err := db.QueryRow(`SELECT created_at FROM assets WHERE target_id=? AND value='two.tier.test'`, breadthID).Scan(&refreshedCreated); err != nil {
		t.Fatal(err)
	}
	if refreshedCreated == "2020-01-01 00:00:00" {
		t.Fatalf("re-activated breadth asset kept stale created_at=%q", refreshedCreated)
	}
}

func TestBreadthRespectsExclusionsAndDeletionDecisions(t *testing.T) {
	svc, db := testCatalog(t)
	ctx := context.Background()

	p := Program{
		Provider:   "hackerone",
		ExternalID: "excl-del-1",
		Handle:     "excldel",
		Name:       "ExclDel",
		Status:     "live",
		Assets: []Asset{
			{ExternalID: "a1", Identifier: "keep.excl.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
			{ExternalID: "a2", Identifier: "deleted.excl.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)

	projectID, err := svc.CreateProject(ctx, 0, p.ID, CreateProjectRequest{
		Name:      "ExclDel",
		AssetIDs:  []string{p.Assets[0].ID, p.Assets[1].ID},
		WatchOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Add a manual exclusion before the excluded asset appears upstream.
	if _, err := db.Exec(`INSERT INTO target_exclusions(id,target_id,source,program_id,pattern) VALUES('ex-1',?,'manual','','*.blocked.excl.test')`, projectID); err != nil {
		t.Fatal(err)
	}

	// Simulate manual deletion of deleted.excl.test and record the deletion decision.
	deletedProgramAssetID := p.Assets[1].ID
	if _, err := db.Exec(`DELETE FROM assets WHERE target_id=? AND source_id=?`, projectID, deletedProgramAssetID); err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordAssetDeletionDecision(ctx, projectID, deletedProgramAssetID); err != nil {
		t.Fatal(err)
	}
	// Missing programAssetID is a safe no-op.
	if err := svc.RecordAssetDeletionDecision(ctx, projectID, "does-not-exist"); err != nil {
		t.Fatalf("missing asset returned error: %v", err)
	}

	// Sync upstream with an excluded asset and a genuinely new allowed asset.
	p.Assets = append(p.Assets,
		Asset{ExternalID: "a3", Identifier: "sub.blocked.excl.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		Asset{ExternalID: "a4", Identifier: "allowed.excl.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
	)
	storeTestProgram(t, svc, &p)

	var cnt int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='deleted.excl.test'`, projectID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("deleted asset was silently re-added: count=%d", cnt)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='sub.blocked.excl.test'`, projectID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("excluded asset was auto-approved: count=%d", cnt)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE target_id=? AND value='allowed.excl.test' AND approval_status='approved'`, projectID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("allowed asset was not auto-approved: count=%d", cnt)
	}
}

func TestListProgramHistoryAndListTargetHistory(t *testing.T) {
	svc, db := testCatalog(t)
	ctx := context.Background()

	p := Program{
		Provider:   "bugcrowd",
		ExternalID: "hist-1",
		Handle:     "hist",
		Name:       "HistProgram",
		Status:     "live",
		Assets: []Asset{
			{ExternalID: "h1", Identifier: "a.hist.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true},
		},
	}
	storeTestProgram(t, svc, &p)

	if _, err := db.Exec(`INSERT INTO targets(id,domain,name,kind) VALUES('unlinked-tgt','u.test','Unlinked','web')`); err != nil {
		t.Fatal(err)
	}
	revs, linked, err := svc.ListTargetHistory(ctx, "unlinked-tgt")
	if err != nil {
		t.Fatal(err)
	}
	if linked || len(revs) != 0 {
		t.Fatalf("unlinked target history = len=%d linked=%v, want 0/false", len(revs), linked)
	}

	projectID, err := svc.CreateProject(ctx, 0, p.ID, CreateProjectRequest{
		Name:      "HistProject",
		AssetIDs:  []string{p.Assets[0].ID},
		WatchOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two sequential scope revisions.
	p.Assets = append(p.Assets, Asset{ExternalID: "h2", Identifier: "b.hist.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true})
	storeTestProgram(t, svc, &p)
	p.Assets = append(p.Assets, Asset{ExternalID: "h3", Identifier: "c.hist.test", AssetType: "DOMAIN", InScope: true, EligibleSubmission: true, Active: true})
	storeTestProgram(t, svc, &p)

	progRevs, err := svc.ListProgramHistory(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(progRevs) != 3 {
		t.Fatalf("ListProgramHistory len=%d, want 3 (baseline + 2 changes)", len(progRevs))
	}
	if progRevs[0].Items[0].Identifier != "c.hist.test" || progRevs[1].Items[0].Identifier != "b.hist.test" {
		t.Fatalf("unexpected revision order: newest=%+v oldest=%+v", progRevs[0].Items, progRevs[1].Items)
	}

	tgtRevs, linked, err := svc.ListTargetHistory(ctx, projectID)
	if err != nil {
		t.Fatal(err)
	}
	if !linked || len(tgtRevs) != 3 {
		t.Fatalf("ListTargetHistory len=%d linked=%v, want 3/true", len(tgtRevs), linked)
	}
	if tgtRevs[0].ID != progRevs[0].ID {
		t.Fatalf("ListTargetHistory[0].ID=%q, want %q", tgtRevs[0].ID, progRevs[0].ID)
	}
}
