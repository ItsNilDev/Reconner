package database

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestBountyProjectMigrationsAreCompleteAndIdempotent(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "bounty.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"bounty_programs", "bounty_program_assets", "bounty_sync_state", "project_programs", "bounty_scope_events"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("missing table %s", table)
		}
	}
	required := map[string]bool{"asset_type": false, "source": false, "source_id": false, "approval_status": false, "monitor_enabled": false, "metadata": false}
	rows, err := db.Query(`PRAGMA table_info(assets)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			t.Fatal(err)
		}
		if _, ok := required[name]; ok {
			required[name] = true
		}
	}
	_ = rows.Close()
	for name, found := range required {
		if !found {
			t.Errorf("assets.%s migration missing", name)
		}
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("bounty migrations are not idempotent: %v", err)
	}
}

func TestBountyMigrationUpgradesNonEmptyLegacyAssets(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "legacy-assets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Reproduce a pre-1.3 database: assets exists and contains user data before
	// the new catalog columns are added. SQLite rejects a non-constant default in
	// exactly this state.
	if _, err := db.Exec(createTargetsTable); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(createAssetsTable); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO targets(id,domain) VALUES('legacy-target','example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO assets(id,target_id,name,value,kind)
		VALUES('legacy-asset','legacy-target','root','example.test','web')`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("non-empty legacy migration failed: %v", err)
	}
	var value, updated string
	if err := db.QueryRow(`SELECT value,updated_at FROM assets WHERE id='legacy-asset'`).Scan(&value, &updated); err != nil {
		t.Fatal(err)
	}
	if value != "example.test" || updated == "" {
		t.Fatalf("legacy asset was not preserved/backfilled: value=%q updated_at=%q", value, updated)
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("upgraded migration is not idempotent: %v", err)
	}
}

func TestBackfillAndRepairBountyProgramRevisions(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "revisions-repair.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}

	// 1) Seed a program with no revision yet (tests fixed backfillBountyProgramRevisions).
	if _, err := db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name,scope_hash)
		VALUES('prog-backfill','bugcrowd','ext-bf','glassdoor','Glassdoor','hash-bf')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO bounty_program_assets(id,program_id,external_id,identifier,asset_type,in_scope,eligible_submission,eligible_bounty,active) VALUES
		('a-in','prog-backfill','e1','https://www.glassdoor.com/Salaries/*','url',1,1,1,1),
		('a-oos','prog-backfill','e2','Glassdoor Blog','other',0,0,0,1),
		('a-inelig','prog-backfill','e3','https://docs.glassdoor.com/','url',1,0,0,1)`); err != nil {
		t.Fatal(err)
	}

	// 2) Seed a program with a pre-existing broken baseline (numeric 0/1 flags + OOS item)
	//    and a sync revision with numeric flags (tests repairBountyProgramRevisions).
	if _, err := db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name,scope_hash)
		VALUES('prog-repair','bugcrowd','ext-rep','repair','Repair','hash-rep')`); err != nil {
		t.Fatal(err)
	}
	brokenBaseline := `[{"kind":"added","identifier":"https://www.glassdoor.com/Salaries/*","asset_type":"url","in_scope":1,"eligible_submission":1,"eligible_bounty":1},{"kind":"added","identifier":"Glassdoor Blog","asset_type":"other","in_scope":0,"eligible_submission":0,"eligible_bounty":0}]`
	brokenSync := `[{"kind":"added","identifier":"https://api.fishbowlapp.com/*","asset_type":"api","in_scope":1,"eligible_submission":1,"eligible_bounty":0,"max_severity":"high"}]`
	if _, err := db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,prev_scope_hash,added_count,removed_count,modified_count,diff_json,decision_source) VALUES
		('rev-broken-base','prog-repair','hash-rep','',2,0,0,?,'baseline'),
		('rev-broken-sync','prog-repair','hash-rep-2','hash-rep',1,0,0,?,'sync')`, brokenBaseline, brokenSync); err != nil {
		t.Fatal(err)
	}

	// 3) Seed a program whose baseline had ONLY out-of-scope items (should be removed).
	if _, err := db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name,scope_hash)
		VALUES('prog-oos-only','bugcrowd','ext-oos','oosonly','OOS Only','hash-oos')`); err != nil {
		t.Fatal(err)
	}
	oosBaseline := `[{"kind":"added","identifier":"Blog","asset_type":"other","in_scope":false,"eligible_submission":false,"eligible_bounty":false}]`
	if _, err := db.Exec(`INSERT INTO bounty_program_revisions(id,program_id,scope_hash,prev_scope_hash,added_count,removed_count,modified_count,diff_json,decision_source)
		VALUES('rev-oos-only','prog-oos-only','hash-oos','',1,0,0,?,'baseline')`, oosBaseline); err != nil {
		t.Fatal(err)
	}

	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	// Re-run to verify idempotency.
	if err := RunMigrations(db); err != nil {
		t.Fatalf("second RunMigrations failed: %v", err)
	}

	type revItem struct {
		Kind               string `json:"kind"`
		Identifier         string `json:"identifier"`
		AssetType          string `json:"asset_type"`
		InScope            bool   `json:"in_scope"`
		EligibleSubmission bool   `json:"eligible_submission"`
		EligibleBounty     bool   `json:"eligible_bounty"`
		MaxSeverity        string `json:"max_severity"`
	}

	// Verify backfilled baseline emitted strict JSON booleans and filtered out OOS/ineligible rows.
	var bfAdded int
	var bfJSON string
	if err := db.QueryRow(`SELECT added_count, diff_json FROM bounty_program_revisions WHERE program_id='prog-backfill'`).Scan(&bfAdded, &bfJSON); err != nil {
		t.Fatalf("backfilled revision missing: %v", err)
	}
	var bfItems []revItem
	if err := json.Unmarshal([]byte(bfJSON), &bfItems); err != nil {
		t.Fatalf("backfilled diff_json failed strict bool decode: %v (raw=%s)", err, bfJSON)
	}
	if bfAdded != 1 || len(bfItems) != 1 || bfItems[0].Identifier != "https://www.glassdoor.com/Salaries/*" || !bfItems[0].InScope || !bfItems[0].EligibleSubmission || !bfItems[0].EligibleBounty {
		t.Fatalf("unexpected backfilled revision: added=%d items=%+v raw=%s", bfAdded, bfItems, bfJSON)
	}

	// Verify repaired baseline converted 0/1 to booleans, stripped OOS item, and updated added_count.
	var repAdded int
	var repJSON string
	if err := db.QueryRow(`SELECT added_count, diff_json FROM bounty_program_revisions WHERE id='rev-broken-base'`).Scan(&repAdded, &repJSON); err != nil {
		t.Fatalf("repaired baseline missing: %v", err)
	}
	var repItems []revItem
	if err := json.Unmarshal([]byte(repJSON), &repItems); err != nil {
		t.Fatalf("repaired baseline diff_json failed strict bool decode: %v (raw=%s)", err, repJSON)
	}
	if repAdded != 1 || len(repItems) != 1 || !repItems[0].InScope || !repItems[0].EligibleSubmission || !repItems[0].EligibleBounty {
		t.Fatalf("unexpected repaired baseline: added=%d items=%+v raw=%s", repAdded, repItems, repJSON)
	}

	// Verify repaired sync revision converted numeric booleans and preserved max_severity.
	var syncJSON string
	if err := db.QueryRow(`SELECT diff_json FROM bounty_program_revisions WHERE id='rev-broken-sync'`).Scan(&syncJSON); err != nil {
		t.Fatalf("repaired sync revision missing: %v", err)
	}
	var syncItems []revItem
	if err := json.Unmarshal([]byte(syncJSON), &syncItems); err != nil {
		t.Fatalf("repaired sync diff_json failed strict bool decode: %v (raw=%s)", err, syncJSON)
	}
	if len(syncItems) != 1 || !syncItems[0].InScope || !syncItems[0].EligibleSubmission || syncItems[0].EligibleBounty || syncItems[0].MaxSeverity != "high" {
		t.Fatalf("unexpected repaired sync revision: items=%+v raw=%s", syncItems, syncJSON)
	}

	// Verify all-OOS baseline revision was pruned cleanly.
	var oosCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM bounty_program_revisions WHERE id='rev-oos-only'`).Scan(&oosCount); err != nil {
		t.Fatal(err)
	}
	if oosCount != 0 {
		t.Fatalf("expected all-OOS baseline revision to be deleted, found %d", oosCount)
	}
}

func TestRepairPathWildcardAssetsMigration(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "path-wild-repair.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec(`INSERT INTO targets(id,domain) VALUES('t-gd','glassdoor.com')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO bounty_programs(id,provider,external_id,handle,name,wildcard_count) VALUES
		('p-gd','bugcrowd','ext-gd','glassdoor','Glassdoor',4),
		('p-list-only','hackerone','ext-list','listonly','ListOnly',5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO bounty_program_assets(id,program_id,external_id,identifier,asset_type,category,is_wildcard,in_scope,active) VALUES
		('ba-api','p-gd','e1','https://api.fishbowlapp.com/*','wildcard','api',1,1,1),
		('ba-sal','p-gd','e2','https://www.glassdoor.com/Salaries/*','wildcard','website',1,1,1),
		('ba-sub','p-gd','e3','*.glassdoor.com','wildcard','website',1,1,1),
		('ba-sub-url','p-gd','e4','https://*.sub.glassdoor.com/*','wildcard','website',1,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO assets(id,target_id,value,kind,asset_type,source,source_id) VALUES
		('pa-api','t-gd','https://api.fishbowlapp.com/*','web','wildcard','bounty','ba-api'),
		('pa-sal','t-gd','https://www.glassdoor.com/Salaries/*','web','wildcard','bounty','ba-sal'),
		('pa-sub','t-gd','*.glassdoor.com','web','wildcard','bounty','ba-sub')`); err != nil {
		t.Fatal(err)
	}

	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	// Re-run to verify idempotency.
	if err := RunMigrations(db); err != nil {
		t.Fatalf("second RunMigrations failed: %v", err)
	}

	for _, tc := range []struct {
		id       string
		wantType string
		wantWild int
	}{
		{"ba-api", "api", 0},
		{"ba-sal", "url", 0},
		{"ba-sub", "wildcard", 1},
		{"ba-sub-url", "wildcard", 1},
	} {
		var assetType string
		var isWild int
		if err := db.QueryRow(`SELECT asset_type, is_wildcard FROM bounty_program_assets WHERE id=?`, tc.id).Scan(&assetType, &isWild); err != nil {
			t.Fatalf("query bounty_program_assets %s: %v", tc.id, err)
		}
		if assetType != tc.wantType || isWild != tc.wantWild {
			t.Fatalf("%s: got (%q,%d), want (%q,%d)", tc.id, assetType, isWild, tc.wantType, tc.wantWild)
		}
	}

	var gdWildCount, listOnlyWildCount int
	if err := db.QueryRow(`SELECT wildcard_count FROM bounty_programs WHERE id='p-gd'`).Scan(&gdWildCount); err != nil {
		t.Fatal(err)
	}
	if gdWildCount != 2 {
		t.Fatalf("p-gd wildcard_count = %d, want 2", gdWildCount)
	}
	if err := db.QueryRow(`SELECT wildcard_count FROM bounty_programs WHERE id='p-list-only'`).Scan(&listOnlyWildCount); err != nil {
		t.Fatal(err)
	}
	if listOnlyWildCount != 5 {
		t.Fatalf("untouched list-only program wildcard_count = %d, want 5", listOnlyWildCount)
	}

	for _, tc := range []struct {
		id       string
		wantType string
	}{
		{"pa-api", "api"},
		{"pa-sal", "url"},
		{"pa-sub", "wildcard"},
	} {
		var assetType string
		if err := db.QueryRow(`SELECT asset_type FROM assets WHERE id=?`, tc.id).Scan(&assetType); err != nil {
			t.Fatalf("query assets %s: %v", tc.id, err)
		}
		if assetType != tc.wantType {
			t.Fatalf("assets %s asset_type = %q, want %q", tc.id, assetType, tc.wantType)
		}
	}
}
