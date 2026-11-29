package database

import (
	"path/filepath"
	"testing"
)

// TestTargetResetSchemaMigrations is a schema-version guard for the columns the
// target-reset flow depends on: the per-project history watermark, the quiet
// first-run window, and the telegram outbox target scope introduced earlier.
func TestTargetResetSchemaMigrations(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "target-reset.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}

	required := map[string][]string{
		"project_programs": {"history_reset_at", "history_reset_rowid"},
		"targets":          {"quiet_until_first_run", "quiet_set_at"},
		"telegram_outbox":  {"target_id"},
	}
	assertResetSchema := func(stage string) {
		t.Helper()
		for table, columns := range required {
			found := map[string]bool{}
			rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
			if err != nil {
				t.Fatalf("%s: PRAGMA table_info(%s): %v", stage, table, err)
			}
			for rows.Next() {
				var cid, notNull, pk int
				var name, typ string
				var defaultValue any
				if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
					rows.Close()
					t.Fatalf("%s: scan %s column info: %v", stage, table, err)
				}
				found[name] = true
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				t.Fatalf("%s: %s column info: %v", stage, table, err)
			}
			_ = rows.Close()
			for _, column := range columns {
				if !found[column] {
					t.Errorf("%s: %s.%s migration missing", stage, table, column)
				}
			}
		}
	}
	assertResetSchema("after migrations")

	// Alter statements tolerate an already-upgraded database; re-running must
	// not silently drop or rename anything the reset flow reads.
	if err := RunMigrations(db); err != nil {
		t.Fatalf("target reset migrations are not idempotent: %v", err)
	}
	assertResetSchema("after re-run")
}
