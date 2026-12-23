package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationHistoryRejectsDivergenceAndGaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, mutation, want string }{{"fork collision", `UPDATE schema_migrations SET name='other' WHERE version=1`, "history differs"}, {"gap", `DELETE FROM schema_migrations WHERE version=1`, "history has gaps"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, dir := openTemp(t)
			ctx := context.Background()
			migs := migrationsFS(t, map[string]string{"0001_a.sql": "CREATE TABLE a(id INTEGER PRIMARY KEY)", "0002_b.sql": "CREATE TABLE b(id INTEGER PRIMARY KEY)"})
			if _, err := d.Migrate(ctx, migs, filepath.Join(dir, "backups"), discard); err != nil {
				t.Fatal(err)
			}
			if _, err := d.W.ExecContext(ctx, tc.mutation); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Migrate(ctx, migs, filepath.Join(dir, "backups"), discard); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("migrate=%v", err)
			}
		})
	}
}
