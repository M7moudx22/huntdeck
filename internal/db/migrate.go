package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"
)

//go:embed migrations/*.sql
var embedded embed.FS

// Migration is one numbered schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migrations returns the migrations built into the binary.
func Migrations() ([]Migration, error) {
	sub, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return nil, err
	}
	return LoadMigrations(sub)
}

// LoadMigrations reads NNNN_name.sql files from fsys. Versions must start at
// 1 and have no gaps, so a missing or misnumbered file fails loudly.
func LoadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration %q: name must look like 0001_description.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		body, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", e.Name(), err)
		}
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(body)})
	}
	slices.SortFunc(out, func(a, b Migration) int { return a.Version - b.Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migration %04d_%s: expected version %04d (versions must be contiguous from 0001)", m.Version, m.Name, i+1)
		}
	}
	return out, nil
}

// Migrate applies pending migrations in order, each in its own transaction.
// If the database already has a schema and migrations are pending, a backup
// is written to backupDir first. It returns the number applied.
func (d *DB) Migrate(ctx context.Context, migs []Migration, backupDir string, log *slog.Logger) (int, error) {
	if _, err := d.W.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at TEXT NOT NULL
	) STRICT`); err != nil {
		return 0, fmt.Errorf("create schema_migrations: %w", err)
	}

	var current int
	if err := d.W.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	latest := len(migs)
	if current > latest {
		return 0, fmt.Errorf("database schema is version %d but this HuntDeck build only knows up to %d; upgrade HuntDeck", current, latest)
	}
	// Forks may have shipped different migrations with the same number. Never
	// infer compatibility from MAX(version), even when nothing is pending.
	rows, err := d.R.QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return 0, fmt.Errorf("read migration history: %w", err)
	}
	seen := 0
	for rows.Next() {
		var version int
		var name string
		if err := rows.Scan(&version, &name); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if version < 1 || version > latest || migs[version-1].Name != name {
			_ = rows.Close()
			return 0, fmt.Errorf("database migration history differs at version %04d; use the build that created this database and export your data before switching forks", version)
		}
		seen++
		if version != seen {
			_ = rows.Close()
			return 0, errors.New("database migration history has gaps; restore a verified backup")
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if current == latest {
		return 0, nil
	}

	if current > 0 {
		path, err := d.backup(ctx, backupDir, current)
		if err != nil {
			return 0, fmt.Errorf("pre-migration backup: %w", err)
		}
		log.Info("database backed up before migrating", "path", path, "from_version", current, "to_version", latest)
	}

	for _, m := range migs[current:] {
		if err := d.apply(ctx, m); err != nil {
			return m.Version - current - 1, err
		}
		log.Info("applied migration", "version", m.Version, "name", m.Name)
	}
	return latest - current, nil
}

func (d *DB) apply(ctx context.Context, m Migration) (err error) {
	tx, err := d.W.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migration %04d_%s: begin: %w", m.Version, m.Name, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.Version, m.Name, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("migration %04d_%s: record: %w", m.Version, m.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migration %04d_%s: commit: %w", m.Version, m.Name, err)
	}
	return nil
}

func rollback(tx *sql.Tx) error {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return fmt.Errorf("rollback: %w", err)
	}
	return nil
}

// backup writes a consistent copy of the live database using VACUUM INTO.
func (d *DB) backup(ctx context.Context, dir string, version int) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("huntdeck-%s-schema-v%04d.db", time.Now().UTC().Format("20060102T150405Z"), version)
	path := filepath.Join(dir, name)
	if _, err := d.W.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		return "", err
	}
	return path, nil
}
