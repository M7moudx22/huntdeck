package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Local scope and recon preferences are confidential user metadata, never seeds.
type PortableScope struct {
	Platform    string `json:"platform"`
	Handle      string `json:"handle"`
	Identifier  string `json:"identifier"`
	AssetType   string `json:"asset_type"`
	InScope     bool   `json:"in_scope"`
	Instruction string `json:"instruction,omitempty"`
	Removed     bool   `json:"removed,omitempty"`
}

func (p PortableScope) entry() platform.ScopeEntry {
	return platform.ScopeEntry{Identifier: p.Identifier, AssetType: p.AssetType, PlatformAssetType: "local", InScope: p.InScope, Instruction: p.Instruction}
}

type PortableRecon struct {
	Platform        string `json:"platform"`
	Handle          string `json:"handle"`
	KeepRuns        *int   `json:"keep_runs,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
}

func (s *Store) exportPortableRecon(ctx context.Context, d *PortableData) error {
	rows, err := s.db.R.QueryContext(ctx, `SELECT p.platform,p.handle,e.identifier,e.asset_type,e.in_scope,e.instruction,e.removed_at IS NOT NULL FROM scope_entries e JOIN programs p ON p.id=e.program_id WHERE e.manual=1 ORDER BY p.id,e.id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var e PortableScope
		if err := rows.Scan(&e.Platform, &e.Handle, &e.Identifier, &e.AssetType, &e.InScope, &e.Instruction, &e.Removed); err != nil {
			_ = rows.Close()
			return err
		}
		d.ManualScope = append(d.ManualScope, e)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	rows, err = s.db.R.QueryContext(ctx, `SELECT p.platform,p.handle,r.keep_runs,sc.enabled,COALESCE(sc.interval_minutes,0) FROM programs p LEFT JOIN recon_retention r ON r.program_id=p.id LEFT JOIN recon_schedules sc ON sc.program_id=p.id WHERE r.program_id IS NOT NULL OR sc.program_id IS NOT NULL ORDER BY p.id`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var r PortableRecon
		if err := rows.Scan(&r.Platform, &r.Handle, &r.KeepRuns, &r.Enabled, &r.IntervalMinutes); err != nil {
			return err
		}
		d.ReconSettings = append(d.ReconSettings, r)
	}
	return rows.Err()
}

func (tx *Tx) importPortableRecon(ctx context.Context, d PortableData, conflict string, res *PortableImportResult) error {
	for _, e := range d.ManualScope {
		var pid int64
		err := tx.tx.QueryRowContext(ctx, `SELECT id FROM programs WHERE platform=? AND handle=?`, e.Platform, e.Handle).Scan(&pid)
		if errors.Is(err, sql.ErrNoRows) {
			res.Skipped++
			res.Details = append(res.Details, "manual scope: missing program")
			continue
		}
		if err != nil {
			return err
		}
		var exists bool
		if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scope_entries WHERE program_id=? AND manual=1 AND entry_key=?)`, pid, manualScopeKey(e.entry())).Scan(&exists); err != nil {
			return err
		}
		if exists && conflict != "replace" {
			res.Skipped++
			continue
		}
		id, err := tx.addManualScope(ctx, pid, e.entry())
		if err != nil {
			return err
		}
		if e.Removed {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE scope_entries SET removed_at=? WHERE id=? AND manual=1`, tx.now, id); err != nil {
				return err
			}
			if err := tx.RefreshScopeCounts(ctx, pid); err != nil {
				return err
			}
		}
		res.ManualScope++
	}
	for _, r := range d.ReconSettings {
		var pid int64
		err := tx.tx.QueryRowContext(ctx, `SELECT id FROM programs WHERE platform=? AND handle=?`, r.Platform, r.Handle).Scan(&pid)
		if errors.Is(err, sql.ErrNoRows) {
			res.Skipped++
			res.Details = append(res.Details, "recon settings: missing program")
			continue
		}
		if err != nil {
			return err
		}
		if r.KeepRuns != nil {
			q := `INSERT OR IGNORE INTO recon_retention(program_id,keep_runs,updated_at) VALUES(?,?,?)`
			if conflict == "replace" {
				q = `INSERT INTO recon_retention(program_id,keep_runs,updated_at) VALUES(?,?,?) ON CONFLICT(program_id) DO UPDATE SET keep_runs=excluded.keep_runs,updated_at=excluded.updated_at`
			}
			if _, err := tx.tx.ExecContext(ctx, q, pid, *r.KeepRuns, tx.now); err != nil {
				return err
			}
		}
		if r.Enabled != nil {
			q := `INSERT OR IGNORE INTO recon_schedules(program_id,enabled,interval_minutes,updated_at) VALUES(?,?,?,?)`
			if conflict == "replace" {
				q = `INSERT INTO recon_schedules(program_id,enabled,interval_minutes,updated_at) VALUES(?,?,?,?) ON CONFLICT(program_id) DO UPDATE SET enabled=excluded.enabled,interval_minutes=excluded.interval_minutes,updated_at=excluded.updated_at`
			}
			if _, err := tx.tx.ExecContext(ctx, q, pid, *r.Enabled, max(15, r.IntervalMinutes), tx.now); err != nil {
				return err
			}
		}
		res.ReconSettings++
	}
	return nil
}
