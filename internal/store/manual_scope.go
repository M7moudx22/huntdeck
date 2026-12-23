package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

// AddManualScope adds local scope without changing a platform-owned entry.
// Local entries have a separate key namespace and never enter public seeds.
func (s *Store) AddManualScope(ctx context.Context, programID int64, e platform.ScopeEntry) error {
	return s.Write(ctx, func(tx *Tx) error { _, err := tx.addManualScope(ctx, programID, e); return err })
}

// AddManualScopes validates and saves a bulk import atomically.
func (s *Store) AddManualScopes(ctx context.Context, programID int64, entries []platform.ScopeEntry) error {
	if len(entries) > 500 {
		return errors.New("too many local scope assets")
	}
	return s.Write(ctx, func(tx *Tx) error {
		for _, e := range entries {
			if _, err := tx.addManualScope(ctx, programID, e); err != nil {
				return err
			}
		}
		return nil
	})
}

func validateManualScope(e platform.ScopeEntry) error {
	e.Identifier, e.Instruction = strings.TrimSpace(e.Identifier), strings.TrimSpace(e.Instruction)
	if e.Identifier == "" || len(e.Identifier) > 500 || len(e.Instruction) > 8000 || strings.ContainsAny(e.Identifier, "\r\n\x00") {
		return errors.New("invalid local scope asset")
	}
	return nil
}

func manualScopeKey(e platform.ScopeEntry) string {
	b, _ := json.Marshal([]any{e.InScope, e.AssetType, strings.ToLower(strings.TrimSpace(e.Identifier))})
	return fmt.Sprintf("manual:%x", sha256.Sum256(b))
}

func (tx *Tx) addManualScope(ctx context.Context, programID int64, e platform.ScopeEntry) (int64, error) {
	e.Identifier, e.Instruction = strings.TrimSpace(e.Identifier), strings.TrimSpace(e.Instruction)
	if err := validateManualScope(e); err != nil {
		return 0, err
	}
	key := manualScopeKey(e)
	var id int64
	if err := tx.tx.QueryRowContext(ctx, `SELECT id FROM scope_entries WHERE program_id = ? AND entry_key = ? AND manual = 1`, programID, key).Scan(&id); err == nil {
		if err := tx.UpdateEntry(ctx, id, key, e, true); err != nil {
			return 0, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	} else {
		// InsertEntry's foreign key also verifies that the program exists.
		var err error
		id, err = tx.InsertEntry(ctx, programID, key, key, e, false)
		if err != nil {
			return 0, err
		}
		if _, err = tx.tx.ExecContext(ctx, `UPDATE scope_entries SET manual = 1 WHERE id = ?`, id); err != nil {
			return 0, err
		}
	}
	if err := tx.ReplaceTargets(ctx, id, scope.Targets(e.AssetType, e.Identifier)); err != nil {
		return 0, err
	}
	return id, tx.RefreshScopeCounts(ctx, programID)
}

// UpdateManualScope cannot alter an entry owned by a platform or another program.
func (s *Store) UpdateManualScope(ctx context.Context, programID, entryID int64, e platform.ScopeEntry) error {
	e.Identifier, e.Instruction = strings.TrimSpace(e.Identifier), strings.TrimSpace(e.Instruction)
	if err := validateManualScope(e); err != nil {
		return err
	}
	return s.Write(ctx, func(tx *Tx) error {
		key := manualScopeKey(e)
		res, err := tx.tx.ExecContext(ctx, `UPDATE scope_entries SET entry_key=? WHERE id=? AND program_id=? AND manual=1`, key, entryID, programID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := tx.UpdateEntry(ctx, entryID, key, e, false); err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, entryID, scope.Targets(e.AssetType, e.Identifier)); err != nil {
			return err
		}
		return tx.RefreshScopeCounts(ctx, programID)
	})
}

// SetManualScopeRemoved supports remove/undo while preserving local history.
func (s *Store) SetManualScopeRemoved(ctx context.Context, programID, entryID int64, removed bool) error {
	return s.Write(ctx, func(tx *Tx) error {
		var at any
		if removed {
			at = tx.now
		}
		res, err := tx.tx.ExecContext(ctx, `UPDATE scope_entries SET removed_at=?,updated_at=? WHERE id=? AND program_id=? AND manual=1`, at, tx.now, entryID, programID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tx.RefreshScopeCounts(ctx, programID)
	})
}
