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
	e.Identifier, e.Instruction = strings.TrimSpace(e.Identifier), strings.TrimSpace(e.Instruction)
	if e.Identifier == "" || len(e.Identifier) > 500 || len(e.Instruction) > 8000 || strings.ContainsAny(e.Identifier, "\r\n\x00") {
		return errors.New("invalid local scope asset")
	}
	b, _ := json.Marshal([]any{e.InScope, e.AssetType, strings.ToLower(e.Identifier)})
	key := fmt.Sprintf("manual:%x", sha256.Sum256(b))
	return s.Write(ctx, func(tx *Tx) error {
		var id int64
		if err := tx.tx.QueryRowContext(ctx, `SELECT id FROM scope_entries WHERE program_id = ? AND entry_key = ? AND manual = 1`, programID, key).Scan(&id); err == nil {
			if err := tx.UpdateEntry(ctx, id, key, e, true); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		} else {
			// InsertEntry's foreign key also verifies that the program exists.
			var err error
			id, err = tx.InsertEntry(ctx, programID, key, key, e, false)
			if err != nil {
				return err
			}
			if _, err = tx.tx.ExecContext(ctx, `UPDATE scope_entries SET manual = 1 WHERE id = ?`, id); err != nil {
				return err
			}
		}
		if err := tx.ReplaceTargets(ctx, id, scope.Targets(e.AssetType, e.Identifier)); err != nil {
			return err
		}
		return tx.RefreshScopeCounts(ctx, programID)
	})
}
