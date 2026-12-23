package store

import (
	"context"
	"errors"
)

// ImportManualReports atomically imports already validated inputs. Exact
// matches are skipped unless the user explicitly requests duplicates. Synced
// reports are never overwritten by an import of manual reports.
func (s *Store) ImportManualReports(ctx context.Context, inputs []ReportInput, dryRun, duplicates bool) (int, int, error) {
	if len(inputs) > 2000 {
		return 0, 0, errors.New("at most 2000 reports per import")
	}
	imported, skipped := 0, 0
	preview := errors.New("manual reports preview rollback")
	err := s.Write(ctx, func(tx *Tx) error {
		for _, in := range inputs {
			var exists bool
			if !duplicates {
				if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM my_reports WHERE platform=? AND title=? AND submitted_at=? AND url=? AND (program_name=? OR (? IS NOT NULL AND program_id=?)))`, in.Platform, in.Title, ts(in.SubmittedAt), in.URL, in.ProgramName, in.ProgramID, in.ProgramID).Scan(&exists); err != nil {
					return err
				}
			}
			if exists {
				skipped++
				continue
			}
			if _, err := tx.addManualReport(ctx, in); err != nil {
				return err
			}
			imported++
		}
		if dryRun {
			return preview
		}
		return nil
	})
	if errors.Is(err, preview) {
		err = nil
	}
	if err != nil {
		return 0, 0, err
	}
	return imported, skipped, nil
}
