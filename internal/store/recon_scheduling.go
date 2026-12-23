package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// QueueReconSchedule checks eligibility, inserts the job and advances its
// schedule in one write transaction. A competing scheduler never queues twice.
func (s *Store) QueueReconSchedule(ctx context.Context, j ReconJob, now time.Time) (bool, error) {
	queued := false
	err := s.Write(ctx, func(tx *Tx) error {
		var enabled bool
		var minutes int
		var last sql.NullString
		err := tx.tx.QueryRowContext(ctx, `SELECT sc.enabled, sc.interval_minutes, sc.last_queued_at
			FROM recon_schedules sc JOIN programs p ON p.id = sc.program_id
			WHERE sc.program_id = ? AND p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0`, j.ProgramID).Scan(&enabled, &minutes, &last)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !enabled || last.Valid && now.Before(parseTS(last.String).Add(time.Duration(max(15, minutes))*time.Minute)) {
			return nil
		}
		var active bool
		if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM recon_jobs WHERE program_id = ? AND status IN ('queued','running','paused'))`, j.ProgramID).Scan(&active); err != nil {
			return err
		}
		if active {
			return nil
		}
		if _, err := tx.createReconJob(ctx, j); err != nil {
			return err
		}
		_, err = tx.tx.ExecContext(ctx, `UPDATE recon_schedules SET last_queued_at = ?, updated_at = ? WHERE program_id = ?`, ts(now), tx.now, j.ProgramID)
		queued = err == nil
		return err
	})
	return queued, err
}
