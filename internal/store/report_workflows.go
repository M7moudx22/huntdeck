package store

import (
	"context"
	"database/sql"
)

// ReportWorkflowMetadata batches export lookups instead of two queries per
// report. Only explicitly selected reports are read; no report bodies exist.
type ReportWorkflowMetadata struct {
	Notes     []MyReportNote
	Reminders []MyReportReminder
}

//nolint:gosec // only generated placeholders are concatenated, IDs are bound
func (s *Store) ReportWorkflows(ctx context.Context, ids []int64) (map[int64]ReportWorkflowMetadata, error) {
	out := make(map[int64]ReportWorkflowMetadata, len(ids))
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		args := make([]any, end-start)
		for i, id := range ids[start:end] {
			args[i] = id
		}
		marks := placeholders(len(args))
		rows, err := s.db.R.QueryContext(ctx, `SELECT id,report_id,body,created_at,updated_at FROM my_report_notes WHERE report_id IN (`+marks+`) ORDER BY report_id,created_at,id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n MyReportNote
			var created, updated string
			if err := rows.Scan(&n.ID, &n.ReportID, &n.Body, &created, &updated); err != nil {
				_ = rows.Close()
				return nil, err
			}
			n.CreatedAt, n.UpdatedAt = parseTS(created), parseTS(updated)
			w := out[n.ReportID]
			w.Notes = append(w.Notes, n)
			out[n.ReportID] = w
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		rows, err = s.db.R.QueryContext(ctx, `SELECT id,report_id,due_at,note,done_at,created_at FROM my_report_reminders WHERE report_id IN (`+marks+`) ORDER BY report_id,done_at IS NOT NULL,due_at,id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r MyReportReminder
			var due, created string
			var done sql.NullString
			if err := rows.Scan(&r.ID, &r.ReportID, &due, &r.Note, &done, &created); err != nil {
				_ = rows.Close()
				return nil, err
			}
			r.DueAt, r.CreatedAt, r.DoneAt = parseTS(due), parseTS(created), parseTSPtr(done)
			w := out[r.ReportID]
			w.Reminders = append(w.Reminders, r)
			out[r.ReportID] = w
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
