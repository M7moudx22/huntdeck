package web

import (
	"context"
	"time"
)

// reconRescanCheck is how often the scheduled rescan looks for programs
// whose last whole-program run is due. Checking sooner than the interval
// itself means a program becomes due within a few minutes of its deadline,
// and a worker that starts later doesn't wait for the next interval.
const reconRescanCheck = 15 * time.Minute

// WarmRecon queues a whole-program reconnaissance run for every program that
// has been scanned before and whose last run is older than d.ReconRescan, as
// long as a worker is checking in. It runs until ctx is cancelled.
// d.ReconRescan <= 0 or a read-only copy does nothing.
func WarmRecon(ctx context.Context, d Deps) {
	if d.ReadOnly || d.ReconRescan <= 0 {
		return
	}
	s := &server{Deps: d}
	t := time.NewTicker(reconRescanCheck)
	defer t.Stop()
	for {
		if n, err := s.reconRescanDue(ctx, d.ReconRescan); err != nil {
			if ctx.Err() == nil {
				d.Log.Warn("scheduled recon rescan", "err", err)
			}
		} else if n > 0 {
			d.Log.Info("scheduled recon rescan queued whole-program runs", "jobs", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// reconRescanDue queues the programs due for a whole-program run in one
// pass and returns how many jobs it made. It does nothing while no worker
// has checked in recently: those jobs would only wait, and the next pass
// catches up once a worker is online.
func (s *server) reconRescanDue(ctx context.Context, every time.Duration) (int, error) {
	if every <= 0 || s.ReadOnly {
		return 0, nil
	}
	workers, err := s.Store.ReconWorkers(ctx)
	if err != nil {
		return 0, err
	}
	now := s.Store.Now()
	online := false
	for _, w := range workers {
		if now.Sub(w.LastSeenAt) < reconWorkerOnline {
			online = true
			break
		}
	}
	if !online {
		return 0, nil
	}
	keys, err := s.Store.ReconProgramsDue(ctx, now.Add(-every))
	if err != nil {
		return 0, err
	}
	if len(keys) == 0 {
		return 0, nil
	}
	created, _, _, err := s.queueRecon(ctx, keys, "", "", "")
	return created, err
}
