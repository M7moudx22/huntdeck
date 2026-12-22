package web

import (
	"context"
	"time"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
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
	if d.ReadOnly {
		return
	}
	s := &server{Deps: d}
	t := time.NewTicker(reconRescanCheck)
	defer t.Stop()
	for {
		if d.ReconRescan > 0 {
			if n, err := s.reconRescanDue(ctx, d.ReconRescan); err != nil {
				if ctx.Err() == nil {
					d.Log.Warn("scheduled recon rescan", "err", err)
				}
			} else if n > 0 {
				d.Log.Info("scheduled recon rescan queued whole-program runs", "jobs", n)
			}
		}
		if n, err := s.reconSchedulesDue(ctx); err != nil {
			if ctx.Err() == nil {
				d.Log.Warn("per-program recon schedule", "err", err)
			}
		} else if n > 0 {
			d.Log.Info("recon schedules queued whole-program runs", "jobs", n)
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

// reconSchedulesDue queues whole-program runs for programs whose saved
// per-program schedule has come due. It only queues while a worker is
// online, so jobs don't pile up while none checks in.
func (s *server) reconSchedulesDue(ctx context.Context) (int, error) {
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
	ids, err := s.Store.DueReconSchedules(ctx, now)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	due := make(map[int64]bool, len(ids))
	for _, id := range ids {
		due[id] = true
	}
	scopes, err := s.Store.ReconScopes(ctx, "", "")
	if err != nil {
		return 0, err
	}
	created := 0
	for _, p := range scopes {
		if !due[p.ID] {
			continue
		}
		targets := make([]scope.Target, 0, len(p.Targets))
		for _, st := range p.Targets {
			targets = append(targets, st.Target)
		}
		plan := planRecon(targets, nil)
		if !plan.hasWork() {
			continue
		}
		if _, err := s.Store.CreateReconJob(ctx, store.ReconJob{ProgramID: p.ID, Kind: store.ReconProgramJob,
			Targets: plan.Domains, Probes: plan.Probes, CIDRs: plan.CIDRs, Patterns: plan.Patterns}); err != nil {
			return created, err
		}
		if err := s.Store.MarkReconScheduleQueued(ctx, p.ID, now); err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}
