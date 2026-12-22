package syncer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The user's own reports (platform.ReportFetcher): listed in every full
// poll, and in quick polls once reportsEvery has passed, so a new bounty
// or a question from the program shows within the hour. Details are read
// only for reports that changed, at most reportDetailsPerRun a run (the
// first sync of a large account spreads over a few).
const (
	reportsEvery        = time.Hour
	reportDetailsPerRun = 100
)

// reportsDue reports whether this poll should read the platform's reports.
func (s *Syncer) reportsDue(ctx context.Context, p platform.Platform, mode string) (platform.ReportFetcher, bool) {
	rf, ok := p.(platform.ReportFetcher)
	if !ok || !rf.ReportsConfigured() {
		return nil, false
	}
	enabled, last, err := s.store.ReportSync(ctx, p.Name())
	if err != nil || !enabled {
		return nil, false
	}
	return rf, mode == ModeFull || last == nil || s.store.Now().Sub(*last) >= reportsEvery
}

// syncReports reads the platform's reports and stores them. Like the
// stats, a failure is reported but doesn't make the scope poll partial.
func (s *Syncer) syncReports(ctx context.Context, log *slog.Logger, rf platform.ReportFetcher, platformName string) error {
	res, err := s.readReports(ctx, rf, platformName)
	// Counts only: titles and programs stay out of logs.
	log.Info("your reports read", "reports", res.Reports, "changes", res.Changes, "gone", res.Gone, "complete", res.Complete)
	return err
}

func (s *Syncer) readReports(ctx context.Context, rf platform.ReportFetcher, platformName string) (ReportsResult, error) {
	var res ReportsResult
	known, err := s.store.ReportMarkers(ctx, platformName)
	if err != nil {
		return res, fmt.Errorf("your reports: %w", err)
	}
	var seen []string
	complete, fetchErr := rf.FetchReports(ctx, known, reportDetailsPerRun, func(ctx context.Context, rs []platform.Report) error {
		ch, err := s.store.SaveReports(ctx, platformName, rs)
		if err != nil {
			return err
		}
		for _, r := range rs {
			seen = append(seen, r.Key)
		}
		res.Reports += len(rs)
		res.Changes += len(ch)
		return nil
	})
	res.Complete = complete
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if complete {
		if res.Gone, err = s.store.MarkReportsGone(ctx, platformName, seen); err != nil {
			return res, errors.Join(fetchErr, fmt.Errorf("your reports: %w", err))
		}
	}
	if res.Reports > 0 || complete {
		if err := s.store.SetReportsSynced(ctx, platformName); err != nil {
			return res, errors.Join(fetchErr, err)
		}
	}
	if fetchErr != nil {
		return res, fmt.Errorf("your reports: %w", fetchErr)
	}
	return res, nil
}

// ReportsResult is what SyncReports read.
type ReportsResult struct {
	Reports, Changes, Gone int
	Complete               bool
}

// ReportsRun reads p's reports now, recorded as a run in mode ModeReports
// (the Reports page's Update all): the same check a poll makes, the list
// read through and details read again only for reports that changed. It
// takes the platform's poll lease like a poll, so the two never write at
// once.
func (s *Syncer) ReportsRun(ctx context.Context, p platform.Platform, trigger string) (store.Run, error) {
	rf, ok := p.(platform.ReportFetcher)
	if !ok || !rf.ReportsConfigured() {
		return store.Run{}, fmt.Errorf("%s: reports need a login HuntDeck doesn't have", p.Name())
	}
	if enabled, _, err := s.store.ReportSync(ctx, p.Name()); err != nil {
		return store.Run{}, err
	} else if !enabled {
		return store.Run{}, fmt.Errorf("%s: reading your reports is turned off in Settings", p.Name())
	}
	runID, err := s.store.StartRun(ctx, p.Name(), ModeReports, trigger, staleRunAfter)
	if err != nil {
		return store.Run{}, err
	}
	log := s.log.With("platform", p.Name(), "mode", ModeReports, "run", runID)
	log.Info("reports check started")
	reqs0, limited0 := p.Stats()
	run := store.Run{ID: runID, Platform: p.Name(), Mode: ModeReports, Trigger: trigger}
	stopTracking := s.trackRun(ctx, runID, p)
	s.step(runID, "Your reports", 0)
	res, readErr := s.readReports(ctx, rf, p.Name())
	stopTracking()
	reqs1, limited1 := p.Stats()
	run.Requests, run.RateLimited, run.Changes = reqs1-reqs0, limited1-limited0, res.Changes
	switch {
	case ctx.Err() != nil:
		run.Status, run.Error = store.RunFailed, store.RunInterrupted
	case readErr != nil && res.Reports == 0:
		run.Status, run.Error = store.RunFailed, readErr.Error()
	case readErr != nil || !res.Complete:
		run.Status = store.RunPartial
		if readErr != nil {
			run.Error = readErr.Error()
		}
	default:
		run.Status = store.RunOK
	}
	if err := s.store.FinishRun(context.WithoutCancel(ctx), run); err != nil {
		return run, fmt.Errorf("record reports check result: %w", err)
	}
	// Counts only: titles and programs stay out of logs.
	log.Info("reports check finished", "status", run.Status, "reports", res.Reports, "changes", res.Changes, "gone", res.Gone,
		"requests", run.Requests, "rate_limited", run.RateLimited, "err", run.Error)
	return run, nil
}

// SyncReports reads p's reports now, outside a poll (the reports command).
func (s *Syncer) SyncReports(ctx context.Context, p platform.Platform) (ReportsResult, error) {
	rf, ok := p.(platform.ReportFetcher)
	if !ok || !rf.ReportsConfigured() {
		return ReportsResult{}, fmt.Errorf("%s: reports need a login HuntDeck doesn't have", p.Name())
	}
	return s.readReports(ctx, rf, p.Name())
}
