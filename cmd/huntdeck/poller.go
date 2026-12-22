package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/fx"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scheduler"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
	"github.com/mdpsec/huntdeck/internal/testcreds"
	"github.com/mdpsec/huntdeck/internal/web"
)

// backgroundPoller starts polls from the web UI/API without blocking the
// request. Polls use the server's context, so shutdown cancels them and
// serve waits for them to record their outcome.
type backgroundPoller struct {
	ctx       context.Context
	log       *slog.Logger
	store     *store.Store
	syncer    *syncer.Syncer
	sched     *scheduler.Schedule
	platforms []configured
	wg        sync.WaitGroup
	// creds asks for a joined program's test credentials; nil in a
	// read-only copy. Set before the server starts.
	creds *testcreds.Keeper
}

func (b *backgroundPoller) find(platformName string) *configured {
	for i := range b.platforms {
		if b.platforms[i].Name() == platformName {
			return &b.platforms[i]
		}
	}
	return nil
}

func (b *backgroundPoller) PollNow(platformName, mode string) error {
	target := b.find(platformName)
	if target == nil {
		return web.ErrUnknownPlatform
	}
	if ws, ok := target.Platform.(platform.WebSyncer); mode == syncer.ModeWeb && (!ok || !ws.WebSyncConfigured()) {
		return web.ErrUnknownPlatform
	}
	if rf, ok := target.Platform.(platform.ReportFetcher); mode == syncer.ModeReports && (!ok || !rf.ReportsConfigured()) {
		return web.ErrUnknownPlatform
	}
	if !b.sched.Enabled(platformName) {
		return web.ErrPlatformDisabled
	}
	// Fast, friendly check; the lease in StartRun is the real guard.
	if running, err := b.store.RunningRun(b.ctx, platformName); err != nil {
		return err
	} else if running != nil {
		return store.ErrRunInProgress
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		_, err := b.syncer.Poll(b.ctx, target.Platform, syncer.Options{Mode: mode, Trigger: "manual", Concurrency: target.concurrency})
		if err != nil && b.ctx.Err() == nil {
			b.log.Warn("manual poll did not run", "platform", platformName, "err", err)
		}
	}()
	return nil
}

// How long accepting an invitation may take (a browser sign-in included),
// and how long the request waits for it before saying it's still going.
const (
	acceptTimeout = 5 * time.Minute
	acceptWait    = 40 * time.Second
	// While another refresh of the platform runs, the accepted program's
	// refresh tries again this often, for up to refreshPatience.
	refreshRetry    = 30 * time.Second
	refreshPatience = 2 * time.Hour
)

// AcceptInvite accepts the invitation on the platform, then refreshes that
// one program (listing, scope and stats) and asks for its test credentials
// in the background. It waits for
// the accept itself up to acceptWait, and returns web.ErrStillAccepting if
// it takes longer (a browser sign-in): it carries on regardless.
func (b *backgroundPoller) AcceptInvite(platformName, handle string) error {
	target := b.find(platformName)
	if target == nil {
		return web.ErrUnknownPlatform
	}
	if !syncer.CanAcceptInvites(target.Platform) {
		return web.ErrCannotAccept
	}
	if !b.sched.Enabled(platformName) {
		return web.ErrPlatformDisabled
	}
	done := make(chan error, 1)
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		ctx, cancel := context.WithTimeout(b.ctx, acceptTimeout)
		err := b.syncer.AcceptInvite(ctx, target.Platform, handle)
		cancel()
		done <- err
		if err != nil {
			if b.ctx.Err() == nil {
				b.log.Warn("invitation not accepted", "platform", platformName, "program", handle, "err", err)
			}
			return
		}
		b.refreshProgram(target, handle)
		b.credentialsAfterJoin(platformName, handle)
	}()
	select {
	case err := <-done:
		switch {
		case errors.Is(err, store.ErrNotFound):
			return web.ErrNoInvite
		case errors.Is(err, syncer.ErrNoInvite):
			return web.ErrNoInvite
		}
		return err
	case <-time.After(acceptWait):
		return web.ErrStillAccepting
	}
}

// refreshProgram polls just the programs and their stats now, beside any
// poll of the platform that's running, waiting only for another refresh
// of the platform to finish.
func (b *backgroundPoller) refreshProgram(target *configured, handles ...string) {
	giveUp := time.Now().Add(refreshPatience)
	for {
		run, err := b.syncer.RefreshPrograms(b.ctx, target.Platform, handles)
		switch {
		case err == nil:
			b.log.Info("accepted program refreshed", "platform", target.Name(), "programs", handles, "status", run.Status)
			return
		case !errors.Is(err, store.ErrRunInProgress) || time.Now().After(giveUp):
			if b.ctx.Err() == nil {
				b.log.Warn("accepted program not refreshed; the next poll will", "platform", target.Name(), "programs", handles, "err", err)
			}
			return
		}
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(refreshRetry):
		}
	}
}

// When the daily test-credential pass runs: first a while after start
// (polls come first), then daily. A program read within the day is
// skipped, so a restart doesn't read them all again.
const (
	credentialPassDelay = 15 * time.Minute
	credentialPassEvery = 24 * time.Hour
)

// runCredentialPass runs the keeper's daily pass until ctx ends.
func runCredentialPass(ctx context.Context, log *slog.Logger, k *testcreds.Keeper) {
	wait := credentialPassDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		start := time.Now()
		res := k.AutoAll(ctx)
		log.Info("test credentials: daily pass done", "programs", res.Programs, "read", res.Read, "quiet", res.Quiet, "failed", res.Failed,
			"actions", res.Actions, "took", time.Since(start).Round(time.Second))
		wait = credentialPassEvery
	}
}

// The exchange rates are read a few minutes after a start, then twice a
// day; an update reads nothing unless rates are missing (fx.Updater).
const (
	fxPassDelay = 3 * time.Minute
	fxPassEvery = 12 * time.Hour
)

// runFXPass keeps the exchange rates current until ctx ends.
func runFXPass(ctx context.Context, log *slog.Logger, u *fx.Updater) {
	wait := fxPassDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = fxPassEvery
		res, err := u.Update(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Warn("exchange rates not read", "err", err)
		case res.Read != "":
			log.Info("exchange rates read", "read", res.Read, "currencies", res.Needed, "rates", res.Saved, "not quoted", res.Unknown)
		}
	}
}

// joinRecheck is how long after joining a program whose credentials were
// asked for (and haven't come) they're read again; after that, the daily
// pass reads them.
const joinRecheck = time.Hour

// credentialsAfterJoin reads a newly joined program's test credentials and
// asks for them (claim, answer, request; then reads again), and if any are
// still on their way, reads them once more after joinRecheck.
func (b *backgroundPoller) credentialsAfterJoin(platformName, handle string) {
	if b.creds == nil {
		return
	}
	for attempt := 0; ; attempt++ {
		v, err := b.creds.Get(b.ctx, platformName, handle, true, true)
		if err != nil || !v.Supported {
			if err != nil && b.ctx.Err() == nil {
				b.log.Warn("joined program's test credentials not read", "platform", platformName, "program", handle, "err", err)
			}
			return
		}
		statuses := map[string]int{}
		waiting := false
		for _, c := range v.Credentials {
			statuses[c.Status]++
			waiting = waiting || c.Status == testcreds.StatusPending || c.Status == testcreds.StatusAvailable
		}
		b.log.Info("joined program's test credentials", "platform", platformName, "program", handle,
			"actions", len(v.Actions), "statuses", statuses)
		if !waiting || attempt > 0 {
			return
		}
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(joinRecheck):
		}
	}
}

// Accepting invitations as they come (a platform's autoAccept): the
// invitations polls list are looked for this often, the first time a
// while after start, and one the platform refused isn't tried again for
// autoAcceptBackoff.
const (
	autoAcceptDelay   = 2 * time.Minute
	autoAcceptEvery   = 5 * time.Minute
	autoAcceptBackoff = 6 * time.Hour
)

// runAutoAccept accepts the pending invitations of the platforms set to
// accept them as they come, until ctx ends: each is accepted, the programs
// accepted are refreshed together, and each one's test credentials are
// asked for. It reads only the store to find them: polls list invitations.
func (b *backgroundPoller) runAutoAccept() {
	on := false
	for _, t := range b.platforms {
		on = on || (t.autoAccept && syncer.CanAcceptInvites(t.Platform))
	}
	if !on {
		return
	}
	failed := map[string]time.Time{} // platform/handle: not before
	wait := autoAcceptDelay
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = autoAcceptEvery
		if !b.autoAcceptOnce(failed) {
			return
		}
	}
}

// autoAcceptOnce accepts the invitations pending now (see runAutoAccept);
// false when ctx ended.
func (b *backgroundPoller) autoAcceptOnce(failed map[string]time.Time) bool {
	for i := range b.platforms {
		target := &b.platforms[i]
		name := target.Name()
		if !target.autoAccept || !syncer.CanAcceptInvites(target.Platform) || !b.sched.Enabled(name) {
			continue
		}
		handles, err := b.store.PendingInvites(b.ctx, name)
		if err != nil {
			b.log.Warn("pending invitations not read", "platform", name, "err", err)
			continue
		}
		var joined []string
		for _, h := range handles {
			key := name + "/" + h
			if until, ok := failed[key]; ok && time.Now().Before(until) {
				continue
			}
			ctx, cancel := context.WithTimeout(b.ctx, acceptTimeout)
			err := b.syncer.AcceptInvite(ctx, target.Platform, h)
			cancel()
			if b.ctx.Err() != nil {
				return false
			}
			if err != nil {
				failed[key] = time.Now().Add(autoAcceptBackoff)
				b.log.Warn("invitation not accepted automatically; trying again later", "platform", name, "program", h, "err", err)
				continue
			}
			delete(failed, key)
			b.log.Info("invitation accepted automatically", "platform", name, "program", h)
			joined = append(joined, h)
		}
		if len(joined) == 0 {
			continue
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.refreshProgram(target, joined...)
			for _, h := range joined {
				b.wg.Add(1)
				go func() {
					defer b.wg.Done()
					b.credentialsAfterJoin(name, h)
				}()
			}
		}()
	}
	return true
}
