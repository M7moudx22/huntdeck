package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconPartialSnapshotsNeverRemove(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		enumeration, probe bool
		probeError         string
		wantGone           int
	}{
		{"legacy", false, false, "", 0}, {"partial enumeration", false, true, "", 0},
		{"partial probe", true, false, "", 1}, {"probe error", true, true, "failed", 1}, {"complete", true, true, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := newTestStore(t, nil)
			pid := reconProgram(t, s)
			id, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"example.com"}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.CompleteReconJob(ctx, id, "w", "", "", "", []string{"api.example.com"}, []ReconProbe{{URL: "https://api.example.com", Status: "200"}}); err != nil {
				t.Fatal(err)
			}
			_, err = s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"example.com"}})
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.ClaimReconJob(ctx, "w")
			if err != nil || j == nil {
				t.Fatalf("claim: %v", err)
			}
			_, err = s.CompleteReconJob(ctx, j.ID, "w", "", "", tc.probeError, nil, nil, ReconCompletion{Attempt: j.Attempt, EnumerationComplete: tc.enumeration, ProbeComplete: tc.probe})
			if err != nil {
				t.Fatal(err)
			}
			_, n, err := s.ReconChanges(ctx, ReconChangeFilter{ProgramID: pid, Kind: "gone"})
			if err != nil || n != tc.wantGone {
				t.Fatalf("gone=%d want=%d err=%v", n, tc.wantGone, err)
			}
		})
	}
}

func TestReconAssignmentAndIdempotentCompletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	pid := reconProgram(t, s)
	_, err := s.CreateReconJob(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ClaimReconJob(ctx, "w")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReleaseReconJobs(ctx, "w", []int64{first.ID}); err != nil {
		t.Fatal(err)
	}
	second, err := s.ClaimReconJob(ctx, "w")
	if err != nil {
		t.Fatal(err)
	}
	if second.Attempt <= first.Attempt {
		t.Fatal("attempt did not advance")
	}
	if _, err := s.CompleteReconJob(ctx, first.ID, "w", "", "", "", nil, nil, ReconCompletion{Attempt: first.Attempt}); !errors.Is(err, ErrReconNotRunning) {
		t.Fatalf("stale completion: %v", err)
	}
	if err := s.FailReconJob(ctx, first.ID, "w", "stale", first.Attempt); !errors.Is(err, ErrReconNotRunning) {
		t.Fatalf("stale failure: %v", err)
	}
	opt := ReconCompletion{Attempt: second.Attempt, EnumerationComplete: true, ProbeComplete: true}
	if _, err := s.CompleteReconJob(ctx, second.ID, "w", "", "", "", []string{"api.example.com"}, nil, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteReconJob(ctx, second.ID, "w", "", "", "", []string{"changed.example.com"}, nil, opt); err != nil {
		t.Fatal(err)
	}
	rows, n, err := s.ReconResults(ctx, second.ID, "", 10, 0)
	if err != nil || n != 1 || rows[0].Subdomain != "api.example.com" {
		t.Fatalf("retry mutated results: %+v %v", rows, err)
	}
}

func TestReconScheduleAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t, nil)
	pid := reconProgram(t, s)
	if err := s.SetReconSchedule(ctx, pid, true, 15); err != nil {
		t.Fatal(err)
	}
	var queued atomic.Int64
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			ok, err := s.QueueReconSchedule(ctx, ReconJob{ProgramID: pid, Kind: ReconProgramJob, Targets: []string{"example.com"}}, time.Now())
			if err != nil {
				t.Error(err)
			}
			if ok {
				queued.Add(1)
			}
		})
	}
	wg.Wait()
	if queued.Load() != 1 {
		t.Fatalf("queued=%d", queued.Load())
	}
}
