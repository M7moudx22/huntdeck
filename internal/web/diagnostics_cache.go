package web

import (
	"context"
	"io/fs"
	"path/filepath"
	"sync"
	"time"
)

type dirUsageSnapshot struct {
	Bytes    int64
	At       *time.Time
	Complete bool
}

type dirUsageCache struct {
	mu         sync.Mutex
	snapshot   dirUsageSnapshot
	refreshing bool
}

// Requests never walk a capture tree. Refresh on demand in the background,
// bounded by both time and entries, and expose the age/partial measurement.
func (s *server) reconUsage() dirUsageSnapshot {
	c := &s.reconUsageCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.refreshing && (c.snapshot.At == nil || time.Since(*c.snapshot.At) > time.Minute) {
		c.refreshing = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			at := time.Now().UTC()
			snap := dirUsageSnapshot{At: &at, Complete: true}
			entries := 0
			if s.ReconFiles != "" {
				_ = filepath.WalkDir(s.ReconFiles, func(_ string, d fs.DirEntry, err error) error {
					entries++
					if ctx.Err() != nil || entries > 400000 {
						snap.Complete = false
						return fs.SkipAll
					}
					if err != nil {
						snap.Complete = false
						return nil
					}
					if !d.IsDir() {
						if info, err := d.Info(); err == nil {
							snap.Bytes += info.Size()
						} else {
							snap.Complete = false
						}
					}
					return nil
				})
			}
			c.mu.Lock()
			c.snapshot, c.refreshing = snap, false
			c.mu.Unlock()
		}()
	}
	return c.snapshot
}
