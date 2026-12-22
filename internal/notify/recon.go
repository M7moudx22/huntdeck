package notify

import (
	"strconv"

	"github.com/mdpsec/huntdeck/internal/store"
)

// FromReconChanges turns a batch of unnotified reconnaissance changes into
// events, grouped by program and kind (a run's new hosts arrive as one
// message). The program filters apply as they do to scope updates.
func FromReconChanges(changes []store.ReconNotifyChange) []Event {
	var out []Event
	index := map[string]int{}
	for _, c := range changes {
		kind := EventReconChanged
		switch c.Kind {
		case "new":
			kind = EventReconNew
		case "gone":
			kind = EventReconGone
		}
		key := kind + "\x00" + strconv.FormatInt(c.ProgramID, 10)
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			out = append(out, Event{Kind: kind, At: c.DetectedAt, Platform: c.Program.Platform, Program: programOf(c.Program)})
		}
		e := &out[i]
		note := ""
		switch kind {
		case EventReconChanged:
			note = c.Field
			if c.OldValue != "" || c.NewValue != "" {
				note += ": " + c.OldValue + " → " + c.NewValue
			}
		case EventReconGone:
			note = "no longer seen"
		case EventReconNew:
			if c.Field == "probe" {
				note = "host"
			} else {
				note = "subdomain"
			}
		}
		e.AssetsTotal = e.count() + 1
		if len(e.Assets) < maxAssets {
			e.Assets = append(e.Assets, Asset{Identifier: c.Host, Type: "recon", Note: note})
		}
		if !c.DetectedAt.IsZero() && c.DetectedAt.After(e.At) {
			e.At = c.DetectedAt
		}
	}
	return out
}

func reconTitle(kind string, n int) string {
	switch kind {
	case EventReconNew:
		return plural(n, "new recon host", "new recon hosts")
	case EventReconGone:
		return plural(n, "host", "hosts") + " no longer seen"
	}
	return plural(n, "recon host changed", "recon hosts changed")
}
