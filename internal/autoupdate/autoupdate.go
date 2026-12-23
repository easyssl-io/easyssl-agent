// Package autoupdate is what the Agent keeps and decides about updating itself
// and its Plugins without being asked: the record of how the last update
// ended, the set of builds it must not try again, and the time of night it
// runs. The update itself is the `update` command, run in a process of its own
// (service.Detached), since it restarts the service that starts it.
package autoupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/atomicfile"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// Record is the file at identity.UpdateRecordPath.
type Record struct {
	// Last is how the last update ended.
	Last wire.UpdateRun `json:"last"`
	// Skip is the BuildSet that was rolled back, which an automatic update does
	// not try again; empty for none.
	Skip string `json:"skip,omitempty"`
}

// Load reads the record; ok is false when there is none that can be read,
// which costs a host nothing but one more try of a build it rolled back.
func Load() (Record, bool) { return load(identity.UpdateRecordPath()) }

// Save replaces the record.
func Save(r Record) error { return save(identity.UpdateRecordPath(), r) }

func load(path string) (Record, bool) {
	var r Record
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &r) != nil || r.Last.Outcome == "" {
		return Record{}, false
	}
	return r, true
}

func save(path string, r Record) error {
	r.Last.FinishedAt = r.Last.FinishedAt.UTC().Truncate(time.Second)
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), 0o600, 0o700)
}

// Report is what the host inventory says of automatic updates: nil when the
// configuration cannot be read, so that is not reported as turned off.
func Report() *wire.AutoUpdate {
	cfg, err := identity.LoadConfig()
	if err != nil {
		return nil
	}
	out := &wire.AutoUpdate{Enabled: cfg.AutoUpdate}
	if r, ok := Load(); ok {
		out.Last = &r.Last
	}
	return out
}

// BuildSet names a set of builds by their digests, whatever their order.
func BuildSet(digests ...string) string {
	digests = slices.Clone(digests)
	slices.Sort(digests)
	sum := sha256.Sum256([]byte(strings.Join(digests, "\n")))
	return hex.EncodeToString(sum[:])
}

// The window updates run in, in hours of the host's own clock.
const windowStart, windowEnd = 2, 5

// Next is when the next automatic update runs: a random moment of the window,
// so a fleet does not ask its Server for every build at once. It is tonight's
// window while that has not ended and nothing ran in it (last, zero for never),
// otherwise tomorrow's.
func Next(now, last time.Time) time.Time {
	at := func(days, hour int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()+days, hour, 0, 0, 0, now.Location())
	}
	start, end := at(0, windowStart), at(0, windowEnd)
	if !now.Before(end) || !last.Before(start) {
		start, end = at(1, windowStart), at(1, windowEnd)
	} else if now.After(start) {
		start = now
	}
	return start.Add(rand.N(max(end.Sub(start), 1)))
}

// Due reports whether an update may run now: within the window, and nothing ran
// in it yet. A time found past the window, on a host that was suspended through
// it, waits for the next one.
func Due(now, last time.Time) bool {
	start := time.Date(now.Year(), now.Month(), now.Day(), windowStart, 0, 0, 0, now.Location())
	return now.Hour() >= windowStart && now.Hour() < windowEnd && last.Before(start)
}
