package autoupdate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// An update runs once a night, inside the window, and never twice in one.
func TestNext(t *testing.T) {
	zone := time.FixedZone("host", -3*3600)
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, zone) }
	for _, c := range []struct {
		name      string
		now, last time.Time
		day       int
	}{
		{"before the window", at(22, 1, 0), time.Time{}, 22},
		{"inside it", at(22, 3, 30), time.Time{}, 22},
		{"in its last minute", at(22, 4, 59), at(21, 4, 0), 22},
		{"at its end", at(22, 5, 0), time.Time{}, 23},
		{"in the evening", at(22, 22, 0), at(22, 3, 0), 23},
		{"restarted by tonight's update", at(22, 3, 31), at(22, 3, 30), 23},
		{"updated by hand after midnight", at(22, 1, 0), at(22, 0, 30), 22},
		// The record is in UTC, where this is the 22nd already.
		{"last night's, read in another zone", at(22, 1, 0), at(21, 4, 0).UTC(), 22},
		{"the last day of a month", at(31, 6, 0), time.Time{}, 32},
	} {
		t.Run(c.name, func(t *testing.T) {
			for range 200 {
				got := Next(c.now, c.last)
				if got.Before(c.now) || got.Before(at(c.day, 2, 0)) || !got.Before(at(c.day, 5, 0)) {
					t.Fatalf("Next = %v, want it in the window of day %d", got, c.day)
				}
				if !Due(got, c.last) {
					t.Fatalf("nothing would run at %v", got)
				}
			}
		})
	}
	for _, c := range []struct{ now, last time.Time }{
		{at(22, 5, 0), time.Time{}},   // the host was suspended through the window
		{at(22, 1, 59), time.Time{}},  // its clock was set back
		{at(22, 4, 0), at(22, 3, 30)}, // tonight's already ran, before a restart
	} {
		if Due(c.now, c.last) {
			t.Errorf("an update would run at %v after one at %v", c.now, c.last)
		}
	}
}

func TestRecordSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "update.json")
	if _, ok := load(path); ok {
		t.Fatal("a record where there is no file")
	}
	want := Record{Skip: BuildSet("a"), Last: wire.UpdateRun{
		FinishedAt: time.Date(2026, 12, 22, 3, 0, 0, 5, time.UTC), Outcome: wire.UpdateRolledBack, Detail: l10n.Text{"en": "x"},
	}}
	if err := save(path, want); err != nil {
		t.Fatal(err)
	}
	got, ok := load(path)
	if !ok || got.Skip != want.Skip || got.Last.Outcome != want.Last.Outcome || got.Last.Detail["en"] != "x" || !got.Last.FinishedAt.Equal(want.Last.FinishedAt.Truncate(time.Second)) {
		t.Fatalf("load = %+v, %v", got, ok)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := load(path); ok {
		t.Fatal("a damaged record was read")
	}
}

func TestBuildSetIgnoresOrder(t *testing.T) {
	if BuildSet("a", "b") != BuildSet("b", "a") || BuildSet("a") == BuildSet("a", "b") {
		t.Fatal("BuildSet does not name the set")
	}
}
