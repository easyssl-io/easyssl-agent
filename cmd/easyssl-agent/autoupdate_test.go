package main

import (
	"errors"
	"flag"
	"io"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/autoupdate"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-agent/internal/selfupdate"
	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// What an update leaves on record decides what the web console shows and
// whether tomorrow's tries the same builds again.
func TestRecordUpdate(t *testing.T) {
	now := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	rollback := rolledBack{msg.Err.T("test.rolled_back", "the previous build is back")}
	restore := msg.Err.T("test.restore", "not put back: {err}", "err", selfupdate.RestoreError{Err: errors.New("disk")})
	record := func(outcome, skip string) autoupdate.Record {
		return autoupdate.Record{Skip: skip, Last: wire.UpdateRun{Outcome: outcome}}
	}
	for _, c := range []struct {
		name              string
		prev              autoupdate.Record
		res               updateResult
		err               error
		auto, interrupted bool
		saved             bool
		outcome, skip     string
	}{
		{name: "automatic, nothing to do", res: updateResult{outcome: wire.UpdateCurrent}, auto: true, saved: true, outcome: wire.UpdateCurrent},
		{name: "by hand, nothing to do", res: updateResult{outcome: wire.UpdateCurrent}},
		{name: "by hand, nothing to do after a failure", prev: record(wire.UpdateFailed, ""), res: updateResult{outcome: wire.UpdateCurrent}, saved: true, outcome: wire.UpdateCurrent},
		{name: "by hand, updated the skipped set", prev: record(wire.UpdateRolledBack, "s1"), res: updateResult{outcome: wire.UpdateUpdated, set: "s1"}, saved: true, outcome: wire.UpdateUpdated},
		{name: "skipped", prev: record(wire.UpdateRolledBack, "s1"), auto: true},
		{name: "automatic, failed", prev: record(wire.UpdateRolledBack, "s1"), err: errors.New("no route"), auto: true, saved: true, outcome: wire.UpdateFailed, skip: "s1"},
		{name: "by hand, failed", err: errors.New("no route")},
		{name: "automatic, rolled back", res: updateResult{set: "s2"}, err: rollback, auto: true, saved: true, outcome: wire.UpdateRolledBack, skip: "s2"},
		{name: "by hand, rolled back", res: updateResult{set: "s2"}, err: rollback, saved: true, outcome: wire.UpdateRolledBack, skip: "s2"},
		{name: "previous builds not put back", res: updateResult{set: "s2"}, err: restore, auto: true, saved: true, outcome: wire.UpdateFailed, skip: "s2"},
		{name: "rolled back by a shutdown", res: updateResult{set: "s2"}, err: rollback, auto: true, interrupted: true, saved: true, outcome: wire.UpdateFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, saved := recordUpdate(c.prev, c.res, c.err, c.auto, c.interrupted, now)
			if saved != c.saved {
				t.Fatalf("saved = %v, want %v", saved, c.saved)
			}
			if !saved {
				return
			}
			if got.Last.Outcome != c.outcome || got.Skip != c.skip || !got.Last.FinishedAt.Equal(now) {
				t.Fatalf("record = %+v, want outcome %q and skip %q", got, c.outcome, c.skip)
			}
			if c.err != nil && got.Last.Detail["en"] == "" {
				t.Fatal("the failure has no reason")
			}
		})
	}
	// Told in every language, though the error is wrapped.
	got, _ := recordUpdate(autoupdate.Record{}, updateResult{}, rollback, true, false, now)
	if got.Last.Detail["es"] == "" {
		t.Fatalf("detail = %v, want it in Spanish too", got.Last.Detail)
	}
}

// A rolled back set is skipped until the Server offers any other build.
func TestBuildSetFollowsWhatIsOffered(t *testing.T) {
	plan := selfupdate.Plan{Needed: true}
	plan.Artifact.SHA256 = "a1"
	plugins := []pluginmgr.PluginUpdate{
		{ID: "nginx", OfferedDigest: "n1", State: pluginmgr.UpdateNeeded},
		{ID: "apache", OfferedDigest: "p1"},
	}
	first := buildSet(plan, plugins)
	plugins[1].OfferedDigest = "p2"
	if buildSet(plan, plugins) != first {
		t.Fatal("a Plugin that is not updated changed the set")
	}
	plugins[0].OfferedDigest = "n2"
	if buildSet(plan, plugins) == first {
		t.Fatal("another Plugin build is the same set")
	}
}

func TestAutoUpdateFlagTellsAbsentFromFalse(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{{nil, ""}, {[]string{"--auto-update"}, "true"}, {[]string{"--auto-update=false"}, "false"}} {
		fs := flag.NewFlagSet("register", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var v optionalBool
		fs.Var(&v, "auto-update", "")
		if err := fs.Parse(c.args); err != nil || v.String() != c.want {
			t.Errorf("%q = %q, %v; want %q", c.args, v.String(), err, c.want)
		}
	}
}

func TestChangesOf(t *testing.T) {
	plan := selfupdate.Plan{Needed: true, Current: "0.2.15", Offered: "0.2.16"}
	got := changesOf(plan, []string{"nginx 0.1.0 → 0.1.1"})
	if got.In(l10n.English) != "Agent 0.2.15 → 0.2.16, nginx 0.1.0 → 0.1.1" || got["es"] == got["en"] {
		t.Fatalf("changesOf = %v", got)
	}
}
