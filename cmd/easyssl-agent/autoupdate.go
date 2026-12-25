package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/autoupdate"
	"github.com/easyssl-io/easyssl-agent/internal/commands"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/selfupdate"
	"github.com/easyssl-io/easyssl-agent/internal/service"
	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// cmdAutoUpdate prints whether this host updates its Agent and Plugins every
// night, or turns that on or off. The service reads the configuration when the
// time comes, so nothing is restarted.
func cmdAutoUpdate(args []string) error {
	fs := autoUpdateFlags()
	_ = fs.Parse(args)
	usage := msg.Err.T("auto_update.usage", "usage: {agentCommand} config auto-update [on|off]")
	if fs.NArg() > 1 {
		return usage
	}
	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("config auto-update", err)
	}
	switch fs.Arg(0) {
	case "":
		if cfg.AutoUpdate {
			fmt.Println(msg.T("auto_update.is_on", "Automatic updates are on: every night between 02:00 and 05:00, this host's time."))
		} else {
			fmt.Println(msg.T("auto_update.is_off", "Automatic updates are off. Turn them on with: sudo {agentCommand} config auto-update on"))
		}
		return nil
	case "on", "off":
	default:
		return usage
	}
	cfg.AutoUpdate = fs.Arg(0) == "on"
	if err := identity.SaveConfig(cfg); err != nil {
		return msg.Err.T("auto_update.save", "saving the configuration: {err}", "err", err)
	}
	if cfg.AutoUpdate {
		fmt.Println(msg.T("auto_update.turned_on", "✓ Automatic updates turned on: every night between 02:00 and 05:00, this host's time."))
	} else {
		fmt.Println(msg.T("auto_update.turned_off", "✓ Automatic updates turned off."))
	}
	return nil
}

func autoUpdateFlags() *flag.FlagSet {
	return newFlagSet("config auto-update",
		msg.T("help.auto_update.usage", "usage: {agentCommand} config auto-update [on|off]"),
		msg.T("help.auto_update.summary", "Prints whether this host updates its Agent and Plugins every night, or turns that on or off."))
}

// autoUpdateLimit bounds an `update --auto`: two or three builds of a few
// megabytes over a slow link.
const autoUpdateLimit = 30 * time.Minute

// runAutoUpdates runs `update --auto` once a night while this host has
// automatic updates on. It is apart from the check-in loop because it lasts
// minutes, and looks at the clock once a minute rather than sleeping until the
// time, since a suspended host's timers stop. refused says the Server no longer
// accepts this Agent's token: a host the web console let go installs nothing
// more from it.
func runAutoUpdates(ctx context.Context, runner *commands.Runner, refused *atomic.Bool, logger *slog.Logger) {
	record, _ := autoupdate.Load()
	next := autoupdate.Next(time.Now().Round(0), record.Last.FinishedAt)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// Without the monotonic reading, which stops while the host is suspended.
		now := time.Now().Round(0)
		if now.Before(next) && next.Sub(now) < 48*time.Hour { // farther: the clock was set back
			continue
		}
		// Read again: the update that restarted this service records how it ended
		// only after the service is up.
		record, _ = autoupdate.Load()
		if !now.Before(next) && autoupdate.Due(now, record.Last.FinishedAt) && !refused.Load() {
			if cfg, err := identity.LoadConfig(); err == nil && cfg.AutoUpdate {
				autoUpdate(ctx, runner, logger)
			}
		}
		next = autoupdate.Next(now, now)
	}
}

// autoUpdate runs one update in a process of its own and waits for it with
// every command held, since a new Agent restarts this service. Then this
// process ends here, and the update goes on without it.
func autoUpdate(ctx context.Context, runner *commands.Runner, logger *slog.Logger) {
	release := runner.Hold()
	defer func() {
		release()
		runner.Reconcile(ctx)
	}()
	started := time.Now().Truncate(time.Second)
	logger.Info("automatic update started")
	cmd := service.Apart("update", "--auto")
	// The service's own log, which outlives it.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	err := cmd.Start()
	if err == nil {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-ctx.Done():
			return
		case err = <-done:
		case <-time.After(autoUpdateLimit + 10*time.Minute):
			err = errors.New("still running past its limit")
		}
	}
	if err == nil {
		return
	}
	logger.Warn("automatic update failed", "err", err)
	// An update that ran recorded its own failure; one that never started, for
	// want of systemd-run for instance, could not.
	record, _ := autoupdate.Load()
	if record.Last.FinishedAt.Before(started) {
		record.Last = wire.UpdateRun{FinishedAt: time.Now(), Outcome: wire.UpdateFailed,
			Detail: msg.Text("update.not_run", "the update could not be run: {err}", "err", err)}
		if err := autoupdate.Save(record); err != nil {
			logger.Warn("could not record the update", "err", err)
		}
	}
}

// updateResult is what an `update` did, for its record.
type updateResult struct {
	outcome string // "" when nothing is to be recorded
	changes l10n.Text
	// set is the BuildSet it tried.
	set string
}

// recordUpdate is the record an `update` leaves, and whether it leaves one. A
// rollback always does, so an automatic update does not repeat what one by
// hand found broken. Any other failure is recorded for an automatic update
// alone: whoever ran it by hand read it. A success by hand is recorded when it
// changed something or follows a failure, which it then closes in the web
// console. interrupted, a host shutting down for instance, says nothing about
// the builds, so they are tried again.
func recordUpdate(prev autoupdate.Record, res updateResult, err error, auto, interrupted bool, now time.Time) (autoupdate.Record, bool) {
	next := autoupdate.Record{Last: wire.UpdateRun{FinishedAt: now, Outcome: res.outcome, Detail: res.changes}}
	if err == nil {
		failedBefore := prev.Last.Outcome == wire.UpdateFailed || prev.Last.Outcome == wire.UpdateRolledBack
		return next, res.outcome != "" && (auto || res.outcome != wire.UpdateCurrent || failedBefore)
	}
	detail := msg.TextOf(err)
	if rb, ok := err.(rolledBack); ok {
		detail = msg.TextOf(rb.error)
	}
	next.Last.Outcome, next.Last.Detail, next.Skip = wire.UpdateFailed, detail, prev.Skip
	var restore selfupdate.RestoreError
	if errors.As(err, &restore) || errors.Is(err, selfupdate.ErrRolledBack) {
		if !interrupted {
			next.Skip = res.set
			if errors.Is(err, selfupdate.ErrRolledBack) {
				next.Last.Outcome = wire.UpdateRolledBack
			}
			return next, true
		}
	}
	return next, auto
}

// describeRun is one update as `status` words it.
func describeRun(run wire.UpdateRun) string {
	at := run.FinishedAt.Local().Format("2006-01-02 15:04")
	detail := run.Detail.In(msg.Language())
	switch run.Outcome {
	case wire.UpdateCurrent:
		return msg.T("status.last_update.current", "{at}: already up to date", "at", at)
	case wire.UpdateUpdated:
		return msg.T("status.last_update.updated", "{at}: updated, {detail}", "at", at, "detail", detail)
	case wire.UpdateRolledBack:
		return msg.T("status.last_update.rolled_back", "{at}: rolled back, {detail}", "at", at, "detail", detail)
	}
	return msg.T("status.last_update.failed", "{at}: failed, {detail}", "at", at, "detail", detail)
}

// changesOf lists what was updated, in every language.
func changesOf(plan selfupdate.Plan, plugins []string) l10n.Text {
	out := l10n.Text{}
	agent := msg.Text("update.changed.agent", "Agent {current} → {offered}", "current", plan.Current, "offered", plan.Offered)
	for _, lang := range l10n.Supported() {
		parts := plugins
		if plan.Needed {
			parts = append([]string{agent.In(lang)}, plugins...)
		}
		out[lang] = strings.Join(parts, ", ")
	}
	return out
}
