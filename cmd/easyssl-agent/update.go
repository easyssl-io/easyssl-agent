package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/autoupdate"
	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-agent/internal/buildinfo"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/inventory"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-agent/internal/selfupdate"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
	"github.com/easyssl-io/easyssl-agent/internal/service"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// cmdVersion prints this build's version alone, which `update` reads from a
// downloaded build to know it runs on this host before it replaces this one.
// With --contracts it prints instead the breaking contract versions this
// build accepts from a Plugin, which `update` reads to know which installed
// Plugins the new build would refuse; with --contract the contract version it
// speaks, which a release records.
func cmdVersion(args []string) error {
	fs, contracts, contract := versionFlags()
	_ = fs.Parse(args)
	if *contract {
		fmt.Println(wire.ContractVersion)
		return nil
	}
	if *contracts {
		fmt.Println(strings.Join(pluginmgr.AcceptedContracts(), " "))
		return nil
	}
	fmt.Println(buildinfo.Version)
	return nil
}

// cmdUpdate brings the Agent and its Plugins to the builds the Server's
// catalog offers, all together or not at all, because an Agent and a Plugin
// two breaking contract versions apart do not run together.
// --agent-only leaves the Plugins alone, and --check changes nothing. --auto is
// how the service runs it every night (runAutoUpdates).
func cmdUpdate(ctx context.Context, args []string) error {
	fs, yes, check, agentOnly, auto := updateFlags()
	_ = fs.Parse(args)
	// Taken before the installed build is read and held through the Plugins'
	// update and any rollback, which runs in this process; --check changes
	// nothing and takes none.
	if !*check {
		unlock, err := selfupdate.Lock(identity.UpdateLockPath())
		if *auto && errors.Is(err, selfupdate.ErrLocked) {
			fmt.Println(err)
			return nil
		}
		if err != nil {
			return err
		}
		defer unlock()
	}
	if *auto {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, autoUpdateLimit)
		defer cancel()
	}
	prev, _ := autoupdate.Load()
	res, err := update(ctx, prev.Skip, *yes, *check, *agentOnly, *auto)
	if *check {
		return err
	}
	if record, ok := recordUpdate(prev, res, err, *auto, ctx.Err() != nil, time.Now()); ok {
		if serr := autoupdate.Save(record); serr != nil {
			fmt.Fprintln(os.Stderr, brand.Command()+": "+msg.T("update.record_failed", "recording how the update ended: {err}", "err", serr))
		}
	}
	return err
}

// update is cmdUpdate without its lock and its record. An automatic one asks
// nothing, waits out a Server that is briefly down, and leaves alone the set of
// builds skip names.
func update(ctx context.Context, skip string, yes, check, agentOnly, auto bool) (updateResult, error) {
	var none updateResult
	cfg, err := identity.LoadConfig()
	if err != nil {
		return none, stateError("update", err)
	}
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return none, err
	}
	cat, err := api.Catalog(ctx)
	for try := 1; auto && err != nil && try < 5 && ctx.Err() == nil; try++ {
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			cat, err = api.Catalog(ctx)
		}
	}
	if err != nil {
		return none, msg.Err.T("plugin.install.catalog_failed", "reading the Marketplace catalog: {err}", "err", err)
	}
	digest, err := digestOf(brand.BinaryPath())
	if err != nil {
		return none, err
	}
	plan, err := selfupdate.Decide(cat.Agent, runtime.GOOS, runtime.GOARCH, buildinfo.Version, digest)
	if err != nil {
		return none, err
	}
	if plan.Needed {
		fmt.Println(msg.T("update.agent.planned", "Agent: {current} → {offered}", "current", plan.Current, "offered", plan.Offered))
	} else {
		fmt.Println(msg.T("update.agent.current", "Agent: {current}, up to date", "current", plan.Current))
	}
	var plugins []pluginmgr.PluginUpdate
	if !agentOnly {
		if plugins, err = pluginmgr.New(api, agentLogger()).PlanUpdates(ctx, nil, runtime.GOOS, runtime.GOARCH); err != nil {
			return none, err
		}
		printPluginPlan(plugins)
	}
	if check {
		return none, nil
	}
	if !plan.Needed && countNeeded(plugins) == 0 {
		fmt.Println(msg.T("update.nothing", "Nothing to update."))
		if agentOnly {
			return none, nil
		}
		return updateResult{outcome: wire.UpdateCurrent}, nil
	}
	set := buildSet(plan, plugins)
	if auto && set == skip {
		fmt.Println(msg.T("update.skipped", "These builds were rolled back before, so they are not tried again until the Server offers others."))
		return none, nil
	}
	if !yes && !auto && !confirm(msg.T("update.confirm", "Update? [y/N] ")) {
		return none, msg.Err.T("update.declined", "Nothing updated.")
	}

	res := updateResult{set: set}
	var updated []string
	if plan.Needed {
		updated, err = updateAgent(ctx, api, plan, plugins, agentOnly)
	} else {
		updated, err = updatePluginsTogether(ctx, api, plugins)
	}
	// With --agent-only the Plugins may still be behind, so it settles nothing.
	if err == nil && !agentOnly {
		res.outcome, res.changes = wire.UpdateUpdated, changesOf(plan, updated)
	}
	return res, err
}

// buildSet names what an update would install.
func buildSet(plan selfupdate.Plan, plugins []pluginmgr.PluginUpdate) string {
	var digests []string
	if plan.Needed {
		digests = append(digests, plan.Artifact.SHA256)
	}
	for _, p := range plugins {
		if p.State == pluginmgr.UpdateNeeded || p.State == pluginmgr.UpdateNeedsAgent {
			digests = append(digests, p.OfferedDigest)
		}
	}
	return autoupdate.BuildSet(digests...)
}

// updatePluginsTogether replaces every Plugin plugins updates, or none, on the
// Agent installed now, which keeps running.
func updatePluginsTogether(ctx context.Context, api *serverapi.Client, plugins []pluginmgr.PluginUpdate) ([]string, error) {
	mgr := pluginmgr.New(api, agentLogger())
	staged, err := mgr.StageUpdates(ctx, plugins, runtime.GOOS, runtime.GOARCH, pluginmgr.AcceptedContracts())
	if err != nil {
		return nil, err
	}
	defer pluginmgr.DiscardStaged(staged)
	var replacements []selfupdate.Replacement
	for _, p := range staged {
		replacements = append(replacements, selfupdate.Replacement{Path: p.Path, Staged: p.Staged})
	}
	if err := selfupdate.Replace(replacements, func() error { return nil }, func() bool { return true }); err != nil {
		return nil, err
	}
	updated := pluginsReplaced(staged, plugins)
	reportInventory(ctx, api, mgr)
	return updated, nil
}

// pluginsReplaced says each Plugin replaced, drops the build kept for a
// rollback, and returns them worded for the record.
func pluginsReplaced(staged []pluginmgr.StagedUpdate, plugins []pluginmgr.PluginUpdate) []string {
	current := map[string]string{}
	for _, p := range plugins {
		current[p.ID] = orUnknown(p.Current)
	}
	var updated []string
	for _, p := range staged {
		_ = os.Remove(selfupdate.Previous(p.Path))
		fmt.Println(msg.T("plugin.update.done", "✓ {plugin} updated to {version}", "plugin", p.ID, "version", p.Version))
		updated = append(updated, fmt.Sprintf("%s %s → %s", p.ID, current[p.ID], p.Version))
	}
	return updated
}

// reportInventory sends the inventory as after an install, so the web console
// is current within one round trip.
func reportInventory(ctx context.Context, api *serverapi.Client, mgr *pluginmgr.Manager) {
	if token, err := identity.LoadToken(); err == nil {
		if inv, err := inventory.Collect(ctx, mgr); err == nil {
			_ = api.ReportInventory(ctx, token, inv)
		}
	}
}

// updateAgent replaces the installed Agent with the planned build, together
// with the Plugins plugins updates, and restarts the service. Every build is
// downloaded and checked before anything is replaced, and every previous one
// is put back if the service does not stay up. It refuses, before replacing
// anything, an Agent that would refuse a Plugin left on this host. A Plugin
// whose offered build only the new Agent runs is updated with it.
func updateAgent(ctx context.Context, api *serverapi.Client, plan selfupdate.Plan, plugins []pluginmgr.PluginUpdate, agentOnly bool) ([]string, error) {
	staged, err := selfupdate.Stage(ctx, api, plan, brand.BinaryPath())
	if err != nil {
		return nil, err
	}
	defer os.Remove(staged) // a no-op once renamed
	if contract, refused := serverRefuses(ctx, api, staged); refused {
		return nil, msg.Err.T("update.contract_refused", "the Server offers Agent {version}, but does not accept the contract {contract} it speaks, so nothing was changed", "version", plan.Offered, "contract", contract)
	}
	mgr := pluginmgr.New(api, agentLogger())
	contracts, err := mgr.Contracts(ctx)
	if err != nil {
		return nil, err
	}
	accepts := selfupdate.Accepts(ctx, staged)
	stagedPlugins, err := mgr.StageUpdates(ctx, plugins, runtime.GOOS, runtime.GOARCH, accepts)
	if err != nil {
		return nil, err
	}
	defer pluginmgr.DiscardStaged(stagedPlugins)
	updating := map[string]string{}
	var replacements []selfupdate.Replacement
	for _, p := range stagedPlugins {
		updating[p.ID] = p.Contract
		replacements = append(replacements, selfupdate.Replacement{Path: p.Path, Staged: p.Staged})
	}
	if stranded := selfupdate.Strands(accepts, contracts, updating); len(stranded) > 0 {
		names := strings.Join(stranded, ", ")
		if agentOnly {
			return nil, msg.Err.T("update.strands.agent_only", "Agent {version} would refuse {plugins}, built against a contract it no longer speaks, so nothing was changed. Update the Agent and its Plugins together: sudo {agentCommand} update", "version", plan.Offered, "plugins", names)
		}
		return nil, msg.Err.T("update.strands", "Agent {version} would refuse {plugins}, built against a contract it no longer speaks, and the Marketplace offers no build of them it runs, so nothing was changed", "version", plan.Offered, "plugins", names)
	}
	// The Agent goes last: until it is replaced, running `update` again after a
	// kill still finds an update to complete.
	replacements = append(replacements, selfupdate.Replacement{Path: brand.BinaryPath(), Staged: staged})
	var restarted time.Time
	start := func() error {
		restarted = time.Now()
		return service.Start()
	}
	stays := func() bool {
		fmt.Println(msg.T("update.agent.watching", "Agent {version} started; waiting for its first check-in…", "version", plan.Offered))
		return selfupdate.Settle(ctx, service.State, func() bool { return identity.CheckedInSince(plan.Offered, restarted) }, time.Second, 15*time.Second)
	}
	err = selfupdate.Replace(replacements, start, stays)
	var restore selfupdate.RestoreError
	switch {
	case errors.As(err, &restore):
		return nil, msg.Err.T("update.restore_failed", "the new Agent did not stay up, and putting the previous builds back failed: {err}; each is kept beside the installed one, ending in {suffix}", "err", restore, "suffix", selfupdate.Previous(""))
	case errors.Is(err, selfupdate.ErrRolledBack):
		return nil, rolledBack{msg.Err.T("update.rolled_back", "the service did not stay up on Agent {version}, so the previous build ({previous}) is back, with its Plugins as they were", "version", plan.Offered, "previous", plan.Current)}
	case err != nil:
		return nil, err
	}
	fmt.Println(msg.T("update.agent.done", "✓ Agent updated to {version}; the service restarted on it", "version", plan.Offered))
	// The restarted service reports the new Plugins at its first check-in.
	return pluginsReplaced(stagedPlugins, plugins), nil
}

// rolledBack is a rollback told in words, still selfupdate.ErrRolledBack to
// errors.Is.
type rolledBack struct{ error }

func (e rolledBack) Unwrap() []error { return []error{e.error, selfupdate.ErrRolledBack} }

// serverRefuses reports whether the Server refuses the contract version the
// staged build speaks, and that version. Asked before the swap because a
// refused build still starts and stays up, doing no work, so watching the
// restarted service cannot tell it from a Server it cannot reach. A build that
// cannot say its version, or a Server that cannot be asked, refuses nothing.
func serverRefuses(ctx context.Context, api *serverapi.Client, staged string) (string, bool) {
	contract := selfupdate.Contract(ctx, staged)
	if contract == "" {
		return "", false
	}
	speaks, err := api.SpeaksContract(ctx, contract)
	return contract, err == nil && !speaks
}

// cmdPluginUpdate installs the catalog's build of each installed Plugin, or of
// those named, whose bytes differ from it.
func cmdPluginUpdate(ctx context.Context, args []string) error {
	fs, yes, check, downgrade := pluginUpdateFlags()
	_ = fs.Parse(args)
	// Run by the `update` of an Agent before 0.3.0, which holds the lock for
	// it, it takes none.
	if !*check && os.Getenv(selfupdate.LockHeldEnv) == "" {
		unlock, err := selfupdate.Lock(identity.UpdateLockPath())
		if err != nil {
			return err
		}
		defer unlock()
	}
	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("plugins update", err)
	}
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return err
	}
	plugins, err := pluginmgr.New(api, agentLogger()).PlanUpdates(ctx, fs.Args(), runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	if *downgrade {
		pluginmgr.AllowDowngrade(plugins)
	}
	printPluginPlan(plugins)
	if *check {
		return nil
	}
	if countNeeded(plugins) == 0 {
		fmt.Println(msg.T("update.nothing", "Nothing to update."))
		return nil
	}
	if !*yes && !confirm(msg.T("update.confirm", "Update? [y/N] ")) {
		return msg.Err.T("update.declined", "Nothing updated.")
	}
	return updatePlugins(ctx, cfg, api, plugins)
}

// updatePlugins installs the planned build of every Plugin plugins marks as
// needing it, the plan the person confirmed, and reports the inventory once,
// as install does.
func updatePlugins(ctx context.Context, cfg identity.Config, api *serverapi.Client, plugins []pluginmgr.PluginUpdate) error {
	mgr := pluginmgr.New(api, agentLogger())
	var updated int
	for _, p := range plugins {
		if p.State != pluginmgr.UpdateNeeded {
			continue
		}
		inst, err := mgr.InstallPlanned(ctx, p, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			return msg.Err.T("plugin.update.failed", "updating {plugin}: {err}", "plugin", p.ID, "err", err)
		}
		updated++
		fmt.Println(msg.T("plugin.update.done", "✓ {plugin} updated to {version}", "plugin", inst.ID, "version", inst.Version))
	}
	if updated == 0 {
		return nil
	}
	reportInventory(ctx, api, mgr)
	return nil
}

func printPluginPlan(plugins []pluginmgr.PluginUpdate) {
	for _, p := range plugins {
		switch p.State {
		case pluginmgr.UpdateNeeded:
			fmt.Println(msg.T("update.plugin.planned", "Plugin {plugin}: {current} → {offered}", "plugin", p.ID, "current", orUnknown(p.Current), "offered", p.Offered))
		case pluginmgr.UpdateCurrent:
			fmt.Println(msg.T("update.plugin.current", "Plugin {plugin}: {offered}, up to date", "plugin", p.ID, "offered", p.Offered))
		case pluginmgr.UpdateNotOffered:
			fmt.Println(msg.T("update.plugin.not_offered", "Plugin {plugin}: no longer offered by the Server, left as it is", "plugin", p.ID))
		case pluginmgr.UpdateNoBuild:
			fmt.Println(msg.T("update.plugin.no_build", "Plugin {plugin}: no build for this host's platform, left as it is", "plugin", p.ID))
		case pluginmgr.UpdateNeedsAgent:
			fmt.Println(msg.T("update.plugin.needs_agent", "Plugin {plugin}: {current}, left as it is; the Marketplace's {offered} is built against contract {contract}, which this Agent does not run (it runs {accepted}), so it needs a newer Agent",
				"plugin", p.ID, "current", orUnknown(p.Current), "offered", p.Offered, "contract", p.OfferedContract, "accepted", strings.Join(pluginmgr.AcceptedContracts(), ", ")))
		case pluginmgr.UpdateOlder:
			fmt.Println(msg.T("update.plugin.older", "Plugin {plugin}: {current}, newer than the Marketplace's {offered}, left as it is; `sudo {agentCommand} plugins update --allow-downgrade {plugin}` installs it", "plugin", p.ID, "current", p.Current, "offered", p.Offered))
		}
	}
}

// orUnknown stands in for a version a Plugin did not give.
func orUnknown(v string) string {
	if v == "" {
		return "?"
	}
	return v
}

func countNeeded(plugins []pluginmgr.PluginUpdate) int {
	n := 0
	for _, p := range plugins {
		if p.State == pluginmgr.UpdateNeeded {
			n++
		}
	}
	return n
}

func digestOf(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// versionFlags is `version`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func versionFlags() (fs *flag.FlagSet, contracts *bool, contract *bool) {
	fs = newFlagSet("version",
		msg.T("help.version.usage", "usage: {agentCommand} version [flags]"),
		msg.T("help.version.summary", "Prints this Agent's version."))
	contracts = fs.Bool("contracts", false, msg.T("version.flag.contracts", "print the contract versions this Agent accepts from a Plugin"))
	contract = fs.Bool("contract", false, msg.T("version.flag.contract", "print the contract version this Agent speaks"))
	return
}

// updateFlags is `update`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func updateFlags() (fs *flag.FlagSet, yes *bool, check *bool, agentOnly *bool, auto *bool) {
	fs = newFlagSet("update",
		msg.T("help.update.usage", "usage: {agentCommand} update [flags]"),
		msg.T("help.update.summary", "Updates the Agent and its Plugins to the builds this Agent's Server offers."))
	yes = fs.Bool("yes", false, msg.T("update.flag.yes", "update without the confirmation prompt"))
	check = fs.Bool("check", false, msg.T("update.flag.check", "only say what would be updated"))
	agentOnly = fs.Bool("agent-only", false, msg.T("update.flag.agent_only", "update the Agent and leave the Plugins as they are"))
	// What the service runs every night (runAutoUpdates): without asking, and
	// leaving alone builds that were rolled back. No usage, so it is hidden.
	auto = fs.Bool("auto", false, "")
	return
}

// pluginUpdateFlags is `plugins update`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func pluginUpdateFlags() (fs *flag.FlagSet, yes *bool, check *bool, downgrade *bool) {
	fs = newFlagSet("plugins update",
		msg.T("help.plugin_update.usage", "usage: {agentCommand} plugins update [<name>...] [flags]"),
		msg.T("help.plugin_update.summary", "Updates the installed Plugins, or those named, to the builds this Agent's Server offers."))
	yes = fs.Bool("yes", false, msg.T("plugin.update.flag.yes", "update without the confirmation prompt"))
	check = fs.Bool("check", false, msg.T("update.flag.check", "only say what would be updated"))
	downgrade = fs.Bool("allow-downgrade", false, msg.T("plugin.update.flag.allow_downgrade", "also install a Marketplace build older than the installed one"))
	return
}
