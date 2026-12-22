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
// --agent-only leaves the Plugins alone, and --check changes nothing.
func cmdUpdate(ctx context.Context, args []string) error {
	fs, yes, check, agentOnly := updateFlags()
	_ = fs.Parse(args)
	// Taken before the installed build is read and held through the Plugins'
	// update and any rollback, which runs in this process; --check changes
	// nothing and takes none.
	if !*check {
		unlock, err := selfupdate.Lock(identity.UpdateLockPath())
		if err != nil {
			return err
		}
		defer unlock()
	}

	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("update", err)
	}
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return err
	}
	cat, err := api.Catalog(ctx)
	if err != nil {
		return msg.Err.T("plugin.install.catalog_failed", "reading the Marketplace catalog: {err}", "err", err)
	}
	digest, err := digestOf(service.BinaryPath)
	if err != nil {
		return err
	}
	plan, err := selfupdate.Decide(cat.Agent, runtime.GOOS, runtime.GOARCH, buildinfo.Version, digest)
	if err != nil {
		return err
	}
	if plan.Needed {
		fmt.Println(msg.T("update.agent.planned", "Agent: {current} → {offered}", "current", plan.Current, "offered", plan.Offered))
	} else {
		fmt.Println(msg.T("update.agent.current", "Agent: {current}, up to date", "current", plan.Current))
	}
	var plugins []pluginmgr.PluginUpdate
	if !*agentOnly {
		if plugins, err = pluginmgr.New(api, agentLogger()).PlanUpdates(ctx, nil, runtime.GOOS, runtime.GOARCH); err != nil {
			return err
		}
		printPluginPlan(plugins)
	}
	pluginsNeeded := countNeeded(plugins)
	if *check {
		return nil
	}
	if !plan.Needed && pluginsNeeded == 0 {
		fmt.Println(msg.T("update.nothing", "Nothing to update."))
		return nil
	}
	if !*yes && !confirm(msg.T("update.confirm", "Update? [y/N] ")) {
		return msg.Err.T("update.declined", "Nothing updated.")
	}

	if !plan.Needed {
		return updatePlugins(ctx, cfg, api, plugins)
	}
	return updateAgent(ctx, api, plan, plugins, *agentOnly)
}

// updateAgent replaces the installed Agent with the planned build, together
// with the Plugins plugins updates, and restarts the service. Every build is
// downloaded and checked before anything is replaced, and every previous one
// is put back if the service does not stay up. It refuses, before replacing
// anything, an Agent that would refuse a Plugin left on this host. A Plugin
// whose offered build only the new Agent runs is updated with it.
func updateAgent(ctx context.Context, api *serverapi.Client, plan selfupdate.Plan, plugins []pluginmgr.PluginUpdate, agentOnly bool) error {
	staged, err := selfupdate.Stage(ctx, api, plan, service.BinaryPath)
	if err != nil {
		return err
	}
	defer os.Remove(staged) // a no-op once renamed
	if contract, refused := serverRefuses(ctx, api, staged); refused {
		return msg.Err.T("update.contract_refused", "the Server offers Agent {version}, but does not accept the contract {contract} it speaks, so nothing was changed", "version", plan.Offered, "contract", contract)
	}
	mgr := pluginmgr.New(api, agentLogger())
	contracts, err := mgr.Contracts(ctx)
	if err != nil {
		return err
	}
	accepts := selfupdate.Accepts(ctx, staged)
	stagedPlugins, err := mgr.StageUpdates(ctx, plugins, runtime.GOOS, runtime.GOARCH, accepts)
	if err != nil {
		return err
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
			return msg.Err.T("update.strands.agent_only", "Agent {version} would refuse {plugins}, built against a contract it no longer speaks, so nothing was changed. Update the Agent and its Plugins together: sudo easyssl-agent update", "version", plan.Offered, "plugins", names)
		}
		return msg.Err.T("update.strands", "Agent {version} would refuse {plugins}, built against a contract it no longer speaks, and the Marketplace offers no build of them it runs, so nothing was changed", "version", plan.Offered, "plugins", names)
	}
	// The Agent goes last: until it is replaced, running `update` again after a
	// kill still finds an update to complete.
	replacements = append(replacements, selfupdate.Replacement{Path: service.BinaryPath, Staged: staged})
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
		return msg.Err.T("update.restore_failed", "the new Agent did not stay up, and putting the previous builds back failed: {err}; each is kept beside the installed one, ending in {suffix}", "err", restore, "suffix", selfupdate.Previous(""))
	case errors.Is(err, selfupdate.ErrRolledBack):
		return msg.Err.T("update.rolled_back", "the service did not stay up on Agent {version}, so the previous build ({previous}) is back, with its Plugins as they were", "version", plan.Offered, "previous", plan.Current)
	case err != nil:
		return err
	}
	fmt.Println(msg.T("update.agent.done", "✓ Agent updated to {version}; the service restarted on it", "version", plan.Offered))
	// The restarted service reports the new Plugins at its first check-in.
	for _, p := range stagedPlugins {
		_ = os.Remove(selfupdate.Previous(p.Path))
		fmt.Println(msg.T("plugin.update.done", "✓ {plugin} updated to {version}", "plugin", p.ID, "version", p.Version))
	}
	return nil
}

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
	// Run by the `update` of an Agent before 0.2.16, which holds the lock for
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
		return stateError("plugin update", err)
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
	// As after an install: the web console is current within one round trip.
	if token, err := identity.LoadToken(); err == nil {
		if inv, err := inventory.Collect(ctx, mgr); err == nil {
			_ = api.ReportInventory(ctx, token, inv)
		}
	}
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
			fmt.Println(msg.T("update.plugin.older", "Plugin {plugin}: {current}, newer than the Marketplace's {offered}, left as it is; `sudo easyssl-agent plugin update --allow-downgrade {plugin}` installs it", "plugin", p.ID, "current", p.Current, "offered", p.Offered))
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
		msg.T("help.version.usage", "usage: easyssl-agent version [flags]"),
		msg.T("help.version.summary", "Prints this Agent's version."))
	contracts = fs.Bool("contracts", false, msg.T("version.flag.contracts", "print the contract versions this Agent accepts from a Plugin"))
	contract = fs.Bool("contract", false, msg.T("version.flag.contract", "print the contract version this Agent speaks"))
	return
}

// updateFlags is `update`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func updateFlags() (fs *flag.FlagSet, yes *bool, check *bool, agentOnly *bool) {
	fs = newFlagSet("update",
		msg.T("help.update.usage", "usage: easyssl-agent update [flags]"),
		msg.T("help.update.summary", "Updates the Agent, then its Plugins, to the builds this Agent's Server offers."))
	yes = fs.Bool("yes", false, msg.T("update.flag.yes", "update without the confirmation prompt"))
	check = fs.Bool("check", false, msg.T("update.flag.check", "only say what would be updated"))
	agentOnly = fs.Bool("agent-only", false, msg.T("update.flag.agent_only", "update the Agent and leave the Plugins as they are"))
	return
}

// pluginUpdateFlags is `plugin update`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func pluginUpdateFlags() (fs *flag.FlagSet, yes *bool, check *bool, downgrade *bool) {
	fs = newFlagSet("plugin update",
		msg.T("help.plugin_update.usage", "usage: easyssl-agent plugin update [<name>...] [flags]"),
		msg.T("help.plugin_update.summary", "Updates the installed Plugins, or those named, to the builds this Agent's Server offers."))
	yes = fs.Bool("yes", false, msg.T("plugin.update.flag.yes", "update without the confirmation prompt"))
	check = fs.Bool("check", false, msg.T("update.flag.check", "only say what would be updated"))
	downgrade = fs.Bool("allow-downgrade", false, msg.T("plugin.update.flag.allow_downgrade", "also install a Marketplace build older than the installed one"))
	return
}
