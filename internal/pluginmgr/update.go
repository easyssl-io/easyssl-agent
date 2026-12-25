package pluginmgr

import (
	"context"
	"os"
	"path/filepath"
	"slices"

	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/version"
	"github.com/easyssl-io/easyssl-contract/catalog"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
)

// UpdateState is what `plugins update` does with one installed Plugin.
type UpdateState string

const (
	// UpdateNeeded: the catalog's build for this platform differs from the
	// installed one.
	UpdateNeeded UpdateState = "update"
	// UpdateCurrent: the installed bytes are the catalog's.
	UpdateCurrent UpdateState = "current"
	// UpdateNotOffered: the catalog no longer offers this Plugin, so it is left
	// as it is.
	UpdateNotOffered UpdateState = "not_offered"
	// UpdateNoBuild: it does, but not for this platform.
	UpdateNoBuild UpdateState = "no_build"
	// UpdateOlder: the catalog's build is a lower version than the installed
	// one, so it is left as it is unless a downgrade is asked for
	// (AllowDowngrade), as the Agent never downgrades itself.
	UpdateOlder UpdateState = "older"
	// UpdateNeedsAgent: the catalog's build speaks a contract this Agent does
	// not run, so it is left as it is, without downloading it; a newer Agent
	// may run it.
	UpdateNeedsAgent UpdateState = "needs_agent"
)

// AllowDowngrade marks every UpdateOlder in plan as UpdateNeeded, for
// `plugins update --allow-downgrade`.
func AllowDowngrade(plan []PluginUpdate) {
	for i := range plan {
		if plan[i].State == UpdateOlder {
			plan[i].State = UpdateNeeded
		}
	}
}

// PluginUpdate is one installed Plugin compared with the catalog.
type PluginUpdate struct {
	ID string
	// Current is the version the installed build answers describe with, empty
	// when it does not answer.
	Current string
	Offered string // the catalog's version, when it offers the Plugin
	// OfferedContract is the contract version the catalog's build was made
	// against, empty when the catalog does not say.
	OfferedContract string
	// OfferedDigest is the SHA-256 of the catalog's build for this platform,
	// the one InstallPlanned installs.
	OfferedDigest string
	State         UpdateState
}

// PlanUpdates compares each installed Plugin, or only those named, with the
// catalog by digest, as Install would fetch it. Naming one that is not
// installed is refused: updating installs nothing new.
func (m *Manager) PlanUpdates(ctx context.Context, ids []string, goos, goarch string) ([]PluginUpdate, error) {
	installed, err := m.List()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if !slices.ContainsFunc(installed, func(i Installed) bool { return i.ID == id }) {
			return nil, msg.Err.T("plugin.update.not_installed", "{plugin} is not installed on this host; install it with `{agentCommand} plugins install {plugin}`", "plugin", id)
		}
	}
	cat, err := m.catalog.Catalog(ctx)
	if err != nil {
		return nil, msg.Err.T("plugin.install.catalog_failed", "reading the Marketplace catalog: {err}", "err", err)
	}
	var out []PluginUpdate
	for _, inst := range installed {
		if len(ids) > 0 && !slices.Contains(ids, inst.ID) {
			continue
		}
		u := PluginUpdate{ID: inst.ID}
		// describeRaw decodes the answer before judging it, so a build this
		// Agent refuses still says what it is.
		if desc, _, _ := m.describeRaw(ctx, inst.Path, inst.ID); desc.Version != "" {
			u.Current = desc.Version
		}
		entry, ok := findPlugin(cat, inst.ID)
		switch {
		case !ok:
			u.State = UpdateNotOffered
		default:
			u.Offered, u.OfferedContract = entry.Version, entry.ContractVersion
			a, ok := artifactFor(entry, goos, goarch)
			u.OfferedDigest = a.SHA256
			switch {
			case !ok:
				u.State = UpdateNoBuild
			case a.SHA256 == inst.Digest:
				u.State = UpdateCurrent
			case version.Older(entry.Version, u.Current):
				u.State = UpdateOlder
			case entry.ContractVersion != "" && !plugincontract.Compatible(entry.ContractVersion):
				u.State = UpdateNeedsAgent
			default:
				u.State = UpdateNeeded
			}
		}
		out = append(out, u)
	}
	return out, nil
}

// StagedUpdate is a Plugin build downloaded and checked beside the installed
// one, which it has not replaced.
type StagedUpdate struct {
	ID, Version string
	// Contract is the contract version the build answers describe with.
	Contract string
	// Path is the installed executable, Staged the build to rename over it.
	Path, Staged string
}

// StageUpdates downloads and checks, replacing nothing, the planned build of
// every Plugin plan updates once an Agent accepting the breaking contract
// versions accepts is installed: those marked UpdateNeeded, and those marked
// UpdateNeedsAgent that Agent runs. `update` swaps them in together with the
// Agent, so one that cannot be prepared fails here, with the host untouched
// and nothing left staged.
func (m *Manager) StageUpdates(ctx context.Context, plan []PluginUpdate, goos, goarch string, accepts []string) (staged []StagedUpdate, err error) {
	defer func() {
		if err != nil {
			DiscardStaged(staged)
			staged = nil
		}
	}()
	newAgentRuns := func(contract string) bool {
		breaking, ok := plugincontract.BreakingVersion(contract)
		return ok && slices.Contains(accepts, breaking)
	}
	// A build only this Agent runs is staged too: the caller then refuses to
	// strand it (selfupdate.Strands), which names the reason better.
	runs := func(contract string) bool { return plugincontract.Compatible(contract) || newAgentRuns(contract) }
	var wanted []PluginUpdate
	for _, u := range plan {
		if u.State == UpdateNeeded || (u.State == UpdateNeedsAgent && newAgentRuns(u.OfferedContract)) {
			wanted = append(wanted, u)
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	cat, err := m.readCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range wanted {
		s, err := m.stage(ctx, cat, u, goos, goarch, runs)
		if err != nil {
			return staged, msg.Err.T("update.plugin.not_staged", "{plugin} could not be prepared, so nothing was changed, the Agent included: {err}", "plugin", u.ID, "err", err)
		}
		staged = append(staged, s)
	}
	return staged, nil
}

func (m *Manager) stage(ctx context.Context, cat catalog.Response, u PluginUpdate, goos, goarch string, runs func(string) bool) (StagedUpdate, error) {
	tmp, _, err := m.fetch(ctx, cat, u.ID, goos, goarch, u.OfferedDigest, runs)
	if err != nil {
		return StagedUpdate{}, err
	}
	desc, _, err := m.describeRaw(ctx, tmp, u.ID)
	// A build only the new Agent runs is refused here for its contract alone,
	// after its answer was decoded. The rest of that answer follows rules this
	// Agent does not know, so it is not judged.
	if err != nil && (plugincontract.Compatible(desc.ContractVersion) || !runs(desc.ContractVersion)) {
		_ = os.Remove(tmp)
		return StagedUpdate{}, msg.Err.T("plugin.install.unusable_answer", "the Plugin's answer is not usable, so it was not installed: {err}", "err", err)
	}
	return StagedUpdate{ID: u.ID, Version: desc.Version, Contract: desc.ContractVersion, Path: filepath.Join(m.installDir, u.ID), Staged: tmp}, nil
}

// DiscardStaged removes the staged builds that were not renamed into place.
func DiscardStaged(staged []StagedUpdate) {
	for _, s := range staged {
		_ = os.Remove(s.Staged)
	}
}
