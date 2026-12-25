package flow

import (
	"errors"
	"fmt"
	"os"

	"github.com/easyssl-io/easyssl-agent/internal/atomicfile"
	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-agent/internal/completion"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/service"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// InstallPath is where the installer places the Agent's build when its brand
// calls the Agent command: over the Agent this host already has, whatever its
// command, since a host runs one and only its `register` can rename it, and
// otherwise under that command, unless something else on the host has the name.
func InstallPath(command string) (string, error) {
	if !wire.ValidAgentCommand(command) {
		return "", errInvalidCommand(command)
	}
	cfg, err := identity.LoadConfig()
	switch {
	case err == nil:
		installed := cfg.Brand()
		if !wire.ValidAgentCommand(installed.Command) {
			installed.Command = wire.DefaultAgentCommand
		}
		return brand.PathOf(installed.Command), nil
	case !errors.Is(err, os.ErrNotExist):
		return "", err
	}
	if other := service.Taken(command); other != "" {
		return "", msg.Err.T("install.command_taken", "this host already has {path}, which is not this Agent, so the Agent cannot be installed as {command}. Nothing was changed.", "path", other, "command", command)
	}
	return brand.PathOf(command), nil
}

func errInvalidCommand(command string) error {
	return msg.Err.T("install.command_invalid", "{command} cannot be the Agent's command: it takes lowercase letters, digits and inner hyphens, and ends in -agent", "command", command)
}

// rebranding is what an installer's brand means for the Agent already here.
type rebranding int

const (
	// sameBrand: the brand of the Agent's Organization, under the command the
	// host already uses.
	sameBrand rebranding = iota
	// renamed: the same brand, under another command.
	renamed
	// otherBrand: the Agent belongs to another brand.
	otherBrand
	// unknownBrand: the Server did not say which brand the Agent's is.
	unknownBrand
)

// compareBrands tells a brand whose name changed from another brand: the
// command the installer brings against the one the Server says Agents of this
// host's Organization have.
func compareBrands(installed, wanted, organizations string) rebranding {
	switch {
	case wanted == installed:
		return sameBrand
	case organizations == "":
		return unknownBrand
	case wanted == organizations:
		return renamed
	}
	return otherBrand
}

// errOtherBrand refuses an installer of another brand: a host runs one Agent.
func errOtherBrand() error {
	return msg.Err.T("reinstall.other_brand", "this host already has the {product} Agent, {agentCommand}, and a host runs only one.\n"+
		"Nothing was changed. To replace it, uninstall it first:\n"+
		"    sudo {agentCommand} uninstall\n"+
		"then run this installer again")
}

// setProduct keeps the product name the installer brought, if it changed.
func setProduct(cfg *identity.Config, product string) error {
	names := brand.Names{Command: brand.Command(), Product: product}
	if names == brand.Current() {
		return nil
	}
	brand.Use(names)
	cfg.SetBrand(brand.Current())
	changingHost()
	if err := identity.SaveConfig(*cfg); err != nil {
		return msg.Err.T("reinstall.save_auto_update", "saving the configuration: {err}", "err", err)
	}
	return nil
}

// offerRename asks whether this host's Agent takes the command its brand now
// has, and gives it that. A no, nobody to ask or a name something else has
// leaves the one it has, which keeps working; only --rename does without the
// question.
func offerRename(t *terminal, cfg *identity.Config, wanted string, confirmed bool) error {
	from := brand.Current()
	if other := service.Taken(wanted); other != "" {
		fmt.Println(msg.T("rename.taken", "This host's Agent stays {agentCommand}: {path} exists, so it cannot be renamed to {command}.", "path", other, "command", wanted))
		return nil
	}
	oldService := serviceName()
	brand.Use(brand.Names{Command: wanted, Product: from.Product})
	newService := serviceName()
	brand.Use(from)
	fmt.Println()
	fmt.Println(msg.T("rename.plan", "This host's Agent will be renamed:\n"+
		"  command   {from}  →  {command}\n"+
		"  service   {service}  →  {newService}\n"+
		"Its registration, keys and Plugins are kept.\n"+
		"Scripts and monitoring that use the current names will stop working.",
		"from", fmt.Sprintf("%-*s", len(oldService), from.Command), "command", wanted, "service", oldService, "newService", newService))
	switch {
	case confirmed:
	case t == nil:
		fmt.Println(msg.T("rename.needs_flag", "Not renamed, since there is nobody to ask: run this installer again with --rename to do it."))
		return nil
	case !msg.Yes(t.prompt(msg.T("rename.confirm", "Rename it? [y/N]: "))):
		fmt.Println(msg.T("rename.declined", "Not renamed. Run this installer again to change it."))
		return nil
	}
	if err := rename(cfg, wanted); err != nil {
		return msg.Err.T("rename.failed", "renaming the Agent: {err}", "err", err)
	}
	fmt.Println(msg.T("rename.done", "✓ renamed to {agentCommand}"))
	return nil
}

// rename moves this host's Agent to another command. Each step leaves an Agent
// that starts at boot, and the configuration says the new name only once the
// old service is gone, so a run cut short is completed by the next one, and
// until then the new service waits if a reboot starts both (waitForRename in
// cmd/easyssl-agent). The caller starts the service.
func rename(cfg *identity.Config, wanted string) error {
	changingHost()
	from := brand.Current()
	to := brand.Names{Command: wanted, Product: from.Product}
	oldBinary, newBinary := brand.BinaryPath(), brand.PathOf(wanted)
	build, err := os.ReadFile(oldBinary)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(newBinary, build, 0o755, 0o755); err != nil {
		return err
	}
	undo := func(err error) error {
		brand.Use(to)
		_ = service.Uninstall()
		brand.Use(from)
		return errors.Join(err, os.Remove(newBinary))
	}
	// Whatever the umask took from the mode. #nosec G302 -- a program everyone
	// may run, as the installer places it.
	if err := os.Chmod(newBinary, 0o755); err != nil {
		return undo(err)
	}
	brand.Use(to)
	if err := service.Install(); err != nil {
		return undo(err)
	}
	brand.Use(from)
	if err := service.Uninstall(); err != nil {
		return undo(err)
	}
	completions, completionErr := completion.Remove("")
	brand.Use(to)
	cfg.SetBrand(to)
	if err := identity.SaveConfig(*cfg); err != nil {
		return err
	}
	if len(completions) > 0 && completionErr == nil {
		_, completionErr = completion.Install("", newBinary)
	}
	_, err = removeBinaries(oldBinary)
	return errors.Join(err, completionErr)
}
