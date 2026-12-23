package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/easyssl-io/easyssl-agent/internal/completion"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
)

// commandTree is every command word main dispatches, for shell completion and
// the help: the top level and each group's subcommands. A command added to
// main's switch or to a group's is added here;
// TestCommandTreeMatchesTheCommands holds it to commandFlags. `run` is not
// here, so neither offers it (usageText).
var commandTree = map[string][]string{
	"":                     {"register", "status", "update", "plugins", "encryption-passwords", "migrate", "config", "uninstall", "version", "help"},
	"plugins":              {"catalog", "install", "list", "update"},
	"encryption-passwords": {"generate", "add", "show", "list", "remove"},
	"config":               {"language", "auto-update", "completion"},
	"config completion":    {"install", "remove", "bash", "zsh", "fish"},
}

// completionTree is commandTree with each command's flags, read from the flag
// sets the commands parse with, so completion offers what this build takes.
func completionTree() completion.Tree {
	t := completion.Tree{Words: commandTree, Flags: map[string][]string{}}
	flags := map[string]func() *flag.FlagSet{"version": func() *flag.FlagSet { fs, _, _ := versionFlags(); return fs }}
	for k, v := range commandFlags {
		flags[k] = v
	}
	delete(flags, "run")
	for path, f := range flags {
		var names []string
		f().VisitAll(func(fl *flag.Flag) { names = append(names, "--"+fl.Name) })
		sort.Strings(names)
		t.Flags[path] = names
	}
	return t
}

// cmdCompletion installs, removes or prints the shell completion.
func cmdCompletion(args []string) error {
	usage := msg.T("completion.usage", "usage: easyssl-agent config completion <install|remove|bash|zsh|fish>")
	if done, err := groupHelp(usage, args); done {
		return err
	}
	switch args[0] {
	case "install":
		fs := completionInstallFlags()
		_ = fs.Parse(args[1:])
		return installCompletion()
	case "remove":
		fs := completionRemoveFlags()
		_ = fs.Parse(args[1:])
		removed, err := completion.Remove("")
		for _, p := range removed {
			fmt.Println(msg.T("completion.removed", "✓ {path} deleted", "path", p))
		}
		if err == nil && len(removed) == 0 {
			fmt.Println(msg.T("completion.none_installed", "No shell completion of easyssl-agent is installed on this host."))
		}
		return err
	case "bash", "zsh", "fish":
		s, err := completion.Script(args[0], completionTree())
		if err != nil {
			return err
		}
		_, err = os.Stdout.WriteString(s)
		return err
	default:
		return msg.Err.T("completion.unknown_command", "unknown completion command \"{command}\" (want install, remove, bash, zsh or fish)", "command", args[0])
	}
}

// installCompletion writes the completion for each shell present on this host
// and says which files it wrote, or that no shell's completion was found.
func installCompletion() error {
	written, err := completion.Install("", completionTree())
	for _, p := range written {
		fmt.Println(msg.T("completion.installed", "✓ Shell completion installed: {path}", "path", p))
	}
	if err != nil {
		return msg.Err.T("completion.install_failed", "installing the shell completion: {err}", "err", err)
	}
	if len(written) == 0 {
		fmt.Println(msg.T("completion.no_shell", "No shell completion found on this host (bash-completion, zsh or fish), so none was installed for easyssl-agent."))
	}
	return nil
}

// completionInstallFlags is `completion install`'s flags, shared by the
// command and by the root check, which reads a help request with them.
func completionInstallFlags() *flag.FlagSet {
	return newFlagSet("config completion install",
		msg.T("help.completion_install.usage", "usage: easyssl-agent config completion install"),
		msg.T("help.completion_install.summary", "Installs tab completion of easyssl-agent for bash, zsh and fish, for each one whose completion is present on this host. It works from the next shell opened."))
}

// completionRemoveFlags is `completion remove`'s flags, shared by the command
// and by the root check, which reads a help request with them.
func completionRemoveFlags() *flag.FlagSet {
	return newFlagSet("config completion remove",
		msg.T("help.completion_remove.usage", "usage: easyssl-agent config completion remove"),
		msg.T("help.completion_remove.summary", "Removes the tab completion of easyssl-agent installed on this host."))
}
