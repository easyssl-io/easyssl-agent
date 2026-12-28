// Command easyssl-agent is the easySSL Agent binary. A host runs one Agent, so
// the commands need no instance selector. The CLI writes human output to
// stdout, JSON where asked, and errors to stderr; connections are only ever
// made from Agent to Server, never the reverse.
//
// What a command says to a person is in the host's language (internal/msg).
// JSON output, the service's logs and everything sent to the Server are the
// same in every language.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/easyssl-io/easyssl-contract/catalog"

	"github.com/easyssl-io/easyssl-agent/internal/autoupdate"
	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-agent/internal/buildinfo"
	"github.com/easyssl-io/easyssl-agent/internal/commands"
	"github.com/easyssl-io/easyssl-agent/internal/completion"
	"github.com/easyssl-io/easyssl-agent/internal/csr"
	"github.com/easyssl-io/easyssl-agent/internal/deploy"
	"github.com/easyssl-io/easyssl-agent/internal/flow"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/inventory"
	"github.com/easyssl-io/easyssl-agent/internal/keystore"
	"github.com/easyssl-io/easyssl-agent/internal/migrate"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-agent/internal/plugintrace"
	"github.com/easyssl-io/easyssl-agent/internal/sdnotify"
	"github.com/easyssl-io/easyssl-agent/internal/selfupdate"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
	"github.com/easyssl-io/easyssl-agent/internal/service"
	"github.com/easyssl-io/easyssl-agent/internal/sharing"
	"github.com/easyssl-io/easyssl-agent/internal/termio"
	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
	"github.com/easyssl-io/easyssl-contract/wire"
)

func main() {
	// First, since it runs on every Tab as whoever is logged in, and says
	// nothing in any language.
	if len(os.Args) > 1 && os.Args[1] == completion.Subcommand {
		cmdComplete(os.Args[2:])
		return
	}
	// Before anything is said, usage and refusals included.
	brand.Use(hostBrand())
	msg.SetLanguage(commandLanguage())
	// Not a command to type, so it is not in the help or the completion.
	if len(os.Args) == 3 && os.Args[1] == installPathSubcommand {
		cmdInstallPath(os.Args[2])
		return
	}
	if len(os.Args) == 2 && os.Args[1] == savedLanguageSubcommand {
		fmt.Println(savedLanguage())
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	args := calledByOlderUpdate(os.Args[1:], os.Getenv(selfupdate.LockHeldEnv) != "")
	if err := rootPreflight(args, os.Geteuid()); err != nil {
		fmt.Fprintln(os.Stderr, brand.Command()+": "+err.Error())
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "register":
		err = cmdRegister(ctx, args[1:])
	case "run":
		err = cmdRun(ctx, args[1:])
	case "status":
		err = cmdStatus(args[1:])
	case "uninstall":
		err = cmdUninstall(ctx, args[1:])
	case "migrate":
		err = cmdMigrate(ctx, args[1:])
	case "plugins":
		err = cmdPlugins(ctx, args[1:])
	case "encryption-passwords":
		err = cmdEncryptionPassword(ctx, args[1:])
	case "config":
		err = cmdConfig(args[1:])
	case "update":
		err = cmdUpdate(ctx, args[1:])
	case "version":
		err = cmdVersion(args[1:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintln(os.Stderr, brand.Command()+": "+msg.T("main.unknown_command", "unknown command \"{command}\"", "command", args[0]))
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, brand.Command()+": "+err.Error())
		if flow.Unchanged(err) {
			os.Exit(exitUnchanged)
		}
		os.Exit(1)
	}
}

// exitUnchanged is the status of a `register` that failed before it changed
// anything on the host. The install script restores the Agent build it
// replaced on this status and on no other.
const exitUnchanged = 3

func usage() {
	fmt.Fprintln(os.Stderr, usageText())
}

// usageText is the top-level help: each command with what it does, or, for a
// group, its subcommands. `run` is left out, since it is what the service
// runs: by hand it would start a second one beside it.
func usageText() string {
	group := func(name string) string { return strings.Join(commandTree[name], ", ") }
	lines := [][2]string{
		{"register", msg.T("main.help.register", "Register this host's Agent with its Server")},
		{"status", msg.T("main.help.status", "Show this host's Agent and what the Server says of it")},
		{"update", msg.T("main.help.update", "Update the Agent and its Plugins")},
		{"plugins", group("plugins")},
		{"encryption-passwords", group("encryption-passwords")},
		{"migrate", msg.T("main.help.migrate", "Move certificates out of certbot's directories")},
		{"config", group("config")},
		{"uninstall", msg.T("main.help.uninstall", "Take the Agent off this host")},
		{"version", msg.T("main.help.version", "Print this build's version")},
		{"help", msg.T("main.help.help", "Print this help; every command also takes --help")},
	}
	var b strings.Builder
	b.WriteString(msg.T("main.usage", "usage: {agentCommand} <command> [flags]") + "\n")
	for _, l := range lines {
		fmt.Fprintf(&b, "\n  %-22s %s", l[0], l[1])
	}
	return b.String()
}

// calledByOlderUpdate is args with `plugin update` read as `plugins update`
// when an Agent from 0.2.2 to 0.2.15 runs it: its `update` finishes by running
// this build under the name it knew, with selfupdate.LockHeldEnv set
// (lockHeld). Without that its update would leave the Plugins behind. Nobody
// else reaches the old name.
func calledByOlderUpdate(args []string, lockHeld bool) []string {
	if lockHeld && len(args) >= 2 && args[0] == "plugin" && args[1] == "update" {
		return append([]string{"plugins"}, args[1:]...)
	}
	return args
}

// groupHelp answers a group called with no subcommand, which is refused with
// its usage, or asked for its help, which prints it.
func groupHelp(usage string, args []string) (done bool, err error) {
	if len(args) == 0 {
		return true, errors.New(usage)
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprintln(os.Stderr, usage)
		return true, nil
	}
	return false, nil
}

// cmdConfig dispatches the settings of this host's Agent.
func cmdConfig(args []string) error {
	usage := msg.T("config.usage", "usage: {agentCommand} config <language|auto-update|completion>")
	if done, err := groupHelp(usage, args); done {
		return err
	}
	switch args[0] {
	case "language":
		return cmdLanguage(args[1:])
	case "auto-update":
		return cmdAutoUpdate(args[1:])
	case "completion":
		return cmdCompletion(args[1:])
	default:
		return msg.Err.T("config.unknown_command", "unknown config command \"{command}\" (want language, auto-update or completion)", "command", args[0])
	}
}

// installPathSubcommand is what the install script asks a build it has just
// checked, before placing it: the path the build goes to for the command the
// script's brand gives the Agent, or a refusal (flow.InstallPath).
const installPathSubcommand = "__install-path"

func cmdInstallPath(command string) {
	path, err := flow.InstallPath(command)
	if err != nil {
		fmt.Fprintln(os.Stderr, msg.T("install.refused", "error: {err}", "err", err))
		os.Exit(1)
	}
	fmt.Println(path)
}

// savedLanguageSubcommand is what the install script asks a build for, before
// and after registering, so that its own messages follow the host's language:
// the code saved here, or an empty line.
const savedLanguageSubcommand = "__saved-language"

// savedLanguage counts a configuration that cannot be read as no saved
// language, not a failure: nothing may be registered yet, or the caller may
// not be root.
func savedLanguage() string {
	cfg, err := identity.LoadConfig()
	if err != nil {
		return ""
	}
	return cfg.Language
}

// hostBrand is what this host's Agent is called: what its configuration says,
// or, for a run that cannot read one, the command it was run as.
func hostBrand() brand.Names {
	cfg, err := identity.LoadConfig()
	if err != nil {
		return brand.Names{Command: brand.Executable()}
	}
	return cfg.Brand()
}

// commandLanguage is the language this run speaks: AGENT_LANG when it names a
// supported one, else the language saved on this host, else the operating
// system locale's, else English.
func commandLanguage() string {
	lang, _, _ := msg.Resolve("", []string{msg.FromEnv(), savedLanguage()}, os.Getenv)
	return lang
}

// newFlagSet is a command's flags with its `--help`: the usage line, a
// sentence saying what the command does, and the flags under a heading only
// when it has any, since a command whose help is a heading alone says nothing.
// usage and summary arrive rendered, in the run's language; what the flag
// package itself writes, the default values and its own parse errors, stays in
// English.
func newFlagSet(name, usage, summary string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { writeHelp(fs, usage, summary) }
	return fs
}

func writeHelp(fs *flag.FlagSet, usage, summary string) {
	w := fs.Output()
	fmt.Fprintln(w, usage)
	fmt.Fprintln(w, summary)
	shown, flags := flag.NewFlagSet(fs.Name(), flag.ContinueOnError), 0
	shown.SetOutput(w)
	fs.VisitAll(func(f *flag.Flag) {
		if !hidden(f) {
			shown.Var(f.Value, f.Name, f.Usage)
			shown.Lookup(f.Name).DefValue = f.DefValue
			flags++
		}
	})
	if flags == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, msg.T("main.flags_heading", "Flags:"))
	shown.PrintDefaults()
}

// hidden reports whether a flag is left out of the help and the completion:
// one defined with no usage, which only the service passes.
func hidden(f *flag.Flag) bool { return f.Usage == "" }

// rootPreflight refuses every operational command before it parses flags, reads
// a path, or contacts the Server. All Agent state is under a root-only
// directory, so waiting for the filesystem error would leak which file was
// reached first and give equivalent commands inconsistent failures.
//
// A request for a command's help passes: it prints its usage and stops before
// reading anything.
func rootPreflight(args []string, euid int) error {
	cmd := rootCommand(args)
	if euid == 0 || cmd == "" || helpRequested(cmd, args[len(strings.Fields(cmd)):]) {
		return nil
	}
	if cmd == "register" {
		// Registration has to name both routes to root: a host operator may
		// already be in a root shell on a system where sudo is not installed.
		return msg.Err.T("main.register_not_root", "register must run as root: use sudo, or run it from a root shell")
	}
	return rootOnlyError(cmd)
}

// helpRequested reports whether a command's arguments ask for its help: its
// own flags, the ones the command parses, read the arguments as it will, so a
// flag's value is skipped and a help flag after a positional argument is not
// one. Help then prints its usage and exits before anything is read.
func helpRequested(cmd string, args []string) bool {
	flags, ok := commandFlags[cmd]
	if !ok {
		return false
	}
	fs := flags()
	fs.Init(fs.Name(), flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return errors.Is(fs.Parse(args), flag.ErrHelp)
}

// commandFlags is each root-only command's flag definitions, the ones it
// parses its arguments with. A command added to rootCommand is added here.
var commandFlags = map[string]func() *flag.FlagSet{
	"register":                      func() *flag.FlagSet { fs, _ := registerFlags(); return fs },
	"uninstall":                     func() *flag.FlagSet { fs, _ := uninstallFlags(); return fs },
	"migrate":                       migrateFlags,
	"config language":               languageFlags,
	"run":                           runFlags,
	"status":                        statusFlags,
	"update":                        func() *flag.FlagSet { fs, _, _, _, _ := updateFlags(); return fs },
	"config auto-update":            autoUpdateFlags,
	"plugins catalog":               pluginCatalogFlags,
	"plugins install":               func() *flag.FlagSet { fs, _ := pluginInstallFlags(); return fs },
	"plugins list":                  pluginListFlags,
	"plugins update":                func() *flag.FlagSet { fs, _, _, _ := pluginUpdateFlags(); return fs },
	"encryption-passwords generate": func() *flag.FlagSet { fs, _, _ := encPassGenerateFlags(); return fs },
	"encryption-passwords add":      func() *flag.FlagSet { fs, _ := encPassAddFlags(); return fs },
	"encryption-passwords show":     encPassShowFlags,
	"encryption-passwords list":     encPassListFlags,
	"encryption-passwords remove":   func() *flag.FlagSet { fs, _, _, _ := encPassRemoveFlags(); return fs },
	"config completion install":     completionInstallFlags,
	"config completion remove":      completionRemoveFlags,
}

// rootCommand returns only recognized commands that can read or change Agent
// state, so the early gate is reviewable as one complete list. Help, incomplete
// groups and unknown commands keep their normal usage errors.
func rootCommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	// The longest name of a command with flags that args begins with.
	for n := min(len(args), 3); n > 0; n-- {
		if name := strings.Join(args[:n], " "); commandFlags[name] != nil {
			return name
		}
	}
	return ""
}

func rootOnlyError(cmd string) error {
	return msg.Err.T("main.root_only", "this command requires root; re-run as root with \"sudo {agentCommand} {command}\"", "command", cmd)
}

func cmdRegister(ctx context.Context, args []string) error {
	fs, r := registerFlags()
	// A refusal here wrote nothing, so it exits with the status that tells the
	// install script to put back the build it replaced.
	fs.Init("register", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return flow.RefusedUnchanged(err)
	}
	if r.ServerURL == "" {
		return flow.RefusedUnchanged(msg.Err.T("register.server_required", "register: --server is required"))
	}
	// Ctrl+C at a prompt is a refusal too, while nothing has been written.
	termio.SetInterruptStatus(flow.InterruptStatus(exitUnchanged))
	defer termio.SetInterruptStatus(nil)
	if err := flow.Register(ctx, r.options()); err != nil {
		return err
	}
	if r.completion {
		// The Agent is registered and running by now: a completion that cannot
		// be written is said, not a failed registration.
		if err := installCompletion(); err != nil {
			fmt.Fprintln(os.Stderr, brand.Command()+": "+err.Error())
		}
	}
	return nil
}

func cmdUninstall(ctx context.Context, args []string) error {
	fs, yes := uninstallFlags()
	_ = fs.Parse(args)
	return flow.Uninstall(ctx, *yes)
}

// cmdMigrate moves what the Plugins serve out of certbot's directories
// (internal/migrate), then sends the host inventory the way `plugins install`
// does, so the web console suggests the moved certificates within one round
// trip rather than at the service's next check-in. The service's own next
// check-in then computes the same fingerprint and sends nothing again.
func cmdMigrate(ctx context.Context, args []string) error {
	fs := migrateFlags()
	_ = fs.Parse(args)
	plugins := pluginmgr.New(nil, nil)
	report := func(ctx context.Context) (string, error) {
		cfg, err := identity.LoadConfig()
		if err != nil {
			return "", stateError("migrate", err)
		}
		token, err := identity.LoadToken()
		if err != nil {
			return "", stateError("migrate", err)
		}
		api, err := serverapi.New(cfg.ServerURL)
		if err != nil {
			return "", err
		}
		inv, err := inventory.Collect(ctx, plugins)
		if err != nil {
			return "", err
		}
		return cfg.ServerURL, api.ReportInventory(ctx, token, inv)
	}
	return migrate.Run(ctx, migrate.System(plugins, agentLogger(), report))
}

// cmdLanguage prints the language saved on this host, or saves another.
func cmdLanguage(args []string) error {
	fs := languageFlags()
	_ = fs.Parse(args)
	if fs.NArg() > 1 {
		return msg.Err.T("language.usage", "usage: {agentCommand} config language [<code>]")
	}
	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("config language", err)
	}
	if fs.NArg() == 0 {
		if saved, ok := l10n.Base(cfg.Language); ok {
			fmt.Println(msg.Describe(saved))
			return nil
		}
		fmt.Println(msg.T("language.none_saved", "No language is saved on this host, so its commands speak {language}, from ${env} or the locale. Save one with: sudo {agentCommand} config language <code>", "language", msg.Describe(msg.Language()), "env", wire.EnvAgentLang))
		return nil
	}
	lang, err := msg.Parse(fs.Arg(0))
	if err != nil {
		return err
	}
	cfg.Language = lang
	if err := identity.SaveConfig(cfg); err != nil {
		return msg.Err.T("language.save", "saving the language: {err}", "err", err)
	}
	// Said in the language just saved, which is the first proof it took.
	msg.SetLanguage(lang)
	fmt.Println(msg.T("language.saved", "✓ This host's Agent commands now speak {language}.", "language", msg.Describe(lang)))
	return nil
}

// unfinishedRename reports whether this process is the new service of a rename
// cut short, as by a reboot, before the old one was removed: started as another
// command than the configuration's, whose service is installed too and starts
// at boot as this one does. Two running would do every command twice.
func unfinishedRename(executable, configured string, configuredInstalled func() bool) bool {
	return executable != "" && executable != configured && configuredInstalled()
}

// waitForRename holds this process while unfinished, since the old service does
// the work until the installer is run again. It waits rather than exits because
// most init systems would start it again at once. An error is ctx's.
func waitForRename(ctx context.Context, every time.Duration, unfinished func() bool) error {
	for first := true; unfinished(); first = false {
		if first {
			agentLogger().Warn("not running: this host's Agent was being renamed, and its service under the earlier name is still installed",
				"service", brand.Command(), "next", "run the installer again to finish the rename")
			sdnotify.Ready()
			sdnotify.Status("Waiting: " + brand.Command() + " is still installed. Run the installer again to finish renaming it.")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := runFlags()
	_ = fs.Parse(args)
	if waitForRename(ctx, 10*time.Second, func() bool {
		brand.Use(hostBrand())
		return unfinishedRename(brand.Executable(), brand.Command(), service.Installed)
	}) != nil {
		return nil
	}
	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("run", err)
	}
	token, err := identity.LoadToken()
	if err != nil {
		return stateError("run", err)
	}

	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return stateError("run", err)
	}
	// From here on this process is the service: its log and its reports to the
	// Server read the same on every host. Only the refusals to start, above, are
	// said in the host's language.
	msg.SetLanguage(l10n.English)

	logger := agentLogger()
	// The completion an Agent before 0.3.0 installed lists that build's
	// commands; this one's asks the installed build. Where none was installed,
	// none is added.
	if err := completion.Refresh("", brand.BinaryPath()); err != nil {
		logger.Warn("refreshing the shell completion", "err", err)
	}
	// So key generation is reported in the same format as everything else the
	// service writes, rather than through the default handler.
	keystore.SetLogger(logger)
	// A command type with no handler here is reported unsupported, which is
	// also what an Agent older than its Server does.
	plugins := pluginmgr.New(nil, logger)
	runner := commands.NewRunner(api, token, logger, map[string]commands.Handler{
		wire.CommandRequestCSR:           csr.New(api, token, logger),
		wire.CommandDeploy:               deploy.New(api, plugins, token, logger),
		wire.CommandEncryptKey:           sharing.Encrypt(api, token, logger),
		wire.CommandRetrieveEncryptedKey: sharing.Retrieve(api, token, logger),
	})

	return checkInLoop(ctx, cfg, token, api, plugins, runner, logger)
}

// checkInLoop checks in until ctx ends, and has runner do what the Server asks
// for beside it. It returns once no command is running.
func checkInLoop(ctx context.Context, cfg identity.Config, token string, api *serverapi.Client, plugins *pluginmgr.Manager, runner *commands.Runner, logger *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var streaming sync.Once

	// Under Type=notify systemd waits for this before calling the service
	// started; a no-op anywhere else (see sdnotify).
	sdnotify.Ready()
	sdnotify.Status("Checking in.")

	// Set once when the token stops being accepted, so the message is written at
	// error level the first time and rarely after that: the condition does not
	// change on its own, and a line a minute would bury the journal.
	removedSince := time.Time{}
	var tokenRefused atomic.Bool
	go runAutoUpdates(ctx, runner, &tokenRefused, logger)
	// The same for a Server that refuses this Agent's contract version: nothing
	// on the host changes that but updating the Agent.
	refusedSince := time.Time{}

	poll := 60
	// Recorded once per start, on the first check-in the Server accepts, for
	// `update` watching the build it just started.
	markedCheckIn := false
	for {
		// The fingerprint on the wire is always over the whole current inventory; the
		// document itself goes only when the Server says it lacks it. A contributor
		// that could not be read leaves the fingerprint empty, so the Server keeps
		// its last document rather than one with a hole.
		inv, invErr := inventory.Collect(ctx, plugins)
		fingerprint := inv.Fingerprint
		if invErr != nil {
			logger.Warn("host inventory not computed this check-in", "err", invErr)
			fingerprint = ""
		}
		resp, err := api.Checkin(ctx, token, flow.CheckinBody(fingerprint))
		if err == nil || isUnknownToken(err) {
			tokenRefused.Store(err != nil)
		}
		if err == nil && !refusedSince.IsZero() {
			logger.Info("the Server accepts this Agent's contract version again; resuming work")
			sdnotify.Status("Checking in.")
			refusedSince = time.Time{}
		}
		if err == nil && !markedCheckIn {
			if merr := identity.MarkCheckedIn(buildinfo.Version); merr != nil {
				logger.Warn("could not record the accepted check-in", "err", merr)
			}
			markedCheckIn = true
		}
		if err == nil {
			if !removedSince.IsZero() {
				// Only a new registration while the service ran recovers a revoked token.
				// Say so, since the last thing the log said was the opposite.
				logger.Info("token accepted again; resuming work")
				sdnotify.Status("Checking in.")
				removedSince = time.Time{}
			}
			// The host holds none when the registration's answer left it out.
			if resp.OrganizationID != "" && resp.OrganizationID != cfg.OrganizationID {
				cfg.OrganizationID = resp.OrganizationID
				// The language or automatic updates may have been changed on the
				// host since this service read the configuration, and writing the
				// copy held here would undo that.
				if current, err := identity.LoadConfig(); err == nil {
					cfg.Language, cfg.AutoUpdate = current.Language, current.AutoUpdate
				}
				if err := identity.SaveConfig(cfg); err != nil {
					logger.Warn("could not record the Organization", "err", err)
				}
			}
			poll = resp.NextPollSeconds
			if resp.ReportInventory && fingerprint != "" {
				if err := api.ReportInventory(ctx, token, inv); err != nil {
					// The next check-in's fingerprint still disagrees with the
					// Server's, so it asks again; nothing to retry here.
					logger.Warn("host inventory not accepted", "err", err)
				} else {
					logger.Info("host inventory reported", "plugins", len(inv.Plugins), "keys", len(inv.Keys))
				}
			}
			if resp.Status == wire.AgentStatusActive {
				// Only now: every push-channel route refuses an Agent still awaiting
				// authorization, as the check-in does, so subscribing earlier would loop on
				// 401s.
				streaming.Do(func() { go streamCommands(ctx, api, token, runner, logger) })
				if shouldReconcile(resp) {
					runner.ReconcileApart(ctx)
				}
			}
		} else if isContractUnsupported(err) {
			// The Server no longer speaks the contract this Agent was built against.
			// Like a revoked token, the service stays up and does no work, but it
			// says so where an operator looks: the journal, at error level, and the
			// unit's status line, which otherwise kept reading as healthy. The
			// Server records the refusal too. The command named is this Agent's
			// own `update`, which an Agent able to say this has, and which the
			// Agent's page in the web console gives too.
			if refusedSince.IsZero() || time.Since(refusedSince) > 30*time.Minute {
				refusedSince = time.Now()
				logger.Error("the Server refuses this Agent: it no longer speaks the contract version this Agent was built against",
					"server", cfg.ServerURL, "contract", wire.ContractVersion,
					"next", "update the Agent with `sudo "+brand.Command()+" update`, which keeps this registration")
			}
			sdnotify.Status("Refused by the Server: it no longer speaks contract " + wire.ContractVersion + ". Update the Agent: sudo " + brand.Command() + " update")
		} else if isUnknownToken(err) {
			// Deactivated or removed in the web console. The service keeps running and
			// stops doing work: this Agent belongs to the host, so a decision taken in
			// the web console does not stop a unit, remove a file, or leave a failed
			// unit in `systemctl --failed` on a host that is behaving correctly.
			// Uninstalling stays the operator's action, and the message names every way
			// out: the reactivation command from the Agent's page in the web console
			// (the same Agent again), the installer with the registration key (a new
			// one), or uninstalling.
			if removedSince.IsZero() {
				removedSince = time.Now()
				logger.Error("this host is no longer registered with the Server: the Agent was deactivated or removed, so its token is refused",
					"server", cfg.ServerURL,
					"next", "run the reactivation command from the Agent's page in the web console to resume this Agent, re-run the installer with the registration key to register a new one, or remove this Agent with `"+brand.Command()+" uninstall`",
					"note", "no work will be done until then; nothing under "+identity.ConfigDir+" or "+identity.StateDir+" has been touched")
				sdnotify.Status("Not registered: the Agent was deactivated or removed. Run the reactivation command from its page in the web console, re-run the installer to register anew, or `" + brand.Command() + " uninstall`.")
			} else if time.Since(removedSince) > 30*time.Minute {
				removedSince = time.Now()
				logger.Error("still not registered with the Server; reactivate this Agent from the web console, re-run the installer, or uninstall it",
					"server", cfg.ServerURL)
			}
			// Fall through to the wait: the loop keeps the service alive and
			// picks the work back up if the host is registered again.
		}
		// A transient error (Server unreachable) falls through and retries.
		if poll <= 0 {
			poll = 60
		}
		select {
		case <-ctx.Done():
			// A Plugin asked to stop puts back what it changed, and this process
			// ending would leave it halfway. Never released: nothing starts after.
			runner.Hold()
			return nil
		case <-time.After(time.Duration(poll) * time.Second):
		}
	}
}

// agentLogger writes to stderr, which systemd captures into the journal, at the
// level EASYSSL_LOG_LEVEL asks for. The service and the subcommands an operator
// runs by hand share it, so `easyssl-agent plugins install` shows the same
// Plugin exchange the service would log.
//
// The level and the format are environment variables rather than flags so that
// turning debug on needs no edit to the shipped unit: `systemctl edit
// easyssl-agent`, one Environment= line, restart. Neither changes the Agent's
// behavior, only how much is written and in what shape.
func agentLogger() *slog.Logger {
	return slog.New(plugintrace.Handler(os.Stderr,
		os.Getenv(plugintrace.LevelEnv), os.Getenv(plugintrace.FormatEnv)))
}

// shouldReconcile decides whether a check-in has to be followed by the
// reconcile fetch. A zero skips it: the Server has nothing
// outstanding for this host, which on a mostly idle fleet saves one request
// per Agent per cadence.
//
// The count may be stale, because a command can be created right after it was
// taken. That costs at most one cadence: the event stream nudges, and the next
// check-in counts again. A stale count delays work rather than inventing or
// losing it.
func shouldReconcile(resp wire.CheckinResponse) bool {
	return resp.PendingCommands > 0
}

// streamCommands keeps the event stream open for as long as the service runs,
// reconciling on connect and on every command the Server pushes.
//
// A dropped stream is ordinary: networks and proxies close idle connections,
// and the check-in loop keeps delivering commands meanwhile. So this
// reconnects quietly and never ends the service. The one thing it does not
// retry is a rejected credential, which no amount of waiting repairs.
func streamCommands(ctx context.Context, api *serverapi.Client, token string, runner *commands.Runner, logger *slog.Logger) {
	const (
		minBackoff = 2 * time.Second
		maxBackoff = 5 * time.Minute
		// A stream that stayed up this long proves the Server is reachable, so the
		// next drop starts over at the short delay. Otherwise the delay only grows,
		// and an Agent connected for weeks would wait the maximum after a routine
		// proxy timeout.
		healthyFor = time.Minute
	)
	backoff := minBackoff
	for {
		// Reconcile on every (re)connect, before trusting anything to arrive on
		// the stream: whatever was published while disconnected is waiting.
		runner.Reconcile(ctx)

		var connectedAt time.Time
		err := api.SubscribeCommands(ctx, token, func() {
			connectedAt = time.Now()
			logger.Info("command stream connected")
		}, func() {
			// The event is a nudge and carries nothing; Reconcile reads authoritative
			// state.
			runner.Reconcile(ctx)
		})
		if ctx.Err() != nil {
			return
		}
		if isUnknownToken(err) {
			logger.Warn("command stream refused; token rejected or revoked")
			return
		}
		if !connectedAt.IsZero() && time.Since(connectedAt) >= healthyFor {
			backoff = minBackoff
		}
		// Info, not Debug: an Agent that can never hold the stream open looks
		// exactly like a healthy one from the host, and this is the only place
		// that difference is visible there.
		logger.Info("command stream ended; reconnecting", "err", err, "retry_in", backoff)

		select {
		case <-ctx.Done():
			return
		case <-time.After(jitter(backoff)):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// jitter spreads reconnects so a fleet that lost its Server does not return in
// lockstep the moment it comes back.
func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// stateError explains why the Agent's on-disk state could not be read. The raw
// "permission denied" on config.json sends people hunting for a filesystem
// problem, when the state is deliberately root-only (0600 under a 0700
// directory) so an unprivileged process cannot read the bearer token.
func stateError(cmd string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return msg.Err.T("main.not_registered", "no Agent is registered on this host ({path} does not exist); register one with \"sudo {agentCommand} register --server <url>\"", "path", identity.ConfigPath())
	case errors.Is(err, fs.ErrPermission):
		return rootOnlyError(cmd)
	}
	return fmt.Errorf("%s: %w", cmd, err)
}

func cmdStatus(args []string) error {
	fs := statusFlags()
	_ = fs.Parse(args)

	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("status", err)
	}
	token, tokenErr := identity.LoadToken()

	// Whether the Agent is still registered is the Server's to say: it can drop an
	// Agent without telling the host, so a stored token proves only that one was
	// issued once. This is a GET, not a check-in, so status never refreshes
	// last-seen and cannot make a stopped Agent look alive in the web console.
	stateDetail, reg := serverState(cfg, token, tokenErr)
	serviceName, _, _ := service.Describe()

	line := func(label, value string) { fmt.Printf("%-12s %s\n", label, value) }
	// The id and name are the Server's to say, so they are printed only when
	// it answered; a host holds neither.
	if reg.AgentID != "" {
		line(msg.T("status.label.agent", "Agent"), reg.AgentID)
	}
	if reg.DisplayName != "" {
		line(msg.T("status.label.name", "name"), reg.DisplayName)
	}
	// This build's own, beside what the Server says of it: the contract version is
	// what a refusal below is about. `version` prints the first alone, for scripts.
	line(msg.T("status.label.version", "version"), buildinfo.Version)
	line(msg.T("status.label.contract", "contract"), wire.ContractVersion)
	line(msg.T("status.label.server", "Server"), cfg.ServerURL)
	if reg.OrganizationName != "" || cfg.OrganizationID != "" {
		line(msg.T("status.label.organization", "Organization"), cfg.Organization(reg.OrganizationName))
	}
	// The state is the init system's own word for it, shown as it gave it.
	line(msg.T("status.label.service", "service"), fmt.Sprintf("%s (%s)", serviceName, service.State()))
	if tokenErr == nil {
		line(msg.T("status.label.token", "token"), msg.T("status.token.stored", "stored in {path}", "path", identity.TokenPath()))
	} else {
		line(msg.T("status.label.token", "token"), msg.T("status.token.missing", "missing, so this Agent cannot authenticate"))
	}
	line(msg.T("status.label.state", "state"), stateDetail)
	updates := msg.T("status.auto_update.off", "off (sudo {agentCommand} config auto-update on)")
	if cfg.AutoUpdate {
		updates = msg.T("status.auto_update.on", "on, every night")
	}
	line(msg.T("status.label.auto_update", "auto-update"), updates)
	if record, ok := autoupdate.Load(); ok {
		line(msg.T("status.label.last_update", "last update"), describeRun(record.Last))
	}
	return nil
}

// serverState asks the Server what this Agent is right now, which a host cannot
// tell from its own files: it has no way to know it was removed in the web
// console. The read also carries the Agent's id and name, the only place the
// host learns them. Read-only, so status has no side effects.
//
// It returns a short stable code for machines and a sentence for people. The
// wire calls an authorized Agent "active", which next to a stopped systemd unit
// reads as if the Agent were running, so this says "Authorized" as the web
// console does.
func serverState(cfg identity.Config, token string, tokenErr error) (detail string, reg wire.RegistrationStatus) {
	if tokenErr != nil {
		return msg.T("status.state.no_token", "not registered (no local token)"), reg
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return msg.T("status.state.bad_url", "unknown ({err})", "err", err), reg
	}
	resp, err := api.RegistrationStatus(ctx, token)
	switch {
	case err == nil && resp.Status == wire.AgentStatusActive:
		return msg.T("status.state.authorized", "authorized"), resp
	case err == nil && resp.Status == wire.AgentStatusPending:
		return msg.T("status.state.pending", "pending authorization"), resp
	case err == nil:
		return resp.Status, resp
	case isContractUnsupported(err):
		return msg.T("status.state.contract_refused", "refused (the Server answered, but no longer speaks this Agent's contract {version}; update the Agent: sudo {agentCommand} update)", "version", wire.ContractVersion), reg
	case isUnknownToken(err):
		return msg.T("status.state.token_rejected", "not registered (the Server rejected this token; the Agent was deactivated or removed there)"), reg
	default:
		return msg.T("status.state.unreachable", "unknown (could not reach {server}: {err})", "server", cfg.ServerURL, "err", err), reg
	}
}

func isContractUnsupported(err error) bool {
	apiErr, ok := errors.AsType[*serverapi.APIError](err)
	return ok && apiErr.Code == wire.CodeContractUnsupported
}

func isUnknownToken(err error) bool {
	apiErr, ok := errors.AsType[*serverapi.APIError](err)
	return ok && apiErr.Code == wire.CodeUnknownToken
}

// cmdPlugins dispatches the plugins subcommands. Plugins are fetched from the
// Server's Marketplace on demand; nothing is bundled into this binary.
func cmdPlugins(ctx context.Context, args []string) error {
	usage := msg.T("plugin.usage", "usage: {agentCommand} plugins <catalog|install|list|update> [flags]")
	if done, err := groupHelp(usage, args); done {
		return err
	}
	switch args[0] {
	case "catalog":
		return cmdPluginCatalog(ctx, args[1:])
	case "install":
		return cmdPluginInstall(ctx, args[1:])
	case "list":
		return cmdPluginList(args[1:])
	case "update":
		return cmdPluginUpdate(ctx, args[1:])
	default:
		return msg.Err.T("plugin.unknown_command", "unknown plugins command \"{command}\" (want catalog, install, list or update)", "command", args[0])
	}
}

func cmdPluginInstall(ctx context.Context, args []string) error {
	fs, yes := pluginInstallFlags()
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return msg.Err.T("plugin.install.usage", "usage: {agentCommand} plugins install <name>... [--yes]")
	}
	names := fs.Args()

	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("plugins install", err)
	}
	token, err := identity.LoadToken()
	if err != nil {
		return stateError("plugins install", err)
	}

	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return err
	}
	mgr := pluginmgr.New(api, agentLogger())
	// Refused before the prompt, not after it: a Plugin the Marketplace does not
	// offer for this host, or one built against a contract this Agent does not
	// run, would only be refused once authorized.
	if err := mgr.Installable(ctx, names, runtime.GOOS, runtime.GOARCH); err != nil {
		return err
	}

	// Said before anything is installed, because this is when the authorization is
	// given and it grants more than it looks like: a Plugin runs with this Agent's
	// privileges, root wherever the Agent is a system service, with no boundary
	// between the two past the digest check. Skipped for --yes, the person saying
	// they know.
	if !*yes {
		// One line per paragraph, wrapped by the terminal. A fixed width is a guess
		// about a window this program cannot see: on a narrower one every line folds
		// again a few words from its end.
		fmt.Fprintln(os.Stderr, msg.T("plugin.install.warning",
			"Installing {plugins} on this host.\n\n"+
				"A Plugin runs with this Agent's privileges, which is root wherever the "+
				"Agent runs as a system service. Authorizing this install authorizes code "+
				"execution at that level on this host: a Plugin can read and write private "+
				"key material and restart services. The Server's digest check is the only "+
				"boundary, and it answers whether the artifact is the one {product} published, "+
				"not what it can do.\n",
			"plugins", strings.Join(names, ", ")))
		if !confirmByDefault(msg.T("plugin.install.confirm", "Install and run it with those privileges? [Y/n] ")) {
			// An error, so a script that reached the prompt without --yes does not
			// read "nothing installed" as success.
			return msg.Err.T("plugin.install.declined", "Nothing installed.")
		}
	}

	// The host's own platform: an Agent installs for the machine it runs on,
	// never for another, so there is no flag to get this wrong.
	out := make([]pluginmgr.Installed, 0, len(names))
	var installErr error
	for _, name := range names {
		inst, ierr := mgr.Install(ctx, name, runtime.GOOS, runtime.GOARCH)
		if ierr != nil {
			// Whatever was installed before this one stays installed and is reported, so
			// a partial run says what it did.
			installErr = ierr
			break
		}
		out = append(out, inst)
	}
	// The service would send the inventory on its next check-in; sending it here
	// makes the web console current within one round trip rather than one cadence.
	// Best-effort: after a failure the service's next check-in disagrees with the
	// Server, which then asks for the document.
	var reportErr error
	if len(out) > 0 {
		inv, err := inventory.Collect(ctx, mgr)
		if err == nil {
			err = api.ReportInventory(ctx, token, inv)
		}
		reportErr = err
	}
	reported := msg.T("plugin.install.reported", "reported   to {server}", "server", cfg.ServerURL)
	if brand.Branded() {
		reported = msg.T("plugin.install.reported.branded", "reported   to the Server")
	}
	if reportErr != nil {
		reported = msg.T("plugin.install.not_reported", "reported   not yet ({err}); the service reports on its next check-in", "err", reportErr)
	}
	printInstalled(out, reported)
	return installErr
}

// printInstalled prints each installed Plugin as labeled lines. Each line is
// one message, label included, so a translation keeps the values in one column
// with labels of its own length. reported is the last line, already worded by
// the caller.
func printInstalled(out []pluginmgr.Installed, reported string) {
	for _, inst := range out {
		fmt.Println(msg.T("plugin.install.done.installed", "installed  {id} v{version}", "id", inst.ID, "version", inst.Version))
		fmt.Println(msg.T("plugin.install.done.path", "path       {path}", "path", inst.Path))
		fmt.Println(msg.T("plugin.install.done.digest", "digest     sha256:{digest}", "digest", inst.Digest))
		fmt.Println(reported)
	}
}

// confirm asks a yes/no question on the terminal; the question carries its
// own hint, `[y/N]` in English.
func confirm(question string) bool {
	return agreed(question, os.Stdin, false)
}

// confirmByDefault is confirm for a question whose empty answer is yes, `[Y/n]`:
// what it asks is what the command was typed for. Only on a terminal, where the
// empty answer is somebody pressing Enter and not a blank line of a script.
func confirmByDefault(question string) bool {
	fi, err := os.Stdin.Stat()
	return agreed(question, os.Stdin, err == nil && fi.Mode()&os.ModeCharDevice != 0)
}

// agreed asks a question and reads the answer. A closed input is no: a
// non-interactive run that reached a prompt agreed to nothing. Read through
// termio.ReadLine, so Ctrl+C ends the command here as at every other prompt.
func agreed(question string, in io.Reader, emptyIsYes bool) bool {
	fmt.Fprint(os.Stderr, question)
	line, err := termio.ReadLine(bufio.NewReader(in))
	if err != nil {
		return false
	}
	return msg.Yes(line) || emptyIsYes && strings.TrimSpace(line) == ""
}

// cmdPluginCatalog lists what the Marketplace offers for this host, so a Plugin
// can be found and installed without knowing its name in advance.
func cmdPluginCatalog(ctx context.Context, args []string) error {
	fs := pluginCatalogFlags()
	_ = fs.Parse(args)

	cfg, err := identity.LoadConfig()
	if err != nil {
		return stateError("plugins catalog", err)
	}
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return err
	}
	offered, err := api.Catalog(ctx)
	if err != nil {
		return err
	}
	// Only what this host could install: an entry with no build for its platform
	// would fail at install with nothing to show for it.
	var entries []catalog.Plugin
	for _, e := range offered.Plugins {
		if pluginmgr.HasArtifact(e, runtime.GOOS, runtime.GOARCH) {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		fmt.Println(msg.T("plugin.catalog.empty", "The Marketplace offers no Plugins for this host's platform."))
		return nil
	}
	for _, e := range entries {
		fmt.Println(catalogEntryLine(e))
		// The Plugin's own text, in this host's language when the Plugin
		// supplies it and in English otherwise.
		if description := e.Description.In(msg.Language()); description != "" {
			fmt.Printf("%-16s %s\n", "", description)
		}
		if e.Publisher != "" {
			fmt.Printf("%-16s %s\n", "", msg.T("plugin.catalog.publisher", "by {publisher}", "publisher", e.Publisher))
		}
		if e.SourceURL != "" {
			fmt.Printf("%-16s %s\n", "", e.SourceURL)
		}
		fmt.Println()
	}
	fmt.Println(msg.T("plugin.catalog.install_hint", "Install one with: {agentCommand} plugins install <name>"))
	return nil
}

func cmdPluginList(args []string) error {
	fs := pluginListFlags()
	_ = fs.Parse(args)

	// What the host inventory would carry now: the executables on disk and
	// what each answers, since that is the only record there is.
	installed, err := pluginmgr.New(nil, nil).Discover(context.Background())
	if err != nil {
		return err
	}
	if len(installed) == 0 {
		fmt.Println(msg.T("plugin.list.empty", "No Plugins installed. Install one with: {agentCommand} plugins install generic-cli"))
		return nil
	}
	for _, p := range installed {
		fmt.Println(pluginListLine(p))
	}
	return nil
}

// catalogEntryLine heads one Marketplace entry: its id, the version offered
// and the contract that build speaks, which decides whether this Agent can
// run it. Who publishes it is on a line of its own below.
func catalogEntryLine(e catalog.Plugin) string {
	line := fmt.Sprintf("%-16s v%-10s", e.ID, e.Version)
	if e.ContractVersion != "" {
		line += " " + msg.T("plugin.catalog.contract", "contract {contract}", "contract", e.ContractVersion)
	}
	return line
}

// pluginListLine is one installed Plugin: its version, the contract version it
// reported speaking, which decides whether this Agent runs it, and its digest.
func pluginListLine(p wire.PluginInventory) string {
	if p.Unobserved {
		return msg.T("plugin.list.unobserved", "{id} {version} contract {contract} sha256:{digest}  (did not answer discover)",
			"id", fmt.Sprintf("%-16s", p.ID), "version", fmt.Sprintf("%-11s", "?"), "contract", fmt.Sprintf("%-7s", "?"), "digest", p.SHA256)
	}
	var desc plugincontract.DescribeResponse
	_ = json.Unmarshal(p.Describe, &desc) // checked already by Discover
	contract := desc.ContractVersion
	if contract == "" {
		contract = "?"
	}
	return msg.T("plugin.list.line", "{id} {version} contract {contract} sha256:{digest}",
		"id", fmt.Sprintf("%-16s", p.ID), "version", fmt.Sprintf("v%-10s", desc.Version), "contract", fmt.Sprintf("%-7s", contract), "digest", p.SHA256)
}

// registerInput is what `register` was given: flow.Options, and what main does
// itself.
type registerInput struct {
	flow.Options
	autoUpdate optionalBool
	completion bool
}

func (r *registerInput) options() flow.Options {
	r.AutoUpdate = r.autoUpdate.value
	return r.Options
}

// registerFlags is `register`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func registerFlags() (*flag.FlagSet, *registerInput) {
	r := &registerInput{}
	fs := newFlagSet("register",
		msg.T("help.register.usage", "usage: {agentCommand} register --server <url> [flags]"),
		msg.T("help.register.summary", "Registers this host's Agent with its Server, or resumes a deactivated one, and installs its service."))
	fs.StringVar(&r.ServerURL, "server", "", msg.T("register.flag.server", "Server base URL (required)"))
	fs.StringVar(&r.RegistrationKey, "registration-key", wire.InstallerEnv(wire.EnvRegistrationKey, os.Getenv), msg.T("register.flag.key", "Organization registration key (defaults to ${env})", "env", wire.EnvRegistrationKey))
	fs.StringVar(&r.ReactivationToken, "reactivation-token", wire.InstallerEnv(wire.EnvReactivationToken, os.Getenv), msg.T("register.flag.reactivation_token", "reactivation token from a deactivated Agent's page, to resume that Agent (defaults to ${env})", "env", wire.EnvReactivationToken))
	fs.StringVar(&r.Name, "agent-name", wire.InstallerEnv(wire.EnvAgentName, os.Getenv), msg.T("register.flag.name", "Agent name (defaults to ${env}, else the hostname; prompted when interactive; ignored with a reactivation token)", "env", wire.EnvAgentName))
	// No default from AGENT_LANG, unlike the flags above: the variable only
	// pre-selects what the language step offers, because every install command
	// the web console gives carries it, and the flag is what skips the step.
	fs.BoolVar(&r.completion, "completion", true, msg.T("register.flag.completion", "install tab completion of {agentCommand} for the shells whose completion is present on this host; --completion=false leaves it out, and \"{agentCommand} config completion install\" adds it later"))
	fs.StringVar(&r.Language, "lang", "", msg.T("register.flag.lang", "language of this Agent's commands, set without asking: {supported} (otherwise asked, defaulting to the language already saved on this host, then ${env}, then the locale's)", "supported", msg.SupportedList(), "env", wire.EnvAgentLang))
	fs.Var(&r.autoUpdate, "auto-update", msg.T("register.flag.auto_update", "update this Agent and its Plugins every night, set without asking; --auto-update=false leaves it off (otherwise asked, and on when there is no terminal; an Agent already registered keeps what it has)"))
	fs.BoolVar(&r.Rename, "rename", false, msg.T("register.flag.rename", "rename this host's Agent without asking when its installer brings another name for it (otherwise asked, and left as it is when there is no terminal)"))
	// Hidden (no usage): the install script passes what its brand calls the
	// Agent.
	fs.StringVar(&r.AgentCommand, "agent-command", "", "")
	fs.StringVar(&r.Product, "product", "", "")
	return fs, r
}

// optionalBool is a boolean flag that tells one not given from one given as
// false.
type optionalBool struct{ value *bool }

func (o *optionalBool) String() string {
	if o == nil || o.value == nil {
		return ""
	}
	return strconv.FormatBool(*o.value)
}

func (o *optionalBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err == nil {
		o.value = &v
	}
	return err
}

func (o *optionalBool) IsBoolFlag() bool { return true }

// uninstallFlags is `uninstall`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func uninstallFlags() (fs *flag.FlagSet, yes *bool) {
	fs = newFlagSet("uninstall",
		msg.T("help.uninstall.usage", "usage: {agentCommand} uninstall [--yes]"),
		msg.T("help.uninstall.summary", "Takes the Agent off this host: deactivates it on the Server, removes its service, configuration and binary, and offers to delete its Plugins and keys."))
	yes = fs.Bool("yes", false, msg.T("uninstall.flag.yes", "do not ask for confirmation"))
	return
}

// migrateFlags is `migrate`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func migrateFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("migrate",
		msg.T("help.migrate.usage", "usage: {agentCommand} migrate"),
		msg.T("help.migrate.summary", "Moves the certificates the web servers serve out of certbot's directories to paths the Agent can deploy to, changing the configuration that names them."))
	return
}

// languageFlags is `language`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func languageFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("config language",
		msg.T("help.language.usage", "usage: {agentCommand} config language [<code>]"),
		msg.T("help.language.summary", "Prints the language this host's Agent commands speak, or saves another.\n\nLanguages: {supported}", "supported", msg.SupportedList()))
	return
}

// runFlags is `run`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func runFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("run",
		msg.T("help.run.usage", "usage: {agentCommand} run"),
		msg.T("help.run.summary", "Runs the Agent service in the foreground; its systemd unit starts it."))
	return
}

// statusFlags is `status`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func statusFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("status",
		msg.T("help.status.usage", "usage: {agentCommand} status"),
		msg.T("help.status.summary", "Prints whether this Agent is registered and its service is running, and the Server it reports to."))
	return
}

// pluginInstallFlags is `plugins install`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func pluginInstallFlags() (fs *flag.FlagSet, yes *bool) {
	fs = newFlagSet("plugins install",
		msg.T("help.plugin_install.usage", "usage: {agentCommand} plugins install <name>... [--yes]"),
		msg.T("help.plugin_install.summary", "Installs Plugins from the Marketplace of this Agent's Server."))
	yes = fs.Bool("yes", false, msg.T("plugin.install.flag.yes", "install without the confirmation prompt"))
	return
}

// pluginCatalogFlags is `plugins catalog`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func pluginCatalogFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("plugins catalog",
		msg.T("help.plugin_catalog.usage", "usage: {agentCommand} plugins catalog"),
		msg.T("help.plugin_catalog.summary", "Lists the Plugins the Marketplace of this Agent's Server offers for this host."))
	return
}

// pluginListFlags is `plugins list`'s flags, shared by the command and by the root
// check, which reads a help request with them (helpRequested).
func pluginListFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("plugins list",
		msg.T("help.plugin_list.usage", "usage: {agentCommand} plugins list"),
		msg.T("help.plugin_list.summary", "Lists the Plugins installed on this host, with their versions."))
	return
}
