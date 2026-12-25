package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/easyssl-io/easyssl-contract/wire"

	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/inventory"
	"github.com/easyssl-io/easyssl-agent/internal/keyshare"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
	"github.com/easyssl-io/easyssl-agent/internal/termio"
)

// cmdEncryptionPassword dispatches the encryption-passwords subcommands, which
// manage the Encryption passwords this host shares private keys with. Only
// generate and add need the Server; show, list and remove work without it.
func cmdEncryptionPassword(ctx context.Context, args []string) error {
	usage := msg.T("encpass.usage", "usage: {agentCommand} encryption-passwords <generate|add|show|list|remove> [flags]\n\nEncryption passwords let Agents share private keys: a key encrypted with one reaches every Agent that has it, through a Server that cannot read it.")
	if done, err := groupHelp(usage, args); done {
		return err
	}
	switch args[0] {
	case "generate":
		return cmdEncPassGenerate(ctx, args[1:])
	case "add":
		return cmdEncPassAdd(ctx, args[1:])
	case "show":
		return cmdEncPassShow(ctx, args[1:])
	case "list":
		return cmdEncPassList(ctx, args[1:])
	case "remove":
		return cmdEncPassRemove(ctx, args[1:])
	default:
		return msg.Err.T("encpass.unknown_command", "unknown encryption-passwords command \"{command}\" (want generate, add, show, list or remove)", "command", args[0])
	}
}

func encPassGenerateFlags() (fs *flag.FlagSet, name *string, yes *bool) {
	fs = newFlagSet("encryption-passwords generate",
		msg.T("help.encpass_generate.usage", "usage: {agentCommand} encryption-passwords generate [--name <name>] [--yes]"),
		msg.T("help.encpass_generate.summary", "Generates an Encryption password, for sharing private keys between Agents, records its name on the Server and stores it on this host."))
	name = fs.String("name", "", msg.T("encpass.flag.name", "the name of the new Encryption password: letters, digits and hyphens"))
	yes = fs.Bool("yes", false, msg.T("encpass.flag.yes_generate", "generate it even when the Organization already uses others"))
	return
}

func encPassAddFlags() (fs *flag.FlagSet, file *string) {
	fs = newFlagSet("encryption-passwords add",
		msg.T("help.encpass_add.usage", "usage: {agentCommand} encryption-passwords add [--file <path>]"),
		msg.T("help.encpass_add.summary", "Adds an Encryption password generated on another Agent, so that the private keys shared with it reach this host. It is typed at a prompt, or read from a file, never given in the command line."))
	file = fs.String("file", "", msg.T("encpass.flag.file", "read the password from this file instead of a prompt"))
	return
}

func encPassShowFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("encryption-passwords show",
		msg.T("help.encpass_show.usage", "usage: {agentCommand} encryption-passwords show [<fingerprint>]"),
		msg.T("help.encpass_show.summary", "Shows an Encryption password stored on this host, to add it to another Agent."))
	return
}

func encPassListFlags() (fs *flag.FlagSet) {
	fs = newFlagSet("encryption-passwords list",
		msg.T("help.encpass_list.usage", "usage: {agentCommand} encryption-passwords list"),
		msg.T("help.encpass_list.summary", "Lists the Encryption passwords stored on this host, by fingerprint and name."))
	return
}

func encPassRemoveFlags() (fs *flag.FlagSet, byPassword *bool, file *string, yes *bool) {
	fs = newFlagSet("encryption-passwords remove",
		msg.T("help.encpass_remove.usage", "usage: {agentCommand} encryption-passwords remove [<fingerprint> | --password | --file <path>] [--yes]"),
		msg.T("help.encpass_remove.summary", "Removes an Encryption password from this host, which then receives no more keys shared with it. The keys it already received stay."))
	byPassword = fs.Bool("password", false, msg.T("encpass.flag.password", "name it by the password itself, typed at a prompt"))
	file = fs.String("file", "", msg.T("encpass.flag.file_remove", "name it by the password itself, read from this file"))
	yes = fs.Bool("yes", false, msg.T("encpass.flag.yes_remove", "remove it without the confirmation prompt"))
	return
}

// nameRule is the Server's rule for a name, checked here first so a mistake
// is said before anything is generated.
var nameRule = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)

func cmdEncPassGenerate(ctx context.Context, args []string) error {
	fs, name, yes := encPassGenerateFlags()
	_ = fs.Parse(args)
	api, token, err := serverFor("encryption-passwords generate")
	if err != nil {
		return err
	}
	known, err := api.EncryptionPasswords(ctx, token)
	if err != nil {
		return msg.Err.T("encpass.server_needed", "this needs the Server, which could not be reached: {err}", "err", err)
	}
	in := bufio.NewReader(os.Stdin)
	var active []wire.EncryptionPassword
	for _, p := range known {
		if !p.Deactivated {
			active = append(active, p)
		}
	}
	// As few as possible: every password is one more secret to copy and keep.
	if len(active) > 0 && !*yes {
		fmt.Fprintln(os.Stderr, msg.T("encpass.generate.existing", "This Organization already uses these Encryption passwords:"))
		for _, p := range active {
			fmt.Fprintf(os.Stderr, "  %s  %s\n", keyshare.Short(p.Fingerprint), p.Name)
		}
		fmt.Fprintln(os.Stderr, msg.T("encpass.generate.existing_hint", "To share keys with the Agents that have one of them, add it to this host instead, with \"sudo {agentCommand} encryption-passwords add\"."))
		if !confirm(msg.T("encpass.generate.confirm", "Generate another one anyway? [y/N] ")) {
			return msg.Err.T("encpass.generate.declined", "Nothing generated.")
		}
	}
	if *name == "" {
		fmt.Fprint(os.Stderr, msg.T("encpass.generate.name_prompt", "Name of the new Encryption password (letters, digits and hyphens): "))
		line, err := termio.ReadLine(in)
		if err != nil {
			return msg.Err.T("encpass.generate.no_name", "a name is required: give one with --name")
		}
		*name = strings.TrimSpace(line)
	}
	if !nameRule.MatchString(*name) {
		return msg.Err.T("encpass.generate.bad_name", "\"{name}\" is not a valid name: use 1 to 63 letters, digits and hyphens", "name", *name)
	}
	for _, p := range known {
		if strings.EqualFold(p.Name, *name) {
			return msg.Err.T("encpass.generate.name_taken", "the Organization already has an Encryption password named \"{name}\"", "name", p.Name)
		}
	}
	password, fp, err := keyshare.Generate()
	if err != nil {
		return err
	}
	// Recorded before it is stored, so a password on this host always has a
	// name on the Server.
	recorded, err := api.RegisterEncryptionPassword(ctx, token, wire.EncryptionPasswordRegistration{Fingerprint: fp, Name: *name})
	if err != nil {
		return err
	}
	if _, err := keyshare.Save(password); err != nil {
		return err
	}
	fmt.Println(msg.T("encpass.generate.done", "Encryption password \"{name}\" generated and stored on this host:", "name", recorded.Name))
	fmt.Println()
	fmt.Println("  " + password)
	fmt.Println()
	fmt.Println(msg.T("encpass.fingerprint_line", "fingerprint  {fingerprint}", "fingerprint", keyshare.Short(fp)))
	fmt.Println(msg.T("encpass.generate.next", "Add it to every other Agent that is to share keys with this one, with \"sudo {agentCommand} encryption-passwords add\". The Server never receives it, so keep a copy somewhere safe: it cannot be recovered from {product}."))
	reportNow(ctx, api, token)
	return nil
}

func cmdEncPassAdd(ctx context.Context, args []string) error {
	fs, file := encPassAddFlags()
	_ = fs.Parse(args)
	api, token, err := serverFor("encryption-passwords add")
	if err != nil {
		return err
	}
	known, err := api.EncryptionPasswords(ctx, token)
	if err != nil {
		return msg.Err.T("encpass.server_needed", "this needs the Server, which could not be reached: {err}", "err", err)
	}
	typed, err := readPassword(*file)
	if err != nil {
		return err
	}
	held, err := keyshare.List()
	if err != nil {
		return err
	}
	password, _, err := keyshare.Parse(typed)
	if err != nil {
		// The fingerprint of one this host already has: what was wanted is
		// already done, which matters more than how it was asked.
		if m := keyshare.Matching(typed, held); len(m) == 1 {
			fmt.Println(alreadyHeld(m[0], knownBy(known, m[0])))
			return nil
		}
		return notAPassword(typed, known)
	}
	fp := keyshare.Fingerprint(password)
	match := knownBy(known, fp)
	if slices.Contains(held, fp) {
		fmt.Println(alreadyHeld(fp, match))
		return nil
	}
	if match == nil {
		return msg.Err.T("encpass.add.unknown", "the Organization has no Encryption password with the fingerprint {fingerprint}; generate one with \"sudo {agentCommand} encryption-passwords generate\", or copy it from an Agent that has it", "fingerprint", keyshare.Short(fp))
	}
	if match.Deactivated {
		return msg.Err.T("encpass.add.deactivated", "\"{name}\" is deactivated in the web console, so no key is shared with it; reactivate it there first", "name", match.Name)
	}
	if _, err := keyshare.Save(password); err != nil {
		return err
	}
	fmt.Println(msg.T("encpass.add.done", "Added \"{name}\" ({fingerprint}). The keys shared with it reach this host within a few minutes.", "name", match.Name, "fingerprint", keyshare.Short(fp)))
	reportNow(ctx, api, token)
	return nil
}

// notAPassword says what was typed instead of a password, naming the
// Encryption password when it looks like one's fingerprint, the likeliest
// mistake, since the web console shows fingerprints everywhere.
func notAPassword(typed string, known []wire.EncryptionPassword) error {
	fps := make([]string, len(known))
	for i, p := range known {
		fps[i] = p.Fingerprint
	}
	if m := keyshare.Matching(typed, fps); len(m) == 1 {
		for _, p := range known {
			if p.Fingerprint == m[0] {
				return msg.Err.T("encpass.add.fingerprint_given", "that is the fingerprint of \"{name}\", not the password: add expects the secret that \"generate\" or \"show\" displays, which starts with {prefix}", "name", p.Name, "prefix", wire.EncryptionPasswordPrefix)
			}
		}
	}
	return msg.Err.T("encpass.not_a_password", "that is not an Encryption password, which starts with {prefix}", "prefix", wire.EncryptionPasswordPrefix)
}

// knownBy is the Server's record of the Encryption password, nil when it has
// none.
func knownBy(known []wire.EncryptionPassword, fp string) *wire.EncryptionPassword {
	for i := range known {
		if known[i].Fingerprint == fp {
			return &known[i]
		}
	}
	return nil
}

// alreadyHeld says this host already has the Encryption password, by name when
// the Server knows it.
func alreadyHeld(fp string, known *wire.EncryptionPassword) string {
	if known != nil {
		return msg.T("encpass.add.already_named", "This host already has \"{name}\" ({fingerprint}); there is nothing to add.", "name", known.Name, "fingerprint", keyshare.Short(fp))
	}
	return msg.T("encpass.add.already", "This host already has the Encryption password {fingerprint}; there is nothing to add.", "fingerprint", keyshare.Short(fp))
}

func cmdEncPassShow(ctx context.Context, args []string) error {
	fs := encPassShowFlags()
	_ = fs.Parse(args)
	fp, names, err := choose(ctx, "encryption-passwords show", fs.Arg(0))
	if err != nil {
		return err
	}
	password, err := keyshare.Load(fp)
	if err != nil {
		return err
	}
	fmt.Println(describe(fp, names))
	fmt.Println()
	fmt.Println("  " + password)
	return nil
}

func cmdEncPassList(ctx context.Context, args []string) error {
	fs := encPassListFlags()
	_ = fs.Parse(args)
	fps, err := keyshare.List()
	if err != nil {
		return err
	}
	if len(fps) == 0 {
		fmt.Println(msg.T("encpass.list.empty", "No Encryption passwords on this host."))
		return nil
	}
	names := namesFromServer(ctx)
	for _, fp := range fps {
		fmt.Println(describe(fp, names))
	}
	return nil
}

func cmdEncPassRemove(ctx context.Context, args []string) error {
	fs, byPassword, file, yes := encPassRemoveFlags()
	_ = fs.Parse(args)
	var fp string
	var names map[string]wire.EncryptionPassword
	if *byPassword || *file != "" {
		typed, err := readPassword(*file)
		if err != nil {
			return err
		}
		password, _, err := keyshare.Parse(typed)
		if err != nil {
			return msg.Err.T("encpass.not_a_password", "that is not an Encryption password, which starts with {prefix}", "prefix", wire.EncryptionPasswordPrefix)
		}
		fp = keyshare.Fingerprint(password)
		if _, err := keyshare.Load(fp); err != nil {
			return msg.Err.T("encpass.remove.not_here", "this host does not have that Encryption password")
		}
		names = namesFromServer(ctx)
	} else {
		var err error
		if fp, names, err = choose(ctx, "encryption-passwords remove", fs.Arg(0)); err != nil {
			return err
		}
	}
	if !*yes {
		fmt.Fprintln(os.Stderr, msg.T("encpass.remove.warning", "Removing {password} from this host. The keys it already received with it stay in its keystore; no more arrive.", "password", describe(fp, names)))
		if !confirm(msg.T("encpass.remove.confirm", "Remove it? [y/N] ")) {
			return msg.Err.T("encpass.remove.declined", "Nothing removed.")
		}
	}
	if err := keyshare.Remove(fp); err != nil {
		return err
	}
	fmt.Println(msg.T("encpass.remove.done", "Removed."))
	if api, token, err := serverFor("encryption-passwords remove"); err == nil {
		reportNow(ctx, api, token)
	}
	return nil
}

// choose resolves the password a command names, by a fingerprint whole or
// shortened, or by asking among those on this host when it names none.
func choose(ctx context.Context, cmd, typed string) (string, map[string]wire.EncryptionPassword, error) {
	fps, err := keyshare.List()
	if err != nil {
		return "", nil, stateError(cmd, err)
	}
	if len(fps) == 0 {
		return "", nil, msg.Err.T("encpass.list.empty_error", "there are no Encryption passwords on this host")
	}
	names := namesFromServer(ctx)
	if typed != "" {
		m := keyshare.Matching(typed, fps)
		switch len(m) {
		case 1:
			return m[0], names, nil
		case 0:
			return "", nil, msg.Err.T("encpass.no_match", "no Encryption password on this host has a fingerprint starting with \"{typed}\"", "typed", typed)
		default:
			return "", nil, msg.Err.T("encpass.ambiguous", "several Encryption passwords on this host have a fingerprint starting with \"{typed}\"; give more of it", "typed", typed)
		}
	}
	for i, fp := range fps {
		fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, describe(fp, names))
	}
	fmt.Fprint(os.Stderr, msg.T("encpass.choose", "Which one? [1-{n}] ", "n", len(fps)))
	line, err := termio.ReadLine(bufio.NewReader(os.Stdin))
	if err != nil {
		return "", nil, msg.Err.T("encpass.choose_none", "no choice made; name it by its fingerprint")
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > len(fps) {
		return "", nil, msg.Err.T("encpass.choose_bad", "\"{answer}\" is not one of the numbers listed", "answer", strings.TrimSpace(line))
	}
	return fps[n-1], names, nil
}

// describe is one password as every command lists it: its short fingerprint
// and its name, which only the Server knows.
func describe(fp string, names map[string]wire.EncryptionPassword) string {
	short := keyshare.Short(fp)
	if names == nil {
		return short + "  " + msg.T("encpass.name_unknown", "Name unknown - Server unavailable")
	}
	p, ok := names[fp]
	switch {
	case !ok:
		return short + "  " + msg.T("encpass.name_unrecorded", "Not known to the Server")
	case p.Deactivated:
		return short + "  " + msg.T("encpass.name_deactivated", "{name} (deactivated)", "name", p.Name)
	}
	return short + "  " + p.Name
}

// namesFromServer is the Organization's passwords by fingerprint, or nil when
// the Server cannot be asked, which the commands that work without it say.
func namesFromServer(ctx context.Context) map[string]wire.EncryptionPassword {
	api, token, err := serverFor("")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	known, err := api.EncryptionPasswords(ctx, token)
	if err != nil {
		return nil
	}
	out := make(map[string]wire.EncryptionPassword, len(known))
	for _, p := range known {
		out[p.Fingerprint] = p
	}
	return out
}

// readPassword reads a password from file, or else from a prompt, so it never
// appears in a command line or a shell's history. The prompt echoes it as
// typed: `encryption-passwords show` prints it anyway, and seeing a pasted
// password lets the person check it arrived whole.
func readPassword(file string) (string, error) {
	if file != "" {
		body, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return string(body), nil
	}
	fmt.Fprint(os.Stderr, msg.T("encpass.prompt", "Encryption password (it starts with {prefix}): ", "prefix", wire.EncryptionPasswordPrefix))
	line, err := termio.ReadLine(bufio.NewReader(os.Stdin))
	if err != nil && line == "" {
		return "", msg.Err.T("encpass.prompt_none", "no password given: type it at the prompt or give --file")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func serverFor(cmd string) (*serverapi.Client, string, error) {
	cfg, err := identity.LoadConfig()
	if err != nil {
		return nil, "", stateError(cmd, err)
	}
	token, err := identity.LoadToken()
	if err != nil {
		return nil, "", stateError(cmd, err)
	}
	api, err := serverapi.New(cfg.ServerURL)
	if err != nil {
		return nil, "", err
	}
	return api, token, nil
}

// reportNow sends the inventory at once, so the web console shows the change
// within a round trip. Best effort: the service reports it on its next
// check-in anyway.
func reportNow(ctx context.Context, api *serverapi.Client, token string) {
	inv, err := inventory.Collect(ctx, pluginmgr.New(api, agentLogger()))
	if err == nil {
		err = api.ReportInventory(ctx, token, inv)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, msg.T("encpass.not_reported", "Not reported to the Server yet ({err}); the service reports it on its next check-in.", "err", err))
	}
}
