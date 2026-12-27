package main

import (
	"context"
	"encoding/json"
	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/flow"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-contract/catalog"
	"github.com/easyssl-io/easyssl-contract/wire"
)

func TestPluginListLineShowsContractAndFullSHA256(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	got := pluginListLine(wire.PluginInventory{ID: "generic-cli", Describe: []byte(`{"contractVersion":"0.2.0","version":"0.0.1"}`), SHA256: digest})
	want := "generic-cli      v0.0.1      contract 0.2.0   sha256:" + digest
	if got != want {
		t.Fatalf("plugin list line = %q, want %q", got, want)
	}
	// A build older than the field names no contract.
	if got := pluginListLine(wire.PluginInventory{ID: "generic-cli", Describe: []byte(`{"version":"0.0.1"}`), SHA256: digest}); !strings.Contains(got, "contract ?") {
		t.Fatalf("no contract: %q", got)
	}
	unobserved := pluginListLine(wire.PluginInventory{ID: "generic-cli", SHA256: digest, Unobserved: true})
	if !strings.Contains(unobserved, "did not answer discover") || !strings.Contains(unobserved, digest) {
		t.Fatalf("unobserved line = %q", unobserved)
	}
}

// A reboot in the middle of a rename starts both services: the new one waits
// for as long as the old one is installed, and only then.
func TestOneAgentRunsAfterARenameCutShort(t *testing.T) {
	for _, c := range []struct {
		name, executable, configured string
		installed, want              bool
	}{
		{"the new service, the old one still installed", "gossl-agent", "easyssl-agent", true, true},
		{"the old service", "easyssl-agent", "easyssl-agent", true, false},
		{"the new service, the old one gone", "gossl-agent", "easyssl-agent", false, false},
		{"renamed", "gossl-agent", "gossl-agent", true, false},
		{"a build under a name of its own", "", "easyssl-agent", true, false},
	} {
		if got := unfinishedRename(c.executable, c.configured, func() bool { return c.installed }); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	left := 3
	if err := waitForRename(context.Background(), time.Millisecond, func() bool { left--; return left > 0 }); err != nil || left != 0 {
		t.Errorf("it stopped waiting with %d left (%v)", left, err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if err := waitForRename(ctx, time.Hour, func() bool { return true }); err == nil {
		t.Error("a service told to stop went on to run")
	}
}

func TestRootPreflightCoversEveryOperationalCommand(t *testing.T) {
	tests := []struct {
		args []string
		cmd  string
	}{
		{[]string{"register", "--server", "https://example.test"}, "register"},
		{[]string{"run"}, "run"},
		{[]string{"status"}, "status"},
		{[]string{"uninstall", "--yes"}, "uninstall"},
		{[]string{"migrate"}, "migrate"},
		{[]string{"plugins", "catalog"}, "plugins catalog"},
		{[]string{"plugins", "install", "generic-cli"}, "plugins install"},
		{[]string{"plugins", "list"}, "plugins list"},
		{[]string{"plugins", "update"}, "plugins update"},
		{[]string{"encryption-passwords", "generate", "--name", "web"}, "encryption-passwords generate"},
		{[]string{"encryption-passwords", "add"}, "encryption-passwords add"},
		{[]string{"encryption-passwords", "show"}, "encryption-passwords show"},
		{[]string{"encryption-passwords", "list"}, "encryption-passwords list"},
		{[]string{"encryption-passwords", "remove", "3f9a1c2b"}, "encryption-passwords remove"},
		{[]string{"update", "--check"}, "update"},
		{[]string{"config", "language", "es"}, "config language"},
		// A help flag the flag package would not read, after a positional
		// argument, runs the command, so root is still required.
		{[]string{"plugins", "install", "generic-cli", "--help"}, "plugins install"},
		// --help as a flag's value is that value, not a request for help.
		{[]string{"register", "--server", "--help"}, "register"},
	}
	for _, tt := range tests {
		t.Run(tt.cmd, func(t *testing.T) {
			err := rootPreflight(tt.args, 1000)
			if err == nil {
				t.Fatal("non-root preflight returned no error")
			}
			if tt.cmd == "register" {
				return
			}
			want := "this command requires root; re-run as root with \"sudo easyssl-agent " + tt.cmd + "\""
			if err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
		})
	}
}

// Every root-only command has its flags here, or its help would need root.
func TestEveryRootCommandHasItsFlags(t *testing.T) {
	for _, args := range [][]string{{"register"}, {"run"}, {"status"}, {"update"}, {"uninstall"}, {"migrate"}, {"config", "language"},
		{"plugins", "catalog"}, {"plugins", "install"}, {"plugins", "list"}, {"plugins", "update"}} {
		cmd := rootCommand(args)
		if _, ok := commandFlags[cmd]; !ok {
			t.Errorf("%q has no entry in commandFlags", cmd)
		}
	}
}

func TestRootPreflightAllowsRootAndNonOperationalCommands(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		euid int
	}{
		{"root", []string{"plugins", "install", "generic-cli"}, 0},
		{"help", []string{"help"}, 1000},
		{"unknown", []string{"unknown"}, 1000},
		{"plugin usage", []string{"plugins"}, 1000},
		{"unknown plugin command", []string{"plugins", "unknown"}, 1000},
		{"a command's help", []string{"config", "language", "-help"}, 1000},
		{"a plugin command's help", []string{"plugins", "install", "--help"}, 1000},
		{"help after a flag", []string{"update", "--check", "-h"}, 1000},
		{"help after a flag's value", []string{"register", "--server", "https://example.test", "--help"}, 1000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := rootPreflight(tt.args, tt.euid); err != nil {
				t.Fatalf("preflight = %v, want no error", err)
			}
		})
	}
}

// A `register` refused before it reaches the registration wrote nothing, so it
// must read as unchanged: the install script puts the replaced build back only
// then.
func TestRegisterRefusedFlagsAreUnchanged(t *testing.T) {
	for _, args := range [][]string{{"--no-such-flag"}, {}} {
		if err := cmdRegister(context.Background(), args); !flow.Unchanged(err) {
			t.Errorf("register %v = %v, want an unchanged error", args, err)
		}
	}
	if err := cmdRegister(context.Background(), []string{"--help"}); err != nil {
		t.Errorf("register --help = %v, want nil", err)
	}
}

// A Server that no longer speaks this Agent's contract version is not a Server
// that cannot be reached: status says it refuses the Agent and what to do.
func TestStatusNamesAContractRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Code: wire.CodeContractUnsupported, Message: "this Server speaks contract version 0.3.0"})
	}))
	defer srv.Close()
	detail, _ := serverState(identity.Config{ServerURL: srv.URL}, "token", nil)
	if !strings.HasPrefix(detail, "refused (the Server answered, but no longer speaks this Agent's contract "+wire.ContractVersion) {
		t.Fatalf("status = %q", detail)
	}
}

// What `version --contracts` prints is what this build's contract check lets
// through, so a newer Agent's answer can be trusted by the one it replaces.
func TestAcceptedContractsAreWhatCompatibleAccepts(t *testing.T) {
	got := pluginmgr.AcceptedContracts()
	if len(got) == 0 {
		t.Fatal("no accepted contracts")
	}
	for _, breaking := range got {
		if !plugincontract.Compatible(breaking + ".0") {
			t.Errorf("%s.0 is listed but not Compatible", breaking)
		}
	}
	current, _ := plugincontract.BreakingVersion(plugincontract.ContractVersion)
	if got[0] != current {
		t.Errorf("first = %s, want this build's own %s", got[0], current)
	}
}

// A catalog entry heads with its version and contract, not with its party,
// which "by <publisher>" below already says.
func TestCatalogEntryLineShowsTheContractAndNotTheParty(t *testing.T) {
	got := catalogEntryLine(catalog.Plugin{ID: "nginx", Version: "0.2.0", ContractVersion: "0.2.0", Party: catalog.PartyFirst})
	if want := "nginx            v0.2.0      contract 0.2.0"; got != want {
		t.Fatalf("catalog line = %q, want %q", got, want)
	}
	if got := catalogEntryLine(catalog.Plugin{ID: "nginx", Version: "0.2.0"}); strings.Contains(got, "contract") {
		t.Fatalf("no contract: %q", got)
	}
}

// A command's help says how to call it and what it does, and lists flags
// under a heading only when there are some: `language -help` once printed
// a heading and nothing under it.
func TestHelpSaysWhatTheCommandDoes(t *testing.T) {
	help := func(withFlag bool) string {
		fs := newFlagSet("x", "usage: easyssl-agent x [<arg>]", "Does x.")
		if withFlag {
			fs.Bool("yes", false, "skip the prompt")
		}
		var b strings.Builder
		fs.SetOutput(&b)
		fs.Usage()
		return b.String()
	}
	if got := help(false); got != "usage: easyssl-agent x [<arg>]\nDoes x.\n" {
		t.Errorf("help without flags = %q, want the usage and the summary alone", got)
	}
	if got := help(true); !strings.HasPrefix(got, "usage: easyssl-agent x [<arg>]\nDoes x.\n\nFlags:\n") || !strings.Contains(got, "-yes") {
		t.Errorf("help with a flag = %q, want the usage, the summary, then the flags under their heading", got)
	}
}

// The `update` of a released Agent finishes by running this build's `plugin
// update --yes`, with the update lock's variable set. The old names are gone
// for everyone else.
func TestOnlyAnOlderUpdateReachesPluginUpdate(t *testing.T) {
	old := []string{"plugin", "update", "--yes"}
	if got := strings.Join(calledByOlderUpdate(old, true), " "); got != "plugins update --yes" {
		t.Errorf("from an older update: %q", got)
	}
	if got := strings.Join(calledByOlderUpdate(old, false), " "); got != "plugin update --yes" {
		t.Errorf("typed: %q, want it left unknown", got)
	}
	if got := calledByOlderUpdate([]string{"plugin", "install", "nginx"}, true); got[0] != "plugin" {
		t.Errorf("another old command was accepted: %q", got)
	}
}

// Each group answers a request for its help, needing no root, instead of
// calling the flag an unknown command.
func TestGroupsAnswerHelp(t *testing.T) {
	for _, group := range [][]string{{"plugins"}, {"encryption-passwords"}, {"config"}, {"config", "completion"}} {
		args := append(group, "--help")
		if err := rootPreflight(args, 1000); err != nil {
			t.Errorf("%v refused: %v", args, err)
		}
	}
	ctx, help := context.Background(), []string{"--help"}
	for name, err := range map[string]error{
		"plugins":              cmdPlugins(ctx, help),
		"encryption-passwords": cmdEncryptionPassword(ctx, help),
		"config":               cmdConfig(help),
		"config completion":    cmdConfig([]string{"completion", "--help"}),
	} {
		if err != nil {
			t.Errorf("%s --help = %v", name, err)
		}
	}
}

// The help names the codes: without them a reader has nothing to type.
func TestLanguageHelpAndCompletionNameTheCodes(t *testing.T) {
	var b strings.Builder
	fs := languageFlags()
	fs.SetOutput(&b)
	fs.Usage()
	offered := strings.Join(completionTree().Offer([]string{"config", "language", ""}), " ")
	for _, l := range l10n.Supported() {
		if !strings.Contains(b.String(), msg.Describe(l)) {
			t.Errorf("the help lacks %s:\n%s", msg.Describe(l), b.String())
		}
		if !strings.Contains(offered, l) {
			t.Errorf("completion lacks %s: %q", l, offered)
		}
	}
}

// `update --auto` is the service's: it parses, and neither the help nor the
// completion offers it.
func TestUpdateAutoIsHidden(t *testing.T) {
	var b strings.Builder
	fs, _, _, _, auto := updateFlags()
	fs.SetOutput(&b)
	fs.Usage()
	if strings.Contains(b.String(), "-auto") || !strings.Contains(b.String(), "-check") {
		t.Errorf("help:\n%s", b.String())
	}
	if got := strings.Join(completionTree().Offer([]string{"update", "--"}), " "); got != "--agent-only --check --yes" {
		t.Errorf("completion offers %q", got)
	}
	if err := fs.Parse([]string{"--auto"}); err != nil || !*auto {
		t.Errorf("--auto = %v, %v", *auto, err)
	}
}

// Enter agrees only where the question says so, and a closed input never does.
func TestAgreed(t *testing.T) {
	for _, c := range []struct {
		typed             string
		byDefault, answer bool
	}{
		{"\n", true, true}, {"\n", false, false}, {"y\n", true, true}, {"y\n", false, true},
		{"n\n", true, false}, {"what\n", true, false}, {"", true, false}, {"", false, false},
	} {
		if got := agreed("", strings.NewReader(c.typed), c.byDefault); got != c.answer {
			t.Errorf("agreed(%q, %v) = %v, want %v", c.typed, c.byDefault, got, c.answer)
		}
	}
}
