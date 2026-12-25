package completion

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
)

var tree = Tree{
	Words:  map[string][]string{"": {"plugin", "version"}, "plugin": {"install", "list"}},
	Values: map[string][]string{"color": {"blue", "red"}},
	Flags:  map[string][]string{"plugin install": {"--yes"}, "plugin list": nil, "version": {"--contract", "--contracts"}},
}

var offerCases = []struct {
	line []string
	want []string
}{
	{[]string{""}, []string{"plugin", "version"}},
	{[]string{"pl"}, []string{"plugin"}},
	{[]string{"plugin", ""}, []string{"install", "list"}},
	{[]string{"plugin", "install", "--"}, []string{"--yes"}},
	// A flag given earlier does not move the path; an argument after the
	// command still gets its flags.
	{[]string{"--x", "plugin", "install", "nginx", ""}, []string{"--yes"}},
	{[]string{"version", "--contract"}, []string{"--contract", "--contracts"}},
	{[]string{"plugin", "list", ""}, nil},
	{[]string{"color", ""}, []string{"blue", "red"}},
	{[]string{"color", "r"}, []string{"red"}},
	{[]string{"color", "red", ""}, nil},
	{[]string{"nothing", ""}, nil},
}

func TestOffersWordsThenFlags(t *testing.T) {
	for _, c := range offerCases {
		if got := tree.Offer(c.line); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%q: got %q, want %q", c.line, got, c.want)
		}
	}
}

// A shell that loaded the script before an update offers the new build's
// commands after it: the script asks the binary each time, passing the words
// up to the cursor, an empty last one included.
func TestAnOpenBashFollowsAnUpdate(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	bin := filepath.Join(t.TempDir(), "agent")
	build := func(answer string) string {
		return "printf '%s\\n' '#!/bin/sh' " + `'printf "%s" "$#:$1:$2:$3:" >&2; echo ` + answer + `' > ` + bin + "; chmod +x " + bin + "\n"
	}
	s, err := Script("bash", bin)
	if err != nil {
		t.Fatal(err)
	}
	tab := "COMP_WORDS=(easyssl-agent plugins ''); COMP_CWORD=2; _easyssl_agent; echo \"${COMPREPLY[*]}\"\n"
	cmd := exec.Command("bash", "--norc", "-c", s+tab+build("old")+tab+build(`"new $# $1 [$3]"`)+tab)
	cmd.Env = []string{"HISTFILE=", "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash: %v\n%s", err, out)
	}
	if want := "\nold\nnew 3 __complete []\n"; string(out) != want {
		t.Errorf("before the Agent is there, with one build, then another: %q, want %q", out, want)
	}
}

func TestZshAndFishScriptsParse(t *testing.T) {
	for shell, args := range map[string][]string{"zsh": {"-n"}, "fish": {"--no-execute"}} {
		if _, err := exec.LookPath(shell); err != nil {
			t.Logf("no %s", shell)
			continue
		}
		s, _ := Script(shell, "/usr/local/bin/easyssl-agent")
		f := filepath.Join(t.TempDir(), "s")
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(shell, append(args, f)...).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", shell, err, out)
		}
	}
}

func TestInstallOnlyWhereTheShellIsPresentThenRefreshAndRemove(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"/usr/share/bash-completion", "/usr/share/zsh/site-functions"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	written, err := Install(root, "/bin/a")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(root, "/usr/share/bash-completion/completions/easyssl-agent"),
		filepath.Join(root, "/usr/share/zsh/site-functions/_easyssl-agent"),
	}
	if !reflect.DeepEqual(written, want) {
		t.Fatalf("written %q, want %q", written, want)
	}

	// Refresh replaces what an earlier build left and adds nothing, even for a
	// shell present now.
	if err := os.MkdirAll(filepath.Join(root, "/usr/share/fish"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(want[0], []byte("an earlier build's list"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Refresh(root, "/bin/a"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(want[0]); !strings.Contains(string(b), "/bin/a "+Subcommand) || strings.Contains(string(b), "earlier") {
		t.Fatalf("not refreshed:\n%s", b)
	}
	if exists(filepath.Join(root, "/usr/share/fish/vendor_completions.d/easyssl-agent.fish")) {
		t.Fatal("refresh added fish")
	}

	removed, err := Remove(root)
	if err != nil || !reflect.DeepEqual(removed, want) {
		t.Fatalf("removed %q (%v), want %q", removed, err, want)
	}
}

func TestInstallWithNoShellCompletionWritesNothing(t *testing.T) {
	written, err := Install(t.TempDir(), "/bin/a")
	if err != nil || len(written) != 0 {
		t.Fatalf("written %q, %v", written, err)
	}
}

// Under a brand the shell function, the command it completes and the file all
// follow the Agent's command.
func TestScriptsFollowTheBrand(t *testing.T) {
	brand.Use(brand.Names{Command: "gossl-agent"})
	t.Cleanup(func() { brand.Use(brand.Names{}) })
	for _, shell := range []string{"bash", "zsh", "fish"} {
		s, err := Script(shell, brand.BinaryPath())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s, "easyssl") || !strings.Contains(s, "gossl-agent") || strings.Contains(s, "{function}") {
			t.Errorf("%s:\n%s", shell, s)
		}
	}
	for _, p := range places() {
		if !strings.Contains(p.name, "gossl-agent") {
			t.Errorf("%s writes %s", p.shell, p.name)
		}
	}
}
