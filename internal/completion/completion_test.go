package completion

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var tree = Tree{
	Words: map[string][]string{"": {"plugin", "version"}, "plugin": {"install", "list"}},
	Flags: map[string][]string{"plugin install": {"--yes"}, "plugin list": nil, "version": {"--contract", "--contracts"}},
}

// complete runs the bash script on a command line as bash-completion would,
// the cursor on its last word.
func complete(t *testing.T, line ...string) []string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	s, _ := Script("bash", tree)
	words := `"` + strings.Join(line, `" "`) + `"`
	cmd := exec.Command("bash", "--norc", "-c", s+"\nCOMP_WORDS=("+words+"); COMP_CWORD=$((${#COMP_WORDS[@]}-1)); _easyssl_agent; printf '%s\\n' \"${COMPREPLY[@]}\"")
	cmd.Env = []string{"HISTFILE=", "PATH=" + os.Getenv("PATH")}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash: %v", err)
	}
	return strings.Fields(string(out))
}

func TestBashCompletesWordsThenFlags(t *testing.T) {
	cases := []struct {
		line []string
		want []string
	}{
		{[]string{"easyssl-agent", ""}, []string{"plugin", "version"}},
		{[]string{"easyssl-agent", "pl"}, []string{"plugin"}},
		{[]string{"easyssl-agent", "plugin", ""}, []string{"install", "list"}},
		{[]string{"easyssl-agent", "plugin", "install", "--"}, []string{"--yes"}},
		// A flag given earlier does not move the path; an argument after the
		// command still gets its flags.
		{[]string{"easyssl-agent", "--x", "plugin", "install", "nginx", ""}, []string{"--yes"}},
		{[]string{"easyssl-agent", "version", "--contract"}, []string{"--contract", "--contracts"}},
		{[]string{"easyssl-agent", "nothing", ""}, nil},
	}
	for _, c := range cases {
		if got := complete(t, c.line...); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%q: got %q, want %q", c.line, got, c.want)
		}
	}
}

func TestZshAndFishScriptsParse(t *testing.T) {
	for shell, args := range map[string][]string{"zsh": {"-n"}, "fish": {"--no-execute"}} {
		if _, err := exec.LookPath(shell); err != nil {
			t.Logf("no %s", shell)
			continue
		}
		s, _ := Script(shell, tree)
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
	written, err := Install(root, tree)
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

	// Refresh rewrites what is there with the new commands and adds nothing,
	// even for a shell present now.
	if err := os.MkdirAll(filepath.Join(root, "/usr/share/fish"), 0o755); err != nil {
		t.Fatal(err)
	}
	newer := Tree{Words: map[string][]string{"": {"status"}}}
	if err := Refresh(root, newer); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(want[0])
	if !strings.Contains(string(b), `offered="status"`) || strings.Contains(string(b), "plugin") {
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
	written, err := Install(t.TempDir(), tree)
	if err != nil || len(written) != 0 {
		t.Fatalf("written %q, %v", written, err)
	}
}
