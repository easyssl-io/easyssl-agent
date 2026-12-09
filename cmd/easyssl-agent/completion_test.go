package main

import (
	"sort"
	"strings"
	"testing"
)

// Completion offers what the CLI takes: every command with flag definitions is
// a command in commandTree, every command there has its flags or is one of the
// few that parse none of their own, and the usage line names the same top-level
// commands.
func TestCommandTreeMatchesTheCommands(t *testing.T) {
	var leaves []string
	var walk func(path string)
	walk = func(path string) {
		for _, w := range commandTree[path] {
			p := strings.TrimSpace(path + " " + w)
			if _, group := commandTree[p]; group {
				walk(p)
			} else {
				leaves = append(leaves, p)
			}
		}
	}
	walk("")
	var noFlags []string
	inTree := map[string]bool{}
	for _, l := range leaves {
		inTree[l] = true
		if _, ok := commandFlags[l]; !ok {
			noFlags = append(noFlags, l)
		}
	}
	for c := range commandFlags {
		if !inTree[c] {
			t.Errorf("%q is in commandFlags but not in commandTree", c)
		}
	}
	sort.Strings(noFlags)
	if got, want := strings.Join(noFlags, ","), "completion bash,completion fish,completion zsh,help,version"; got != want {
		t.Errorf("commands without a commandFlags entry: %s, want %s", got, want)
	}
	usage := usageText()
	for _, w := range commandTree[""] {
		if w != "help" && !strings.Contains(usage, w) {
			t.Errorf("the usage line does not name %q", w)
		}
	}
	if flags := completionTree().Flags["register"]; !strings.Contains(strings.Join(flags, " "), "--completion") {
		t.Errorf("register's flags %q lack --completion", flags)
	}
}

func TestCompletionInstallNeedsRootAndPrintingDoesNot(t *testing.T) {
	if rootPreflight([]string{"completion", "install"}, 1000) == nil {
		t.Error("completion install ran without root")
	}
	if err := rootPreflight([]string{"completion", "bash"}, 1000); err != nil {
		t.Errorf("completion bash refused: %v", err)
	}
}
