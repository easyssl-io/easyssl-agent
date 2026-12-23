package main

import (
	"sort"
	"strings"
	"testing"
)

// Completion offers what the CLI takes: every command with flag definitions is
// a command in commandTree, every command there has its flags or is one of the
// few that parse none of their own, and the help lists the same top-level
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
		if !inTree[c] && c != "run" { // what the service runs, offered to nobody
			t.Errorf("%q is in commandFlags but not in commandTree", c)
		}
	}
	sort.Strings(noFlags)
	if got, want := strings.Join(noFlags, ","), "config completion bash,config completion fish,config completion zsh,help,version"; got != want {
		t.Errorf("commands without a commandFlags entry: %s, want %s", got, want)
	}
	usage := usageText()
	for _, w := range commandTree[""] {
		if !strings.Contains(usage, "\n  "+w+" ") {
			t.Errorf("the help does not list %q", w)
		}
	}
	if strings.Contains(usage, "\n  run") || len(completionTree().Flags["run"]) > 0 {
		t.Error("`run` is offered, though only the service runs it")
	}
	if flags := completionTree().Flags["register"]; !strings.Contains(strings.Join(flags, " "), "--completion") {
		t.Errorf("register's flags %q lack --completion", flags)
	}
}

func TestCompletionInstallNeedsRootAndPrintingDoesNot(t *testing.T) {
	if rootPreflight([]string{"config", "completion", "install"}, 1000) == nil {
		t.Error("completion install ran without root")
	}
	if err := rootPreflight([]string{"config", "completion", "bash"}, 1000); err != nil {
		t.Errorf("completion bash refused: %v", err)
	}
}
