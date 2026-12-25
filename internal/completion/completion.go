// Package completion is the tab completion of the Agent's command for bash, zsh
// and fish: a script for each shell, the files that put them where its own
// completion looks, and what to offer for a command line.
//
// The scripts hold no command. A shell reads its script once and keeps it for
// as long as it is open, so one that listed them went on offering an earlier
// build's after an update. Each Tab instead runs the installed build
// (`Subcommand`), which answers with what it takes.
//
// It completes command words and flags only. Values such as Plugin names or
// Encryption password names live in the Agent's root-only state, which a
// shell's completion, running as the logged-in user, cannot read.
package completion

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/easyssl-io/easyssl-agent/internal/atomicfile"
	"github.com/easyssl-io/easyssl-agent/internal/brand"
)

// Tree is what completion offers after each command path: the words of a
// group ("" is the top level), the values a command's argument takes when they
// are a fixed few, and the flags of a command that runs.
type Tree struct {
	Words  map[string][]string
	Values map[string][]string
	Flags  map[string][]string
}

// Subcommand is what the scripts run on Tab, with the words typed after
// the command up to the cursor, the last one being the word completed,
// which may be empty. Scripts already loaded in open shells call it, so it and
// its arguments stay as they are.
const Subcommand = "__complete"

// Offer is what completes the last of words, sorted as the tree holds them: a
// group's words or an argument's values right after the command, and otherwise
// a command's flags anywhere after it. Flags already given do not count as part of the command.
func (t Tree) Offer(words []string) []string {
	if len(words) == 0 {
		return nil
	}
	last := len(words) - 1
	var path []string
	for _, w := range words[:last] {
		if !strings.HasPrefix(w, "-") {
			path = append(path, w)
		}
	}
	at := strings.Join(path, " ")
	offered, found := t.Words[at]
	if !found {
		offered, found = t.Values[at]
	}
	for n := len(path); !found && n > 0 && offered == nil; n-- {
		offered = t.Flags[strings.Join(path[:n], " ")]
	}
	var out []string
	for _, o := range offered {
		if strings.HasPrefix(o, words[last]) {
			out = append(out, o)
		}
	}
	return out
}

// Script is the completion script for shell, which asks the Agent at binary,
// or an error for a shell it has none for.
func Script(shell, binary string) (string, error) {
	command := brand.Command()
	body, ok := map[string]string{"bash": bash, "zsh": zsh, "fish": fish}[shell]
	if !ok {
		return "", fmt.Errorf("no completion for shell %q", shell)
	}
	return strings.NewReplacer("{command}", command, "{function}", strings.ReplaceAll(command, "-", "_"), "{ask}", binary+" "+Subcommand).Replace(body), nil
}

const header = `# Shell completion for {command}, written by {command}.
# It asks the installed {command} on every Tab, so it needs no change on update.
# ` + "`sudo {command} config completion remove`" + ` deletes it.
`

// What is offered has no spaces or glob characters, so bash may split it. An
// Agent since uninstalled offers nothing and says nothing.
const bash = header + `_{function}() {
  COMPREPLY=($({ask} "${COMP_WORDS[@]:1:COMP_CWORD-1}" "${COMP_WORDS[COMP_CWORD]}" 2>/dev/null))
}
complete -F _{function} {command}
`

const zsh = "#compdef {command}\n" + header + `local -a offered
offered=(${(f)"$({ask} "${(@)words[2,CURRENT-1]}" "$PREFIX" 2>/dev/null)"})
compadd -a offered
`

const fish = header + `function __{function}_offered
    set -l given (commandline -opc)
    set -l cur (commandline -ct)
    {ask} $given[2..-1] "$cur" 2>/dev/null
end
complete -c {command} -f -a '(__{function}_offered)'
`

// The directories each shell's own completion reads, under root ("" on a
// host, a temporary directory in tests). A file is written only where the
// shell's completion is present: bash-completion, zsh's vendor directory
// (Debian, Ubuntu) or site-functions (Fedora, RHEL, Arch), fish.
type place struct {
	shell, present, dir, name string
}

func places() []place {
	command := brand.Command()
	return []place{
		{"bash", "/usr/share/bash-completion", "/usr/share/bash-completion/completions", command},
		{"zsh", "/usr/share/zsh/vendor-completions", "/usr/share/zsh/vendor-completions", "_" + command},
		{"zsh", "/usr/share/zsh/site-functions", "/usr/share/zsh/site-functions", "_" + command},
		{"fish", "/usr/share/fish", "/usr/share/fish/vendor_completions.d", command + ".fish"},
	}
}

func (p place) path(root string) string { return filepath.Join(root, p.dir, p.name) }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Install writes a script for each shell whose completion is present under
// root, one file per shell, and returns the files written.
func Install(root, binary string) ([]string, error) {
	var written []string
	done := map[string]bool{}
	for _, p := range places() {
		if done[p.shell] || !exists(filepath.Join(root, p.present)) {
			continue
		}
		done[p.shell] = true
		if err := write(root, p, binary); err != nil {
			return written, err
		}
		written = append(written, p.path(root))
	}
	return written, nil
}

// Refresh rewrites the files already in place that are not this build's, such
// as those of an Agent before 0.3.0, which listed its commands; it adds none.
func Refresh(root, binary string) error {
	var errs []error
	for _, p := range places() {
		if !exists(p.path(root)) {
			continue
		}
		if err := write(root, p, binary); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Remove deletes every file Install may have written and returns those it
// found.
func Remove(root string) ([]string, error) {
	var removed []string
	var errs []error
	for _, p := range places() {
		err := os.Remove(p.path(root))
		switch {
		case err == nil:
			removed = append(removed, p.path(root))
		case !errors.Is(err, fs.ErrNotExist):
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}

func write(root string, p place, binary string) error {
	s, err := Script(p.shell, binary)
	if err != nil {
		return err
	}
	path := p.path(root)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, []byte(s)) {
		return nil
	}
	return atomicfile.Write(path, []byte(s), 0o644, 0o755)
}
