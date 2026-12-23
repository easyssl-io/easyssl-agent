// Package completion writes the shell completion of `easyssl-agent` for bash,
// zsh and fish: the scripts, made from the commands the CLI dispatches, and
// the files that put them where each shell's own completion looks.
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
	"sort"
	"strings"

	"github.com/easyssl-io/easyssl-agent/internal/atomicfile"
)

// Command is the name the scripts complete.
const Command = "easyssl-agent"

// Tree is what completion offers after each command path: the words of a
// group ("" is the top level), and the flags of a command that runs.
type Tree struct {
	Words map[string][]string
	Flags map[string][]string
}

// Shells are the shells a script is made for.
var Shells = []string{"bash", "zsh", "fish"}

// Script is the completion script for shell, or an error for a shell it has
// none for.
func Script(shell string, t Tree) (string, error) {
	switch shell {
	case "bash":
		return bash(t), nil
	case "zsh":
		return zsh(t), nil
	case "fish":
		return fish(t), nil
	}
	return "", fmt.Errorf("no completion for shell %q", shell)
}

// cases is each path with what it offers, in a stable order: a group's words
// for that path exactly, and a command's flags for that path followed by its
// arguments (leaf true).
type entry struct {
	path    string
	offered []string
	leaf    bool
}

func entries(t Tree) []entry {
	var out []entry
	for p, w := range t.Words {
		out = append(out, entry{p, w, false})
	}
	for p, f := range t.Flags {
		if len(f) > 0 {
			out = append(out, entry{p, f, true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

const header = "# Shell completion for " + Command + ", written by " + Command + ".\n" +
	"# `sudo " + Command + " config completion remove` deletes it.\n"

func bash(t Tree) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(`_easyssl_agent() {
  local cur=${COMP_WORDS[COMP_CWORD]} p="" i w offered=""
  for ((i = 1; i < COMP_CWORD; i++)); do
    w=${COMP_WORDS[i]}
    [[ $w == -* ]] && continue
    p="${p:+$p }$w"
  done
  case "$p" in
`)
	for _, e := range entries(t) {
		pat := fmt.Sprintf("%q", e.path)
		if e.leaf {
			pat += "|" + fmt.Sprintf("%q", e.path+" ") + "*"
		}
		fmt.Fprintf(&b, "    %s) offered=%q ;;\n", pat, strings.Join(e.offered, " "))
	}
	b.WriteString(`  esac
  COMPREPLY=($(compgen -W "$offered" -- "$cur"))
}
complete -F _easyssl_agent ` + Command + "\n")
	return b.String()
}

func zsh(t Tree) string {
	var b strings.Builder
	b.WriteString("#compdef " + Command + "\n" + header)
	// zsh ties "path" to PATH, so the command path is "p".
	b.WriteString(`local p="" w
local -a offered
for w in ${words[2,CURRENT-1]}; do
  [[ $w == -* ]] && continue
  p="${p:+$p }$w"
done
case "$p" in
`)
	for _, e := range entries(t) {
		pat := fmt.Sprintf("%q", e.path)
		if e.leaf {
			pat += "|" + fmt.Sprintf("%q", e.path+" ") + "*"
		}
		fmt.Fprintf(&b, "  %s) offered=(%s) ;;\n", pat, strings.Join(e.offered, " "))
	}
	b.WriteString("esac\ncompadd -a offered\n")
	return b.String()
}

func fish(t Tree) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(`function __easyssl_agent_offered
    set -l p
    for w in (commandline -opc)[2..-1]
        string match -q -- '-*' $w; and continue
        set -a p $w
    end
    switch (string join ' ' $p)
`)
	for _, e := range entries(t) {
		pats := fmt.Sprintf("%q", e.path)
		if e.leaf {
			pats += " " + fmt.Sprintf("%q", e.path+" *")
		}
		fmt.Fprintf(&b, "        case %s\n            printf '%%s\\n' %s\n", pats, strings.Join(e.offered, " "))
	}
	b.WriteString(`    end
end
complete -c ` + Command + ` -f -a '(__easyssl_agent_offered)'
`)
	return b.String()
}

// The directories each shell's own completion reads, under root ("" on a
// host, a temporary directory in tests). A file is written only where the
// shell's completion is present: bash-completion, zsh's vendor directory
// (Debian, Ubuntu) or site-functions (Fedora, RHEL, Arch), fish.
type place struct {
	shell, present, dir, name string
}

var places = []place{
	{"bash", "/usr/share/bash-completion", "/usr/share/bash-completion/completions", Command},
	{"zsh", "/usr/share/zsh/vendor-completions", "/usr/share/zsh/vendor-completions", "_" + Command},
	{"zsh", "/usr/share/zsh/site-functions", "/usr/share/zsh/site-functions", "_" + Command},
	{"fish", "/usr/share/fish", "/usr/share/fish/vendor_completions.d", Command + ".fish"},
}

func (p place) path(root string) string { return filepath.Join(root, p.dir, p.name) }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Install writes a script for each shell whose completion is present under
// root, one file per shell, and returns the files written.
func Install(root string, t Tree) ([]string, error) {
	var written []string
	done := map[string]bool{}
	for _, p := range places {
		if done[p.shell] || !exists(filepath.Join(root, p.present)) {
			continue
		}
		done[p.shell] = true
		if err := write(root, p, t); err != nil {
			return written, err
		}
		written = append(written, p.path(root))
	}
	return written, nil
}

// Refresh rewrites the files already in place with this build's scripts, so
// a command renamed or removed by an update does not linger; it adds none.
func Refresh(root string, t Tree) error {
	var errs []error
	for _, p := range places {
		if !exists(p.path(root)) {
			continue
		}
		if err := write(root, p, t); err != nil {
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
	for _, p := range places {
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

func write(root string, p place, t Tree) error {
	s, err := Script(p.shell, t)
	if err != nil {
		return err
	}
	path := p.path(root)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, []byte(s)) {
		return nil
	}
	return atomicfile.Write(path, []byte(s), 0o644, 0o755)
}
