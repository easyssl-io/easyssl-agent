// Package brand is what this host's Agent is called: its command, which is
// also its service's name, and the product its texts name. One build serves
// every brand. The installer says both names, the configuration keeps them,
// and everything a person reads or types is worded with them. The directories
// are the same under every brand.
package brand

import (
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/easyssl-io/easyssl-contract/wire"
)

// Names is one brand. An empty or invalid name reads as easySSL's own.
type Names struct{ Command, Product string }

var active atomic.Pointer[Names]

func init() { Use(Names{}) }

// Use makes n what this process calls the Agent.
func Use(n Names) {
	if !wire.ValidAgentCommand(n.Command) {
		n.Command = wire.DefaultAgentCommand
	}
	if !wire.ValidProductName(n.Product) {
		n.Product = wire.DefaultProductName
	}
	active.Store(&n)
}

func Current() Names { return *active.Load() }

// Branded reports whether the names are not easySSL's own, so a text leaves
// out what would name easySSL: its Server's address, its directories.
func Branded() bool {
	return Current() != Names{Command: wire.DefaultAgentCommand, Product: wire.DefaultProductName}
}

// Command is what a person types to run the Agent.
func Command() string { return Current().Command }

// Product is what the Agent calls the product it belongs to.
func Product() string { return Current().Product }

// BinaryPath is where the Agent is installed.
func BinaryPath() string { return PathOf(Command()) }

// PathOf is where an Agent with that command is installed.
func PathOf(command string) string { return filepath.Join(wire.AgentBinaryDir, command) }

// Executable is the command this process was started as, for a run that
// cannot read the configuration: one without root, or before registering.
// Empty when the file is not named as an Agent.
func Executable() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if name := filepath.Base(exe); wire.ValidAgentCommand(name) {
		return name
	}
	return ""
}
