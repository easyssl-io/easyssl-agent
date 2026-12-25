package service

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// Apart is the command that runs the installed Agent's `args` so that it
// outlives a restart of the service, for the service to start an update that
// restarts it. systemd ends everything in the unit's control group when it
// stops the unit, so there it runs in a scope of its own, which `systemd-run
// --scope` makes and then becomes; the other init systems signal the service's
// process alone, and a session of its own is enough. Either way it inherits
// this process's environment, proxy settings included, less systemd's
// notification socket, and speaks English, as the service's log does.
func Apart(args ...string) *exec.Cmd {
	argv := append([]string{brand.BinaryPath()}, args...)
	if b, err := Detect(); err == nil && b.Init == "systemd" {
		// No --unit: a fixed name would be refused while a leftover holds it.
		argv = append([]string{"systemd-run", "--scope", "--description=" + brand.Product() + " Agent update", "--"}, argv...)
	}
	// #nosec G204 -- fixed programs, with arguments this Agent chose.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	for _, v := range os.Environ() {
		switch name, _, _ := strings.Cut(v, "="); name {
		case "NOTIFY_SOCKET", wire.EnvAgentLang, wire.EarlierEnv(wire.EnvAgentLang):
		default:
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, wire.EnvAgentLang+"=en")
	return cmd
}
