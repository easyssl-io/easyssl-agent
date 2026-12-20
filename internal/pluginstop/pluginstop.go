// Package pluginstop waits for a Plugin operation that changes the host
// (`deploy`, `relocate`) and, when it must end early, stops it as the
// contract's OpDeploy says: SIGTERM to the Plugin alone, Grace for it to put
// back what it changed, and only then SIGKILL to its whole process group, which
// is also what ends a script the Plugin left running when it stopped sooner.
// Killing the group at once, as for `describe` and `discover`, which change
// nothing, could leave a configuration half changed.
package pluginstop

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

// Grace is the contract's 30 seconds; a variable so tests can shorten it.
var Grace = 30 * time.Second

// Outcome is how the run ended.
type Outcome int

const (
	// Finished is a Plugin that exited before ctx ended.
	Finished Outcome = iota
	// Stopped is a Plugin that exited within Grace of being asked to stop.
	// Whatever it left running was killed.
	Stopped
	// Killed is a Plugin that did not, so it and everything in its group was
	// killed: what it was changing may be left half done.
	Killed
)

// Prepare puts cmd in a process group of its own, which the kill reaches
// whole: a reload the Plugin started does not outlive it.
func Prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// Wait waits for cmd, started after Prepare, and returns cmd.Wait's error. Once
// ctx has ended, nothing the Plugin started in its group outlives the return:
// the caller then reports the run and lets the next one at the host.
func Wait(ctx context.Context, cmd *exec.Cmd) (Outcome, error) {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return Finished, err
	case <-ctx.Done():
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	grace := time.NewTimer(Grace)
	defer grace.Stop()
	select {
	case err := <-done:
		// The Plugin has put back what it meant to. The group keeps its number
		// while anything is left in it, so this reaches what the Plugin started
		// or, when nothing is left, nothing.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return Stopped, err
	case <-grace.C:
		// Negative pid signals the group, while the Plugin, its leader, is
		// still unreaped and its pid cannot name another process.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return Killed, <-done
	}
}
