package pluginstop

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func start(t *testing.T, script string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	Prepare(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, &out
}

// waitFor returns once the file exists, so a stop is not sent before the
// script has set its trap.
func waitFor(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("%s never appeared", path)
}

func TestFinishedRunIsLeftAlone(t *testing.T) {
	cmd, out := start(t, "echo done")
	got, err := Wait(context.Background(), cmd)
	if got != Finished || err != nil || out.String() != "done\n" {
		t.Fatalf("Wait = %v, %v, output %q", got, err, out.String())
	}
}

// A Plugin asked to stop gets to finish what it does on SIGTERM.
func TestStopLetsThePluginPutThingsBack(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	cmd, out := start(t, "trap 'echo put back; exit 1' TERM; touch "+ready+"; sleep 30 & wait")
	waitFor(t, ready)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Wait(ctx, cmd)
	if got != Stopped || err == nil || out.String() != "put back\n" {
		t.Fatalf("Wait = %v, %v, output %q; want Stopped after the trap ran", got, err, out.String())
	}
}

// A Plugin that stops as asked may leave behind a script it was running, which
// must not go on changing the host once the run is over.
func TestStopEndsWhatThePluginLeftRunning(t *testing.T) {
	dir := t.TempDir()
	ready, marker := filepath.Join(dir, "ready"), filepath.Join(dir, "marker")
	cmd, _ := start(t, "trap 'exit 1' TERM; (trap '' TERM; sleep 1; touch "+marker+") >/dev/null 2>&1 & touch "+ready+"; wait")
	waitFor(t, ready)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if got, err := Wait(ctx, cmd); got != Stopped || err == nil {
		t.Fatalf("Wait = %v, %v, want Stopped", got, err)
	}
	if took := time.Since(started); took > 900*time.Millisecond {
		t.Fatalf("Wait took %s: it waited for the script instead of ending it", took)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the script the Plugin left running changed the host after the run was over")
	}
}

// What a Plugin leaves running when it finishes by itself is its own affair.
func TestFinishedRunKeepsWhatItStarted(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	cmd, _ := start(t, "(sleep 0.3; touch "+marker+") >/dev/null 2>&1 &")
	if got, err := Wait(context.Background(), cmd); got != Finished || err != nil {
		t.Fatalf("Wait = %v, %v, want Finished", got, err)
	}
	waitFor(t, marker)
}

// A Plugin that does not stop within Grace is killed, with what it started.
func TestStopKillsTheGroupAfterGrace(t *testing.T) {
	orig := Grace
	Grace = 200 * time.Millisecond
	t.Cleanup(func() { Grace = orig })
	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	cmd, _ := start(t, "trap '' TERM; sleep 30 & echo $! > "+child+"; wait")
	waitFor(t, child)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, _ := Wait(ctx, cmd)
	if got != Killed {
		t.Fatalf("Wait = %v, want Killed", got)
	}
	b, err := os.ReadFile(child)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the Plugin's child %d outlived it", pid)
		}
	}
}
