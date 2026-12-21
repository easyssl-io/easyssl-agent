package termio

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadLine(t *testing.T) {
	line, err := ReadLine(bufio.NewReader(strings.NewReader("1\nrest\n")))
	if err != nil || line != "1\n" {
		t.Fatalf("ReadLine = %q, %v", line, err)
	}
}

// helperEnv makes the test binary, run again as a child, block in ReadLine
// the way a prompt does, with SIGINT caught as main catches it. Its value is
// the status SetInterruptStatus is given, "-" for none.
const helperEnv = "TERMIO_READLINE_HELPER"

func TestMain(m *testing.M) {
	if status, ok := os.LookupEnv(helperEnv); ok {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		_ = ctx
		if code, err := strconv.Atoi(status); err == nil {
			SetInterruptStatus(func() int { return code })
		}
		os.Stdout.WriteString("ready\n")
		_, _ = ReadLine(bufio.NewReader(os.Stdin))
		os.Exit(0) // only if Ctrl+C were swallowed and a line arrived
	}
	os.Exit(m.Run())
}

// Ctrl+C at a prompt ends the process by SIGINT even though the program
// catches SIGINT to cancel its work, which is what swallowed it before; or,
// when SetInterruptStatus asks for a status other than 0, with that status.
func TestCtrlCAtAPromptEndsTheProcess(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		wantExit     int // 0: killed by SIGINT
	}{
		{"by default", "-", 0},
		{"with the status asked for", "3", 3},
		{"by SIGINT when the status asked for is 0", "0", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), helperEnv+"="+tc.status)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
				t.Fatalf("helper said %q", line)
			}
			time.Sleep(200 * time.Millisecond) // into the read
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatalf("the helper exited with %v, not ended by Ctrl+C", err)
				}
				ws, ok := exit.Sys().(syscall.WaitStatus)
				if !ok {
					t.Fatalf("no wait status in %v", exit)
				}
				if tc.wantExit == 0 && (!ws.Signaled() || ws.Signal() != syscall.SIGINT) {
					t.Fatalf("the helper ended with %v, not by SIGINT", exit)
				}
				if tc.wantExit != 0 && (ws.Signaled() || ws.ExitStatus() != tc.wantExit) {
					t.Fatalf("the helper ended with %v, want exit status %d", exit, tc.wantExit)
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("Ctrl+C at the prompt was swallowed: the helper is still waiting for a line")
			}
		})
	}
}
