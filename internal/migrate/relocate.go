package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/pluginstop"
	"github.com/easyssl-io/easyssl-agent/internal/plugintrace"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
)

// relocateTimeout bounds one `relocate`, which tests and reloads a web server
// as a Deployment does, under the same bound.
const relocateTimeout = 10 * time.Minute

// killed is a `relocate` that did not stop within pluginstop.Grace of being
// asked and was killed, so the lines it was changing may be left changed.
type killed struct{ error }

// runRelocate runs a Plugin's `relocate`: the operation on argv, the request
// on stdin, and an answer in the exit status and what it printed, as deploy
// is run. A timeout or Ctrl+C stops it as pluginstop says, so it can put
// back what it changed. stderr is the Plugin's diagnostics, shown only when
// it failed, since then they may be all there is to go on.
func runRelocate(ctx context.Context, path string, req plugincontract.RelocateRequest, logger *slog.Logger) (string, int, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return "", -1, err
	}
	rctx, cancel := context.WithTimeout(ctx, relocateTimeout)
	defer cancel()
	// #nosec G204 -- path comes from this Agent's own Plugin directory, and the
	// operation is the contract's constant.
	cmd := exec.Command(path, plugincontract.OpRelocate)
	cmd.Stdin = strings.NewReader(string(body))
	// The Plugin speaks the language EASYSSL_LANG names, and `sudo` drops the
	// variable, so the language this run speaks is passed on explicitly.
	cmd.Env = append(os.Environ(), "EASYSSL_LANG="+msg.Language())
	pluginstop.Prepare(cmd)
	cmd.WaitDelay = 5 * time.Second
	captured := &plugintrace.Capture{Max: plugintrace.MaxPluginOutput}
	stdout, stderr := captured.Writer(plugintrace.StreamStdout), captured.Writer(plugintrace.StreamStderr)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	started := time.Now()
	outcome, runErr := pluginstop.Finished, cmd.Start()
	if runErr == nil {
		outcome, runErr = pluginstop.Wait(rctx, cmd)
	}
	stdout.Flush()
	stderr.Flush()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	plugintrace.Record(logger, plugintrace.Exchange{
		Op: plugincontract.OpRelocate, Path: path, Args: []string{plugincontract.OpRelocate},
		Stdin:  body,
		Stdout: []byte(captured.Text(plugintrace.StreamStdout)), Stderr: []byte(captured.Text(plugintrace.StreamStderr)),
		ExitCode: code, Duration: time.Since(started), Err: runErr,
	})
	out := captured.Text(plugintrace.StreamStdout)
	if errors.Is(runErr, exec.ErrWaitDelay) {
		runErr = nil
	}
	if runErr == nil {
		return out, code, nil
	}
	if diag := strings.TrimSpace(captured.Text(plugintrace.StreamStderr)); diag != "" {
		out = strings.TrimRight(out, "\n") + "\n" + diag
	}
	late := ctx.Err() == nil // rctx ended on its own timeout, not the caller's
	switch {
	case outcome == pluginstop.Killed && late:
		return out, code, killed{msg.Err.T("migrate.relocate.killed",
			"it did not finish within {timeout}, nor stop within {grace} of being asked to, so it was killed",
			"timeout", relocateTimeout, "grace", pluginstop.Grace)}
	case outcome == pluginstop.Killed:
		return out, code, killed{msg.Err.T("migrate.relocate.killed_stopping",
			"it did not stop within {grace} of being asked to, so it was killed", "grace", pluginstop.Grace)}
	case outcome == pluginstop.Stopped && code < 0:
		// A signal ended it, as SIGTERM ends a Plugin that does not catch it.
		return out, code, killed{msg.Err.T("migrate.relocate.ended_stopping",
			"it ended when asked to stop, without saying what it put back")}
	case outcome == pluginstop.Stopped && late:
		return out, code, msg.Err.T("migrate.relocate.stopped_late",
			"it did not finish within {timeout}, so it was asked to stop; its output says what it put back", "timeout", relocateTimeout)
	case outcome == pluginstop.Stopped:
		return out, code, msg.Err.T("migrate.relocate.stopped", "it was asked to stop; its output says what it put back")
	case code >= 0:
		return out, code, msg.Err.T("migrate.relocate.exited", "its output says why")
	}
	return out, code, runErr
}
