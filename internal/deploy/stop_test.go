package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/pluginstop"
	"github.com/easyssl-io/easyssl-agent/internal/plugintrace"
)

// The Agent stopping asks the Plugin to stop, and the Plugin's account of
// what it put back is kept.
func TestAStoppingAgentLetsThePluginPutThingsBack(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command("/bin/sh", "-c", "trap 'echo \"the previous files were put back\"; exit 1' TERM; touch "+ready+"; sleep 10 >/dev/null 2>&1 & wait")
	pluginstop.Prepare(cmd)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(ready); err == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	captured, code, err := runBounded(ctx, cmd)
	if err == nil || err.Error() != "the Agent was stopping, so the Plugin was asked to stop; its output says what it put back" || code != 1 {
		t.Fatalf("runBounded = %d, %v", code, err)
	}
	if got := captured.Text(plugintrace.StreamStdout); got != "the previous files were put back\n" {
		t.Fatalf("stdout %q", got)
	}
}
