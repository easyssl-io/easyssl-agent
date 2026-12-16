package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
)

// relocateStopped runs a Plugin script under a context canceled, as Ctrl+C
// cancels it, once the script has created ready.
func relocateStopped(t *testing.T, script string) (string, int, error) {
	t.Helper()
	dir := t.TempDir()
	plugin, ready := filepath.Join(dir, "nginx"), filepath.Join(dir, "ready")
	body := "#!/bin/sh\ncat > /dev/null\n" + strings.ReplaceAll(script, "READY", ready) + "\n"
	if err := os.WriteFile(plugin, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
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
	return runRelocate(ctx, plugin, plugincontract.RelocateRequest{}, nil)
}

// Ctrl+C asks the Plugin to stop and waits for it to put things back.
func TestRunRelocateLetsAStoppedPluginPutThingsBack(t *testing.T) {
	out, status, err := relocateStopped(t, "trap 'echo \"the original configuration is back\"; exit 1' TERM\ntouch READY\nsleep 10 >/dev/null 2>&1 & wait")
	if err == nil || err.Error() != "it was asked to stop; its output says what it put back" || errors.As(err, new(killed)) {
		t.Fatalf("relocate = %q, %d, %v", out, status, err)
	}
	if status != 1 || out != "the original configuration is back\n" {
		t.Fatalf("relocate = %q, %d", out, status)
	}
}

// A Plugin that ends on SIGTERM, as one built before the contract said to
// catch it does, may have left its edits behind.
func TestRunRelocateReportsAPluginEndedBySIGTERMAsHalfDone(t *testing.T) {
	out, status, err := relocateStopped(t, "touch READY\nsleep 10 >/dev/null 2>&1 & wait")
	if !errors.As(err, new(killed)) || status != -1 {
		t.Fatalf("relocate = %q, %d, %v; want it reported as possibly half done", out, status, err)
	}
}

// A killed relocate names, while the Plugin still runs, that the command is
// stopping, and afterwards the lines it may have left changed.
func TestAKilledRelocateListsTheLinesToCheck(t *testing.T) {
	h := host{t: t, root: t.TempDir()}
	_, sum := h.lineage("example.com")
	a := target("/etc/letsencrypt/archive/example.com/fullchain1.pem", "/etc/letsencrypt/archive/example.com/privkey1.pem", sum, nil,
		ref("ssl_certificate", "/etc/nginx/a", 1, "/etc/letsencrypt/live/example.com/fullchain.pem"))
	r := &run{}
	opts := h.options(r, &observer{answers: [][]pluginmgr.Observation{{nginx("0.2.0", a)}}}, "1\ny\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var moved string
	opts.Relocate = func(ctx context.Context, _ pluginmgr.Installed, req plugincontract.RelocateRequest) (string, int, error) {
		moved = req.Moves[0].To
		cancel()
		<-ctx.Done()
		return "testing the configuration\n", -1, killed{errors.New("it was killed")}
	}
	if err := Run(ctx, opts); err == nil {
		t.Fatal("Run succeeded")
	}
	out := r.out.String()
	for _, want := range []string{
		"Stopping: the nginx Plugin has 30s to put back what it changed.\ntesting the configuration\n✗ The nginx Plugin did not change its configuration (exit status -1): it was killed\n",
		"These lines may now name the copies while the web server still serves what it loaded before.",
		"    - `/etc/nginx/a:1` `ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem` → `" + moved + "`\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
