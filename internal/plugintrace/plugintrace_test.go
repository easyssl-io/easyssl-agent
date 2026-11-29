package plugintrace_test

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/plugintrace"
)

const secretBody = "MIIBSECRETKEYBYTESmustNeverBeReported"

// A typo in a unit file must not stop an Agent from running, so an
// unrecognized level is info rather than an error.
func TestLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "DEBUG": slog.LevelDebug, " debug ": slog.LevelDebug,
		"warn": slog.LevelWarn, "warning": slog.LevelWarn, "error": slog.LevelError,
		"info": slog.LevelInfo, "": slog.LevelInfo, "verbose": slog.LevelInfo,
	} {
		if got := plugintrace.Level(in); got != want {
			t.Errorf("Level(%q) = %v, want %v", in, got, want)
		}
	}
}

func debugLogger() (*slog.Logger, *strings.Builder) {
	var b strings.Builder
	return slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug})), &b
}

// The whole point of the debug level being separate from the trace file: an
// install request carries the private key, and this one is safe to leave on.
func TestRecordRedactsTheKeyItLogs(t *testing.T) {
	logger, out := debugLogger()
	stdin := []byte(`{"certificatePem":"-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----","privateKeyPem":"-----BEGIN PRIVATE KEY-----\n` + secretBody + `\n-----END PRIVATE KEY-----","settings":{"reload":"nginx -s reload"}}`)
	plugintrace.Record(logger, plugintrace.Exchange{
		Op: "install", Path: "/var/lib/easyssl/plugins/generic-cli", Stdin: stdin,
		Stdout: []byte(`{"ok":true,"output":"reloaded"}`), Stderr: []byte("some diagnostic"),
	})
	got := out.String()
	if strings.Contains(got, secretBody) {
		t.Fatalf("the private key reached the log:\n%s", got)
	}
	// Everything else is the reason for logging at all, so it must survive.
	for _, want := range []string{"nginx -s reload", "PUBLIC", "reloaded", "some diagnostic", "install"} {
		if !strings.Contains(got, want) {
			t.Fatalf("the log lost %q:\n%s", want, got)
		}
	}
}

// Silent unless asked. An Agent nobody is debugging must not narrate every
// Deployment into the journal.
func TestRecordSaysNothingBelowDebug(t *testing.T) {
	var b strings.Builder
	logger := slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelInfo}))
	plugintrace.Record(logger, plugintrace.Exchange{Op: "install", Path: "/p", Stdin: []byte("{}")})
	if b.String() != "" {
		t.Fatalf("an info-level Agent logged an exchange:\n%s", b.String())
	}
}

// The second switch, and the reason it is a file rather than the journal: this
// is the verbatim key. The test asserts exactly that, because a trace that
// redacted would have no reason to exist.
func TestTraceWritesTheLiteralBytesToItsOwnFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	t.Setenv(plugintrace.TraceEnv, path)
	logger, _ := debugLogger()
	plugintrace.Record(logger, plugintrace.Exchange{
		Op: "install", Path: "/p",
		Stdin:  []byte("-----BEGIN PRIVATE KEY-----\n" + secretBody + "\n-----END PRIVATE KEY-----"),
		Stdout: []byte(`{"ok":true}`),
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no trace file: %v", err)
	}
	if !strings.Contains(string(raw), secretBody) {
		t.Fatal("the trace redacted the key, which is the one thing it exists to keep")
	}
	if !strings.Contains(string(raw), "WARNING") {
		t.Fatal("the trace file does not warn what is in it")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("trace file mode %o, want 600: it holds private keys", perm)
	}
}

// The format switch exists so a debug session is one `jq` call instead of a
// parser for Go's quoting, so what matters is that the line parses.
func TestHandlerJSONFormatIsParseable(t *testing.T) {
	var b strings.Builder
	slog.New(plugintrace.Handler(&b, "debug", "json")).Debug("plugin exchange", "op", "install")
	var line map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(b.String())), &line); err != nil {
		t.Fatalf("the json format did not produce JSON: %v\n%s", err, b.String())
	}
	if line["op"] != "install" || line["msg"] != "plugin exchange" {
		t.Fatalf("the line lost its fields: %v", line)
	}
}

// Text stays the default: someone reading `journalctl` with no pipeline should
// not have to.
func TestHandlerDefaultsToText(t *testing.T) {
	for _, format := range []string{"", "text", "yaml"} {
		var b strings.Builder
		slog.New(plugintrace.Handler(&b, "debug", format)).Debug("hello", "op", "install")
		if strings.HasPrefix(strings.TrimSpace(b.String()), "{") {
			t.Fatalf("format %q produced JSON: %s", format, b.String())
		}
		if !strings.Contains(b.String(), "op=install") {
			t.Fatalf("format %q is not the text handler: %s", format, b.String())
		}
	}
}

// All three streams are bounded, so the count beside each is the only sign the
// Agent clipped one.
func TestRecordCountsAllThreeStreams(t *testing.T) {
	logger, out := debugLogger()
	plugintrace.Record(logger, plugintrace.Exchange{
		Op: "install", Path: "/p",
		Stdin: []byte("12345"), Stdout: []byte("123"), Stderr: []byte("1234567"),
	})
	for _, want := range []string{"stdin_bytes=5", "stdout_bytes=3", "stderr_bytes=7"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the log is missing %q:\n%s", want, out.String())
		}
	}
}

// A Plugin is arbitrary code and can print without limit, and both operations
// run one, so both hold it to the same bound.
func TestCaptureStopsAtItsBound(t *testing.T) {
	c := &plugintrace.Capture{Max: 10}
	w := c.Writer(plugintrace.StreamStdout)
	if _, err := w.Write([]byte(strings.Repeat("a", 25) + "\n")); err != nil {
		t.Fatal(err)
	}
	// The writer is told everything was accepted: a Plugin must not fail
	// because the Agent stopped keeping its output.
	if _, err := w.Write([]byte("more\n")); err != nil {
		t.Fatal(err)
	}
	if kept := c.Text(plugintrace.StreamStdout); kept != "" {
		t.Fatalf("a line past the bound was kept: %q", kept)
	}
	// And what the Plugin produced is still reported, so a reader can see the
	// text is short because it was cut rather than because that was all.
	if got := c.Produced(plugintrace.StreamStdout); got != 31 {
		t.Fatalf("produced = %d, want 31", got)
	}
}

// The order between the streams is what two buffers could not hold: a message
// on stderr means something different before a line of stdout than after it.
func TestCaptureKeepsTheOrderBetweenStreams(t *testing.T) {
	c := &plugintrace.Capture{Max: plugintrace.MaxPluginOutput}
	out, errw := c.Writer(plugintrace.StreamStdout), c.Writer(plugintrace.StreamStderr)
	// Written in sequence from one goroutine, which is the order the record
	// must show. (Two goroutines are the real case and are inherently
	// approximate; that is stated on Capture and is not testable here.)
	mustWrite(t, out, "starting\n")
	mustWrite(t, errw, "a warning\n")
	mustWrite(t, out, "done\n")

	got := c.Chunks()
	if len(got) != 3 {
		t.Fatalf("consecutive same-stream lines should merge and alternating ones should not: %+v", got)
	}
	want := []plugintrace.Chunk{
		{Stream: "stdout", Text: "starting\n"},
		{Stream: "stderr", Text: "a warning\n"},
		{Stream: "stdout", Text: "done\n"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chunk %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Consecutive lines from one stream are one chunk, so a Plugin that only ever
// writes to stdout produces exactly one rather than one per line.
func TestCaptureMergesConsecutiveLines(t *testing.T) {
	c := &plugintrace.Capture{Max: plugintrace.MaxPluginOutput}
	out := c.Writer(plugintrace.StreamStdout)
	mustWrite(t, out, "one\ntwo\nthree\n")
	got := c.Chunks()
	if len(got) != 1 || got[0].Text != "one\ntwo\nthree\n" {
		t.Fatalf("lines did not merge into one chunk: %+v", got)
	}
}

// A program writing "certif" and then "icate\n" produced one line, and a
// command killed mid-line still wrote something worth reading.
func TestCaptureBuffersLinesAndFlushesTheLast(t *testing.T) {
	c := &plugintrace.Capture{Max: plugintrace.MaxPluginOutput}
	out := c.Writer(plugintrace.StreamStdout)
	mustWrite(t, out, "certif")
	mustWrite(t, out, "icate\nno newline here")
	if got := c.Text(plugintrace.StreamStdout); got != "certificate\n" {
		t.Fatalf("before the flush: %q", got)
	}
	out.Flush()
	if got := c.Text(plugintrace.StreamStdout); got != "certificate\nno newline here\n" {
		t.Fatalf("the unterminated last line was dropped: %q", got)
	}
}

func mustWrite(t *testing.T, w *plugintrace.StreamWriter, s string) {
	t.Helper()
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
}
