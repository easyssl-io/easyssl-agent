// Package plugintrace makes one Plugin invocation legible: what the Agent sent,
// what the Plugin said back, how it exited and how long it took.
//
// None of it is on by default, and the two switches are separate on purpose:
//
//   - EASYSSL_LOG_LEVEL=debug logs every exchange with the private key removed.
//     Safe to leave on, safe on somebody else's host, safe to paste into an
//     issue.
//   - EASYSSL_PLUGIN_TRACE=<path> writes the literal bytes, key included, to
//     that file and nowhere else.
//
// A single switch that did both is the one that gets left on. An install
// request carries privateKeyPem (plugincontract.DeployRequest), so logging the
// exchange verbatim into the journal would put usable private keys somewhere
// that persists, that anyone in `systemd-journal` can read, and that log
// shipping copies off the host. Naming a file for the keys to go into is what
// makes enabling that a decision of its own.
package plugintrace

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-contract/redact"
)

// TraceEnv is the variable naming the file the literal bytes go to. Empty, or
// unset, and nothing is written.
const TraceEnv = "EASYSSL_PLUGIN_TRACE"

// LevelEnv sets the Agent's log level: debug, info, warn or error. Anything
// else, or nothing, leaves it at info.
const LevelEnv = "EASYSSL_LOG_LEVEL"

// FormatEnv chooses between the Agent's two log formats. `json` makes a debug
// session one `jq` call rather than a parser for Go's quoting; anything else
// keeps the text handler, which suits a person reading `journalctl` without a
// pipeline.
const FormatEnv = "EASYSSL_LOG_FORMAT"

// Handler builds the Agent's log handler from the two variables. Everything the
// Agent logs goes through it, so the service and the subcommands cannot end up
// configured differently.
func Handler(w io.Writer, level, format string) slog.Handler {
	opts := &slog.HandlerOptions{Level: Level(level)}
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

// Level reads LevelEnv. Unset or unrecognized is info, deliberately rather than
// an error: a typo in a unit file must not stop an Agent from running.
func Level(v string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Exchange is one run of one Plugin, whole. Every field is optional except Op
// and Path: describe sends no request, and a Plugin that could not be started
// produced no output.
type Exchange struct {
	Op       string
	Path     string
	Args     []string
	Stdin    []byte
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
	Err      error
	// Attrs names what this run was for (the Deployment, the Plugin and its
	// version) in the caller's own terms, since this package knows none of it.
	Attrs []any
}

// Record logs the exchange at debug and, when tracing is on, writes its literal
// bytes to the trace file. Cheap when neither is enabled: the level check comes
// first, and redaction only runs if something will read the result.
func Record(logger *slog.Logger, ex Exchange) {
	writeTrace(logger, ex)
	if logger == nil || !logger.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	attrs := []any{
		"op", ex.Op,
		"path", ex.Path,
		"args", strings.Join(ex.Args, " "),
		"exit", ex.ExitCode,
		"duration", ex.Duration.Round(time.Millisecond).String(),
		"stdin_bytes", len(ex.Stdin),
		"stdout_bytes", len(ex.Stdout),
		// Counted like the other two: all three are bounded, so a body that ends
		// abruptly next to a count that did not stop there is the only sign the Agent
		// clipped it.
		"stderr_bytes", len(ex.Stderr),
	}
	attrs = append(attrs, ex.Attrs...)
	if len(ex.Stdin) > 0 {
		attrs = append(attrs, "stdin", redact.PrivateKeys(string(ex.Stdin)))
	}
	if len(ex.Stdout) > 0 {
		attrs = append(attrs, "stdout", redact.PrivateKeys(string(ex.Stdout)))
	}
	// Not truncated: that is what would hide the line explaining a failure.
	if len(ex.Stderr) > 0 {
		attrs = append(attrs, "stderr", redact.PrivateKeys(string(ex.Stderr)))
	}
	if ex.Err != nil {
		attrs = append(attrs, "err", ex.Err)
	}
	logger.Debug("plugin exchange", attrs...)
}

var (
	traceMu   sync.Mutex
	traceFile *os.File
	traceOnce sync.Once
	traceOff  bool
)

// writeTrace appends the literal exchange to the trace file, opening it on
// first use. A failure to open disables tracing rather than the Agent: this is
// a debugging aid, and a bad path in a unit file must not stop a host working.
func writeTrace(logger *slog.Logger, ex Exchange) {
	path := strings.TrimSpace(os.Getenv(TraceEnv))
	if path == "" {
		return
	}
	traceOnce.Do(func() {
		// 0600 and O_APPEND: this file holds private keys, and a run that
		// truncated the previous one would lose the exchange somebody is
		// comparing against.
		// #nosec G703 -- path is EASYSSL_PLUGIN_TRACE from this process's own
		// environment, which only whoever configures the unit the Agent runs
		// from can set, so there is no boundary for a path to cross.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			if logger != nil {
				logger.Error("plugin trace could not be opened; continuing without it", "path", path, "err", err)
			}
			traceOff = true
			return
		}
		traceFile = f
		fmt.Fprintf(f, "\n=== %s Agent plugin trace, opened %s ===\n"+
			"WARNING: this file contains private keys, verbatim, as they were handed to each\n"+
			"Plugin. It exists because %s is set. Delete it when you are finished.\n\n",
			brand.Product(), time.Now().Format(time.RFC3339), TraceEnv)
		if logger != nil {
			logger.Warn("plugin tracing is on; this writes private keys to a file",
				"path", path, "disable_by", "unsetting "+TraceEnv)
		}
	})
	if traceOff || traceFile == nil {
		return
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	fmt.Fprintf(traceFile, "--- %s  %s %s  exit=%d  %s\n",
		time.Now().Format(time.RFC3339), ex.Path, ex.Op, ex.ExitCode,
		ex.Duration.Round(time.Millisecond))
	for name, b := range map[string][]byte{"stdin": ex.Stdin, "stdout": ex.Stdout, "stderr": ex.Stderr} {
		if len(b) > 0 {
			fmt.Fprintf(traceFile, "%s:\n%s\n", name, b)
		}
	}
	if ex.Err != nil {
		fmt.Fprintf(traceFile, "err: %v\n", ex.Err)
	}
}

// MaxPluginOutput bounds how much of a Plugin's output the Agent will hold. A
// Plugin is arbitrary code and can print without limit, and what reaches the
// Server is truncated to the same bound.
const MaxPluginOutput = 256 << 10

// Capture collects a Plugin's two streams into one ordered, bounded record, so
// a Plugin printing without limit cannot exhaust this Agent's memory.
//
// One record rather than two buffers, because a message on stderr means
// something different before a line of stdout than after it.
//
// The order between the streams is approximate: each is drained by its own
// goroutine, so which of two near-simultaneous lines lands first depends on
// scheduling. Within a stream it is exact. Merging the pipes would order them
// perfectly and lose which was which.
type Capture struct {
	// Max bounds each stream separately, so a flood on one does not push the
	// other out of the record.
	Max int

	mu      sync.Mutex
	chunks  []Chunk
	dropped map[string]int
	kept    map[string]int
}

// Chunk is a run of consecutive lines from one stream. Chunks rather than
// lines, so a Plugin that only ever writes to stdout produces exactly one.
type Chunk struct {
	Stream string
	Text   string
}

// Stream names, matching the wire's.
const (
	StreamStdout = "stdout"
	StreamStderr = "stderr"
)

// Writer returns the io.Writer for one stream, line-buffered: a program writing
// "certif" and then "icate\n" produced one line and is recorded as one.
func (c *Capture) Writer(stream string) *StreamWriter {
	return &StreamWriter{cap: c, stream: stream}
}

// Chunks is the record, oldest first.
func (c *Capture) Chunks() []Chunk {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chunks
}

// Produced is how much the Plugin wrote on one stream, which is not always how
// much was kept.
func (c *Capture) Produced(stream string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kept[stream] + c.dropped[stream]
}

// Text is one stream's kept text on its own, for the debug log, which reports
// the two separately because that is how a reader greps them.
func (c *Capture) Text(stream string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, ch := range c.chunks {
		if ch.Stream == stream {
			b.WriteString(ch.Text)
		}
	}
	return b.String()
}

func (c *Capture) append(stream string, line []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dropped == nil {
		c.dropped, c.kept = map[string]int{}, map[string]int{}
	}
	n := len(line) + 1 // the newline the recorded text carries
	// Once anything has been dropped from a stream, everything after it goes too.
	// Judging each line on its own would let a short line land after a long one
	// was refused, leaving a hole in the middle with nothing saying so; truncation
	// should leave a clean prefix.
	if c.Max > 0 && (c.dropped[stream] > 0 || c.kept[stream]+n > c.Max) {
		c.dropped[stream] += n
		return
	}
	c.kept[stream] += n
	if len(c.chunks) > 0 && c.chunks[len(c.chunks)-1].Stream == stream {
		c.chunks[len(c.chunks)-1].Text += string(line) + "\n"
		return
	}
	c.chunks = append(c.chunks, Chunk{Stream: stream, Text: string(line) + "\n"})
}

type StreamWriter struct {
	cap     *Capture
	stream  string
	partial []byte
	// skipping is set once the line being written has outgrown the bound: the
	// rest of it is counted as dropped, not held, so a Plugin that never writes
	// a newline cannot grow this Agent's memory.
	skipping bool
}

func (w *StreamWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		seg := p
		i := bytes.IndexByte(p, '\n')
		if i >= 0 {
			seg = p[:i]
		}
		if w.skipping {
			w.cap.drop(w.stream, len(seg))
		} else {
			w.partial = append(w.partial, seg...)
			if w.cap.Max > 0 && len(w.partial) > w.cap.Max {
				w.cap.drop(w.stream, len(w.partial))
				w.partial, w.skipping = nil, true
			}
		}
		if i < 0 {
			break
		}
		if w.skipping {
			w.cap.drop(w.stream, 1)
			w.skipping = false
		} else {
			w.cap.append(w.stream, w.partial)
			w.partial = w.partial[:0]
		}
		p = p[i+1:]
	}
	return n, nil
}

// Flush records a trailing line that never got its newline, which is what a
// command killed mid-line leaves behind.
func (w *StreamWriter) Flush() {
	if len(w.partial) > 0 {
		w.cap.append(w.stream, w.partial)
	}
	w.partial, w.skipping = nil, false
}

// drop counts n bytes of a stream as produced and not kept. Like append, it
// ends what is kept of that stream, so the record stays a clean prefix.
func (c *Capture) drop(stream string, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dropped == nil {
		c.dropped, c.kept = map[string]int{}, map[string]int{}
	}
	c.dropped[stream] += n
}
