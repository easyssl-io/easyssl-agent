package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-contract/wire"
)

type fakeServer struct {
	cmds []wire.Command
	acks map[string]string
}

func (f *fakeServer) PendingCommands(context.Context, string) ([]wire.Command, error) {
	return f.cmds, nil
}

func (f *fakeServer) AckCommand(_ context.Context, _, id, status string) error {
	f.acks[id] = status
	return nil
}

// What a handler returns decides what the Server hears: done, unsupported, or
// nothing at all, so the command comes back on the next fetch.
func TestHandlerOutcomeDecidesTheAck(t *testing.T) {
	cases := map[string]struct {
		cmdType string
		err     error
		want    string // "" means not acked
	}{
		"finished":             {wire.CommandDeploy, nil, wire.CommandStatusAcked},
		"may clear":            {wire.CommandDeploy, errors.New("server answered 500"), ""},
		"cannot do":            {wire.CommandRequestCSR, fmt.Errorf("key type %q: %w", "ml-dsa-44", ErrUnsupported), wire.CommandStatusUnsupported},
		"unknown command type": {"rotate_key", nil, wire.CommandStatusUnsupported},
	}
	for name, c := range cases {
		srv := &fakeServer{cmds: []wire.Command{{ID: "cmd-1", Type: c.cmdType}}, acks: map[string]string{}}
		handlers := map[string]Handler{
			wire.CommandDeploy:     func(context.Context, wire.Command) error { return c.err },
			wire.CommandRequestCSR: func(context.Context, wire.Command) error { return c.err },
		}
		NewRunner(srv, "tok", slog.New(slog.NewTextHandler(io.Discard, nil)), handlers).Reconcile(context.Background())
		if got := srv.acks["cmd-1"]; got != c.want {
			t.Errorf("%s: acked %q, want %q", name, got, c.want)
		}
	}
}

// A handler interrupted by shutdown leaves its command for the next start.
func TestShutdownLeavesTheCommandOutstanding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := &fakeServer{cmds: []wire.Command{{ID: "cmd-1", Type: wire.CommandDeploy}}, acks: map[string]string{}}
	handlers := map[string]Handler{wire.CommandDeploy: func(context.Context, wire.Command) error {
		cancel()
		return context.Canceled
	}}
	NewRunner(srv, "tok", slog.New(slog.NewTextHandler(io.Discard, nil)), handlers).Reconcile(ctx)
	if got, ok := srv.acks["cmd-1"]; ok {
		t.Fatalf("acked %q during shutdown, want no ack", got)
	}
}

// Hold waits for the command running and leaves later ones outstanding until
// it is released, without making Reconcile wait.
func TestHoldLeavesCommandsOutstanding(t *testing.T) {
	srv := &fakeServer{cmds: []wire.Command{{ID: "cmd-1", Type: wire.CommandDeploy}}, acks: map[string]string{}}
	started, finish := make(chan struct{}), make(chan struct{})
	first := true
	handlers := map[string]Handler{wire.CommandDeploy: func(context.Context, wire.Command) error {
		if first {
			first = false
			close(started)
			<-finish
		}
		return nil
	}}
	r := NewRunner(srv, "tok", slog.New(slog.NewTextHandler(io.Discard, nil)), handlers)
	done := make(chan struct{})
	go func() { r.Reconcile(context.Background()); close(done) }()
	<-started
	held := make(chan func())
	go func() { held <- r.Hold() }()
	select {
	case <-held:
		t.Fatal("Hold returned while a command was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(finish)
	release := <-held
	<-done
	srv.acks = map[string]string{}
	r.Reconcile(context.Background())
	if len(srv.acks) != 0 {
		t.Fatal("a command ran while held")
	}
	release()
	r.Reconcile(context.Background())
	if srv.acks["cmd-1"] != wire.CommandStatusAcked {
		t.Fatal("the command did not run once released")
	}
}

// ReconcileApart returns while its batch runs and starts no second one beside
// it; once it ends, the next call starts another.
func TestReconcileApartRunsOneBatchAtATime(t *testing.T) {
	srv := &countingServer{fetched: make(chan struct{}, 8), answer: make(chan struct{})}
	r := NewRunner(srv, "tok", slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r.ReconcileApart(context.Background())
	<-srv.fetched
	r.ReconcileApart(context.Background())
	select {
	case <-srv.fetched:
		t.Fatal("a second batch started beside the first")
	case <-time.After(50 * time.Millisecond):
	}
	close(srv.answer)
	for deadline := time.Now().Add(5 * time.Second); r.apart.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the batch did not end")
		}
	}
	r.ReconcileApart(context.Background())
	select {
	case <-srv.fetched:
	case <-time.After(5 * time.Second):
		t.Fatal("no batch started once the first ended")
	}
}

// countingServer says when a fetch arrives, and answers it with no command once
// answer is closed.
type countingServer struct{ fetched, answer chan struct{} }

func (c *countingServer) PendingCommands(context.Context, string) ([]wire.Command, error) {
	c.fetched <- struct{}{}
	<-c.answer
	return nil, nil
}

func (c *countingServer) AckCommand(context.Context, string, string, string) error { return nil }
