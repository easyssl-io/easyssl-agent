package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/commands"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// An Agent installing Certificates keeps checking in however long they take,
// or it would read as offline, and when it stops it waits for the one being
// installed. Two commands, because the event stream takes one by itself.
func TestCheckInsContinueDuringALongInstallation(t *testing.T) {
	var checkIns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch strings.TrimPrefix(r.URL.Path, wire.APIPrefix) {
		case wire.RouteAgentCheckin:
			checkIns.Add(1)
			answer(wire.CheckinResponse{Status: wire.AgentStatusActive, NextPollSeconds: 1, PendingCommands: 2})
		case wire.RouteAgentCommands:
			answer(wire.CommandsResponse{Commands: []wire.Command{
				{ID: "cmd-1", Type: wire.CommandDeploy}, {ID: "cmd-2", Type: wire.CommandDeploy},
			}})
		default:
			http.Error(w, "{}", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	api, err := serverapi.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	started, finish := make(chan struct{}, 8), make(chan struct{})
	runner := commands.NewRunner(api, "tok", logger, map[string]commands.Handler{
		wire.CommandDeploy: func(context.Context, wire.Command) error {
			started <- struct{}{}
			<-finish
			return nil
		},
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ended := make(chan error, 1)
	go func() {
		ended <- checkInLoop(ctx, identity.Config{ServerURL: srv.URL}, "tok", api, pluginmgr.New(nil, logger), runner, logger)
	}()

	for range 2 {
		select {
		case <-started:
		case <-time.After(20 * time.Second):
			t.Fatal("the installations did not start")
		}
	}
	during := checkIns.Load()
	for deadline := time.Now().Add(20 * time.Second); checkIns.Load() < during+2; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("check-ins while installing = %d, want them to continue", checkIns.Load()-during)
		}
	}

	stop()
	select {
	case <-ended:
		t.Fatal("the Agent stopped with an installation running")
	case <-time.After(200 * time.Millisecond):
	}
	close(finish)
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("the Agent did not stop once the installations ended")
	}
}
