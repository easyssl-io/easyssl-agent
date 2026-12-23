package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// `update` refuses, before the swap, a staged build whose contract the Server
// refuses, since the refused build would stay up and the watch after the
// restart would report it as a success. A build that cannot say its contract,
// or a Server that cannot be asked, goes on to the swap as before.
func TestServerRefusesTheStagedBuild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for the build")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get(wire.HeaderContractVersion) == "0.9.0" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Code: wire.CodeContractUnsupported})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Code: wire.CodeUnknownToken})
	}))
	defer srv.Close()
	api, err := serverapi.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	build := func(name, contract string) string {
		body := `echo "flag provided but not defined: -contract" >&2; exit 2`
		if contract != "" {
			body = `[ "$1 $2" = "version --contract" ] && echo "` + contract + `" && exit 0; exit 2`
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		name, contract string
		want           bool
	}{
		{"refused", "0.9.0", true},
		{"accepted", wire.ContractVersion, false},
		{"cannot say", "", false},
	} {
		got, refused := serverRefuses(context.Background(), api, build(c.name, c.contract))
		if refused != c.want || got != c.contract {
			t.Errorf("%s: serverRefuses = %q, %v; want %q, %v", c.name, got, refused, c.contract, c.want)
		}
	}
	refusedBuild := build("refused-unreachable", "0.9.0")
	srv.Close()
	if _, refused := serverRefuses(context.Background(), api, refusedBuild); refused {
		t.Error("an unreachable Server refused the build")
	}
}
