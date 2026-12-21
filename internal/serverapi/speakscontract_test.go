package serverapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/easyssl-io/easyssl-contract/wire"
)

// SpeaksContract sends the version asked about, and no token, and only a
// contract refusal answers no: the Server judges the version before the
// token, so an unauthorized answer means the version got past that check.
func TestSpeaksContract(t *testing.T) {
	refused := "0.9.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.APIPrefix+wire.RouteAgentMe {
			t.Errorf("path %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization %q, want none", got)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get(wire.HeaderContractVersion) == refused {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Code: wire.CodeContractUnsupported})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(wire.ErrorResponse{Code: wire.CodeUnknownToken})
	}))
	defer srv.Close()
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for contract, want := range map[string]bool{refused: false, wire.ContractVersion: true} {
		got, err := c.SpeaksContract(context.Background(), contract)
		if err != nil || got != want {
			t.Errorf("SpeaksContract(%s) = %v, %v; want %v", contract, got, err, want)
		}
	}
	srv.Close()
	if _, err := c.SpeaksContract(context.Background(), refused); err == nil {
		t.Error("an unreachable Server answered")
	}
}
