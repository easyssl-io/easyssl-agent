package flow

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
)

// Enter installs the Plugins a reactivated host lacks; any other answer that is
// not a yes, and a closed input, ask the Server for nothing.
func TestTheMissingPluginsAreInstalledByDefault(t *testing.T) {
	for typed, want := range map[string]bool{"\n": true, "y\n": true, "n\n": false, "what\n": false, "": false} {
		var asked atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked.Store(true)
			w.WriteHeader(http.StatusNotFound)
		}))
		api, err := serverapi.New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		term := &terminal{in: bufio.NewReader(strings.NewReader(typed)), out: &bytes.Buffer{}, close: func() {}}
		offerRequiredPlugins(context.Background(), term, api, "token", []string{"no-such-plugin"})
		srv.Close()
		if asked.Load() != want {
			t.Errorf("answering %q: installing = %v, want %v", typed, asked.Load(), want)
		}
	}
}
