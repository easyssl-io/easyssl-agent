package flow

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
)

func TestCompareBrands(t *testing.T) {
	const easy, gossl, other = "easyssl-agent", "gossl-agent", "other-agent"
	for _, c := range []struct {
		name                             string
		installed, wanted, organizations string
		want                             rebranding
	}{
		{"the installer run again", gossl, gossl, gossl, sameBrand},
		{"nothing branded", easy, easy, easy, sameBrand},
		{"an older Server, nothing branded", easy, easy, "", sameBrand},
		{"the Organization took a brand", easy, gossl, gossl, renamed},
		{"its brand was renamed", gossl, other, other, renamed},
		{"its brand was dropped", gossl, easy, easy, renamed},
		{"another brand's installer", gossl, other, gossl, otherBrand},
		{"easySSL's installer on a branded host", gossl, easy, gossl, otherBrand},
		{"another brand's installer, before this host was renamed", easy, other, gossl, otherBrand},
		{"a Server that does not say", gossl, other, "", unknownBrand},
	} {
		if got := compareBrands(c.installed, c.wanted, c.organizations); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Renaming breaks the scripts that use the name, so anything but a yes keeps
// it, Enter and an unattended run included.
func TestOfferRenameDefaultsToNo(t *testing.T) {
	for _, answer := range []string{"", "n", "maybe"} {
		term, out := fakeTerminal(answer)
		cfg := identity.Config{ServerURL: "https://clm.example.com"}
		if err := offerRename(term, &cfg, "gossl-agent", false); err != nil {
			t.Fatal(err)
		}
		if cfg.AgentCommand != "" || brand.Command() != "easyssl-agent" {
			t.Errorf("the answer %q renamed the Agent to %q", answer, brand.Command())
		}
		if !strings.Contains(out.String(), "[y/N]") {
			t.Errorf("prompt = %q", out.String())
		}
	}
	cfg := identity.Config{}
	if err := offerRename(nil, &cfg, "gossl-agent", false); err != nil || cfg.AgentCommand != "" {
		t.Errorf("an unattended run renamed the Agent (%v)", err)
	}
}

func TestInstallPathRefusesWhatIsNotACommand(t *testing.T) {
	for _, command := range []string{"", "gossl", "../gossl-agent", "x;id-agent"} {
		if path, err := InstallPath(command); err == nil {
			t.Errorf("%q goes to %q", command, path)
		}
	}
}

// What registering and uninstalling print names easySSL's Server only on a
// host that no brand renamed.
func TestBrandedOutputLeavesTheServerOut(t *testing.T) {
	t.Cleanup(func() { brand.Use(brand.Names{}) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"agentToken":"t","agentId":"agnt-aaaaaaaaaaaaaa","status":"pending"}`))
	}))
	t.Cleanup(srv.Close)
	api, err := serverapi.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		names brand.Names
		shown bool
	}{{brand.Names{}, true}, {brand.Names{Product: "GoSSL CLM"}, false}} {
		brand.Use(tt.names)
		for name, print := range map[string]func(){
			"register":   func() { _, err = register(t.Context(), api, "k", "", "web01", srv.URL) },
			"reactivate": func() { _, err = register(t.Context(), api, "", "r", "", srv.URL) },
			"uninstall":  func() { printRegisteredIn(identity.Config{ServerURL: srv.URL}, "Acme") },
		} {
			out := printed(t, print)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, srv.URL) != tt.shown {
				t.Errorf("%s under %+v prints %q", name, brand.Current(), out)
			}
		}
	}
}

// printed is what f writes to the standard output.
func printed(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	f()
	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
