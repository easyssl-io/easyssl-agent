package flow

import (
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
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
