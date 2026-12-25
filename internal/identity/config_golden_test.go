package identity

import (
	"testing"

	"github.com/easyssl-io/easyssl-contract/contracttest"
)

// earlierConfig is what an Agent before 0.3.1 wrote: the Organization's name
// too, which no Agent reads from there any more.
type earlierConfig struct {
	Config
	OrganizationName string `json:"organizationName,omitempty"`
}

// config.json is read again by every later Agent on the same host, so each
// form it was written in stays loadable: "config" as SaveConfig writes it now,
// "config-organization-name" as an earlier Agent did, and "config-minimal" as
// one wrote it before it learned an Organization or a language.
func TestConfigFiles(t *testing.T) {
	now := Config{
		ServerURL: "https://console.easyssl.io", OrganizationID: "org-northwindaaaaaa", Language: "es", AutoUpdate: true,
		AgentCommand: "northwind-agent", ProductName: "Northwind CLM",
	}
	contracttest.Messages(t, "testdata", map[string]any{
		"config":                   earlierConfig{Config: now},
		"config-organization-name": earlierConfig{Config: now, OrganizationName: "Northwind"},
		"config-minimal":           Config{ServerURL: "https://console.easyssl.io"},
	})
}
