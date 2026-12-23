package pluginmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
)

// pathDecls declare one identity setting, the certificate path, and mark it
// summary, as a Plugin that reads a configuration does.
func pathDecls() []plugincontract.SettingDeclaration {
	return []plugincontract.SettingDeclaration{{
		Key: "certificate", Label: l10n.Text{"en": "Certificate"}, Type: plugincontract.SettingTypePath,
		Identity: true, Summary: true,
	}}
}

// point is one installation point named /etc/ssl/<i>.crt whose references are
// refs configuration lines, each in a file with a long name.
func point(i, refs int) plugincontract.DiscoveredTarget {
	t := plugincontract.DiscoveredTarget{
		Settings:   map[string]string{"certificate": fmt.Sprintf("/etc/ssl/%d.crt", i)},
		ExtraData:  []plugincontract.ExtraDatum{},
		References: []plugincontract.Reference{},
		Warnings:   []l10n.Text{},
	}
	for j := 0; j < refs; j++ {
		t.References = append(t.References, plugincontract.Reference{
			Setting: "certificate", File: "/etc/nginx/conf.d/" + strings.Repeat("v", 200) + ".conf", Line: j + 1,
			Value: fmt.Sprintf("/etc/ssl/%d.crt", i),
		})
	}
	return t
}

func discoverAnswer(points ...plugincontract.DiscoveredTarget) plugincontract.DiscoverResponse {
	return plugincontract.DiscoverResponse{
		ContractVersion:   plugincontract.ContractVersion,
		DiscoveredTargets: points,
		Warnings:          []l10n.Text{{"en": "the Plugin's own warning"}},
	}
}

// trimmed runs trimDiscover and checks what every trimmed answer must be: one
// the contract accepts, within the limit.
func trimmed(t *testing.T, raw []byte, limit int) plugincontract.DiscoverResponse {
	t.Helper()
	out, err := trimDiscover(pathDecls(), raw, limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > limit {
		t.Fatalf("forwarded %d bytes, more than %d", len(out), limit)
	}
	var d plugincontract.DiscoverResponse
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	if err := plugincontract.ValidateDiscover(pathDecls(), d); err != nil {
		t.Fatalf("the trimmed answer is refused: %v", err)
	}
	return d
}

func paths(d plugincontract.DiscoverResponse) []string {
	var out []string
	for _, t := range d.DiscoveredTargets {
		out = append(out, t.Settings["certificate"])
	}
	return out
}

func TestTrimDiscoverForwardsAnAnswerWithinTheBoundsAsPrinted(t *testing.T) {
	raw := []byte(`{"discoveredTargets":[{"settings":{"certificate":"/etc/ssl/a.crt"}}],  "warnings":[],"aFieldFromTheFuture":1}`)
	out, err := trimDiscover(pathDecls(), raw, MaxForwardedDiscover)
	if err != nil || string(out) != string(raw) {
		t.Fatalf("trimDiscover = %s, %v; want the answer as printed", out, err)
	}
}

// A host at the contract's bound on installation points, each with an ordinary
// certificate file: every one is forwarded, since one left out would be left
// out of every report.
func TestTrimDiscoverForwardsEveryCertificateOfALargeHost(t *testing.T) {
	pem := func(n int) string {
		return "-----BEGIN CERTIFICATE-----\n" + strings.Repeat(strings.Repeat("A", 64)+"\n", n/65) + "-----END CERTIFICATE-----\n"
	}
	var points []plugincontract.DiscoveredTarget
	for i := 0; i < plugincontract.MaxDiscoveredTargets; i++ {
		p := point(i, 2)
		p.Certificate = &plugincontract.DiscoveredCertificate{
			Domains: []string{fmt.Sprintf("site%d.example.com", i)}, KeyType: "ec-256", SHA256: strings.Repeat("a", 64),
			CertificatePem: pem(1500), ChainPem: pem(1800),
		}
		points = append(points, p)
	}
	raw := mustJSON(discoverAnswer(points...))
	if d := trimmed(t, raw, MaxForwardedDiscover); len(d.DiscoveredTargets) != len(points) || len(d.Warnings) != 1 {
		t.Fatalf("%d of %d installation points kept of %d bytes, warnings %v", len(d.DiscoveredTargets), len(points), len(raw), d.Warnings)
	}
}

// References alone take the answer past the limit, so whole installation
// points are left out from the end and the warning names them, ahead of the
// Plugin's own.
func TestTrimDiscoverLeavesOutWholeInstallationPointsFromTheEnd(t *testing.T) {
	var points []plugincontract.DiscoveredTarget
	for i := 0; i < 80; i++ {
		points = append(points, point(i, 60))
	}
	raw := mustJSON(discoverAnswer(points...))
	if len(raw) <= MaxForwardedDiscover {
		t.Fatalf("the fixture is %d bytes, within the limit", len(raw))
	}
	d := trimmed(t, raw, MaxForwardedDiscover)
	n := len(d.DiscoveredTargets)
	if n == 0 || n == len(points) {
		t.Fatalf("%d of %d installation points kept", n, len(points))
	}
	for i, got := range d.DiscoveredTargets {
		if len(got.References) != 60 || got.Settings["certificate"] != fmt.Sprintf("/etc/ssl/%d.crt", i) {
			t.Fatalf("installation point %d is %v with %d references, want the Plugin's %d whole", i, got.Settings, len(got.References), i)
		}
	}
	if len(d.Warnings) != 2 || d.Warnings[1]["en"] != "the Plugin's own warning" {
		t.Fatalf("warnings = %v, want this Agent's first and the Plugin's after it", d.Warnings)
	}
	w := d.Warnings[0]
	for _, lang := range l10n.Supported() {
		if !strings.Contains(w[lang], fmt.Sprintf("`/etc/ssl/%d.crt`", n)) || !strings.Contains(w[lang], fmt.Sprintf("(%d ", len(points)-n)) ||
			!strings.Contains(w[lang], fmt.Sprint(MaxForwardedDiscover)) {
			t.Errorf("warning in %s = %q, want the first left out, the count and the limit", lang, w[lang])
		}
	}
	if w["en"] == w["es"] {
		t.Errorf("warning reads %q in both languages", w["en"])
	}
}

func TestTrimDiscoverLeavesOutAnInstallationPointWithTooManyReferences(t *testing.T) {
	d := trimmed(t, mustJSON(discoverAnswer(point(0, 1), point(1, plugincontract.MaxReferences+1), point(2, plugincontract.MaxReferences))), MaxForwardedDiscover)
	if got := strings.Join(paths(d), " "); got != "/etc/ssl/0.crt /etc/ssl/2.crt" {
		t.Fatalf("kept %s", got)
	}
	if w := d.Warnings[0]["en"]; !strings.Contains(w, "`/etc/ssl/1.crt` (1 in all)") || !strings.Contains(w, fmt.Sprint(plugincontract.MaxReferences)) {
		t.Fatalf("warning = %q", w)
	}
}

func TestTrimDiscoverKeepsTheFirstMaxDiscoveredTargets(t *testing.T) {
	var points []plugincontract.DiscoveredTarget
	for i := 0; i < plugincontract.MaxDiscoveredTargets+12; i++ {
		points = append(points, point(i, 0))
	}
	d := trimmed(t, mustJSON(discoverAnswer(points...)), MaxForwardedDiscover)
	if len(d.DiscoveredTargets) != plugincontract.MaxDiscoveredTargets || d.DiscoveredTargets[0].Settings["certificate"] != "/etc/ssl/0.crt" {
		t.Fatalf("kept %d, starting at %v", len(d.DiscoveredTargets), d.DiscoveredTargets[0].Settings)
	}
	w := d.Warnings[0]["en"]
	if !strings.Contains(w, "(12 in all)") || !strings.HasSuffix(strings.TrimSuffix(w, " (12 in all)."), ", …") ||
		strings.Count(w, "`/etc/ssl/") != maxNamed {
		t.Fatalf("warning = %q, want %d names, an ellipsis and the count", w, maxNamed)
	}
}

// The wiring: an answer past what used to be refused whole now reaches the
// Server trimmed, and the Plugin stays observed.
func TestDiscoverForwardsALargeAnswerTrimmed(t *testing.T) {
	m := newManager(t, newMarketplace(t, ""), plugincontract.DescribeResponse{
		ContractVersion: plugincontract.ContractVersion, Version: "0.0.1",
		Description: l10n.Text{"en": "Reads a configuration."}, Declarations: pathDecls(),
	}, nil)
	if _, err := m.Install(context.Background(), "generic-cli", "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	var points []plugincontract.DiscoveredTarget
	for i := 0; i < 80; i++ {
		points = append(points, point(i, 60))
	}
	m.runDiscover = func(context.Context, string) ([]byte, error) { return mustJSON(discoverAnswer(points...)), nil }
	inv, err := m.Discover(context.Background())
	if err != nil || len(inv) != 1 || inv[0].Unobserved {
		t.Fatalf("Discover = %+v, %v; want the Plugin observed", inv, err)
	}
	if len(inv[0].Discover) > MaxForwardedDiscover || !strings.Contains(string(inv[0].Discover), "Not reported") {
		t.Fatalf("forwarded %d bytes without the warning", len(inv[0].Discover))
	}
}

// Long paths share their start, so a shortened name keeps the end.
func TestShortNameKeepsTheEndOfALongValue(t *testing.T) {
	long := "/etc/nginx/ssl/" + strings.Repeat("d", 200) + "/certificate-07.crt"
	if got := shortName(long, 0); !strings.HasSuffix(got, "/certificate-07.crt`") || len([]rune(got)) != maxNameRunes+2 {
		t.Fatalf("shortName = %q", got)
	}
	if got := shortName("", 4); got != "#5" {
		t.Fatalf("an unnamed point is %q, want its position", got)
	}
}
