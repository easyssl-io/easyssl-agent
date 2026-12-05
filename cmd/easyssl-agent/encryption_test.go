package main

import (
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-contract/wire"

	"github.com/easyssl-io/easyssl-agent/internal/keyshare"
)

// What add says when the host already has the password, typed in full or by
// the fingerprint the web console shows: named when the Server knows it.
func TestAddSaysTheHostAlreadyHasThePassword(t *testing.T) {
	fp := strings.Repeat("da55", 16)
	known := []wire.EncryptionPassword{{Fingerprint: fp, Name: "web-servers"}}
	// The fingerprint as the web console copies it, colons and capitals.
	pairs := make([]string, 0, 32)
	for i := 0; i < len(fp); i += 2 {
		pairs = append(pairs, fp[i:i+2])
	}
	typed := strings.ToUpper(strings.Join(pairs, ":"))
	if m := keyshare.Matching(typed, []string{fp}); len(m) != 1 || m[0] != fp {
		t.Fatalf("Matching(%q) = %v, want the held fingerprint", typed, m)
	}
	if got := alreadyHeld(fp, knownBy(known, fp)); !strings.Contains(got, `already has "web-servers"`) {
		t.Errorf("named: %q", got)
	}
	if got := alreadyHeld(fp, knownBy(nil, fp)); !strings.Contains(got, "already has the Encryption password "+keyshare.Short(fp)) {
		t.Errorf("unnamed: %q", got)
	}
}
