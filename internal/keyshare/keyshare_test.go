package keyshare

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-contract/wire"
)

func withTempBase(t *testing.T) {
	t.Helper()
	oldBase, oldEUID := baseDir, euid
	baseDir = t.TempDir()
	euid = func() int { return 0 }
	t.Cleanup(func() { baseDir, euid = oldBase, oldEUID })
}

func TestGeneratedPasswordParsesAndNamesItsFingerprint(t *testing.T) {
	password, fp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(password, wire.EncryptionPasswordPrefix) || len(password) != len(wire.EncryptionPasswordPrefix)+43 {
		t.Fatalf("password %q is not esep_ and 43 base64url characters", password)
	}
	written, key, err := Parse("  " + password + "\n")
	if err != nil || written != password || len(key) != 32 {
		t.Fatalf("Parse = %q, %d octets, %v", written, len(key), err)
	}
	if fp != Fingerprint(password) || len(fp) != 64 {
		t.Fatalf("fingerprint %q", fp)
	}
	for _, bad := range []string{"", fp, "esep_short", strings.TrimPrefix(password, wire.EncryptionPasswordPrefix)} {
		if _, _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted it", bad)
		}
	}
}

func TestStoredPasswordsAreRootOnlyAndRemovable(t *testing.T) {
	withTempBase(t)
	password, fp, _ := Generate()
	if got, err := Save(password); err != nil || got != fp {
		t.Fatalf("Save = %q, %v", got, err)
	}
	info, err := os.Stat(filepath.Join(Dir(), fp))
	if err != nil || info.Mode().Perm() != fileMode {
		t.Fatalf("stored file: %v, %v", info, err)
	}
	if dir, _ := os.Stat(Dir()); dir.Mode().Perm() != dirMode {
		t.Fatalf("directory mode %v", dir.Mode().Perm())
	}
	// A file named after nothing it holds is not reported.
	if err := os.WriteFile(filepath.Join(Dir(), strings.Repeat("a", 64)), []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	if fps, err := List(); err != nil || len(fps) != 1 || fps[0] != fp {
		t.Fatalf("List = %v, %v", fps, err)
	}
	if got, err := Load(fp); err != nil || got != password {
		t.Fatalf("Load = %q, %v", got, err)
	}
	if err := Remove(fp); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(fp); err != ErrNoPassword {
		t.Fatalf("Load after Remove: %v", err)
	}
	if err := Remove(fp); err != ErrNoPassword {
		t.Fatalf("second Remove: %v", err)
	}
}

func TestNotRootStoresNothing(t *testing.T) {
	withTempBase(t)
	euid = func() int { return 1000 }
	password, _, _ := Generate()
	if _, err := Save(password); err == nil {
		t.Fatal("Save as a user succeeded")
	}
}

func TestSealedKeyOpensOnlyWithItsPasswordAndName(t *testing.T) {
	_, key, _ := Parse(mustGenerate(t))
	_, other, _ := Parse(mustGenerate(t))
	der := []byte("pkcs8 der of a key")
	name := strings.Repeat("9f", 32)
	sealed, err := Seal(key, name, der)
	if err != nil {
		t.Fatal(err)
	}
	if sealed[0] != wire.EncryptedKeyVersion || bytes.Contains(sealed, der) {
		t.Fatalf("sealed = %x", sealed)
	}
	if got, err := Open(key, name, sealed); err != nil || !bytes.Equal(got, der) {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := Open(other, name, sealed); err == nil {
		t.Error("opened with another password")
	}
	if _, err := Open(key, strings.Repeat("aa", 32), sealed); err == nil {
		t.Error("opened as another key's Encrypted key")
	}
	versioned := append([]byte{2}, sealed[1:]...)
	if _, err := Open(key, name, versioned); err == nil {
		t.Error("opened an unknown version")
	}
	again, _ := Seal(key, name, der)
	if bytes.Equal(again, sealed) {
		t.Error("two seals of one key are equal: the nonce is not random")
	}
}

func TestMatchingReadsWhatAPersonTypes(t *testing.T) {
	fps := []string{"3f9a1c2b07e455d0" + strings.Repeat("0", 48), "3f9a1c2b99999999" + strings.Repeat("1", 48)}
	if got := Matching("3F:9A:1C:2B:07:E4:55:D0…", fps); len(got) != 1 || got[0] != fps[0] {
		t.Errorf("short form matched %v", got)
	}
	if got := Matching("3f9a1c2b", fps); len(got) != 2 {
		t.Errorf("a shared start matched %v", got)
	}
	if got := Matching("3f9a", fps); got != nil {
		t.Errorf("4 characters matched %v", got)
	}
	if Short(fps[0]) != "3F:9A:1C:2B:07:E4:55:D0…" {
		t.Errorf("Short = %q", Short(fps[0]))
	}
}

func mustGenerate(t *testing.T) string {
	t.Helper()
	p, _, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return p
}
