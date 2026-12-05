// Package keyshare holds this host's Encryption passwords and builds and opens
// Encrypted keys with them, which is how a private key travels to another
// Agent through a Server that cannot read it.
//
// An Encryption password is 32 random octets written as "esep_" followed by
// their unpadded base64url. It is generated on one Agent and copied to the
// others by a person; the Server knows it only by its fingerprint, the SHA-256
// of the password as written. It is stored as written, one file per password,
// root-only like the keys:
//
//	<base>/encryption-passwords/<fingerprint>
//
// Unlike the keystore, a password can be removed, by the operator's own
// command: it is a copy of something that exists elsewhere, and removing it is
// how a host stops receiving the keys encrypted with it.
package keyshare

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/easyssl-io/easyssl-contract/wire"

	"github.com/easyssl-io/easyssl-agent/internal/atomicfile"
	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
)

// passwordOctets is how many random octets an Encryption password carries,
// which is also the AES-256 key size it is used as.
const passwordOctets = 32

// baseDir is where the Agent's state lives, a variable only so tests can
// redirect it.
var baseDir = identity.StateDir

const (
	dirMode  = 0o700
	fileMode = 0o600
)

// euid is os.Geteuid, indirected only so tests can run without root.
var euid = os.Geteuid

// Dir is where the Encryption passwords are stored.
func Dir() string { return filepath.Join(baseDir, "encryption-passwords") }

func requireRoot() error {
	if euid() != 0 {
		return msg.Err.T("keyshare.not_root", "Encryption passwords are stored root-only: run this as root")
	}
	return nil
}

// Generate returns a new Encryption password, as written, and its
// fingerprint. Nothing is stored: the caller records it on the Server first,
// so that it has a name, then calls Save.
func Generate() (password, fingerprint string, err error) {
	raw := make([]byte, passwordOctets)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("keyshare: generating a password: %w", err)
	}
	password = wire.EncryptionPasswordPrefix + base64.RawURLEncoding.EncodeToString(raw)
	return password, Fingerprint(password), nil
}

// Fingerprint is the SHA-256 of the password as written, lowercase hex, the
// only form in which the Server ever knows it.
func Fingerprint(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

// ErrNotPassword reports text that is not an Encryption password as written.
var ErrNotPassword = errors.New("keyshare: not an Encryption password")

// Parse checks that s is an Encryption password, surrounding spaces aside, and
// returns it as written and its 32 octets.
func Parse(s string) (password string, key []byte, err error) {
	password = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(password, wire.EncryptionPasswordPrefix)
	if !ok {
		return "", nil, ErrNotPassword
	}
	key, err = base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(key) != passwordOctets {
		return "", nil, ErrNotPassword
	}
	return password, key, nil
}

// Save stores a password under its fingerprint. Saving one already stored
// changes nothing.
func Save(password string) (string, error) {
	if err := requireRoot(); err != nil {
		return "", err
	}
	password, _, err := Parse(password)
	if err != nil {
		return "", err
	}
	fp := Fingerprint(password)
	if err := atomicfile.Write(filepath.Join(Dir(), fp), []byte(password+"\n"), fileMode, dirMode); err != nil {
		return "", err
	}
	return fp, nil
}

// List returns the fingerprints of the passwords stored, sorted. A file whose
// name is not the fingerprint of what it holds is skipped, so a file placed
// there by hand under another name is never reported as something it is not.
func List() ([]string, error) {
	entries, err := os.ReadDir(Dir())
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	fps := []string{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !validFingerprint(e.Name()) {
			continue
		}
		if _, err := Load(e.Name()); err != nil {
			continue
		}
		fps = append(fps, e.Name())
	}
	sort.Strings(fps)
	return fps, nil
}

// ErrNoPassword reports that this host holds no password under a fingerprint.
var ErrNoPassword = errors.New("keyshare: this host holds no Encryption password under that fingerprint")

// Load returns the password stored under fingerprint, as written.
func Load(fingerprint string) (string, error) {
	if !validFingerprint(fingerprint) {
		return "", fmt.Errorf("keyshare: %q is not a fingerprint", fingerprint)
	}
	body, err := os.ReadFile(filepath.Join(Dir(), fingerprint))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoPassword
	}
	if err != nil {
		return "", err
	}
	password, _, err := Parse(string(body))
	if err != nil || Fingerprint(password) != fingerprint {
		return "", fmt.Errorf("keyshare: %s does not hold the password it is named after", filepath.Join(Dir(), fingerprint))
	}
	return password, nil
}

// Remove deletes the password stored under fingerprint. The keys encrypted with
// it that this host already received stay in the keystore.
func Remove(fingerprint string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if !validFingerprint(fingerprint) {
		return fmt.Errorf("keyshare: %q is not a fingerprint", fingerprint)
	}
	err := os.Remove(filepath.Join(Dir(), fingerprint))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoPassword
	}
	return err
}

// Normalize is a fingerprint as a person may have typed or pasted it, whole or
// shortened, with the case and the colons the web console shows removed.
func Normalize(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), "…")
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

// Matching returns the fingerprints among fps that typed names: the whole
// fingerprint or any start of it of at least 8 hex characters, ignoring case
// and colons. Shorter text matches nothing, since it says too little.
func Matching(typed string, fps []string) []string {
	t := Normalize(typed)
	if len(t) < 8 || !isHex(t) {
		return nil
	}
	var out []string
	for _, fp := range fps {
		if strings.HasPrefix(fp, t) {
			out = append(out, fp)
		}
	}
	return out
}

// Short is a fingerprint as every easySSL screen shows it: its first 8 octets
// in uppercase pairs and an ellipsis.
func Short(fp string) string {
	if len(fp) < 16 {
		return strings.ToUpper(fp)
	}
	var b strings.Builder
	for i := 0; i < 16; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(fp[i : i+2]))
	}
	b.WriteString("…")
	return b.String()
}

// Seal builds the Encrypted key of a private key, given as PKCS #8 DER, with
// the password's 32 octets: wire.EncryptedKeyVersion, then AES-256-GCM with
// a random nonce, and the key's fingerprint as additional authenticated data.
func Seal(passwordKey []byte, keyFingerprint string, pkcs8 []byte) ([]byte, error) {
	aead, err := newAEAD(passwordKey)
	if err != nil {
		return nil, err
	}
	out := []byte{wire.EncryptedKeyVersion}
	// #nosec G407 -- newAEAD is cipher.NewGCMWithRandomNonce, which draws a
	// random nonce for every Seal and prepends it; its nonce argument must be
	// empty.
	return aead.Seal(out, nil, pkcs8, []byte(keyFingerprint)), nil
}

// Open is Seal's inverse: the PKCS #8 DER of the key named keyFingerprint. A
// wrong password, another key's Encrypted key or a damaged one all fail the
// authentication and return an error.
func Open(passwordKey []byte, keyFingerprint string, encrypted []byte) ([]byte, error) {
	if len(encrypted) == 0 || encrypted[0] != wire.EncryptedKeyVersion {
		return nil, fmt.Errorf("keyshare: Encrypted key of an unknown version")
	}
	aead, err := newAEAD(passwordKey)
	if err != nil {
		return nil, err
	}
	der, err := aead.Open(nil, nil, encrypted[1:], []byte(keyFingerprint))
	if err != nil {
		return nil, fmt.Errorf("keyshare: the Encrypted key cannot be decrypted with this password")
	}
	return der, nil
}

func newAEAD(passwordKey []byte) (cipher.AEAD, error) {
	if len(passwordKey) != passwordOctets {
		return nil, fmt.Errorf("keyshare: a password is %d octets", passwordOctets)
	}
	block, err := aes.NewCipher(passwordKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func validFingerprint(s string) bool {
	return len(s) == sha256.Size*2 && isHex(s) && s == strings.ToLower(s)
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
