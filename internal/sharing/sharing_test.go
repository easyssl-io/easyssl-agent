package sharing

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-contract/wire"

	"github.com/easyssl-io/easyssl-agent/internal/keyshare"
	"github.com/easyssl-io/easyssl-agent/internal/keystore"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
)

type fakeAPI struct {
	work      wire.EncryptedKeyWork
	workErr   error
	submitted []wire.EncryptedKeyResult
	submitErr error
}

func (f *fakeAPI) EncryptedKeyWork(context.Context, string, string) (wire.EncryptedKeyWork, error) {
	return f.work, f.workErr
}

func (f *fakeAPI) SubmitEncryptedKeyResult(_ context.Context, _, _ string, res wire.EncryptedKeyResult) error {
	f.submitted = append(f.submitted, res)
	return f.submitErr
}

var (
	logger       = slog.New(slog.NewTextHandler(io.Discard, nil))
	cmd          = wire.Command{ID: "cmd-aaaaaaaaaaaaaa", Type: wire.CommandEncryptKey, RefID: "enk-aaaaaaaaaaaaaa"}
	keyName      = strings.Repeat("9f", 32)
	der          = []byte("pkcs8 der of the key")
	hostPassword string
	passFP       string
)

func init() {
	hostPassword, passFP, _ = keyshare.Generate()
}

// withHost stands in for this host's hostPassword store and keystore: it holds
// the given passwords and keys, and records what is imported.
func withHost(t *testing.T, passwords map[string]string, keys map[string][]byte) *map[string][]byte {
	t.Helper()
	imported := map[string][]byte{}
	oldLoad, oldDER, oldImport := loadPassword, keyDER, importKey
	loadPassword = func(fp string) (string, error) {
		if p, ok := passwords[fp]; ok {
			return p, nil
		}
		return "", keyshare.ErrNoPassword
	}
	keyDER = func(fp string) ([]byte, error) {
		if k, ok := keys[fp]; ok {
			return k, nil
		}
		return nil, keystore.ErrNoKey
	}
	importKey = func(d []byte, fp string) error { imported[fp] = d; return nil }
	t.Cleanup(func() { loadPassword, keyDER, importKey = oldLoad, oldDER, oldImport })
	return &imported
}

func TestEncryptSubmitsWhatTheRetrievingHostOpens(t *testing.T) {
	withHost(t, map[string]string{passFP: hostPassword}, map[string][]byte{keyName: der})
	api := &fakeAPI{work: wire.EncryptedKeyWork{KeySPKISHA256: keyName, EncryptionPasswordFingerprint: passFP}}
	if err := Encrypt(api, "at", logger)(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	if len(api.submitted) != 1 || api.submitted[0].EncryptedKey == "" || api.submitted[0].Error != nil {
		t.Fatalf("submitted %+v", api.submitted)
	}

	// Another host with the same hostPassword retrieves it.
	imported := withHost(t, map[string]string{passFP: hostPassword}, nil)
	retrieving := &fakeAPI{work: wire.EncryptedKeyWork{
		KeySPKISHA256: keyName, EncryptionPasswordFingerprint: passFP, EncryptedKey: api.submitted[0].EncryptedKey,
	}}
	if err := Retrieve(retrieving, "at", logger)(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal((*imported)[keyName], der) || len(retrieving.submitted) != 0 {
		t.Fatalf("imported %q, submitted %+v", (*imported)[keyName], retrieving.submitted)
	}
}

func TestEncryptWithoutThePasswordOrTheKeySaysSo(t *testing.T) {
	for name, host := range map[string]struct {
		passwords map[string]string
		keys      map[string][]byte
	}{
		"no hostPassword": {nil, map[string][]byte{keyName: der}},
		"no key":          {map[string]string{passFP: hostPassword}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			withHost(t, host.passwords, host.keys)
			api := &fakeAPI{work: wire.EncryptedKeyWork{KeySPKISHA256: keyName, EncryptionPasswordFingerprint: passFP}}
			if err := Encrypt(api, "at", logger)(context.Background(), cmd); err != nil {
				t.Fatal(err)
			}
			if len(api.submitted) != 1 || api.submitted[0].EncryptedKey != "" || api.submitted[0].Error["es"] == "" {
				t.Fatalf("submitted %+v", api.submitted)
			}
		})
	}
}

func TestRetrieveOfAnotherPasswordsKeyReportsAndImportsNothing(t *testing.T) {
	other, otherFP, _ := keyshare.Generate()
	_, otherKey, _ := keyshare.Parse(other)
	sealed, _ := keyshare.Seal(otherKey, keyName, der)
	imported := withHost(t, map[string]string{passFP: hostPassword, otherFP: other}, nil)
	api := &fakeAPI{work: wire.EncryptedKeyWork{
		KeySPKISHA256: keyName, EncryptionPasswordFingerprint: passFP, EncryptedKey: base64.StdEncoding.EncodeToString(sealed),
	}}
	if err := Retrieve(api, "at", logger)(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	if len(*imported) != 0 || len(api.submitted) != 1 || api.submitted[0].Error == nil {
		t.Fatalf("imported %v, submitted %+v", *imported, api.submitted)
	}
}

func TestStaleWorkIsAckedWithoutActing(t *testing.T) {
	withHost(t, map[string]string{passFP: hostPassword}, map[string][]byte{keyName: der})
	api := &fakeAPI{workErr: &serverapi.APIError{Status: 404, Code: wire.CodeEncryptedKeyNotFound}}
	if err := Encrypt(api, "at", logger)(context.Background(), cmd); err != nil || len(api.submitted) != 0 {
		t.Fatalf("err %v, submitted %+v", err, api.submitted)
	}
	// Another Agent got there first.
	api = &fakeAPI{
		work:      wire.EncryptedKeyWork{KeySPKISHA256: keyName, EncryptionPasswordFingerprint: passFP},
		submitErr: &serverapi.APIError{Status: 409, Code: wire.CodeEncryptedKeyNotRequested},
	}
	if err := Encrypt(api, "at", logger)(context.Background(), cmd); err != nil {
		t.Fatalf("a submission no longer wanted was not acked: %v", err)
	}
}
