// Package sharing answers the Server's key-sharing commands: encrypt_key,
// which builds the Encrypted key of a key this host holds with one of its
// Encryption passwords, and retrieve_encrypted_key, which opens one another
// Agent built and adds the key to the keystore. Nothing here acts on its own:
// a key is encrypted only when a command names it and the password.
//
// As in package csr, an error return leaves the command pending for a retry,
// and a nil return acks it. What this host cannot do, such as encrypting with
// a password it does not hold, is reported to the Server, which then asks
// another Agent, and the command is acked.
package sharing

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"

	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/wire"

	"github.com/easyssl-io/easyssl-agent/internal/commands"
	"github.com/easyssl-io/easyssl-agent/internal/keyshare"
	"github.com/easyssl-io/easyssl-agent/internal/keystore"
	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-agent/internal/serverapi"
)

// API is the slice of the Server wrapper these handlers use.
type API interface {
	EncryptedKeyWork(ctx context.Context, token, id string) (wire.EncryptedKeyWork, error)
	SubmitEncryptedKeyResult(ctx context.Context, token, id string, res wire.EncryptedKeyResult) error
}

var _ API = (*serverapi.Client)(nil)

// The keystore and password store, indirected so tests run without root.
var (
	loadPassword = keyshare.Load
	keyDER       = keystore.PKCS8
	importKey    = keystore.Import
)

// Encrypt returns the handler for wire.CommandEncryptKey.
func Encrypt(api API, token string, logger *slog.Logger) commands.Handler {
	return func(ctx context.Context, cmd wire.Command) error {
		work, done, err := read(ctx, api, token, cmd, logger)
		if done || err != nil {
			return err
		}
		passwordKey, failure := password(work.EncryptionPasswordFingerprint)
		if failure == nil {
			der, err := keyDER(work.KeySPKISHA256)
			switch {
			case errors.Is(err, keystore.ErrNoKey):
				failure = msg.Text("sharing.encrypt.no_key", "This host does not hold the key to encrypt.")
			case err != nil:
				return err // the keystore refusing may clear: retry
			default:
				sealed, err := keyshare.Seal(passwordKey, work.KeySPKISHA256, der)
				if err != nil {
					return err
				}
				logger.Info("key encrypted for sharing", "encryptedKey", cmd.RefID, "key", work.KeySPKISHA256)
				return submit(ctx, api, token, cmd, wire.EncryptedKeyResult{EncryptedKey: base64.StdEncoding.EncodeToString(sealed)}, logger)
			}
		}
		logger.Warn("key not encrypted", "encryptedKey", cmd.RefID, "reason", failure["en"])
		return submit(ctx, api, token, cmd, wire.EncryptedKeyResult{Error: failure}, logger)
	}
}

// Retrieve returns the handler for wire.CommandRetrieveEncryptedKey.
func Retrieve(api API, token string, logger *slog.Logger) commands.Handler {
	return func(ctx context.Context, cmd wire.Command) error {
		work, done, err := read(ctx, api, token, cmd, logger)
		if done || err != nil {
			return err
		}
		passwordKey, failure := password(work.EncryptionPasswordFingerprint)
		if failure == nil {
			sealed, decodeErr := base64.StdEncoding.DecodeString(work.EncryptedKey)
			var der []byte
			if decodeErr == nil {
				der, decodeErr = keyshare.Open(passwordKey, work.KeySPKISHA256, sealed)
			}
			if decodeErr != nil {
				failure = msg.Text("sharing.retrieve.undecryptable", "The Encrypted key could not be decrypted with this host's Encryption password.")
			} else if err := importKey(der, work.KeySPKISHA256); err != nil {
				failure = msg.Text("sharing.retrieve.not_stored", "The decrypted key could not be added to this host's keystore: {err}", "err", err)
			} else {
				// The next inventory names the key, which is the Server's record that
				// this host received it.
				logger.Info("shared key received", "encryptedKey", cmd.RefID, "key", work.KeySPKISHA256)
				return nil
			}
		}
		logger.Warn("shared key not received", "encryptedKey", cmd.RefID, "reason", failure["en"])
		return submit(ctx, api, token, cmd, wire.EncryptedKeyResult{Error: failure}, logger)
	}
}

// read fetches the work. done is true when the Server says the command is
// stale, which is acked without doing anything.
func read(ctx context.Context, api API, token string, cmd wire.Command, logger *slog.Logger) (wire.EncryptedKeyWork, bool, error) {
	work, err := api.EncryptedKeyWork(ctx, token, cmd.RefID)
	if terminal(err) {
		logger.Warn("key-sharing work no longer wanted; discarding command", "encryptedKey", cmd.RefID, "err", err)
		return work, true, nil
	}
	return work, false, err
}

// password loads the named Encryption password's octets, or says why it
// cannot in every language.
func password(fingerprint string) ([]byte, l10n.Text) {
	written, err := loadPassword(fingerprint)
	if err != nil {
		return nil, msg.Text("sharing.no_password", "This host does not hold the Encryption password {fingerprint}.", "fingerprint", keyshare.Short(fingerprint))
	}
	_, key, err := keyshare.Parse(written)
	if err != nil {
		return nil, msg.Text("sharing.no_password", "This host does not hold the Encryption password {fingerprint}.", "fingerprint", keyshare.Short(fingerprint))
	}
	return key, nil
}

func submit(ctx context.Context, api API, token string, cmd wire.Command, res wire.EncryptedKeyResult, logger *slog.Logger) error {
	err := api.SubmitEncryptedKeyResult(ctx, token, cmd.RefID, res)
	if terminal(err) {
		logger.Warn("key-sharing result no longer wanted", "encryptedKey", cmd.RefID, "err", err)
		return nil
	}
	return err
}

// terminal reports the Server's answers that no retry changes.
func terminal(err error) bool {
	apiErr, ok := errors.AsType[*serverapi.APIError](err)
	return ok && (apiErr.Code == wire.CodeEncryptedKeyNotFound || apiErr.Code == wire.CodeEncryptedKeyNotRequested)
}
