// Package inventory builds the host inventory: everything this Agent observes
// about its own host, recomputed on every check-in and kept nowhere on it. The
// Server holds the last document and its fingerprint, so nothing here can go
// stale and then be reported as fact.
package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"github.com/easyssl-io/easyssl-agent/internal/autoupdate"
	"github.com/easyssl-io/easyssl-agent/internal/hostinfo"
	"github.com/easyssl-io/easyssl-agent/internal/keyshare"
	"github.com/easyssl-io/easyssl-agent/internal/keystore"
	"github.com/easyssl-io/easyssl-agent/internal/pluginmgr"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// Collect reads every contributor afresh: the diagnostics, every installed
// Plugin's describe and discover answers, the keystore listing, the
// Encryption passwords' fingerprints and how automatic updates stand. A read that fails is an
// error and not an empty entry: the document replaces what the Server holds, so
// a list that could not be read must not be sent as a host with none. A Plugin
// that fails to answer is not such a failure; it is reported as present but
// unobserved (pluginmgr.Discover).
func Collect(ctx context.Context, plugins *pluginmgr.Manager) (wire.Inventory, error) {
	discovered, err := plugins.Discover(ctx)
	if err != nil {
		return wire.Inventory{}, err
	}
	keys, err := keystore.List()
	if err != nil {
		return wire.Inventory{}, err
	}
	passwords, err := keyshare.List()
	if err != nil {
		return wire.Inventory{}, err
	}
	encryptionPasswords := make([]wire.EncryptionPasswordInfo, 0, len(passwords))
	for _, fp := range passwords {
		encryptionPasswords = append(encryptionPasswords, wire.EncryptionPasswordInfo{Fingerprint: fp})
	}
	// Lists are always sent, empty rather than null.
	if discovered == nil {
		discovered = []wire.PluginInventory{}
	}
	if keys == nil {
		keys = []wire.KeyInfo{}
	}
	inv := wire.Inventory{Diagnostics: hostinfo.Collect(), Plugins: discovered, Keys: keys, EncryptionPasswords: encryptionPasswords, AutoUpdate: autoupdate.Report()}
	if inv.Fingerprint, err = Fingerprint(inv); err != nil {
		return wire.Inventory{}, err
	}
	return inv, nil
}

// Fingerprint is this Agent's hash of an inventory, ignoring its Fingerprint
// field. The Server stores it as sent and compares the next check-in's
// against it, so all it has to be is stable for one host: keys and Encryption
// passwords sorted by fingerprint and Plugins by id, key times in UTC to the
// second, and the members of every object in a Plugin's answers sorted by name,
// so a document that has not changed hashes the same on every check-in and is
// not sent again. A Plugin may print the same answer with its members in
// another order on each run (a serializer iterating a hash map does), and
// those bytes are forwarded unchanged; only the hash sees them sorted. The
// order of an array's elements is part of the answer and counts.
func Fingerprint(inv wire.Inventory) (string, error) {
	keys := make([]wire.KeyInfo, len(inv.Keys))
	copy(keys, inv.Keys)
	sort.Slice(keys, func(i, j int) bool { return keys[i].SPKISHA256 < keys[j].SPKISHA256 })
	for i := range keys {
		keys[i].CreatedAt = keys[i].CreatedAt.UTC().Truncate(time.Second)
	}
	plugins := make([]wire.PluginInventory, len(inv.Plugins))
	copy(plugins, inv.Plugins)
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].ID < plugins[j].ID })
	for i := range plugins {
		var err error
		if plugins[i].Describe, err = sortedMembers(plugins[i].Describe); err != nil {
			return "", err
		}
		if plugins[i].Discover, err = sortedMembers(plugins[i].Discover); err != nil {
			return "", err
		}
	}
	passwords := make([]wire.EncryptionPasswordInfo, len(inv.EncryptionPasswords))
	copy(passwords, inv.EncryptionPasswords)
	sort.Slice(passwords, func(i, j int) bool { return passwords[i].Fingerprint < passwords[j].Fingerprint })
	raw, err := json.Marshal(wire.Inventory{Diagnostics: inv.Diagnostics, Plugins: plugins, Keys: keys, EncryptionPasswords: passwords, AutoUpdate: inv.AutoUpdate})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// sortedMembers re-encodes a JSON value with every object's members sorted by
// name, which encoding/json does for a map; numbers keep their text.
func sortedMembers(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
