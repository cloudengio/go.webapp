// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd

import (
	"context"
	"fmt"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file"
	"cloudeng.io/file/localfs"
	"cloudeng.io/webapp/webauth/jwtutil"
	"gopkg.in/yaml.v3"
)

// LoadKeys adds keys to ks from the named files and keychain items. Each
// file or item may contain either a key store, as a list or map of keys in
// JSON or YAML, or a single key as written by Create. Keychain items are read
// from the read-only keychain filesystem in ctx (see
// keyscmd.ReadOnlyKeychainFSFromContext), so that this package does not
// depend on any particular keychain implementation.
func LoadKeys(ctx context.Context, ks *keys.InMemoryKeyStore, files, keychainItems []string) error {
	lfs := localfs.New()
	for _, name := range files {
		if err := loadKeys(ctx, ks, lfs, name); err != nil {
			return fmt.Errorf("failed to load keys from %q: %w", name, err)
		}
	}
	if len(keychainItems) == 0 {
		return nil
	}
	kfs, ok := keyscmd.ReadOnlyKeychainFSFromContext(ctx)
	if !ok {
		return fmt.Errorf("no keychain is available to read keychain items %v from", keychainItems)
	}
	for _, item := range keychainItems {
		if err := loadKeys(ctx, ks, kfs, item); err != nil {
			return fmt.Errorf("failed to load keys from keychain item %q: %w", item, err)
		}
	}
	return nil
}

func loadKeys(ctx context.Context, ks *keys.InMemoryKeyStore, fs file.ReadFileFS, name string) error {
	data, err := fs.ReadFileCtx(ctx, name)
	if err != nil {
		return err
	}
	storeErr := yaml.Unmarshal(data, ks)
	if storeErr == nil {
		return nil
	}
	var ki keys.Info
	if err := yaml.Unmarshal(data, &ki); err != nil || ki.ID == "" {
		return storeErr
	}
	ks.Add(ki)
	return nil
}

// ResolveKeys returns the keys named by specs from the key store in ctx.
func ResolveKeys(ctx context.Context, specs ...keys.KeySpec) ([]keys.Info, error) {
	store, ok := keys.KeyStoreFromContext(ctx)
	if !ok || store == nil {
		return nil, jwtutil.ErrNoKeyStore
	}
	infos, err := store.GetSpecs(specs...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", jwtutil.ErrKeyNotFound, err)
	}
	return infos, nil
}
