// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package jwtcmd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file/localfs"
	"cloudeng.io/webapp/webauth/jwtutil"
)

// CreateFlags are the flags of the jwt create command.
type CreateFlags struct {
	KeyID        string    `subcmd:"key-id,,key ID for the signing key pair"`
	KeyUser      string    `subcmd:"key-user,,user associated with the key pair"`
	Algorithm    Algorithm `subcmd:"algorithm,mldsa44,'signing algorithm for the key pair: mldsa44 or ed25519'"`
	KeychainItem string    `subcmd:"keychain-item,,keychain item to add the private key to"`
	PublicKey    string    `subcmd:"public-key,,'file to write the public key to, defaults to <key-file>.pub.json when a key file is given'"`
	Update       bool      `subcmd:"update,false,overwrite an existing key file or keychain entry"`
}

// CreateOption configures Create.
type CreateOption func(*createOptions)

type createOptions struct {
	keyID, keyUser string
	out            io.Writer
}

// WithDefaultKeyID sets the key ID used when --key-id is not specified.
func WithDefaultKeyID(id string) CreateOption {
	return func(o *createOptions) {
		o.keyID = id
	}
}

// WithDefaultKeyUser sets the key user used when --key-user is not specified.
func WithDefaultKeyUser(user string) CreateOption {
	return func(o *createOptions) {
		o.keyUser = user
	}
}

// WithCreateOutput sets the writer that Create reports what it created to,
// os.Stdout by default, or os.Stderr when the private key is written to
// stdout.
func WithCreateOutput(w io.Writer) CreateOption {
	return func(o *createOptions) {
		o.out = w
	}
}

// Create generates a new JWT signing key pair. The private key is written to
// keyFile, a .json file (or stdout for "-", with the key bytes redacted
// unless stdout is piped), and/or added to the keychain item named by
// --keychain-item in the read/write keychain filesystem in ctx (see
// keyscmd.ReadWriteKeychainFSFromContext); at least one is required. The
// public key is written to --public-key or, when a key file is given, to
// <key-file>.pub.json (<user>-<id>.pub.json when the key file is stdout).
// Existing files and keychain entries are only replaced with --update.
func Create(ctx context.Context, fv CreateFlags, keyFile string, opts ...CreateOption) error {
	var o createOptions
	for _, opt := range opts {
		opt(&o)
	}
	user, id := cmp.Or(fv.KeyUser, o.keyUser), cmp.Or(fv.KeyID, o.keyID)
	pubFile, alg, err := checkCreate(ctx, fv, keyFile, user, id)
	if err != nil {
		return err
	}
	info, err := alg.NewKeyInfo(user, id)
	if err != nil {
		return err
	}
	if keyFile != "" {
		if err := keyscmd.SafeWriteKeyInfoJSON(ctx, info, keyFile, 0600); err != nil {
			return fmt.Errorf("failed to write the private key to %q: %w", keyFile, err)
		}
	}
	if fv.KeychainItem != "" {
		if err := addToKeychain(ctx, fv.KeychainItem, fv.Update, info); err != nil {
			// Remove a key file that was created above, so that Create can
			// be retried without --update.
			if !fv.Update && keyFile != "" && !keyscmd.IsStdoutStdin(keyFile) {
				_ = localfs.New().Delete(ctx, keyFile)
			}
			return err
		}
	}
	if pubFile != "" {
		if err := writePublicKey(ctx, info, pubFile); err != nil {
			return err
		}
	}
	report(o.out, keyFile, fv.KeychainItem, pubFile, alg, info)
	return nil
}

// checkCreate checks the arguments to Create before anything is written and
// returns the public key file, if any, and the algorithm to use.
func checkCreate(ctx context.Context, fv CreateFlags, keyFile, user, id string) (string, Algorithm, error) {
	if id == "" {
		return "", "", fmt.Errorf("a key id is required, see --key-id")
	}
	if user == "" {
		return "", "", fmt.Errorf("a key user is required, see --key-user")
	}
	if keyFile == "" && fv.KeychainItem == "" {
		return "", "", fmt.Errorf("a key file or --keychain-item is required")
	}
	if fv.KeychainItem != "" {
		if _, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx); !ok {
			return "", "", fmt.Errorf("no keychain is available to add the key to keychain item %q", fv.KeychainItem)
		}
	}
	pubFile, err := publicKeyFile(keyFile, fv.PublicKey, user, id)
	if err != nil {
		return "", "", err
	}
	if err := checkDst(ctx, keyFile, fv.Update); err != nil {
		return "", "", err
	}
	if err := checkDst(ctx, pubFile, fv.Update); err != nil {
		return "", "", err
	}
	alg, err := fv.Algorithm.Normalize()
	return pubFile, alg, err
}

func publicKeyFile(keyFile, publicKey, user, id string) (string, error) {
	switch {
	case publicKey != "":
		if keyscmd.IsStdoutStdin(publicKey) {
			return "", fmt.Errorf("--public-key must name a file")
		}
		return publicKey, nil
	case keyFile == "":
		return "", nil
	case keyscmd.IsStdoutStdin(keyFile):
		return user + "-" + id + ".pub.json", nil
	default:
		return strings.TrimSuffix(keyFile, ".json") + ".pub.json", nil
	}
}

// checkDst returns an error if dst cannot be written: stdout that is not
// piped, a file without a .json extension, or one that exists when update is
// false.
func checkDst(ctx context.Context, dst string, update bool) error {
	if dst == "" {
		return nil
	}
	if err := keyscmd.IsDstSafe(dst); err != nil {
		return err
	}
	if keyscmd.IsStdoutStdin(dst) {
		return nil
	}
	if ext := filepath.Ext(dst); ext != ".json" {
		return fmt.Errorf("expected a .json file, got %q with extension %q", dst, ext)
	}
	if update {
		return nil
	}
	_, err := localfs.New().Stat(ctx, dst)
	switch {
	case err == nil:
		return fmt.Errorf("%q already exists, use --update to overwrite it", dst)
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("failed to check for an existing %q: %w", dst, err)
	}
}

func addToKeychain(ctx context.Context, item string, update bool, info keys.Info) error {
	kfs, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx)
	if !ok {
		return fmt.Errorf("no keychain is available to add the key to keychain item %q", item)
	}
	kw := keyscmd.NewKeyWriter(kfs)
	if err := kw.SetKeys(ctx, item, update, info); err != nil {
		return fmt.Errorf("failed to add the key to keychain item %q: %w", item, err)
	}
	return nil
}

func writePublicKey(ctx context.Context, info keys.Info, dst string) error {
	out, err := json.Marshal(jwtutil.CloneKeyInfoForPublicKey(info))
	if err != nil {
		return fmt.Errorf("failed to marshal the public key: %w", err)
	}
	if err := localfs.New().WriteFileCtx(ctx, dst, out, 0644); err != nil { //nolint:gosec // a public key is not secret.
		return fmt.Errorf("failed to write the public key to %q: %w", dst, err)
	}
	return nil
}

func report(out io.Writer, keyFile, item, pubFile string, alg Algorithm, info keys.Info) {
	if out == nil {
		out = os.Stdout
		if keyscmd.IsStdoutStdin(keyFile) && keyFile != "" {
			out = os.Stderr
		}
	}
	fmt.Fprintf(out, "Created %s JWT signing key pair:\n", alg.DisplayName()) //nolint:errcheck
	if keyFile != "" {
		if keyscmd.IsStdoutStdin(keyFile) {
			keyFile = "stdout"
		}
		fmt.Fprintf(out, "              file: %s\n", keyFile) //nolint:errcheck
	}
	if item != "" {
		fmt.Fprintf(out, "     keychain item: %s\n", item) //nolint:errcheck
	}
	if pubFile != "" {
		fmt.Fprintf(out, "   public key file: %s\n", pubFile) //nolint:errcheck
	}
	fmt.Fprintf(out, "            key ID: %s\n", info.ID)   //nolint:errcheck
	fmt.Fprintf(out, "              user: %s\n", info.User) //nolint:errcheck
}
