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
	KeyID     string    `subcmd:"key-id,,key ID for the signing key pair"`
	KeyUser   string    `subcmd:"key-user,,user associated with the key pair"`
	Algorithm Algorithm `subcmd:"algorithm,mldsa44,'signing algorithm for the key pair: mldsa44 or ed25519'"`
	PublicKey string    `subcmd:"public-key,,'file to write the public key to, defaults to <key-file>.pub.json when the key file is not stdout'"`
	Update    bool      `subcmd:"update,false,overwrite existing key files"`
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

// Create generates a new JWT signing key pair and writes the private key, as
// a JSON encoded keys.Info, to keyFile, which must be a .json file or "-" for
// stdout. Stdout must be piped, so that the key can be passed directly to a
// keychain or secrets manager, for example:
//
//	jwt create --key-user=me --key-id=signer - | cloudeng-keychain write <item> -
//
// Create does not access any keychain itself. The public key is written to
// --public-key or, when keyFile is not stdout, to <key-file>.pub.json.
// Existing files are only replaced with --update.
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
	if err := keyscmd.SafeWriteKeyInfoJSON(ctx, info, keyFile, 0600); err != nil {
		return fmt.Errorf("failed to write the private key to %q: %w", keyFile, err)
	}
	if pubFile != "" {
		if err := writePublicKey(ctx, info, pubFile); err != nil {
			return err
		}
	}
	report(o.out, keyFile, pubFile, alg, info)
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
	if keyFile == "" {
		return "", "", fmt.Errorf("a key file, or - for stdout, is required")
	}
	pubFile, err := publicKeyFile(keyFile, fv.PublicKey)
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

func publicKeyFile(keyFile, publicKey string) (string, error) {
	switch {
	case publicKey != "":
		if keyscmd.IsStdoutStdin(publicKey) {
			return "", fmt.Errorf("--public-key must name a file")
		}
		return publicKey, nil
	case keyscmd.IsStdoutStdin(keyFile):
		return "", nil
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

func report(out io.Writer, keyFile, pubFile string, alg Algorithm, info keys.Info) {
	toStdout := keyscmd.IsStdoutStdin(keyFile)
	if out == nil {
		out = os.Stdout
		if toStdout {
			out = os.Stderr
		}
	}
	if toStdout {
		keyFile = "stdout"
	}
	fmt.Fprintf(out, "Created %s JWT signing key pair:\n", alg.DisplayName()) //nolint:errcheck
	fmt.Fprintf(out, "              file: %s\n", keyFile)                     //nolint:errcheck
	if pubFile != "" {
		fmt.Fprintf(out, "   public key file: %s\n", pubFile) //nolint:errcheck
	}
	fmt.Fprintf(out, "            key ID: %s\n", info.ID)   //nolint:errcheck
	fmt.Fprintf(out, "              user: %s\n", info.User) //nolint:errcheck
}
