// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package oauth2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/keys"
)

// ClientKeyExtra defines the schema of the extra field in a
// cloudeng.io/cmdutil/keys.Info entry holding OAuth 2.0 client credentials
// (client_id in extra and optional client_secret in token):
//
//	key_id: google-oauth
//	user: default            # optional
//	token: <client_secret>   # optional for public clients
//	extra:
//	  client_id: <client_id>
type ClientKeyExtra struct {
	ClientID string `json:"client_id" yaml:"client_id"`
}

// ClientCredentialsConfig is a YAML/JSON-serializable configuration type for
// CLIs that accept or store an OAuth 2.0 client_id and client_secret pair
// and convert it into a keys.Info entry.
type ClientCredentialsConfig struct {
	KeyID        string          `yaml:"key_id,omitempty" json:"key_id,omitempty" doc:"optional key_id for keys.Info; defaults to client_id when empty"`
	ClientID     string          `yaml:"client_id" json:"client_id" doc:"OAuth2 client ID"`
	ClientSecret keys.TokenBytes `yaml:"client_secret,omitempty" json:"client_secret,omitempty" doc:"OAuth2 client secret (optional for public PKCE clients)"`
}

// Clear zeros ClientSecret. Callers should call Clear, typically using a
// defer statement, once the credentials are no longer needed.
func (c ClientCredentialsConfig) Clear() {
	c.ClientSecret.Clear()
}

// Validate checks that ClientID is non-empty.
func (c ClientCredentialsConfig) Validate() error {
	if strings.TrimSpace(c.ClientID) == "" {
		return fmt.Errorf("%w: client_id is required", ErrInvalidConfig)
	}
	return nil
}

// String redacts ClientSecret while formatting ClientCredentialsConfig.
func (c ClientCredentialsConfig) String() string {
	secret := c.ClientSecret.String()
	if c.KeyID != "" {
		return fmt.Sprintf("key_id=%s client_id=%s client_secret=%s", c.KeyID, c.ClientID, secret)
	}
	return fmt.Sprintf("client_id=%s client_secret=%s", c.ClientID, secret)
}

// KeyInfo creates a keys.Info for user holding ClientID in extra
// (ClientKeyExtra) and ClientSecret as the token. The resulting Info uses
// KeyID if set, falling back to ClientID.
func (c ClientCredentialsConfig) KeyInfo(user string) (keys.Info, error) {
	return c.KeyInfoWithID(user, c.KeyID)
}

// KeyInfoWithID creates a keys.Info for user and keyID (falling back to
// ClientID when keyID is empty) holding ClientID in extra (ClientKeyExtra)
// and ClientSecret as the token. The returned Info holds its own copy of
// ClientSecret, so c may be cleared independently of it.
func (c ClientCredentialsConfig) KeyInfoWithID(user, keyID string) (keys.Info, error) {
	if err := c.Validate(); err != nil {
		return keys.Info{}, err
	}
	cid := strings.TrimSpace(c.ClientID)
	id := strings.TrimSpace(keyID)
	if id == "" {
		id = cid
	}
	var secret []byte
	if len(c.ClientSecret) > 0 {
		// NewClientKeyInfo zeroes its input, so pass a copy to leave
		// c.ClientSecret intact for the caller to clear.
		secret = slices.Clone(c.ClientSecret)
	}
	return NewClientKeyInfo(user, id, cid, secret), nil
}

// NewClientKeyInfo creates a keys.Info holding an OAuth 2.0 client_id in
// extra (ClientKeyExtra) and clientSecret as the key token. clientSecret is
// cloned and the input slice is zeroed; it may be empty for public PKCE
// clients.
func NewClientKeyInfo(user, id, clientID string, clientSecret []byte) keys.Info {
	info := keys.NewInfo(user, id, clientSecret)
	info.WithExtra(ClientKeyExtra{ClientID: clientID})
	return info
}

// ClientCredentialsFromKeyInfo extracts the OAuth 2.0 client_id and
// client_secret from info according to the ClientKeyExtra key_info format.
// Callers should zero the returned secret slice when finished.
func ClientCredentialsFromKeyInfo(info keys.Info) (clientID string, clientSecret []byte, err error) {
	var extra ClientKeyExtra
	if err := info.UnmarshalExtra(&extra); err != nil {
		return "", nil, fmt.Errorf("%w: key %v: failed to unmarshal extra client credentials: %w", ErrInvalidConfig, info.KeySpec(), err)
	}
	clientID = strings.TrimSpace(extra.ClientID)
	if clientID == "" {
		return "", nil, fmt.Errorf("%w: key %v: extra.client_id is required", ErrInvalidConfig, info.KeySpec())
	}
	tok := info.Token()
	defer tok.Clear()
	return clientID, bytes.Clone(tok.Value()), nil
}

// lookupClientCredentials retrieves client_id and client_secret from the
// keys.Info entry named by spec in the key store carried by ctx.
func lookupClientCredentials(ctx context.Context, field string, spec keys.KeySpec) (string, []byte, error) {
	info, ok := keys.KeyInfoFromContext(ctx, spec.User, spec.ID)
	if !ok {
		return "", nil, fmt.Errorf("%w: %s: key %v not found in the context's key store", ErrInvalidConfig, field, spec)
	}
	cid, sec, err := ClientCredentialsFromKeyInfo(info)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", field, err)
	}
	return cid, sec, nil
}

// keyToken returns the token of the key named by spec from the key store
// carried by ctx.
func keyToken(ctx context.Context, field string, spec keys.KeySpec) ([]byte, error) {
	info, ok := keys.KeyInfoFromContext(ctx, spec.User, spec.ID)
	if !ok {
		return nil, fmt.Errorf("%w: %s: key %v not found in the context's key store", ErrInvalidConfig, field, spec)
	}
	tok := info.Token()
	defer tok.Clear()
	return bytes.Clone(tok.Value()), nil
}

// parseECP256Key parses an ECDSA P-256 private key that is either PEM
// encoded (eg. an Apple .p8 file) or base64 encoded PKCS#8 (or SEC 1) DER.
func parseECP256Key(data []byte) (*ecdsa.PrivateKey, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	} else if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); err == nil {
		der = decoded
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key is a %T, not an ECDSA key", k)
		}
		key = ek
	} else if ek, err := x509.ParseECPrivateKey(der); err == nil {
		key = ek
	} else {
		return nil, fmt.Errorf("failed to parse ECDSA private key")
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("ECDSA key uses %v, ES256 requires P-256", key.Curve.Params().Name)
	}
	return key, nil
}

// jwtClientSecret generates, and caches, client secrets that are ES256
// signed JWTs as specified by a ClientSecretJWTConfig.
type jwtClientSecret struct {
	cfg ClientSecretJWTConfig
	key *ecdsa.PrivateKey
	now func() time.Time

	mu      sync.Mutex
	cached  string
	expires time.Time
}

func newJWTClientSecret(ctx context.Context, cfg ClientSecretJWTConfig, now func() time.Time) (*jwtClientSecret, error) {
	data, err := keyToken(ctx, "client_secret_jwt.key", cfg.Key)
	if err != nil {
		return nil, err
	}
	key, err := parseECP256Key(data)
	clear(data)
	if err != nil {
		return nil, fmt.Errorf("%w: client_secret_jwt.key %v: %w", ErrInvalidConfig, cfg.Key, err)
	}
	return &jwtClientSecret{cfg: cfg, key: key, now: now}, nil
}

// secret returns a signed JWT, reusing the previous one while more than half
// of its lifetime remains.
func (j *jwtClientSecret) secret() (string, error) {
	now := j.now()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cached != "" && now.Add(j.cfg.TTL/2).Before(j.expires) {
		return j.cached, nil
	}
	exp := now.Add(j.cfg.TTL)
	signed, err := j.sign(now, exp)
	if err != nil {
		return "", err
	}
	j.cached, j.expires = signed, exp
	return signed, nil
}

func (j *jwtClientSecret) sign(iat, exp time.Time) (string, error) {
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{"ES256", j.cfg.KeyID, "JWT"})
	if err != nil {
		return "", err
	}
	// aud is a single string rather than an array, as Apple expects.
	claims, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{j.cfg.Issuer, j.cfg.Subject, j.cfg.Audience, iat.Unix(), exp.Unix()})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, j.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("oauth2: failed to sign client secret JWT: %w", err)
	}
	// JWS ES256 signatures are the fixed size concatenation of r and s.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + enc.EncodeToString(sig), nil
}
