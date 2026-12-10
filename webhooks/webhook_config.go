// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webhooks

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/keys"
	"gopkg.in/yaml.v3"
)

// Config represents the configuration for a webhook server.
type Config struct {
	DeliveryPath     string            `yaml:"delivery_path" doc:"path to receive webhooks on"`
	RelayPath        string            `yaml:"relay_path" doc:"path to read relay payloads from"`
	MonitorPath      string            `yaml:"monitor_path,omitempty" doc:"optional path to monitor relayed payloads without consuming them, add mode=consumed to see only those that are read; monitors are sent every payload so this path needs the same access control as relay_path"`
	MaxMonitors      int               `yaml:"max_monitors,omitempty" doc:"maximum number of concurrent monitors, leave empty for the default of 4, or negative for no limit"`
	MonitorQueueSize int               `yaml:"monitor_queue_size,omitempty" doc:"number of payloads to buffer for each monitor, leave empty to use max_queue_size"`
	MaxPayloadSize   cmdyaml.ByteSize  `yaml:"max_payload_size" doc:"maximum allowed payload size for incoming webhook requests in bytes, e.g. 1048576 for 1MB"`
	MaxQueueSize     int               `yaml:"max_queue_size" doc:"maximum number of payloads to hold in the queue for processing, leave empty for default"`
	ExclusiveReads   bool              `yaml:"exclusive_reads" doc:"if true, at most one long poll reader is admitted at a time and concurrent readers are rejected with 409 Conflict"`
	Sessions         bool              `yaml:"sessions,omitempty" doc:"if true, webhooks that are part of the same session are relayed to the same long poll reader"`
	SessionTimeout   time.Duration     `yaml:"session_timeout,omitempty" doc:"if sessions are enabled, how long a session may go without a webhook before it is ended, leave empty for no timeout"`
	Service          string            `yaml:"service" doc:"type of webhook to serve, e.g. github-workflow, etc."`
	ServiceSpecific  *cmdyaml.Deferred `yaml:"service_specific" doc:"additional details specific to the type of webhook being served, leave empty for default"`
}

func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	type config Config
	var cc config
	// Re-encode the node so we can run a strict decoder over it, catching
	// unknown field names (e.g. "relay" instead of "relay_path").
	data, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cc); err != nil {
		return err
	}
	if cc.MaxQueueSize == 0 {
		cc.MaxQueueSize = DefaultQueueSize
	}
	if cc.MaxPayloadSize == 0 {
		cc.MaxPayloadSize = cmdyaml.ByteSize(DefaultPayloadLimit)
	}
	*c = Config(cc)
	return nil
}

func (c Config) MarshalYAML() (any, error) {
	type config Config
	cc := config(c)
	if cc.MaxQueueSize == 0 {
		cc.MaxQueueSize = DefaultQueueSize
	}
	if cc.MaxPayloadSize == 0 {
		cc.MaxPayloadSize = cmdyaml.ByteSize(DefaultPayloadLimit)
	}
	return cc, nil
}

func (c Config) Options() []Option {
	opts := []Option{
		WithQueueSize(int64(c.MaxQueueSize)),
		WithMaxPayloadSize(int64(c.MaxPayloadSize)),
		WithExclusiveReads(c.ExclusiveReads),
		WithMaxMonitors(c.MaxMonitors),
		WithMonitorQueueSize(int64(c.MonitorQueueSize)),
	}
	if c.Sessions {
		if key := sessionKeyFor(c.Service); key != nil {
			opts = append(opts, WithSessions(key), WithSessionTimeout(c.SessionTimeout))
		}
	}
	return opts
}

// Validate reports whether sessions are enabled for a service without them,
// monitor_path is the same as delivery_path or relay_path, or a queue size is
// negative.
func (c Config) Validate() error {
	if c.Sessions && sessionKeyFor(c.Service) == nil {
		return fmt.Errorf("sessions are not supported by service %q", c.Service)
	}
	if c.MonitorPath != "" && (c.MonitorPath == c.DeliveryPath || c.MonitorPath == c.RelayPath) {
		return fmt.Errorf("monitor_path %q must differ from delivery_path and relay_path", c.MonitorPath)
	}
	if c.MaxQueueSize < 0 {
		return fmt.Errorf("max_queue_size %d cannot be negative", c.MaxQueueSize)
	}
	if c.MonitorQueueSize < 0 {
		return fmt.Errorf("monitor_queue_size %d cannot be negative", c.MonitorQueueSize)
	}
	return nil
}

// sessionKeyFor returns the SessionKeyFunc for a service, or nil if it has none.
func sessionKeyFor(service string) SessionKeyFunc {
	if service == "github-workflow" {
		return GitHubWorkflowSessionKey
	}
	return nil
}

// SecretsConfig represents the secrets used to validate incoming webhooks.
// Keys are users (e.g. a GitHub username or email address) and values are
// lists of secret IDs that identify entries in the key store. SecretSpecs is
// populated automatically during unmarshal and must not be set directly.
//
// YAML format (the node itself is the map — no wrapper key):
//
//	alice@example.com:
//	  - secret-id-1
//	  - secret-id-2
//	bob@example.com:
//	  - other-secret
//
// Note that SecretsConfig cannot be inlined by a parent YAML struct,
// it must always be a named field.
type SecretsConfig struct {
	Secrets     map[string][]string `yaml:"-" doc:"map of users to lists of secret IDs, where users are service specific (e.g. GitHub usernames or email addresses) and secret IDs identify entries in the key store"`
	SecretSpecs []keys.KeySpec      `yaml:"-" doc:"-"`
}

func (sc *SecretsConfig) UnmarshalYAML(node *yaml.Node) error {
	var secrets map[string][]string
	if err := node.Decode(&secrets); err != nil {
		return fmt.Errorf("unmarshal SecretsConfig: %v", err)
	}
	sc.Secrets = secrets
	var totalSpecs int
	for _, ids := range secrets {
		totalSpecs += len(ids)
	}
	sc.SecretSpecs = make([]keys.KeySpec, 0, totalSpecs)
	for user, ids := range secrets {
		for _, id := range ids {
			sc.SecretSpecs = append(sc.SecretSpecs, keys.KeySpec{User: user, ID: id})
		}
	}
	return nil
}

func (sc SecretsConfig) MarshalYAML() (any, error) {
	if sc.Secrets != nil {
		return sc.Secrets, nil
	}
	if sc.SecretSpecs == nil {
		return map[string][]string{}, nil
	}
	secrets := make(map[string][]string, len(sc.SecretSpecs))
	for _, spec := range sc.SecretSpecs {
		secrets[spec.User] = append(secrets[spec.User], spec.ID)
	}
	return secrets, nil

}

func (sc SecretsConfig) TokensFromContext(ctx context.Context) ([]keys.Token, error) {
	toks := make([]keys.Token, len(sc.SecretSpecs))
	for i, spec := range sc.SecretSpecs {
		tok, ok := keys.TokenFromContext(ctx, spec.User, spec.ID)
		if !ok {
			for j := range i {
				tok := toks[j]
				tok.Clear()
				toks[j] = keys.Token{}
			}
			return nil, fmt.Errorf("error retrieving key for spec %q", spec)
		}
		toks[i] = tok
	}
	return toks, nil
}

var (
	ErrWrongServiceSpecificConfig = fmt.Errorf("missing service specific config")
)

func ParseSpecific[T any](c Config) (T, error) {
	var cfg T
	if c.ServiceSpecific == nil {
		return cfg, ErrWrongServiceSpecificConfig
	}
	cfg, err := cmdyaml.ParseDeferred[T](c.ServiceSpecific)
	if err != nil {
		return cfg, fmt.Errorf("failed to parse %v webhook config: %w", c.Service, err)
	}
	return cfg, nil
}
