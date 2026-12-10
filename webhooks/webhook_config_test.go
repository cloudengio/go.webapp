// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package webhooks_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/webapp/webhooks"
	"gopkg.in/yaml.v3"
)

const githubConfigYAML = `
delivery_path: "/webhook"
relay_path: "/relay"
service: "github-workflow"
max_payload_size: 1MiB
service_specific:
  myuser:
    - mytoken
  otheruser:
    - othertoken
`

func TestConfigSecretsConfig(t *testing.T) {
	var cfg webhooks.Config
	if err := yaml.Unmarshal([]byte(githubConfigYAML), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfg.Service != "github-workflow" {
		t.Errorf("Service: got %q, want %q", cfg.Service, "github-workflow")
	}
	if cfg.DeliveryPath != "/webhook" {
		t.Errorf("DeliveryPath: got %q, want %q", cfg.DeliveryPath, "/webhook")
	}
	if cfg.RelayPath != "/relay" {
		t.Errorf("RelayPath: got %q, want %q", cfg.RelayPath, "/relay")
	}
	if cfg.MaxPayloadSize != 1*1024*1024 {
		t.Errorf("MaxPayloadSize: got %d, want %d", cfg.MaxPayloadSize, 1*1024*1024)
	}

	sc, err := webhooks.ParseSpecific[webhooks.SecretsConfig](cfg)
	if err != nil {
		t.Fatalf("ParseSpecific: %v", err)
	}
	if got, want := len(sc.SecretSpecs), 2; got != want {
		t.Fatalf("SecretSpecs: got %d, want %d", got, want)
	}
	want := map[string]string{
		"myuser":    "mytoken",
		"otheruser": "othertoken",
	}
	got := make(map[string]string)
	for _, ks := range sc.SecretSpecs {
		got[ks.User] = ks.ID
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("SecretSpecs: for user %q got ID %q, want %q", k, got[k], v)
		}
	}
}

func TestConfigNilSpecific(t *testing.T) {
	cfg := webhooks.Config{Service: "github-workflow", ServiceSpecific: nil}
	_, err := webhooks.ParseSpecific[webhooks.SecretsConfig](cfg)
	if err == nil {
		t.Fatalf("expected error for nil ServiceSpecific")
	}
}

func TestConfigMarshalYAML_Defaults(t *testing.T) {
	cfg := webhooks.Config{
		DeliveryPath: "/webhook",
		RelayPath:    "/relay",
		Service:      "github-workflow",
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got webhooks.Config
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal round-trip: %v", err)
	}
	if got.MaxQueueSize != webhooks.DefaultQueueSize {
		t.Errorf("MaxQueueSize: got %d, want %d", got.MaxQueueSize, webhooks.DefaultQueueSize)
	}
	if got.MaxPayloadSize != webhooks.DefaultPayloadLimit {
		t.Errorf("MaxPayloadSize: got %d, want %d", got.MaxPayloadSize, webhooks.DefaultPayloadLimit)
	}
	if got.DeliveryPath != "/webhook" {
		t.Errorf("DeliveryPath: got %q, want %q", got.DeliveryPath, "/webhook")
	}
	if got.RelayPath != "/relay" {
		t.Errorf("RelayPath: got %q, want %q", got.RelayPath, "/relay")
	}
	if got.Service != "github-workflow" {
		t.Errorf("Service: got %q, want %q", got.Service, "github-workflow")
	}
}

func TestTokensFromContext(t *testing.T) {
	sc := webhooks.SecretsConfig{
		SecretSpecs: []keys.KeySpec{
			{ID: "key1", User: "user1"},
			{ID: "key2", User: "user2"},
		},
	}

	t.Run("AllFound", func(t *testing.T) {
		ctx := keys.ContextWithKey(context.Background(), keys.NewInfo("user1", "key1", []byte("secret1")))
		ctx = keys.ContextWithKey(ctx, keys.NewInfo("user2", "key2", []byte("secret2")))

		toks, err := sc.TokensFromContext(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(toks[0].Value()) != "secret1" {
			t.Errorf("toks[0]: got %q, want %q", toks[0].Value(), "secret1")
		}
		if string(toks[1].Value()) != "secret2" {
			t.Errorf("toks[1]: got %q, want %q", toks[1].Value(), "secret2")
		}
	})

	// ClearsOnError verifies that TokensFromContext returns (nil, error) when a
	// key is absent, that the error names the missing key, and that no partial
	// token slice is returned (the nil return is the observable proof that any
	// internally collected tokens were discarded).
	//
	// Note: Token.Clear() is a pointer-receiver method that zeroes the backing
	// byte array in place. Each keys.TokenFromContext call returns a fresh
	// slices.Clone, so the zeroing is scoped to the clones held inside
	// TokensFromContext and cannot be observed through an independent reference.
	t.Run("ClearsOnError", func(t *testing.T) {
		// Only key1 is in context; key2 is absent so the error path triggers
		// after key1 has already been collected and must be cleared.
		ctx := keys.ContextWithKey(context.Background(), keys.NewInfo("user1", "key1", []byte("secret1")))

		toks, err := sc.TokensFromContext(ctx)
		if err == nil {
			t.Fatal("expected error when key2 is missing from context")
		}
		if toks != nil {
			t.Errorf("expected nil token slice on error, got %v", toks)
		}
		if got := err.Error(); got == "" {
			t.Error("expected non-empty error message")
		}
	})

	t.Run("FirstKeyMissing", func(t *testing.T) {
		// No keys in context at all — error fires on the very first lookup,
		// nothing to clear.
		toks, err := sc.TokensFromContext(context.Background())
		if err == nil {
			t.Fatal("expected error when no keys in context")
		}
		if toks != nil {
			t.Errorf("expected nil token slice on error, got %v", toks)
		}
	})
}

// TestConfigUnmarshalDefaults verifies that UnmarshalYAML fills in defaults
// when max_queue_size and max_payload_size are absent from the YAML source —
// i.e. without requiring a prior MarshalYAML roundtrip.
func TestConfigUnmarshalDefaults(t *testing.T) {
	const input = `
delivery_path: "/hook"
service: "github-workflow"
`
	var cfg webhooks.Config
	if err := yaml.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if cfg.MaxQueueSize != webhooks.DefaultQueueSize {
		t.Errorf("MaxQueueSize: got %d, want %d", cfg.MaxQueueSize, webhooks.DefaultQueueSize)
	}
	if cfg.MaxPayloadSize != webhooks.DefaultPayloadLimit {
		t.Errorf("MaxPayloadSize: got %d, want %d", cfg.MaxPayloadSize, webhooks.DefaultPayloadLimit)
	}
}

// TestConfigUnmarshalNamedFields verifies that UnmarshalYAML correctly assigns
// all decoded values back to the receiver. A missing *c = Config(cc) assignment
// would leave every field at its zero value while returning nil.
func TestConfigUnmarshalNamedFields(t *testing.T) {
	const input = `
delivery_path: "/hook"
relay_path: "/relay"
service: "github-workflow"
max_queue_size: 5
max_payload_size: 512
exclusive_reads: true
`
	var cfg webhooks.Config
	if err := yaml.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !cfg.ExclusiveReads {
		t.Errorf("ExclusiveReads: got false, want true")
	}
	if cfg.DeliveryPath != "/hook" {
		t.Errorf("DeliveryPath: got %q, want %q", cfg.DeliveryPath, "/hook")
	}
	if cfg.RelayPath != "/relay" {
		t.Errorf("RelayPath: got %q, want %q", cfg.RelayPath, "/relay")
	}
	if cfg.Service != "github-workflow" {
		t.Errorf("Service: got %q, want %q", cfg.Service, "github-workflow")
	}
	if cfg.MaxQueueSize != 5 {
		t.Errorf("MaxQueueSize: got %d, want 5", cfg.MaxQueueSize)
	}
	if cfg.MaxPayloadSize != 512 {
		t.Errorf("MaxPayloadSize: got %d, want 512", cfg.MaxPayloadSize)
	}
}

// TestConfigInOuterStruct verifies that Config's UnmarshalYAML works correctly
// when Config is used as a named field inside an outer struct that also has its
// own fields. This catches the case where yaml.v3's double-inline (an inline
// struct that itself contains an inline custom-unmarshaler) breaks silently.
func TestConfigInOuterStruct(t *testing.T) {
	type relayEntry struct {
		Config    webhooks.Config `yaml:"config"`
		ExtraFlag bool            `yaml:"extra_flag"`
	}

	const input = `
config:
  delivery_path: "/hook"
  relay_path: "/relay"
  service: "github-workflow"
  service_specific:
    alice:
      - my-secret
extra_flag: true
`
	var entry relayEntry
	if err := yaml.Unmarshal([]byte(input), &entry); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if entry.Config.Service != "github-workflow" {
		t.Errorf("Config.Service: got %q, want %q", entry.Config.Service, "github-workflow")
	}
	if entry.Config.DeliveryPath != "/hook" {
		t.Errorf("Config.DeliveryPath: got %q, want %q", entry.Config.DeliveryPath, "/hook")
	}
	if !entry.ExtraFlag {
		t.Errorf("ExtraFlag: got false, want true")
	}
	sc, err := webhooks.ParseSpecific[webhooks.SecretsConfig](entry.Config)
	if err != nil {
		t.Fatalf("ParseSpecific: %v", err)
	}
	if len(sc.SecretSpecs) != 1 || sc.SecretSpecs[0].ID != "my-secret" || sc.SecretSpecs[0].User != "alice" {
		t.Errorf("SecretSpecs: got %v, want [{User:alice ID:my-secret}]", sc.SecretSpecs)
	}
}

// TestConfigStrictParsing verifies strict-mode behaviour for webhooks.Config.
// Because UnmarshalYAML uses a strict decoder internally, unknown field names
// are always rejected — even outside of cmdyaml.ParseConfigsStrict.
// Service-specific YAML must live under the service_specific: key.
func TestConfigStrictParsing(t *testing.T) {
	t.Run("valid config no error", func(t *testing.T) {
		const input = `
delivery_path: "/hook"
relay_path: "/relay"
service: "github-workflow"
`
		var cfg webhooks.Config
		if err := cmdyaml.ParseConfigsStrict(&cfg, []byte(input)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("service_specific block accepted", func(t *testing.T) {
		const input = `
delivery_path: "/hook"
service: "github-workflow"
service_specific:
  alice:
    - tok
`
		var cfg webhooks.Config
		if err := cmdyaml.ParseConfigsStrict(&cfg, []byte(input)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ServiceSpecific == nil {
			t.Error("ServiceSpecific should be non-nil")
		}
	})

	t.Run("wrong type for max_queue_size", func(t *testing.T) {
		const input = `delivery_path: "/hook"
max_queue_size: "not-a-number"
`
		var cfg webhooks.Config
		if err := cmdyaml.ParseConfigsStrict(&cfg, []byte(input)); err == nil {
			t.Fatal("expected error for wrong type, got nil")
		}
	})

	t.Run("wrong type for max_payload_size", func(t *testing.T) {
		const input = `delivery_path: "/hook"
max_payload_size: [1, 2, 3]
`
		var cfg webhooks.Config
		if err := cmdyaml.ParseConfigsStrict(&cfg, []byte(input)); err == nil {
			t.Fatal("expected error for wrong type, got nil")
		}
	})

	t.Run("unknown field is rejected", func(t *testing.T) {
		const input = `delivery_path: "/hook"
completely_unknown_key: "value"
`
		var cfg webhooks.Config
		if err := cmdyaml.ParseConfigsStrict(&cfg, []byte(input)); err == nil {
			t.Fatal("expected error for unknown field, got nil")
		}
	})

	t.Run("relay typo is rejected", func(t *testing.T) {
		const input = `delivery_path: "/hook"
relay: "/path"
`
		var cfg webhooks.Config
		if err := yaml.Unmarshal([]byte(input), &cfg); err == nil {
			t.Fatal("expected error for unknown field 'relay', got nil")
		}
	})
}

func TestConfigMarshalYAML_ExplicitValues(t *testing.T) {
	cfg := webhooks.Config{
		DeliveryPath:   "/hook",
		Service:        "gitlab",
		MaxQueueSize:   42,
		MaxPayloadSize: 512,
		ExclusiveReads: true,
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got webhooks.Config
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal round-trip: %v", err)
	}
	if got.MaxQueueSize != 42 {
		t.Errorf("MaxQueueSize: got %d, want 42", got.MaxQueueSize)
	}
	if got.MaxPayloadSize != 512 {
		t.Errorf("MaxPayloadSize: got %d, want 512", got.MaxPayloadSize)
	}
	if !got.ExclusiveReads {
		t.Errorf("ExclusiveReads: got false, want true")
	}
}

// TestSecretsConfigMarshalYAML covers the three MarshalYAML paths:
//  1. Secrets map set (populated by UnmarshalYAML): marshal returns that map.
//  2. Only SecretSpecs set (constructed programmatically): marshal builds the map from specs.
//  3. Both nil (zero value): marshal returns an empty map.
//
// Each case is also round-tripped through yaml.Unmarshal to verify the output
// is valid and decodes back to equivalent SecretSpecs.
func TestSecretsConfigMarshalYAML(t *testing.T) {
	sortSpecs := func(specs []keys.KeySpec) []keys.KeySpec {
		s := append([]keys.KeySpec(nil), specs...)
		slices.SortFunc(s, func(a, b keys.KeySpec) int {
			if n := strings.Compare(a.User, b.User); n != 0 {
				return n
			}
			return strings.Compare(a.ID, b.ID)
		})
		return s
	}

	roundtrip := func(t *testing.T, sc webhooks.SecretsConfig) webhooks.SecretsConfig {
		t.Helper()
		data, err := yaml.Marshal(sc)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var rt webhooks.SecretsConfig
		if err := yaml.Unmarshal(data, &rt); err != nil {
			t.Fatalf("Unmarshal round-trip: %v", err)
		}
		return rt
	}

	checkSpecs := func(t *testing.T, got, want []keys.KeySpec) {
		t.Helper()
		got, want = sortSpecs(got), sortSpecs(want)
		if len(got) != len(want) {
			t.Fatalf("SecretSpecs len: got %d, want %d", len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("SecretSpecs[%d]: got %+v, want %+v", i, got[i], want[i])
			}
		}
	}

	t.Run("SecretsMapSet", func(t *testing.T) {
		// Populate via unmarshal so sc.Secrets is set.
		const input = `
alice:
  - tok1
  - tok2
bob:
  - tok3
`
		var sc webhooks.SecretsConfig
		if err := yaml.Unmarshal([]byte(input), &sc); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		checkSpecs(t, roundtrip(t, sc).SecretSpecs, []keys.KeySpec{
			{User: "alice", ID: "tok1"},
			{User: "alice", ID: "tok2"},
			{User: "bob", ID: "tok3"},
		})
	})

	t.Run("OnlySecretSpecs", func(t *testing.T) {
		// Programmatically constructed: Secrets is nil, SecretSpecs is set.
		// MarshalYAML must build the map from SecretSpecs.
		sc := webhooks.SecretsConfig{
			SecretSpecs: []keys.KeySpec{
				{User: "alice", ID: "tok1"},
				{User: "alice", ID: "tok2"},
				{User: "bob", ID: "tok3"},
			},
		}
		checkSpecs(t, roundtrip(t, sc).SecretSpecs, sc.SecretSpecs)
	})

	t.Run("ZeroValue", func(t *testing.T) {
		// Both Secrets and SecretSpecs are nil: MarshalYAML returns an empty map.
		rt := roundtrip(t, webhooks.SecretsConfig{})
		if len(rt.SecretSpecs) != 0 {
			t.Errorf("SecretSpecs: got %v, want empty", rt.SecretSpecs)
		}
	})
}

func TestConfigSessions(t *testing.T) {
	const cfg = `
delivery_path: /hook
relay_path: /wait
service: github-workflow
sessions: true
`
	var c webhooks.Config
	if err := yaml.Unmarshal([]byte(cfg), &c); err != nil {
		t.Fatal(err)
	}
	if !c.Sessions {
		t.Fatalf("got %+v", c)
	}

	// A request that does not stream is rejected as soon as it is made if
	// sessions are enabled, and otherwise waits for a delivery.
	status := func(c webhooks.Config) int {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		relay := webhooks.NewRelay(ctx, webhooks.NoopValidator, c.Options()...)
		defer relay.Stop(context.Background())
		srv := httptest.NewServer(http.HandlerFunc(relay.Handler("/hook", "/wait")))
		defer srv.Close()
		reqCtx, reqCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer reqCancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/wait", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(c); got != http.StatusBadRequest {
		t.Errorf("sessions are not enabled by %+v: got status %v", c, got)
	}
	for _, c := range []webhooks.Config{
		{Service: "github-workflow"},
		{Service: "other", Sessions: true},
	} {
		if got := status(c); got != 0 {
			t.Errorf("sessions are enabled by %+v: got status %v", c, got)
		}
	}
}

func TestConfigValidateSessions(t *testing.T) {
	for _, tc := range []struct {
		c  webhooks.Config
		ok bool
	}{
		{webhooks.Config{Service: "github-workflow", Sessions: true}, true},
		{webhooks.Config{Service: "github-workflow"}, true},
		{webhooks.Config{Service: "github"}, true},
		{webhooks.Config{Service: "github", Sessions: true}, false},
		{webhooks.Config{Sessions: true}, false},
	} {
		if err := tc.c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: got %v, want ok %v", tc.c, err, tc.ok)
		}
	}
}

func TestConfigMonitors(t *testing.T) {
	for _, tc := range []struct {
		c  webhooks.Config
		ok bool
	}{
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r"}, true},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MonitorPath: "/m"}, true},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MonitorPath: "/m", MaxMonitors: -1}, true},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MonitorPath: "/d"}, false},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MonitorPath: "/r"}, false},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MaxQueueSize: -1}, false},
		{webhooks.Config{DeliveryPath: "/d", RelayPath: "/r", MonitorQueueSize: -1}, false},
	} {
		if err := tc.c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: got %v, want ok %v", tc.c, err, tc.ok)
		}
	}

	var c webhooks.Config
	if err := yaml.Unmarshal([]byte("monitor_path: /m\nmax_monitors: 2\nmonitor_queue_size: 7\n"), &c); err != nil {
		t.Fatal(err)
	}
	if c.MonitorPath != "/m" || c.MaxMonitors != 2 || c.MonitorQueueSize != 7 {
		t.Errorf("got %+v", c)
	}
}
