// Package config loads and validates cloud-auth's declarative federation config.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// Config is the top-level federation config (schema version 1).
type Config struct {
	Version int      `yaml:"version"`
	Source  Source   `yaml:"source"`
	Targets []Target `yaml:"targets"`
	Refresh Refresh  `yaml:"refresh"`
}

// Source configures runtime detection.
type Source struct {
	// Detect pins which runtime the workload may authenticate as: "auto" (the default), a cloud ("aws"), or a cloud and sub-runtime ("aws-ec2").
	Detect string `yaml:"detect"`
}

// Refresh configures credential refresh timing.
type Refresh struct {
	Buffer string `yaml:"buffer"` // e.g. "5m"
}

// Target is a named target binding.
type Target struct {
	Name                      string `yaml:"name"`
	Cloud                     string `yaml:"cloud"`
	Audience                  string `yaml:"audience"`
	Role                      string `yaml:"role"`
	WorkloadIdentityPool      string `yaml:"workload_identity_pool"`
	ImpersonateServiceAccount string `yaml:"impersonate_service_account"`
	Tenant                    string `yaml:"tenant"`
	ClientID                  string `yaml:"client_id"`
	Scope                     string `yaml:"scope"`
	SessionName               string `yaml:"session_name"`
	FederationRule            string `yaml:"federation_rule"`
	Organization              string `yaml:"organization"`
	Workspace                 string `yaml:"workspace"`
	ServiceAccountID          string `yaml:"service_account_id"`
	IdentityProvider          string `yaml:"identity_provider"`
}

// Load reads, applies environment overrides, and validates a config file.
func Load(path string) (*Config, error) {
	return LoadWithEnv(path, os.Getenv)
}

// LoadWithEnv is Load with an injectable environment lookup (for tests).
func LoadWithEnv(path string, getenv func(string) string) (*Config, error) {
	// #nosec G304 -- config path is supplied by the operator (--config / default);
	// reading an operator-named file is the documented behaviour.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: reading %s: %w", path, err)
	}
	// Unknown keys are errors: a misspelled `source:` or `impersonate_service_account:` would otherwise be dropped silently, lifting a restriction or changing which identity comes back.
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: parsing %s: %w", path, err)
	}
	c.applyEnv(getenv)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// applyEnv overlays CLOUD_AUTH_* environment overrides (env > file).
func (c *Config) applyEnv(getenv func(string) string) {
	if v := getenv("CLOUD_AUTH_SOURCE_DETECT"); v != "" {
		c.Source.Detect = v
	}
	if v := getenv("CLOUD_AUTH_REFRESH_BUFFER"); v != "" {
		c.Refresh.Buffer = v
	}
}

// Validate enforces the fail-closed rules.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("config: unsupported version %d (want 1)", c.Version)
	}
	seen := map[string]bool{}
	for i, t := range c.Targets {
		if t.Name == "" {
			return fmt.Errorf("config: target #%d has no name", i)
		}
		if seen[t.Name] {
			return fmt.Errorf("config: duplicate target name %q", t.Name)
		}
		seen[t.Name] = true

		cloud, err := core.ParseFederationTarget(t.Cloud)
		if err != nil {
			return fmt.Errorf("config: target %q: %w", t.Name, err)
		}
		if _, err := t.resolve(cloud); err != nil {
			return fmt.Errorf("config: target %q: %w", t.Name, err)
		}
	}
	if c.Refresh.Buffer != "" {
		if _, err := c.RefreshBuffer(); err != nil {
			return fmt.Errorf("config: refresh.buffer %q: %w", c.Refresh.Buffer, err)
		}
	}
	// Reject an unparseable selector here rather than at first exchange.
	if _, err := c.SourceSelector(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// SourceSelector returns the parsed source.detect restriction.
func (c *Config) SourceSelector() (core.Selector, error) {
	return core.ParseSelector(c.Source.Detect)
}

// RefreshBuffer returns the parsed refresh buffer (default 5m).
func (c *Config) RefreshBuffer() (time.Duration, error) {
	if c.Refresh.Buffer == "" {
		return 5 * time.Minute, nil
	}
	d, err := time.ParseDuration(c.Refresh.Buffer)
	if err == nil && d < 0 {
		// A negative buffer would silently turn proactive refresh off.
		err = errors.New("must not be negative")
	}
	return d, err
}

// Target resolves a named target into a core.Target.
func (c *Config) Target(name string) (core.Target, error) {
	for _, t := range c.Targets {
		if t.Name != name {
			continue
		}
		cloud, err := core.ParseFederationTarget(t.Cloud)
		if err != nil {
			return core.NoTarget{}, err
		}
		return t.resolve(cloud)
	}
	return core.NoTarget{}, fmt.Errorf("config: no target named %q", name)
}

// Build returns the concrete per-cloud target from t's fields, without validating it.
func (t Target) Build(cloud core.Cloud) (core.Target, error) {
	switch cloud {
	case core.AWS:
		return core.AWSTarget{RoleARN: t.Role, TokenAudience: t.Audience, SessionName: t.SessionName}, nil
	case core.GCP:
		return core.GCPTarget{
			WorkloadIdentityPool:      t.WorkloadIdentityPool,
			ImpersonateServiceAccount: t.ImpersonateServiceAccount,
			TokenAudience:             t.Audience,
		}, nil
	case core.Azure:
		return core.AzureTarget{Tenant: t.Tenant, ClientID: t.ClientID, TokenAudience: t.Audience, Scope: t.Scope}, nil
	case core.Anthropic:
		return core.AnthropicTarget{
			FederationRuleID: t.FederationRule,
			OrganizationID:   t.Organization,
			ServiceAccountID: t.ServiceAccountID,
			WorkspaceID:      t.Workspace,
			TokenAudience:    t.Audience,
		}, nil
	case core.OpenAI:
		return core.OpenAITarget{
			IdentityProviderID: t.IdentityProvider,
			ServiceAccountID:   t.ServiceAccountID,
			TokenAudience:      t.Audience,
		}, nil
	default:
		return core.NoTarget{}, fmt.Errorf("unsupported target cloud %q", cloud)
	}
}

// resolve builds and validates the concrete per-cloud target.
func (t Target) resolve(cloud core.Cloud) (core.Target, error) {
	out, err := t.Build(cloud)
	if err != nil {
		return core.NoTarget{}, err
	}
	// Reject fields that belong to another cloud rather than ignoring them: a tenant on an AWS target means the operator has the wrong block, and silently dropping it is how a target ends up pointing somewhere unintended.
	if err := t.rejectForeignFields(cloud); err != nil {
		return core.NoTarget{}, err
	}
	if err := out.Validate(); err != nil {
		return core.NoTarget{}, err
	}
	return out, nil
}

// rejectForeignFields reports config keys set for a different cloud.
func (t Target) rejectForeignFields(cloud core.Cloud) error {
	type field struct {
		name  string
		value string
		owner core.Cloud
	}
	for _, f := range []field{
		{"role", t.Role, core.AWS},
		{"session_name", t.SessionName, core.AWS},
		{"workload_identity_pool", t.WorkloadIdentityPool, core.GCP},
		{"impersonate_service_account", t.ImpersonateServiceAccount, core.GCP},
		{"tenant", t.Tenant, core.Azure},
		{"client_id", t.ClientID, core.Azure},
		{"scope", t.Scope, core.Azure},
		{"federation_rule", t.FederationRule, core.Anthropic},
		{"organization", t.Organization, core.Anthropic},
		{"workspace", t.Workspace, core.Anthropic},
		{"identity_provider", t.IdentityProvider, core.OpenAI},
	} {
		// service_account_id is shared by Anthropic and OpenAI, so it is checked below.
		if f.value != "" && f.owner != cloud {
			return fmt.Errorf("%q is a %s setting but this target's cloud is %s", f.name, f.owner, cloud)
		}
	}
	if t.ServiceAccountID != "" && cloud != core.Anthropic && cloud != core.OpenAI {
		return fmt.Errorf("%q is an anthropic or openai setting but this target's cloud is %s", "service_account_id", cloud)
	}
	return nil
}
