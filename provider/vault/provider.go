// Package vault provides HashiCorp Vault identity broker provider implementation.
package vault

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// Provider implements core.LifecycleProvider for HashiCorp Vault.
type Provider struct {
	mu     sync.Mutex
	client VaultClient

	// resolveFailed caches a configuration failure so the second call reports the original cause rather than retrying a lookup that fails the same way.
	resolveFailed error
}

// resolve lazily builds the HTTP client from VAULT_ADDR and VAULT_TOKEN.
func (p *Provider) resolve() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		return nil
	}
	if p.resolveFailed != nil {
		return p.resolveFailed
	}

	client, err := NewClient()
	if err != nil {
		p.resolveFailed = err
		return err
	}
	p.client = client
	return nil
}

// VaultClient abstracts Vault API operations for testing.
type VaultClient interface {
	// Auth method operations
	EnableAuthMethod(ctx context.Context, path string, methodType string, config *AuthMethodConfig) error
	DisableAuthMethod(ctx context.Context, path string) error
	ReadAuthMethod(ctx context.Context, path string) (*AuthMethod, error)
	TuneAuthMethod(ctx context.Context, path string, config *AuthMethodConfig) error

	// Enumeration, for `cloud-auth audit`.
	ListAuthMethods(ctx context.Context) (map[string]*AuthMethod, error)
	// ListRoleNames lists the role names on one auth mount.
	ListRoleNames(ctx context.Context, path string) ([]string, error)

	// JWT/OIDC Auth operations
	WriteJWTRole(ctx context.Context, path, roleName string, role *JWTRole) error
	ReadJWTRole(ctx context.Context, path, roleName string) (*JWTRole, error)
	DeleteJWTRole(ctx context.Context, path, roleName string) error
	WriteJWTConfig(ctx context.Context, path string, config *JWTAuthConfig) error
	ReadJWTConfig(ctx context.Context, path string) (*JWTAuthConfig, error)

	// AWS Auth operations
	WriteAWSRole(ctx context.Context, path, roleName string, role *AWSRole) error
	ReadAWSRole(ctx context.Context, path, roleName string) (*AWSRole, error)
	DeleteAWSRole(ctx context.Context, path, roleName string) error
	WriteAWSConfig(ctx context.Context, path string, config *AWSAuthConfig) error

	// Secrets Engine operations
	EnableSecretsEngine(ctx context.Context, path, engineType string, config *SecretsEngineConfig) error
	DisableSecretsEngine(ctx context.Context, path string) error

	// AWS Secrets Engine operations
	WriteAWSSecretsRole(ctx context.Context, path, roleName string, role *AWSSecretsRole) error
	ReadAWSSecretsRole(ctx context.Context, path, roleName string) (*AWSSecretsRole, error)
	GenerateAWSCredentials(ctx context.Context, path, roleName string) (*AWSCredentials, error)
	GenerateAWSCredentialsWithTTL(ctx context.Context, path, roleName, ttl string) (*AWSCredentials, error)
	GenerateAWSSTSCredentials(ctx context.Context, path, roleName, roleARN, ttl string) (*AWSCredentials, error)

	// GCP Secrets Engine operations
	GenerateGCPAccessToken(ctx context.Context, path, roleName string) (*GCPAccessToken, error)
	GenerateGCPServiceAccountKey(ctx context.Context, path, roleName string) (*GCPServiceAccountKey, error)

	// Azure Secrets Engine operations
	GenerateAzureCredentials(ctx context.Context, path, roleName string) (*AzureCredentials, error)

	// Policy operations
	WritePolicy(ctx context.Context, name, policy string) error
	DeletePolicy(ctx context.Context, name string) error
	ReadPolicy(ctx context.Context, name string) (string, error)

	// Token operations
	CreateToken(ctx context.Context, opts *CreateTokenOptions) (*TokenResponse, error)
}

// AuthMethod represents a Vault auth method.
type AuthMethod struct {
	Type        string
	Path        string
	Description string
	Config      *AuthMethodConfig
}

// AuthMethodConfig contains auth method configuration.
type AuthMethodConfig struct {
	DefaultLeaseTTL string
	MaxLeaseTTL     string
	Description     string
}

// JWTRole represents a Vault JWT auth role.
type JWTRole struct {
	RoleType            string                 `json:"role_type,omitempty" yaml:"role_type,omitempty"`
	BoundAudiences      []string               `json:"bound_audiences,omitempty" yaml:"bound_audiences,omitempty"`
	BoundSubject        string                 `json:"bound_subject,omitempty" yaml:"bound_subject,omitempty"`
	BoundClaims         map[string]interface{} `json:"bound_claims,omitempty" yaml:"bound_claims,omitempty"`
	ClaimMappings       map[string]string      `json:"claim_mappings,omitempty" yaml:"claim_mappings,omitempty"`
	UserClaim           string                 `json:"user_claim,omitempty" yaml:"user_claim,omitempty"`
	GroupsClaim         string                 `json:"groups_claim,omitempty" yaml:"groups_claim,omitempty"`
	TokenPolicies       []string               `json:"token_policies,omitempty" yaml:"token_policies,omitempty"`
	TokenTTL            int                    `json:"token_ttl,omitempty" yaml:"token_ttl,omitempty"`
	TokenMaxTTL         int                    `json:"token_max_ttl,omitempty" yaml:"token_max_ttl,omitempty"`
	TokenBoundCIDRs     []string               `json:"token_bound_cidrs,omitempty" yaml:"token_bound_cidrs,omitempty"`
	AllowedRedirectURIs []string               `json:"allowed_redirect_uris,omitempty" yaml:"allowed_redirect_uris,omitempty"`
}

// JWTAuthConfig contains JWT auth method configuration.
type JWTAuthConfig struct {
	OIDCDiscoveryURL     string   `json:"oidc_discovery_url,omitempty" yaml:"oidc_discovery_url,omitempty"`
	OIDCClientID         string   `json:"oidc_client_id,omitempty" yaml:"oidc_client_id,omitempty"`
	OIDCClientSecret     string   `json:"oidc_client_secret,omitempty" yaml:"oidc_client_secret,omitempty"`
	JWKSUrl              string   `json:"jwks_url,omitempty" yaml:"jwks_url,omitempty"`
	JWKSCAPEM            string   `json:"jwks_ca_pem,omitempty" yaml:"jwks_ca_pem,omitempty"`
	JWTValidationPubKeys []string `json:"jwt_validation_pubkeys,omitempty" yaml:"jwt_validation_pubkeys,omitempty"`
	BoundIssuer          string   `json:"bound_issuer,omitempty" yaml:"bound_issuer,omitempty"`
	DefaultRole          string   `json:"default_role,omitempty" yaml:"default_role,omitempty"`
}

// AWSRole represents a Vault AWS auth role.
type AWSRole struct {
	AuthType             string   `json:"auth_type,omitempty" yaml:"auth_type,omitempty"`
	BoundAccountID       []string `json:"bound_account_id,omitempty" yaml:"bound_account_id,omitempty"`
	BoundIAMPrincipalARN []string `json:"bound_iam_principal_arn,omitempty" yaml:"bound_iam_principal_arn,omitempty"`
	BoundIAMRoleARN      []string `json:"bound_iam_role_arn,omitempty" yaml:"bound_iam_role_arn,omitempty"`
	BoundEC2InstanceID   []string `json:"bound_ec2_instance_id,omitempty" yaml:"bound_ec2_instance_id,omitempty"`
	BoundRegion          []string `json:"bound_region,omitempty" yaml:"bound_region,omitempty"`
	BoundVPCID           []string `json:"bound_vpc_id,omitempty" yaml:"bound_vpc_id,omitempty"`
	BoundSubnetID        []string `json:"bound_subnet_id,omitempty" yaml:"bound_subnet_id,omitempty"`
	InferredAWSRegion    string   `json:"inferred_aws_region,omitempty" yaml:"inferred_aws_region,omitempty"`
	InferredEntityType   string   `json:"inferred_entity_type,omitempty" yaml:"inferred_entity_type,omitempty"`
	TokenPolicies        []string `json:"token_policies,omitempty" yaml:"token_policies,omitempty"`
	TokenTTL             int      `json:"token_ttl,omitempty" yaml:"token_ttl,omitempty"`
	TokenMaxTTL          int      `json:"token_max_ttl,omitempty" yaml:"token_max_ttl,omitempty"`
	ResolveAWSUniqueIDs  bool     `json:"resolve_aws_unique_ids,omitempty" yaml:"resolve_aws_unique_ids,omitempty"`
}

// AWSAuthConfig contains AWS auth method configuration.
type AWSAuthConfig struct {
	AccessKey         string   `json:"access_key,omitempty" yaml:"access_key,omitempty"`
	SecretKey         string   `json:"secret_key,omitempty" yaml:"secret_key,omitempty"`
	IAMServerIDHeader string   `json:"iam_server_id_header_value,omitempty" yaml:"iam_server_id_header_value,omitempty"`
	STSEndpoint       string   `json:"sts_endpoint,omitempty" yaml:"sts_endpoint,omitempty"`
	STSRegion         string   `json:"sts_region,omitempty" yaml:"sts_region,omitempty"`
	AllowedSTSHeaders []string `json:"allowed_sts_header_values,omitempty" yaml:"allowed_sts_header_values,omitempty"`
}

// SecretsEngineConfig contains secrets engine configuration.
type SecretsEngineConfig struct {
	DefaultLeaseTTL string
	MaxLeaseTTL     string
	Description     string
}

// AWSSecretsRole represents a Vault AWS secrets engine role.
type AWSSecretsRole struct {
	CredentialType      string   `json:"credential_type" yaml:"credential_type"`
	RoleARNs            []string `json:"role_arns,omitempty" yaml:"role_arns,omitempty"`
	PolicyARNs          []string `json:"policy_arns,omitempty" yaml:"policy_arns,omitempty"`
	PolicyDocument      string   `json:"policy_document,omitempty" yaml:"policy_document,omitempty"`
	IAMGroups           []string `json:"iam_groups,omitempty" yaml:"iam_groups,omitempty"`
	DefaultSTSTTL       int      `json:"default_sts_ttl,omitempty" yaml:"default_sts_ttl,omitempty"`
	MaxSTSTTL           int      `json:"max_sts_ttl,omitempty" yaml:"max_sts_ttl,omitempty"`
	UserPath            string   `json:"user_path,omitempty" yaml:"user_path,omitempty"`
	PermissionsBoundary string   `json:"permissions_boundary_arn,omitempty" yaml:"permissions_boundary_arn,omitempty"`
}

// AWSCredentials represents generated AWS credentials.
type AWSCredentials struct {
	AccessKey     string
	SecretKey     string
	SessionToken  string
	LeaseDuration int
	LeaseID       string
}

// GCPAccessToken represents a generated GCP access token.
type GCPAccessToken struct {
	Token            string
	ExpiresAtSeconds int64
	TokenTTL         int
	LeaseID          string
	LeaseDuration    int
}

// GCPServiceAccountKey represents a generated GCP service account key.
type GCPServiceAccountKey struct {
	PrivateKeyData string // Base64-encoded JSON key
	KeyAlgorithm   string
	KeyType        string
	LeaseID        string
	LeaseDuration  int
}

// AzureCredentials represents generated Azure credentials.
type AzureCredentials struct {
	ClientID      string
	ClientSecret  string
	LeaseDuration int
	LeaseID       string
}

// CreateTokenOptions contains options for creating a Vault token.
type CreateTokenOptions struct {
	Policies    []string
	TTL         string
	DisplayName string
	NumUses     int
	Renewable   bool
	Metadata    map[string]string
}

// TokenResponse contains a created Vault token.
type TokenResponse struct {
	Token         string
	Accessor      string
	LeaseDuration int
	Renewable     bool
	Policies      []string
}

// CrossCloudTokenOutput contains credentials for cross-cloud authentication.
type CrossCloudTokenOutput struct {
	// Token is the primary credential (access token or access key).
	Token string
	// Secret is the secondary credential if applicable (secret key).
	Secret string
	// SessionToken is an optional session token (for AWS STS).
	SessionToken string
	// TokenType describes the type of credentials.
	TokenType string
	// ExpiresAt is when the credentials expire.
	ExpiresAt time.Time
	// Provider is the target cloud provider.
	Provider core.Cloud
	// LeaseID is the Vault lease ID for renewal/revocation.
	LeaseID string
}

// GenerateAWSCredentialsInput contains parameters for generating AWS credentials via Vault.
type GenerateAWSCredentialsInput struct {
	// SecretsEnginePath is the path to the AWS secrets engine (default: "aws").
	SecretsEnginePath string
	// RoleName is the name of the AWS secrets engine role.
	RoleName string
	// TTL is the requested credential TTL (optional).
	TTL string
	// RoleARN is for assuming a specific AWS role (STS credentials only).
	RoleARN string
}

// GenerateAzureCredentialsInput contains parameters for generating Azure credentials via Vault.
type GenerateAzureCredentialsInput struct {
	// SecretsEnginePath is the path to the Azure secrets engine (default: "azure").
	SecretsEnginePath string
	// RoleName is the name of the Azure secrets engine role.
	RoleName string
}

// GenerateGCPCredentialsInput contains parameters for generating GCP credentials via Vault.
type GenerateGCPCredentialsInput struct {
	// SecretsEnginePath is the path to the GCP secrets engine (default: "gcp").
	SecretsEnginePath string
	// RoleName is the name of the GCP secrets engine role.
	RoleName string
	// KeyType is the type of key to generate ("access_token" or "service_account_key").
	KeyType string
}

// VaultBrokerSpec specifies a Vault identity broker configuration.
type VaultBrokerSpec struct {
	// VaultAddress is the Vault server address.
	VaultAddress string `json:"vault_address" yaml:"vault_address"`

	// AuthMethodPath is the path for the auth method.
	AuthMethodPath string `json:"auth_method_path" yaml:"auth_method_path"`

	// AuthMethodType is the type of auth method ("jwt", "aws", etc.).
	AuthMethodType string `json:"auth_method_type" yaml:"auth_method_type"`

	// RoleName is the name of the role to create.
	RoleName string `json:"role_name" yaml:"role_name"`

	// JWTConfig is for JWT/OIDC auth methods.
	JWTConfig *JWTAuthConfig `json:"jwt_config,omitempty" yaml:"jwt_config,omitempty"`

	// JWTRole is the JWT role configuration.
	JWTRole *JWTRole `json:"jwt_role,omitempty" yaml:"jwt_role,omitempty"`

	// AWSConfig is for AWS auth methods.
	AWSConfig *AWSAuthConfig `json:"aws_config,omitempty" yaml:"aws_config,omitempty"`

	// AWSRole is the AWS role configuration.
	AWSRole *AWSRole `json:"aws_role,omitempty" yaml:"aws_role,omitempty"`

	// Policies to grant to authenticated entities.
	Policies []string `json:"policies,omitempty" yaml:"policies,omitempty"`

	// PolicyDocument is an inline policy to create.
	PolicyDocument string `json:"policy_document,omitempty" yaml:"policy_document,omitempty"`

	// Source identifies the source identity provider.
	Source core.Cloud `json:"source" yaml:"source"`
}

// MechanismVaultBroker identifies a Vault broker mechanism.
const MechanismVaultBroker core.MechanismType = "vault_broker"

// Type implements core.MechanismSpec.
func (s *VaultBrokerSpec) Type() core.MechanismType {
	return MechanismVaultBroker
}

// Validate implements core.MechanismSpec.
func (s *VaultBrokerSpec) Validate() error {
	if s.VaultAddress == "" {
		return fmt.Errorf("vault_address is required")
	}
	if s.AuthMethodPath == "" {
		return fmt.Errorf("auth_method_path is required")
	}
	if s.AuthMethodType == "" {
		return fmt.Errorf("auth_method_type is required")
	}
	if s.RoleName == "" {
		return fmt.Errorf("role_name is required")
	}
	// Both go into request paths. Reserved characters are escaped there; a dot segment is not something escaping can fix, and a "/" in a role name would address a different resource.
	for _, seg := range strings.Split(strings.Trim(s.AuthMethodPath, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("auth_method_path %q is not a valid mount path", s.AuthMethodPath)
		}
	}
	if strings.Contains(s.RoleName, "/") || s.RoleName == "." || s.RoleName == ".." {
		return fmt.Errorf("role_name %q must be a single path segment", s.RoleName)
	}

	switch s.AuthMethodType {
	case "jwt", "oidc":
		if s.JWTConfig == nil && s.JWTRole == nil {
			return fmt.Errorf("jwt_config or jwt_role is required for JWT auth")
		}
	case "aws":
		if s.AWSRole == nil {
			return fmt.Errorf("aws_role is required for AWS auth")
		}
	default:
		return fmt.Errorf("unsupported auth_method_type: %s", s.AuthMethodType)
	}

	return nil
}

// SourceProvider implements core.MechanismSpec.
func (s *VaultBrokerSpec) SourceProvider() core.Cloud {
	return s.Source
}

// TargetProvider implements core.MechanismSpec.
func (s *VaultBrokerSpec) TargetProvider() core.Cloud {
	return core.Vault
}

// ProviderOption configures the Provider.
type ProviderOption func(*Provider)

// WithVaultClient sets the Vault client.
func WithVaultClient(client VaultClient) ProviderOption {
	return func(p *Provider) {
		p.client = client
	}
}

// New creates a new Vault provider.
func New(opts ...ProviderOption) *Provider {
	p := &Provider{}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Name implements core.Provider.
func (p *Provider) Name() core.Cloud {
	return core.Vault
}

// Capabilities implements core.Provider.
func (p *Provider) Capabilities() []core.Capability {
	return []core.Capability{
		core.CapabilitySetup,
		core.CapabilityValidate,
		core.CapabilityDelete,
		core.CapabilityDryRun,
		core.CapabilityFederationOIDC,
	}
}

// HasCapability implements core.Provider.
func (p *Provider) HasCapability(cap core.Capability) bool {
	for _, c := range p.Capabilities() {
		if c == cap {
			return true
		}
	}
	return false
}

// requireClient reports whether this provider can reach Vault.
func (p *Provider) requireClient() error {
	if err := p.resolve(); err != nil {
		return core.ErrValidation("could not reach Vault: not configured").
			WithCause(err).
			WithProvider(core.Vault).
			WithDetail("hint", "Set VAULT_ADDR and VAULT_TOKEN (and VAULT_NAMESPACE on Enterprise), "+
				"or pass vault.WithVaultClient; --dry-run needs neither")
	}
	if p.client == nil {
		return core.ErrValidation("Vault client not configured").
			WithProvider(core.Vault).
			WithDetail("hint", "Pass vault.WithVaultClient, or use --dry-run")
	}
	return nil
}

// Setup implements core.LifecycleProvider.
func (p *Provider) Setup(ctx context.Context, spec core.MechanismSpec, opts core.SetupOptions) (*core.Outputs, error) {
	// A dry run describes a plan and must not need a client, matching every other provider.
	if !opts.DryRun {
		if err := p.requireClient(); err != nil {
			return nil, err
		}
	}
	vaultSpec, ok := spec.(*VaultBrokerSpec)
	if !ok || vaultSpec == nil {
		return nil, core.ErrValidation(fmt.Sprintf("unsupported spec type: %T", spec)).
			WithProvider(core.Vault)
	}
	if !opts.DryRun {
		if err := p.checkAddress(vaultSpec.VaultAddress); err != nil {
			return nil, err
		}
	}

	var plan core.Plan
	resourceIDs := make(map[string]string)

	resourceIDs["vault_address"] = vaultSpec.VaultAddress
	resourceIDs["auth_path"] = vaultSpec.AuthMethodPath
	resourceIDs["role_name"] = vaultSpec.RoleName
	resourceIDs["auth_type"] = vaultSpec.AuthMethodType

	authExists := false
	// A failure after this run enabled the mount takes the mount with it (and everything written under it); a mount that was already there is left alone.
	enabledMount := false
	// On a mount that was already there, each write records how to take itself back.
	type undoStep struct {
		resource string
		run      func(context.Context) error
	}
	var undo []undoStep
	var unreverted []string
	fail := func(failure error) error {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if enabledMount {
			if err := p.client.DisableAuthMethod(rctx, vaultSpec.AuthMethodPath); err != nil {
				return &core.RollbackError{
					OriginalError: failure, RollbackErrors: []error{err},
					OrphanedResources: []string{"auth/" + vaultSpec.AuthMethodPath},
				}
			}
			return failure
		}
		rb := &core.RollbackError{OriginalError: failure, OrphanedResources: unreverted}
		for i := len(undo) - 1; i >= 0; i-- {
			if err := undo[i].run(rctx); err != nil {
				rb.RollbackErrors = append(rb.RollbackErrors, err)
				rb.OrphanedResources = append(rb.OrphanedResources, undo[i].resource)
			} else {
				rb.CleanedResources = append(rb.CleanedResources, undo[i].resource)
			}
		}
		if len(rb.OrphanedResources) == 0 {
			return failure
		}
		return rb
	}
	// ponytail: an overwritten auth config is reported, not restored. Vault never returns its secrets on read, so writing back what was read would save a config without them.
	configOverwritten := func() {
		if authExists {
			unreverted = append(unreverted, "auth/"+vaultSpec.AuthMethodPath+"/config (overwritten; the previous value was not restored)")
		}
	}

	// Step 1: Enable auth method if not exists.
	if !opts.DryRun {
		_, err := p.client.ReadAuthMethod(ctx, vaultSpec.AuthMethodPath)
		authExists = err == nil
	}

	if !authExists {
		action := core.PlannedAction{
			Operation:    "create",
			ResourceType: "auth-method",
			Details: map[string]interface{}{
				"path": vaultSpec.AuthMethodPath,
				"type": vaultSpec.AuthMethodType,
			},
			Reversible: true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			err := p.client.EnableAuthMethod(ctx, vaultSpec.AuthMethodPath, vaultSpec.AuthMethodType, nil)
			if err != nil {
				return nil, core.ErrPermission("failed to enable auth method").
					WithCause(err).WithProvider(core.Vault)
			}
			enabledMount = true
		}
	}

	// Step 2: Configure auth method
	if vaultSpec.JWTConfig != nil {
		action := core.PlannedAction{
			Operation:    "update",
			ResourceType: "jwt-config",
			Details:      map[string]interface{}{"path": vaultSpec.AuthMethodPath},
			Reversible:   true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			if err := p.client.WriteJWTConfig(ctx, vaultSpec.AuthMethodPath, vaultSpec.JWTConfig); err != nil {
				return nil, fail(core.ErrPermission("failed to configure JWT auth").
					WithCause(err).WithProvider(core.Vault))
			}
			configOverwritten()
		}
	}

	if vaultSpec.AWSConfig != nil {
		action := core.PlannedAction{
			Operation:    "update",
			ResourceType: "aws-config",
			Details:      map[string]interface{}{"path": vaultSpec.AuthMethodPath},
			Reversible:   true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			if err := p.client.WriteAWSConfig(ctx, vaultSpec.AuthMethodPath, vaultSpec.AWSConfig); err != nil {
				return nil, fail(core.ErrPermission("failed to configure AWS auth").
					WithCause(err).WithProvider(core.Vault))
			}
			configOverwritten()
		}
	}

	// Step 3: Create role
	action := core.PlannedAction{
		Operation:    "create",
		ResourceType: "auth-role",
		Details: map[string]interface{}{
			"path": vaultSpec.AuthMethodPath,
			"name": vaultSpec.RoleName,
		},
		Reversible: true,
	}
	plan.Actions = append(plan.Actions, action)

	if !opts.DryRun {
		switch vaultSpec.AuthMethodType {
		case "jwt", "oidc":
			if vaultSpec.JWTRole != nil {
				prev, readErr := p.client.ReadJWTRole(ctx, vaultSpec.AuthMethodPath, vaultSpec.RoleName)
				if err := p.client.WriteJWTRole(ctx, vaultSpec.AuthMethodPath, vaultSpec.RoleName, vaultSpec.JWTRole); err != nil {
					return nil, fail(core.ErrPermission("failed to create JWT role").
						WithCause(err).WithProvider(core.Vault))
				}
				roleRes := "auth/" + vaultSpec.AuthMethodPath + "/role/" + vaultSpec.RoleName
				switch {
				case readErr == nil && prev != nil:
					undo = append(undo, undoStep{roleRes, func(c context.Context) error {
						return p.client.WriteJWTRole(c, vaultSpec.AuthMethodPath, vaultSpec.RoleName, prev)
					}})
				case isNotFoundError(readErr):
					undo = append(undo, undoStep{roleRes, func(c context.Context) error {
						return p.client.DeleteJWTRole(c, vaultSpec.AuthMethodPath, vaultSpec.RoleName)
					}})
				default:
					// Whether a role was there before is unknown, so it is neither deleted nor restored.
					unreverted = append(unreverted, roleRes)
				}
			}
		case "aws":
			if vaultSpec.AWSRole != nil {
				prev, readErr := p.client.ReadAWSRole(ctx, vaultSpec.AuthMethodPath, vaultSpec.RoleName)
				if err := p.client.WriteAWSRole(ctx, vaultSpec.AuthMethodPath, vaultSpec.RoleName, vaultSpec.AWSRole); err != nil {
					return nil, fail(core.ErrPermission("failed to create AWS role").
						WithCause(err).WithProvider(core.Vault))
				}
				roleRes := "auth/" + vaultSpec.AuthMethodPath + "/role/" + vaultSpec.RoleName
				switch {
				case readErr == nil && prev != nil:
					undo = append(undo, undoStep{roleRes, func(c context.Context) error {
						return p.client.WriteAWSRole(c, vaultSpec.AuthMethodPath, vaultSpec.RoleName, prev)
					}})
				case isNotFoundError(readErr):
					undo = append(undo, undoStep{roleRes, func(c context.Context) error {
						return p.client.DeleteAWSRole(c, vaultSpec.AuthMethodPath, vaultSpec.RoleName)
					}})
				default:
					unreverted = append(unreverted, roleRes)
				}
			}
		}
	}

	// Step 4: Create policy if specified
	if vaultSpec.PolicyDocument != "" {
		policyName := "cloud-auth-" + vaultSpec.RoleName
		action := core.PlannedAction{
			Operation:    "create",
			ResourceType: "policy",
			Details:      map[string]interface{}{"name": policyName},
			Reversible:   true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			if err := p.client.WritePolicy(ctx, policyName, vaultSpec.PolicyDocument); err != nil {
				return nil, fail(core.ErrPermission("failed to create policy").
					WithCause(err).WithProvider(core.Vault))
			}
			resourceIDs["policy_name"] = policyName
		}
	}

	ref := core.CreateMechanismRef("vault_broker", core.Vault, resourceIDs)
	ref.Owned = !authExists // Only own if we created the auth method

	if opts.DryRun {
		plan.Summary = fmt.Sprintf("Would create/update %d Vault resources", len(plan.Actions))
		return &core.Outputs{
			Ref: ref,
			Values: map[string]string{
				"plan": plan.Summary,
			},
		}, nil
	}

	return &core.Outputs{
		Ref: ref,
		Values: map[string]string{
			"auth_path": vaultSpec.AuthMethodPath,
			"role_name": vaultSpec.RoleName,
		},
		Instructions: []string{
			fmt.Sprintf("Authenticate via: vault write auth/%s/login role=%s jwt=<token>", vaultSpec.AuthMethodPath, vaultSpec.RoleName),
		},
	}, nil
}

// Validate implements core.LifecycleProvider.
func (p *Provider) Validate(ctx context.Context, ref core.MechanismRef, opts core.ValidateOptions) (*core.ValidationReport, error) {
	if err := p.requireClient(); err != nil {
		return nil, err
	}
	var validators []core.Validator

	authPath := ref.ResourceIDs["auth_path"]
	roleName := ref.ResourceIDs["role_name"]
	// With no mount recorded there is nothing to check, and an empty report would read as valid.
	if authPath == "" {
		return nil, core.ErrValidation(fmt.Sprintf("mechanism %s records no auth_path; it cannot be validated", ref.ID)).
			WithProvider(core.Vault)
	}

	if authPath != "" {
		validators = append(validators, &authMethodExistsValidator{
			client: p.client,
			path:   authPath,
		})
	}

	if authPath != "" && roleName != "" {
		validators = append(validators, &roleExistsValidator{
			client:   p.client,
			authPath: authPath,
			roleName: roleName,
		})
	}

	report := core.RunValidation(ctx, ref, validators)
	return report, nil
}

// Delete implements core.LifecycleProvider.
func (p *Provider) Delete(ctx context.Context, ref core.MechanismRef, opts core.DeleteOptions) error {
	if opts.DryRun {
		return nil
	}
	if err := p.requireClient(); err != nil {
		return err
	}

	// The ref records which Vault it was created on; VAULT_ADDR may point somewhere else today.
	if err := p.checkAddress(ref.ResourceIDs["vault_address"]); err != nil {
		return err
	}

	authPath := ref.ResourceIDs["auth_path"]
	roleName := ref.ResourceIDs["role_name"]

	// Delete the role first. A refusal is an error: the role is the trust, and reporting success while it stays is the one thing Delete must not do. Refs that predate auth_type try both kinds; the kind the mount is not answers 404.
	if authPath != "" && roleName != "" {
		var errs []error
		if t := ref.ResourceIDs["auth_type"]; t == "" || t == "jwt" || t == "oidc" {
			errs = append(errs, p.client.DeleteJWTRole(ctx, authPath, roleName))
		}
		if t := ref.ResourceIDs["auth_type"]; t == "" || t == "aws" {
			errs = append(errs, p.client.DeleteAWSRole(ctx, authPath, roleName))
		}
		for _, err := range errs {
			if err != nil && !isNotFoundError(err) {
				return core.ErrPermission("failed to delete auth role").
					WithCause(err).WithProvider(core.Vault).WithResource("auth-role", authPath+"/"+roleName)
			}
		}
	}

	// Delete policy if we created one
	if policyName := ref.ResourceIDs["policy_name"]; policyName != "" {
		if err := p.client.DeletePolicy(ctx, policyName); err != nil && !isNotFoundError(err) {
			return core.ErrPermission("failed to delete policy").
				WithCause(err).WithProvider(core.Vault).WithResource("policy", policyName)
		}
	}

	// Disable the auth method only if this mechanism enabled it AND nothing else lives on it: a mount is shared by every role on it, and unmounting removes them all. If the roles cannot be listed, the mount stays.
	if ref.Owned && authPath != "" {
		remaining, err := p.client.ListRoleNames(ctx, authPath)
		if err != nil || len(remaining) > 0 {
			return nil
		}
		if err := p.client.DisableAuthMethod(ctx, authPath); err != nil && !isNotFoundError(err) {
			return core.ErrPermission("failed to disable auth method").WithCause(err)
		}
	}

	return nil
}

// checkAddress refuses to act when the mechanism names one Vault and the client talks to another. A client that does not report its address (an injected fake) is not checked.
func (p *Provider) checkAddress(want string) error {
	c, ok := p.client.(interface{ Address() string })
	if !ok || want == "" {
		return nil
	}
	if got := c.Address(); strings.TrimRight(got, "/") != strings.TrimRight(want, "/") {
		return core.ErrValidation(fmt.Sprintf(
			"this mechanism is for Vault %s, but the client is configured for %s", want, got)).
			WithProvider(core.Vault).
			WithDetail("hint", "set VAULT_ADDR to the mechanism's vault_address")
	}
	return nil
}

// isNotFoundError reports whether err is Vault saying the thing is absent.
func isNotFoundError(err error) bool {
	var nf interface{ NotFound() bool }
	return errors.As(err, &nf) && nf.NotFound()
}

// GenerateAWSCredentials generates AWS credentials using Vault's AWS secrets engine.
func (p *Provider) GenerateAWSCredentials(ctx context.Context, input *GenerateAWSCredentialsInput) (*CrossCloudTokenOutput, error) {
	if input == nil {
		return nil, core.ErrValidation("input is required").WithProvider(core.Vault)
	}
	if p.client == nil {
		return nil, core.ErrValidation("Vault client not configured").
			WithProvider(core.Vault).
			WithDetail("hint", "Configure Vault client using WithVaultClient option")
	}

	// Validate input
	if input.RoleName == "" {
		return nil, core.ErrValidation("RoleName is required").WithProvider(core.Vault)
	}

	path := input.SecretsEnginePath
	if path == "" {
		path = "aws"
	}

	var creds *AWSCredentials
	var err error

	if input.RoleARN != "" {
		// Generate STS credentials with role assumption
		creds, err = p.client.GenerateAWSSTSCredentials(ctx, path, input.RoleName, input.RoleARN, input.TTL)
	} else if input.TTL != "" {
		creds, err = p.client.GenerateAWSCredentialsWithTTL(ctx, path, input.RoleName, input.TTL)
	} else {
		creds, err = p.client.GenerateAWSCredentials(ctx, path, input.RoleName)
	}

	if err != nil {
		return nil, core.ErrAuth("failed to generate AWS credentials from Vault").
			WithCause(err).
			WithProvider(core.Vault).
			WithResource("vault:aws-secrets-role", input.RoleName)
	}

	expiresAt := time.Now().Add(time.Duration(creds.LeaseDuration) * time.Second)

	return &CrossCloudTokenOutput{
		Token:        creds.AccessKey,
		Secret:       creds.SecretKey,
		SessionToken: creds.SessionToken,
		TokenType:    "aws-credentials",
		ExpiresAt:    expiresAt,
		Provider:     core.AWS,
		LeaseID:      creds.LeaseID,
	}, nil
}

// GenerateGCPCredentials generates GCP credentials using Vault's GCP secrets engine.
func (p *Provider) GenerateGCPCredentials(ctx context.Context, input *GenerateGCPCredentialsInput) (*CrossCloudTokenOutput, error) {
	if input == nil {
		return nil, core.ErrValidation("input is required").WithProvider(core.Vault)
	}
	if p.client == nil {
		return nil, core.ErrValidation("Vault client not configured").
			WithProvider(core.Vault).
			WithDetail("hint", "Configure Vault client using WithVaultClient option")
	}

	// Validate input
	if input.RoleName == "" {
		return nil, core.ErrValidation("RoleName is required").WithProvider(core.Vault)
	}

	path := input.SecretsEnginePath
	if path == "" {
		path = "gcp"
	}

	keyType := input.KeyType
	if keyType == "" {
		keyType = "access_token" // Default to access tokens (more secure)
	}

	switch keyType {
	case "access_token":
		token, err := p.client.GenerateGCPAccessToken(ctx, path, input.RoleName)
		if err != nil {
			return nil, core.ErrAuth("failed to generate GCP access token from Vault").
				WithCause(err).
				WithProvider(core.Vault).
				WithResource("vault:gcp-secrets-role", input.RoleName)
		}

		expiresAt := time.Unix(token.ExpiresAtSeconds, 0)

		return &CrossCloudTokenOutput{
			Token:     token.Token,
			TokenType: "gcp-access-token",
			ExpiresAt: expiresAt,
			Provider:  core.GCP,
			LeaseID:   token.LeaseID,
		}, nil

	case "service_account_key":
		key, err := p.client.GenerateGCPServiceAccountKey(ctx, path, input.RoleName)
		if err != nil {
			return nil, core.ErrAuth("failed to generate GCP service account key from Vault").
				WithCause(err).
				WithProvider(core.Vault).
				WithResource("vault:gcp-secrets-role", input.RoleName)
		}

		expiresAt := time.Now().Add(time.Duration(key.LeaseDuration) * time.Second)

		return &CrossCloudTokenOutput{
			Token:     key.PrivateKeyData, // Base64-encoded JSON key
			TokenType: "gcp-service-account-key",
			ExpiresAt: expiresAt,
			Provider:  core.GCP,
			LeaseID:   key.LeaseID,
		}, nil

	default:
		return nil, core.ErrValidation(fmt.Sprintf("unsupported key type: %s, use 'access_token' or 'service_account_key'", keyType)).
			WithProvider(core.Vault)
	}
}

// GenerateAzureCredentials generates Azure credentials using Vault's Azure secrets engine.
func (p *Provider) GenerateAzureCredentials(ctx context.Context, input *GenerateAzureCredentialsInput) (*CrossCloudTokenOutput, error) {
	if input == nil {
		return nil, core.ErrValidation("input is required").WithProvider(core.Vault)
	}
	if p.client == nil {
		return nil, core.ErrValidation("Vault client not configured").
			WithProvider(core.Vault).
			WithDetail("hint", "Configure Vault client using WithVaultClient option")
	}

	// Validate input
	if input.RoleName == "" {
		return nil, core.ErrValidation("RoleName is required").WithProvider(core.Vault)
	}

	path := input.SecretsEnginePath
	if path == "" {
		path = "azure"
	}

	creds, err := p.client.GenerateAzureCredentials(ctx, path, input.RoleName)
	if err != nil {
		return nil, core.ErrAuth("failed to generate Azure credentials from Vault").
			WithCause(err).
			WithProvider(core.Vault).
			WithResource("vault:azure-secrets-role", input.RoleName)
	}

	expiresAt := time.Now().Add(time.Duration(creds.LeaseDuration) * time.Second)

	return &CrossCloudTokenOutput{
		Token:     creds.ClientID,
		Secret:    creds.ClientSecret,
		TokenType: "azure-credentials",
		ExpiresAt: expiresAt,
		Provider:  core.Azure,
		LeaseID:   creds.LeaseID,
	}, nil
}

// Validators

type authMethodExistsValidator struct {
	client VaultClient
	path   string
}

func (v *authMethodExistsValidator) ID() string   { return "vault_auth_exists" }
func (v *authMethodExistsValidator) Name() string { return "Auth Method Exists" }
func (v *authMethodExistsValidator) Description() string {
	return "Checks if the Vault auth method is enabled"
}

func (v *authMethodExistsValidator) Validate(ctx context.Context, ref core.MechanismRef) core.ValidationCheck {
	check := core.NewCheck(v, core.SeverityCritical)
	check.Evidence["path"] = v.path

	authMethod, err := v.client.ReadAuthMethod(ctx, v.path)
	if err != nil {
		check.Status = core.CheckStatusFailed
		check.Evidence["error"] = err.Error()
		check.Remediation = "Enable the auth method or run setup again"
		return check
	}

	check.Status = core.CheckStatusPassed
	check.Evidence["type"] = authMethod.Type
	return check
}

type roleExistsValidator struct {
	client   VaultClient
	authPath string
	roleName string
}

func (v *roleExistsValidator) ID() string          { return "vault_role_exists" }
func (v *roleExistsValidator) Name() string        { return "Auth Role Exists" }
func (v *roleExistsValidator) Description() string { return "Checks if the Vault auth role exists" }

func (v *roleExistsValidator) Validate(ctx context.Context, ref core.MechanismRef) core.ValidationCheck {
	check := core.NewCheck(v, core.SeverityCritical)
	check.Evidence["auth_path"] = v.authPath
	check.Evidence["role_name"] = v.roleName

	// Try JWT role first
	jwtRole, err := v.client.ReadJWTRole(ctx, v.authPath, v.roleName)
	if err == nil && jwtRole != nil {
		check.Status = core.CheckStatusPassed
		check.Evidence["role_type"] = "jwt"
		return check
	}

	// Try AWS role
	awsRole, err := v.client.ReadAWSRole(ctx, v.authPath, v.roleName)
	if err == nil && awsRole != nil {
		check.Status = core.CheckStatusPassed
		check.Evidence["role_type"] = "aws"
		return check
	}

	check.Status = core.CheckStatusFailed
	check.Remediation = "Create the auth role or run setup again"
	return check
}

func init() {
	// Panic rather than discard: Register fails only on a duplicate name, which is a programming error, and the alternative is a provider that silently does not exist.
	if err := core.Register(New()); err != nil {
		panic("cloud-auth/provider/vault: registering the Vault provider: " + err.Error())
	}
}
