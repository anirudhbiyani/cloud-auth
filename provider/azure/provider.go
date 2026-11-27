// Package azure provides Azure lifecycle provider implementation.
package azure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
)

// Provider implements core.LifecycleProvider for Azure.
type Provider struct {
	mu          sync.Mutex
	graphClient GraphClient
	armClient   ARMClient
	tokenClient TokenClient

	// resolveFailed caches a credential-resolution failure so the second call reports the original cause rather than silently retrying a lookup that will fail the same way.
	resolveFailed error
}

// resolve lazily builds the Graph and ARM clients from DefaultAzureCredential.
func (p *Provider) resolve(ctx context.Context, needGraph, needARM bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Resolve only what THIS call needs.
	if (!needGraph || p.graphClient != nil) && (!needARM || p.armClient != nil) {
		return nil
	}
	if p.resolveFailed != nil {
		return p.resolveFailed
	}

	clients, err := NewClients(ctx)
	if err != nil {
		// A cancelled caller is not a credential failure; caching it would fail every later call for the life of the process.
		if ctx.Err() == nil {
			p.resolveFailed = err
		}
		return err
	}
	if p.graphClient == nil {
		p.graphClient = clients.Graph
	}
	if p.armClient == nil {
		p.armClient = clients.ARM
	}
	if p.tokenClient == nil {
		p.tokenClient = clients.Token
	}
	return nil
}

// TokenClient abstracts Azure token acquisition operations.
type TokenClient interface {
	// ExchangeToken exchanges a federated identity token for an Azure AD token.
	ExchangeToken(ctx context.Context, input *ExchangeTokenInput) (*ExchangeTokenOutput, error)
	// GetManagedIdentityToken gets an access token from the Azure Instance Metadata Service.
	GetManagedIdentityToken(ctx context.Context, input *GetManagedIdentityTokenInput) (*GetManagedIdentityTokenOutput, error)
}

// GetManagedIdentityTokenInput contains parameters for getting a managed identity token.
type GetManagedIdentityTokenInput struct {
	// Resource is the Azure resource to get a token for.
	Resource string
	// ClientID is the client ID of a user-assigned managed identity (optional).
	ClientID string
}

// GetManagedIdentityTokenOutput contains the managed identity token.
type GetManagedIdentityTokenOutput struct {
	AccessToken string
	ExpiresOn   time.Time
	Resource    string
	TokenType   string
	ClientID    string
}

// CrossCloudTokenOutput contains a token that can be used for cross-cloud authentication.
type CrossCloudTokenOutput struct {
	// Token is the token value (JWT for OIDC).
	Token string
	// TokenType describes the type of token.
	TokenType string
	// Audience is the intended audience for the token.
	Audience string
	// ExpiresAt is when the token expires.
	ExpiresAt time.Time
	// Issuer is the token issuer.
	Issuer string
}

// AWSRoleAssumptionInput contains parameters for generating a token for AWS role assumption.
type AWSRoleAssumptionInput struct {
	// TenantID is the Azure AD tenant ID.
	TenantID string
	// ClientID is the Azure AD application or managed identity client ID.
	ClientID string
	// RoleARN is the AWS IAM role ARN to assume.
	RoleARN string
	// UseManagedIdentity if true, uses Azure managed identity instead of app registration.
	UseManagedIdentity bool
}

// GCPWorkloadIdentityInput contains parameters for generating a token for GCP WIF.
type GCPWorkloadIdentityInput struct {
	// TenantID is the Azure AD tenant ID.
	TenantID string
	// ClientID is the Azure AD application or managed identity client ID.
	ClientID string
	// ProjectNumber is the GCP project number.
	ProjectNumber string
	// PoolID is the Workload Identity Pool ID.
	PoolID string
	// ProviderID is the provider ID within the pool.
	ProviderID string
	// UseManagedIdentity if true, uses Azure managed identity instead of app registration.
	UseManagedIdentity bool
}

// ExchangeTokenInput contains parameters for Azure AD token exchange.
type ExchangeTokenInput struct {
	// TenantID is the Azure AD tenant ID.
	TenantID string
	// ClientID is the client/application ID of the Azure AD app or managed identity.
	ClientID string
	// FederatedToken is the external identity token (JWT) from the federated IdP.
	FederatedToken string
	// Scope is the resource/scope to request access to.
	Scope string
	// ClientAssertion is an alternative to FederatedToken for client credential flow.
	ClientAssertion string
	// ClientAssertionType specifies the type of client assertion.
	ClientAssertionType string
}

// ExchangeTokenOutput contains the response from Azure AD token exchange.
type ExchangeTokenOutput struct {
	AccessToken  string
	TokenType    string
	ExpiresIn    int // seconds
	ExtExpiresIn int // extended expiry in seconds
	ExpiresOn    time.Time
	Resource     string
}

// GraphClient abstracts Microsoft Graph API operations.
type GraphClient interface {
	// Application operations
	GetApplication(ctx context.Context, id string) (*Application, error)
	CreateApplication(ctx context.Context, app *Application) (*Application, error)
	UpdateApplication(ctx context.Context, id string, app *Application) error
	DeleteApplication(ctx context.Context, id string) error
	ListApplications(ctx context.Context) ([]*Application, error)

	// Service Principal operations
	GetServicePrincipal(ctx context.Context, id string) (*ServicePrincipal, error)
	CreateServicePrincipal(ctx context.Context, appID string) (*ServicePrincipal, error)
	// FindServicePrincipalByAppID returns nil, nil when the application has no service principal.
	FindServicePrincipalByAppID(ctx context.Context, appID string) (*ServicePrincipal, error)
	DeleteServicePrincipal(ctx context.Context, id string) error

	// Federated Identity Credential operations
	GetFederatedIdentityCredential(ctx context.Context, appID, credentialID string) (*FederatedIdentityCredential, error)
	CreateFederatedIdentityCredential(ctx context.Context, appID string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error)
	DeleteFederatedIdentityCredential(ctx context.Context, appID, credentialID string) error
	ListFederatedIdentityCredentials(ctx context.Context, appID string) ([]*FederatedIdentityCredential, error)
}

// ARMClient abstracts Azure Resource Manager operations.
type ARMClient interface {
	// Managed Identity operations
	GetManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name string) (*ManagedIdentity, error)
	CreateManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name, location string) (*ManagedIdentity, error)
	DeleteManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name string) error

	// Role Assignment operations
	CreateRoleAssignment(ctx context.Context, scope, roleDefinitionID, principalID string) error
	DeleteRoleAssignment(ctx context.Context, scope, roleAssignmentID string) error
	ListRoleAssignments(ctx context.Context, scope, principalID string) ([]*RoleAssignment, error)

	// Enumeration, for `cloud-auth audit`.
	ListManagedIdentities(ctx context.Context, subscriptionID string) ([]*ManagedIdentity, error)
	// ListManagedIdentityFederatedCredentials lists one identity's credentials.
	ListManagedIdentityFederatedCredentials(ctx context.Context, subscriptionID, resourceGroup, identityName string) ([]*FederatedIdentityCredential, error)

	// Federated Credential for Managed Identity
	GetManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName, credentialName string) (*FederatedIdentityCredential, error)
	CreateManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error)
	DeleteManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName, credentialName string) error
}

// Application represents an Azure AD application registration.
type Application struct {
	ID             string
	AppID          string
	DisplayName    string
	IdentifierUris []string
	SignInAudience string
	// Tags are the application's free-form Graph tags; cloudAuthAppTag marks one this tool created.
	Tags                 []string
	FederatedCredentials []*FederatedIdentityCredential
}

// ServicePrincipal represents an Azure AD service principal.
type ServicePrincipal struct {
	ID          string
	AppID       string
	DisplayName string
	ObjectID    string
}

// FederatedIdentityCredential represents a federated identity credential.
type FederatedIdentityCredential struct {
	ID          string
	Name        string
	Issuer      string
	Subject     string
	Audiences   []string
	Description string
}

// ManagedIdentity represents an Azure managed identity.
type ManagedIdentity struct {
	ID            string
	Name          string
	PrincipalID   string
	ClientID      string
	TenantID      string
	Location      string
	ResourceGroup string
}

// RoleAssignment represents an Azure RBAC role assignment.
type RoleAssignment struct {
	ID               string
	RoleDefinitionID string
	PrincipalID      string
	Scope            string
}

// ProviderOption configures the Provider.
type ProviderOption func(*Provider)

// WithGraphClient sets the Graph client.
func WithGraphClient(client GraphClient) ProviderOption {
	return func(p *Provider) {
		p.graphClient = client
	}
}

// WithARMClient sets the ARM client.
func WithARMClient(client ARMClient) ProviderOption {
	return func(p *Provider) {
		p.armClient = client
	}
}

// WithTokenClient sets the token client for credential acquisition.
func WithTokenClient(client TokenClient) ProviderOption {
	return func(p *Provider) {
		p.tokenClient = client
	}
}

// New creates a new Azure provider.
func New(opts ...ProviderOption) *Provider {
	p := &Provider{}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Name implements core.Provider.
func (p *Provider) Name() core.Cloud {
	return core.Azure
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

// requireClients reports whether this provider can talk to Azure at all.
func (p *Provider) requireClients(ctx context.Context, needGraph, needARM bool) error {
	if err := p.resolve(ctx, needGraph, needARM); err != nil {
		return core.ErrValidation("could not reach Azure: no usable credentials").
			WithCause(err).
			WithProvider(core.Azure).
			WithDetail("hint", "Run `az login`, or set AZURE_CLIENT_ID/AZURE_TENANT_ID with a federated "+
				"token file or client secret; --dry-run needs no credentials")
	}
	if needGraph && p.graphClient == nil {
		return core.ErrValidation("Azure Graph client not configured").
			WithProvider(core.Azure).
			WithDetail("hint", "Pass azure.WithGraphClient, or use --dry-run")
	}
	if needARM && p.armClient == nil {
		return core.ErrValidation("Azure ARM client not configured").
			WithProvider(core.Azure).
			WithDetail("hint", "Pass azure.WithARMClient, or use --dry-run")
	}
	return nil
}

// Setup implements core.LifecycleProvider.
func (p *Provider) Setup(ctx context.Context, spec core.MechanismSpec, opts core.SetupOptions) (*core.Outputs, error) {
	// Which clients a run needs depends on the path it takes (Graph for an app registration, ARM for a managed identity or any role assignment); each path asks for its own.
	switch s := spec.(type) {
	case *core.AzureFederatedCredentialSpec:
		if s == nil {
			return nil, core.ErrValidation("spec is nil").WithProvider(core.Azure)
		}
		return p.setupFederatedCredential(ctx, s, opts)
	case *core.K8sServiceAccountFederationSpec:
		if s == nil {
			return nil, core.ErrValidation("spec is nil").WithProvider(core.Azure)
		}
		return p.setupK8sFederation(ctx, s, opts)
	default:
		return nil, core.ErrValidation(fmt.Sprintf("unsupported spec type: %T", spec)).
			WithProvider(core.Azure)
	}
}

func (p *Provider) setupFederatedCredential(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions) (*core.Outputs, error) {
	var plan core.Plan
	resourceIDs := make(map[string]string)

	switch spec.IdentityType {
	case "app_registration":
		return p.setupAppRegistrationFederated(ctx, spec, opts, &plan, resourceIDs)
	case "managed_identity":
		return p.setupManagedIdentityFederated(ctx, spec, opts, &plan, resourceIDs)
	default:
		return nil, core.ErrValidation("invalid identity_type")
	}
}

func (p *Provider) setupAppRegistrationFederated(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions, plan *core.Plan, resourceIDs map[string]string) (*core.Outputs, error) {
	var appID string
	var appObjectID string
	var createdApp bool

	if !opts.DryRun {
		if err := p.requireClients(ctx, true, len(spec.RoleAssignments) > 0); err != nil {
			return nil, err
		}
	}

	// Step 1: Get or create application
	if spec.ApplicationID != "" {
		if p.graphClient == nil {
			// The previous fallback assigned spec.ApplicationID to BOTH ids.
			return nil, core.ErrValidation("cannot resolve the application's object id without a Graph client").
				WithProvider(core.Azure).
				WithResource("application", spec.ApplicationID).
				WithDetail("hint", "Pass azure.WithGraphClient, or use --dry-run")
		}
		app, err := p.graphClient.GetApplication(ctx, spec.ApplicationID)
		if err != nil {
			return nil, core.ErrNotFound("application", spec.ApplicationID).WithCause(err)
		}
		appID = app.AppID
		appObjectID = app.ID
		if appObjectID == "" {
			return nil, core.ErrInternal("Graph returned an application with no object id").
				WithResource("application", spec.ApplicationID)
		}
	} else if spec.ApplicationDisplayName != "" {
		// Reuse an application of that name if there is exactly one: display names are not unique in Entra, and creating unconditionally made every re-run add another registration.
		var existing *Application
		if p.graphClient != nil {
			var err error
			if existing, err = p.findApplicationByDisplayName(ctx, spec.ApplicationDisplayName); err != nil {
				return nil, core.ErrPermission("failed to look up application by display name").
					WithCause(err).WithProvider(core.Azure)
			}
		}
		// A display name is not an identity: anyone who can register an application can take a predictable one first, and adopting theirs would hang this trust on an app they own. Only one carrying the tag this tool writes is adopted.
		if existing != nil && !slices.Contains(existing.Tags, cloudAuthAppTag) && !opts.Force {
			return nil, core.ErrValidation(fmt.Sprintf(
				"an application named %q already exists but was not created by cloud-auth", spec.ApplicationDisplayName)).
				WithProvider(core.Azure).WithResource("application", existing.ID).
				WithDetail("hint", "pass its application id (--app-id) to use it deliberately, choose another display name, or pass Force")
		}
		if existing != nil {
			appID = existing.AppID
			appObjectID = existing.ID
		} else {
			// Create new application
			action := core.PlannedAction{
				Operation:    "create",
				ResourceType: "application",
				Details:      map[string]interface{}{"display_name": spec.ApplicationDisplayName},
				Reversible:   true,
			}
			plan.Actions = append(plan.Actions, action)
		}

		if existing == nil && !opts.DryRun {
			if p.graphClient == nil {
				return nil, core.ErrValidation("Azure Graph client not configured").
					WithProvider(core.Azure).
					WithDetail("hint", "Configure Azure credentials or use --dry-run")
			}

			app, err := p.graphClient.CreateApplication(ctx, &Application{
				DisplayName:    spec.ApplicationDisplayName,
				SignInAudience: "AzureADMyOrg",
				Tags:           []string{cloudAuthAppTag},
			})
			if err != nil {
				return nil, core.ErrPermission("failed to create application").
					WithCause(err).WithProvider(core.Azure)
			}
			appID = app.AppID
			appObjectID = app.ID
			createdApp = true
		}
	}

	resourceIDs["app_id"] = appID
	resourceIDs["app_object_id"] = appObjectID
	resourceIDs["tenant_id"] = spec.TenantID

	// Step 2: Resolve the service principal — reuse the existing app's, or create one. Role assignments are addressed to it, so an existing app without one resolved is a re-run that silently skips them.
	if !opts.DryRun && appID != "" {
		var sp *ServicePrincipal
		if !createdApp {
			var err error
			if sp, err = p.graphClient.FindServicePrincipalByAppID(ctx, appID); err != nil {
				return nil, core.ErrPermission("failed to look up service principal").
					WithCause(err).WithProvider(core.Azure)
			}
		}
		if sp == nil {
			action := core.PlannedAction{
				Operation:    "create",
				ResourceType: "service-principal",
				Details:      map[string]interface{}{"app_id": appID},
				Reversible:   true,
			}
			plan.Actions = append(plan.Actions, action)

			var err error
			if sp, err = p.graphClient.CreateServicePrincipal(ctx, appID); err != nil {
				failure := core.ErrPermission("failed to create service principal").
					WithCause(err).WithProvider(core.Azure)
				if createdApp {
					return nil, undo(ctx, failure, "application/"+appObjectID, func(rctx context.Context) error {
						return p.graphClient.DeleteApplication(rctx, appObjectID)
					})
				}
				return nil, failure
			}
		}
		resourceIDs["service_principal_id"] = sp.ID
	}

	// Step 3: Add federated identity credential
	action := core.PlannedAction{
		Operation:    "create",
		ResourceType: "federated-identity-credential",
		Details: map[string]interface{}{
			"name":    spec.FederatedCredentialName,
			"issuer":  spec.Issuer,
			"subject": spec.Subject,
		},
		Reversible: true,
	}
	plan.Actions = append(plan.Actions, action)

	if !opts.DryRun {
		// Credential names are unique per application and Graph refuses a duplicate, so a re-run must find the one it made last time rather than create.
		if !createdApp {
			existing, err := p.graphClient.ListFederatedIdentityCredentials(ctx, appObjectID)
			if err != nil {
				return nil, core.ErrPermission("failed to list federated credentials").
					WithCause(err).WithProvider(core.Azure)
			}
			for _, c := range existing {
				if c != nil && c.Name == spec.FederatedCredentialName {
					// Same name is not same trust: a credential left by another mechanism (or a name collision) may admit a different issuer or subject, and reusing it would report this spec as set up.
					if diff := credentialMismatch(c, spec); diff != "" && !opts.Force {
						return nil, core.ErrValidation(fmt.Sprintf(
							"federated credential %q already exists and differs from the spec: %s", c.Name, diff)).
							WithProvider(core.Azure).WithResource("federated-identity-credential", c.ID).
							WithDetail("hint", "choose a different federated credential name, or delete the existing one")
					}
					resourceIDs["federated_credential_id"] = c.ID
					break
				}
			}
		}
	}

	if _, reused := resourceIDs["federated_credential_id"]; !opts.DryRun && !reused {
		audiences := spec.Audiences
		if len(audiences) == 0 {
			audiences = []string{"api://AzureADTokenExchange"}
		}

		cred, err := p.graphClient.CreateFederatedIdentityCredential(ctx, appObjectID, &FederatedIdentityCredential{
			Name:        spec.FederatedCredentialName,
			Issuer:      spec.Issuer,
			Subject:     spec.Subject,
			Audiences:   audiences,
			Description: "Created by cloud-auth",
		})
		if err != nil {
			failure := core.ErrPermission("failed to create federated credential").
				WithCause(err).WithProvider(core.Azure)
			if createdApp {
				return nil, undo(ctx, failure, "application/"+appObjectID, func(rctx context.Context) error {
					return p.graphClient.DeleteApplication(rctx, appObjectID)
				})
			}
			return nil, failure
		}
		resourceIDs["federated_credential_id"] = cred.ID
	}

	// Step 4: Create role assignments if specified.
	var roleAssignmentErrs []error
	for _, ra := range spec.RoleAssignments {
		action := core.PlannedAction{
			Operation:    "create",
			ResourceType: "role-assignment",
			Details: map[string]interface{}{
				"role":  ra.RoleDefinitionID,
				"scope": ra.Scope,
			},
			Reversible: true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			spID := resourceIDs["service_principal_id"]
			if spID != "" {
				if err := p.grantRole(ctx, ra, spID, resourceIDs); err != nil {
					roleAssignmentErrs = append(roleAssignmentErrs,
						fmt.Errorf("role %s on scope %s: %w", ra.RoleDefinitionID, ra.Scope, err))
				}
			}
		}
	}

	recordExpectedTrust(resourceIDs, spec)

	ref := core.CreateMechanismRef(core.MechanismAzureFederatedCredential, core.Azure, resourceIDs)
	ref.Owned = createdApp // Only the run that created the app owns it: a later mechanism sharing the app must not delete it from under the first

	instructions := roleAssignmentWarnings(roleAssignmentErrs)

	if opts.DryRun {
		plan.Summary = fmt.Sprintf("Would create/update %d resources for Azure federated credential", len(plan.Actions))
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
			"app_id":                    appID,
			"tenant_id":                 spec.TenantID,
			"federated_credential_name": spec.FederatedCredentialName,
		},
		Instructions: instructions,
	}, nil
}

// roleAssignmentWarnings renders collected role-assignment failures as caller-visible instructions.
func roleAssignmentWarnings(errs []error) []string {
	if len(errs) == 0 {
		return nil
	}
	out := make([]string, 0, len(errs)+1)
	out = append(out, fmt.Sprintf("WARNING: the identity was created but %d role assignment(s) "+
		"failed, so it can authenticate without having the permissions this spec requested:", len(errs)))
	for _, err := range errs {
		out = append(out, "  - "+err.Error())
	}
	return out
}

func (p *Provider) setupManagedIdentityFederated(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions, plan *core.Plan, resourceIDs map[string]string) (*core.Outputs, error) {
	var createdIdentity bool

	if !opts.DryRun {
		if err := p.requireClients(ctx, false, true); err != nil {
			return nil, err
		}
	}

	// Step 1: Get or create managed identity
	var mi *ManagedIdentity
	var identityExists bool
	if p.armClient != nil {
		var err error
		mi, err = p.armClient.GetManagedIdentity(ctx, spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName)
		// Only "not found" is absence. A throttle, 5xx or 403 on an identity that does exist must not lead to creating over it, owning it, and later deleting it.
		switch {
		case err == nil:
			identityExists = true
		case isNotFoundError(err):
		default:
			return nil, core.ErrPermission("could not determine whether the managed identity exists").
				WithCause(err).WithProvider(core.Azure).
				WithResource("managed-identity", spec.ManagedIdentityName)
		}
	}

	if !identityExists && spec.CreateManagedIdentity {
		action := core.PlannedAction{
			Operation:    "create",
			ResourceType: "managed-identity",
			Details: map[string]interface{}{
				"name":           spec.ManagedIdentityName,
				"resource_group": spec.ResourceGroup,
			},
			Reversible: true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun {
			if p.armClient == nil {
				return nil, core.ErrValidation("Azure ARM client not configured").
					WithProvider(core.Azure).
					WithDetail("hint", "Configure Azure credentials or use --dry-run")
			}

			// Default to eastus, should be configurable
			var err error
			mi, err = p.armClient.CreateManagedIdentity(ctx, spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName, "eastus")
			if err != nil {
				return nil, core.ErrPermission("failed to create managed identity").
					WithCause(err).WithProvider(core.Azure)
			}
			createdIdentity = true
		}
	} else if !identityExists && p.armClient != nil {
		return nil, core.ErrNotFound("managed-identity", spec.ManagedIdentityName)
	}

	if mi != nil {
		resourceIDs["managed_identity_id"] = mi.ID
		resourceIDs["client_id"] = mi.ClientID
		resourceIDs["principal_id"] = mi.PrincipalID
	}
	resourceIDs["tenant_id"] = spec.TenantID
	resourceIDs["subscription_id"] = spec.SubscriptionID
	resourceIDs["resource_group"] = spec.ResourceGroup
	resourceIDs["identity_name"] = spec.ManagedIdentityName

	// Step 2: Add federated credential
	action := core.PlannedAction{
		Operation:    "create",
		ResourceType: "federated-identity-credential",
		Details: map[string]interface{}{
			"name":    spec.FederatedCredentialName,
			"issuer":  spec.Issuer,
			"subject": spec.Subject,
		},
		Reversible: true,
	}
	plan.Actions = append(plan.Actions, action)

	if !opts.DryRun {
		audiences := spec.Audiences
		if len(audiences) == 0 {
			audiences = []string{"api://AzureADTokenExchange"}
		}

		cred, err := p.armClient.CreateManagedIdentityFederatedCredential(ctx,
			spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName,
			&FederatedIdentityCredential{
				Name:      spec.FederatedCredentialName,
				Issuer:    spec.Issuer,
				Subject:   spec.Subject,
				Audiences: audiences,
			})
		if err != nil {
			failure := core.ErrPermission("failed to create federated credential").
				WithCause(err).WithProvider(core.Azure)
			if createdIdentity {
				return nil, undo(ctx, failure, "managed-identity/"+spec.ManagedIdentityName, func(rctx context.Context) error {
					return p.armClient.DeleteManagedIdentity(rctx, spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName)
				})
			}
			return nil, failure
		}
		resourceIDs["federated_credential_id"] = cred.ID
		// Delete and Validate address the credential by name on the ARM path.
		resourceIDs["federated_credential_name"] = spec.FederatedCredentialName
	}

	// Step 3: Create role assignments Collected, not printed — see roleAssignmentWarnings.
	var roleAssignmentErrs []error
	for _, ra := range spec.RoleAssignments {
		action := core.PlannedAction{
			Operation:    "create",
			ResourceType: "role-assignment",
			Details: map[string]interface{}{
				"role":  ra.RoleDefinitionID,
				"scope": ra.Scope,
			},
			Reversible: true,
		}
		plan.Actions = append(plan.Actions, action)

		if !opts.DryRun && mi != nil {
			if err := p.grantRole(ctx, ra, mi.PrincipalID, resourceIDs); err != nil {
				roleAssignmentErrs = append(roleAssignmentErrs,
					fmt.Errorf("role %s on scope %s: %w", ra.RoleDefinitionID, ra.Scope, err))
			}
		}
	}

	recordExpectedTrust(resourceIDs, spec)

	ref := core.CreateMechanismRef(core.MechanismAzureFederatedCredential, core.Azure, resourceIDs)
	ref.Owned = createdIdentity

	if opts.DryRun {
		plan.Summary = fmt.Sprintf("Would create/update %d resources for Azure federated credential", len(plan.Actions))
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
			"client_id":                 mi.ClientID,
			"tenant_id":                 spec.TenantID,
			"federated_credential_name": spec.FederatedCredentialName,
		},
		Instructions: roleAssignmentWarnings(roleAssignmentErrs),
	}, nil
}

// Validate implements core.LifecycleProvider.
func (p *Provider) Validate(ctx context.Context, ref core.MechanismRef, opts core.ValidateOptions) (*core.ValidationReport, error) {
	if err := p.requireClients(ctx, ref.ResourceIDs["app_object_id"] != "", ref.ResourceIDs["identity_name"] != ""); err != nil {
		return nil, err
	}
	var validators []core.Validator
	// With neither identity recorded, every existence check is skipped and the report would read as valid.
	if ref.ResourceIDs["app_object_id"] == "" && ref.ResourceIDs["identity_name"] == "" {
		return nil, core.ErrValidation(fmt.Sprintf("mechanism %s records neither an application nor a managed identity; it cannot be validated", ref.ID)).
			WithProvider(core.Azure)
	}

	switch ref.Type {
	case core.MechanismAzureFederatedCredential:
		if appID := ref.ResourceIDs["app_object_id"]; appID != "" {
			validators = append(validators, &appExistsValidator{client: p.graphClient, appID: appID})

			if credID := ref.ResourceIDs["federated_credential_id"]; credID != "" {
				validators = append(validators, &federatedCredentialExistsValidator{
					client: p.graphClient,
					appID:  appID,
					credID: credID,
				})
			}
		}

		if identityName := ref.ResourceIDs["identity_name"]; identityName != "" {
			validators = append(validators, &managedIdentityExistsValidator{
				client:         p.armClient,
				subscriptionID: ref.ResourceIDs["subscription_id"],
				resourceGroup:  ref.ResourceIDs["resource_group"],
				identityName:   identityName,
			})
		}

		// Compare the live federated identity credential against the recorded intent.
		expIssuer := ref.ResourceIDs["expected_issuer"]
		expSubject := ref.ResourceIDs["expected_subject"]
		expAudience := ref.ResourceIDs["expected_audience"]
		if expIssuer != "" || expSubject != "" || expAudience != "" {
			validators = append(validators, core.NewTrustPolicyMatchValidator(
				expIssuer, expAudience, expSubject,
				core.WithTrustPolicySource(p)))

			// Breadth is scored unconditionally, unlike the match check above: it needs no recorded intent, only the live policy.
			validators = append(validators, core.NewSubjectBreadthValidator(p))
		}

		// Entra fetches the issuer's keys at exchange time and tolerates about five minutes of skew.
		validators = append(validators,
			core.NewOIDCDiscoveryValidator(expIssuer, nil),
			core.NewClockSkewValidator(core.DiscoveryURL(expIssuer), 5*time.Minute, nil))

		if opts.IncludeTokenTest {
			clientID := ref.ResourceIDs["app_id"]
			if clientID == "" {
				clientID = ref.ResourceIDs["client_id"]
			}
			// The token is discarded, so the scope only has to be one every tenant accepts; ARM is that scope.
			validators = append(validators, broker.NewTokenTestValidator(core.AzureTarget{
				Tenant: ref.ResourceIDs["tenant_id"], ClientID: clientID,
				Scope: "https://management.azure.com/.default", TokenAudience: expAudience,
			}, nil))
		}
	}

	report := core.RunValidation(ctx, ref, validators)
	return report, nil
}

// Delete implements core.LifecycleProvider.
func (p *Provider) Delete(ctx context.Context, ref core.MechanismRef, opts core.DeleteOptions) error {
	if opts.DryRun {
		return nil
	}
	// The ref says which API it lives in: Graph for an app registration, ARM for a managed identity.
	if err := p.requireClients(ctx, ref.ResourceIDs["app_object_id"] != "", ref.ResourceIDs["identity_name"] != ""); err != nil {
		return err
	}

	switch ref.Type {
	case core.MechanismAzureFederatedCredential:
		// Role assignments this mechanism created go first, while the principal they name still exists.
		if err := p.revokeRoles(ctx, ref); err != nil {
			return err
		}

		// Delete federated credential first
		if appID := ref.ResourceIDs["app_object_id"]; appID != "" {
			if credID := ref.ResourceIDs["federated_credential_id"]; credID != "" {
				if err := p.graphClient.DeleteFederatedIdentityCredential(ctx, appID, credID); err != nil {
					if !isNotFoundError(err) {
						return core.ErrPermission("failed to delete federated credential").WithCause(err)
					}
				}
			}

			// Delete application if owned
			if ref.Owned {
				if err := p.graphClient.DeleteApplication(ctx, appID); err != nil {
					if !isNotFoundError(err) {
						return core.ErrPermission("failed to delete application").WithCause(err)
					}
				}
			}
		}

		// For managed identity
		if identityName := ref.ResourceIDs["identity_name"]; identityName != "" {
			credName := ref.ResourceIDs["federated_credential_name"]
			if credName == "" {
				// Refs written before the name was recorded carry only the ARM id, whose last segment is the name.
				id := ref.ResourceIDs["federated_credential_id"]
				credName = id[strings.LastIndex(id, "/")+1:]
			}
			if credName != "" {
				err := p.armClient.DeleteManagedIdentityFederatedCredential(ctx,
					ref.ResourceIDs["subscription_id"],
					ref.ResourceIDs["resource_group"],
					identityName, credName)
				if err != nil && !isNotFoundError(err) {
					return core.ErrPermission("failed to delete federated credential").WithCause(err)
				}
			}

			// Delete managed identity if owned
			if ref.Owned {
				err := p.armClient.DeleteManagedIdentity(ctx,
					ref.ResourceIDs["subscription_id"],
					ref.ResourceIDs["resource_group"],
					identityName)
				if err != nil && !isNotFoundError(err) {
					return core.ErrPermission("failed to delete managed identity").WithCause(err)
				}
			}
		}
	}

	return nil
}

// GenerateAWSRoleAssumptionToken creates an OIDC identity token that can be used to assume an AWS IAM role via AssumeRoleWithWebIdentity.
func (p *Provider) GenerateAWSRoleAssumptionToken(ctx context.Context, input *AWSRoleAssumptionInput) (*CrossCloudTokenOutput, error) {
	// Checked before the client, because the field validation below dereferences it: a nil input is a caller bug, but panicking takes the process down instead of returning the error the caller can act on.
	if input == nil {
		return nil, core.ErrValidation("input is required").WithProvider(core.Azure)
	}
	if p.tokenClient == nil {
		return nil, core.ErrValidation("Azure token client not configured").
			WithProvider(core.Azure).
			WithDetail("hint", "Configure Azure token client using WithTokenClient option")
	}

	// Validate input
	if input.TenantID == "" {
		return nil, core.ErrValidation("TenantID is required").WithProvider(core.Azure)
	}
	if input.ClientID == "" {
		return nil, core.ErrValidation("ClientID is required").WithProvider(core.Azure)
	}
	if input.RoleARN == "" {
		return nil, core.ErrValidation("RoleARN is required").WithProvider(core.Azure)
	}

	// For AWS, we need to get a token with AWS STS as the audience AWS expects the audience to be "sts.amazonaws.com"
	audience := "sts.amazonaws.com"

	var token string
	var expiresAt time.Time

	if input.UseManagedIdentity {
		// Get token from managed identity
		miTokenInput := &GetManagedIdentityTokenInput{
			Resource: audience,
			ClientID: input.ClientID,
		}

		miTokenOutput, err := p.tokenClient.GetManagedIdentityToken(ctx, miTokenInput)
		if err != nil {
			return nil, core.ErrAuth("failed to get managed identity token for AWS").
				WithCause(err).
				WithProvider(core.Azure)
		}

		token = miTokenOutput.AccessToken
		expiresAt = miTokenOutput.ExpiresOn
	} else {
		// For app registrations, we would need to use a different flow Since we don't have the app secret, we need to be running in a context where we can get an identity token (e.g., Azure Functions, AKS with workload identity)
		return nil, core.ErrValidation("App registration token generation requires running in an Azure environment with workload identity").
			WithProvider(core.Azure).
			WithDetail("hint", "Set UseManagedIdentity=true when running on Azure, or use workload identity federation")
	}

	return &CrossCloudTokenOutput{
		Token:     token,
		TokenType: "urn:ietf:params:oauth:token-type:jwt",
		Audience:  audience,
		ExpiresAt: expiresAt,
		Issuer:    fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", input.TenantID),
	}, nil
}

// GenerateGCPWorkloadIdentityToken creates an OIDC identity token that can be used with GCP Workload Identity Federation.
func (p *Provider) GenerateGCPWorkloadIdentityToken(ctx context.Context, input *GCPWorkloadIdentityInput) (*CrossCloudTokenOutput, error) {
	// Checked before the client, because the field validation below dereferences it: a nil input is a caller bug, but panicking takes the process down instead of returning the error the caller can act on.
	if input == nil {
		return nil, core.ErrValidation("input is required").WithProvider(core.Azure)
	}
	if p.tokenClient == nil {
		return nil, core.ErrValidation("Azure token client not configured").
			WithProvider(core.Azure).
			WithDetail("hint", "Configure Azure token client using WithTokenClient option")
	}

	// Validate input
	if input.TenantID == "" {
		return nil, core.ErrValidation("TenantID is required").WithProvider(core.Azure)
	}
	if input.ClientID == "" {
		return nil, core.ErrValidation("ClientID is required").WithProvider(core.Azure)
	}
	if input.ProjectNumber == "" {
		return nil, core.ErrValidation("ProjectNumber is required").WithProvider(core.Azure)
	}
	if input.PoolID == "" {
		return nil, core.ErrValidation("PoolID is required").WithProvider(core.Azure)
	}
	if input.ProviderID == "" {
		return nil, core.ErrValidation("ProviderID is required").WithProvider(core.Azure)
	}

	// Build the GCP audience (full resource name of the WIF provider)
	audience := fmt.Sprintf("//iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/providers/%s",
		input.ProjectNumber, input.PoolID, input.ProviderID)

	var token string
	var expiresAt time.Time

	if input.UseManagedIdentity {
		// Get token from managed identity
		miTokenInput := &GetManagedIdentityTokenInput{
			Resource: audience,
			ClientID: input.ClientID,
		}

		miTokenOutput, err := p.tokenClient.GetManagedIdentityToken(ctx, miTokenInput)
		if err != nil {
			return nil, core.ErrAuth("failed to get managed identity token for GCP").
				WithCause(err).
				WithProvider(core.Azure)
		}

		token = miTokenOutput.AccessToken
		expiresAt = miTokenOutput.ExpiresOn
	} else {
		// For app registrations, similar limitation as AWS
		return nil, core.ErrValidation("App registration token generation requires running in an Azure environment with workload identity").
			WithProvider(core.Azure).
			WithDetail("hint", "Set UseManagedIdentity=true when running on Azure, or use workload identity federation")
	}

	return &CrossCloudTokenOutput{
		Token:     token,
		TokenType: "urn:ietf:params:oauth:token-type:jwt",
		Audience:  audience,
		ExpiresAt: expiresAt,
		Issuer:    fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", input.TenantID),
	}, nil
}

// Helper functions

// isNotFoundError reports whether err means "the resource is absent", as opposed to "we could not tell" — a distinction Setup's create-or-update decision and the delete path both depend on.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	if core.IsCategory(err, core.ErrCategoryNotFound) {
		return true
	}
	var notFound interface{ NotFound() bool }
	return errors.As(err, &notFound) && notFound.NotFound()
}

// Validators

type appExistsValidator struct {
	client GraphClient
	appID  string
}

func (v *appExistsValidator) ID() string          { return "azure_app_exists" }
func (v *appExistsValidator) Name() string        { return "Application Exists" }
func (v *appExistsValidator) Description() string { return "Checks if the Azure AD application exists" }

func (v *appExistsValidator) Validate(ctx context.Context, ref core.MechanismRef) core.ValidationCheck {
	check := core.NewCheck(v, core.SeverityCritical)
	check.Evidence["app_id"] = v.appID

	app, err := v.client.GetApplication(ctx, v.appID)
	if err != nil {
		check.Status = core.CheckStatusFailed
		check.Evidence["error"] = err.Error()
		check.Remediation = "Create the application or run setup again"
		return check
	}
	// A nil result with a NIL error is a real answer shape — a 200 with an empty body, or a client returning a zero value — and dereferencing it panics inside a validator, which is the one place that must not: a validate run over several mechanisms would take the whole command down rather than report one bad check.
	if app == nil {
		check.Status = core.CheckStatusSkipped
		check.Message = "the application was NOT verified: the Graph client returned no " +
			"application and no error"
		check.Remediation = "Re-run validate; if this persists the Graph response is not the " +
			"shape this client expects."
		return check
	}

	check.Status = core.CheckStatusPassed
	check.Evidence["display_name"] = app.DisplayName
	return check
}

type federatedCredentialExistsValidator struct {
	client GraphClient
	appID  string
	credID string
}

func (v *federatedCredentialExistsValidator) ID() string   { return "azure_federated_cred_exists" }
func (v *federatedCredentialExistsValidator) Name() string { return "Federated Credential Exists" }
func (v *federatedCredentialExistsValidator) Description() string {
	return "Checks if the federated credential exists"
}

func (v *federatedCredentialExistsValidator) Validate(ctx context.Context, ref core.MechanismRef) core.ValidationCheck {
	check := core.NewCheck(v, core.SeverityCritical)
	check.Evidence["credential_id"] = v.credID

	cred, err := v.client.GetFederatedIdentityCredential(ctx, v.appID, v.credID)
	if err != nil {
		check.Status = core.CheckStatusFailed
		check.Evidence["error"] = err.Error()
		check.Remediation = "Create the federated credential or run setup again"
		return check
	}
	if cred == nil {
		check.Status = core.CheckStatusSkipped
		check.Message = "the federated credential was NOT verified: the Graph client returned " +
			"no credential and no error"
		check.Remediation = "Re-run validate; if this persists the Graph response is not the " +
			"shape this client expects."
		return check
	}

	check.Status = core.CheckStatusPassed
	check.Evidence["issuer"] = cred.Issuer
	check.Evidence["subject"] = cred.Subject
	return check
}

type managedIdentityExistsValidator struct {
	client         ARMClient
	subscriptionID string
	resourceGroup  string
	identityName   string
}

func (v *managedIdentityExistsValidator) ID() string   { return "azure_mi_exists" }
func (v *managedIdentityExistsValidator) Name() string { return "Managed Identity Exists" }
func (v *managedIdentityExistsValidator) Description() string {
	return "Checks if the managed identity exists"
}

func (v *managedIdentityExistsValidator) Validate(ctx context.Context, ref core.MechanismRef) core.ValidationCheck {
	check := core.NewCheck(v, core.SeverityCritical)
	check.Evidence["identity_name"] = v.identityName

	mi, err := v.client.GetManagedIdentity(ctx, v.subscriptionID, v.resourceGroup, v.identityName)
	if err != nil {
		check.Status = core.CheckStatusFailed
		check.Evidence["error"] = err.Error()
		check.Remediation = "Create the managed identity or run setup again"
		return check
	}
	if mi == nil {
		check.Status = core.CheckStatusSkipped
		check.Message = "the managed identity was NOT verified: the ARM client returned no " +
			"identity and no error"
		check.Remediation = "Re-run validate; if this persists the ARM response is not the " +
			"shape this client expects."
		return check
	}

	check.Status = core.CheckStatusPassed
	check.Evidence["client_id"] = mi.ClientID
	check.Evidence["principal_id"] = mi.PrincipalID
	return check
}

func init() {
	// Register with default registry Panic rather than discard: Register fails only on a duplicate name, which is a programming error, and the alternative is a provider that silently does not exist.
	if err := core.Register(New()); err != nil {
		panic("cloud-auth/provider/azure: registering the Azure provider: " + err.Error())
	}
}

// findApplicationByDisplayName returns the one application with that display name, nil when there is none, and an error when there are several: names are not unique in Entra, and guessing would attach a trust to somebody else's app.
func (p *Provider) findApplicationByDisplayName(ctx context.Context, displayName string) (*Application, error) {
	// ponytail: client-side filter over the tenant listing; a server-side $filter=displayName eq … if tenants prove large enough to notice.
	apps, err := p.graphClient.ListApplications(ctx)
	if err != nil {
		return nil, err
	}
	var matches []*Application
	for _, a := range apps {
		if a != nil && a.DisplayName == displayName {
			matches = append(matches, a)
		}
	}
	switch len(matches) {
	case 0:
		return nil, nil
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("azure: application display name %q is ambiguous: %d registrations carry it; pass --app-id", displayName, len(matches))
	}
}

// cloudAuthAppTag marks an application registration this tool created, so a later run adopts only its own.
const cloudAuthAppTag = "managed-by:cloud-auth"

// undo removes the one resource a failed Setup created. A cleanup that fails is reported with the resource it left behind, not dropped.
func undo(ctx context.Context, failure error, resource string, remove func(context.Context) error) error {
	rctx, cancel := rollbackContext(ctx)
	defer cancel()
	if err := remove(rctx); err != nil {
		return &core.RollbackError{OriginalError: failure, RollbackErrors: []error{err}, OrphanedResources: []string{resource}}
	}
	return failure
}

// rollbackContext returns a context for undoing a failed Setup. The failure may be the caller's context ending, and cleanup must still run.
func rollbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
}

// credentialMismatch describes how an existing federated credential differs from the spec, or returns "" when reusing it is safe.
func credentialMismatch(live *FederatedIdentityCredential, spec *core.AzureFederatedCredentialSpec) string {
	want := spec.Audiences
	if len(want) == 0 {
		want = []string{"api://AzureADTokenExchange"}
	}
	switch {
	case strings.TrimSuffix(live.Issuer, "/") != strings.TrimSuffix(spec.Issuer, "/"):
		return fmt.Sprintf("issuer is %q, spec has %q", live.Issuer, spec.Issuer)
	case live.Subject != spec.Subject:
		return fmt.Sprintf("subject is %q, spec has %q", live.Subject, spec.Subject)
	case !slices.Equal(slices.Sorted(slices.Values(live.Audiences)), slices.Sorted(slices.Values(want))):
		return fmt.Sprintf("audiences are %q, spec has %q", live.Audiences, want)
	}
	return ""
}

// sameRoleDefinition compares role definition ids, which appear both fully qualified and as the bare GUID.
func sameRoleDefinition(a, b string) bool {
	last := func(s string) string { return strings.ToLower(s[strings.LastIndex(s, "/")+1:]) }
	return last(a) == last(b)
}

func sameScope(a, b string) bool {
	return strings.EqualFold(strings.Trim(a, "/"), strings.Trim(b, "/"))
}

// grantRole assigns a role to the principal and records the assignment in resourceIDs when THIS run created it, so Delete removes that and nothing the principal already held.
func (p *Provider) grantRole(ctx context.Context, ra core.AzureRoleAssignment, principalID string, resourceIDs map[string]string) error {
	// Create answers "already exists" with success, so whether the grant is new has to be asked first. If it cannot be asked, the grant is still made but not recorded: an assignment left behind is safer than one removed that was never ours.
	held, known := false, false
	if existing, err := p.armClient.ListRoleAssignments(ctx, ra.Scope, principalID); err == nil {
		known = true
		for _, a := range existing {
			if a != nil && sameRoleDefinition(a.RoleDefinitionID, ra.RoleDefinitionID) {
				held = true
			}
		}
	}
	if held {
		return nil
	}
	if err := p.armClient.CreateRoleAssignment(ctx, ra.Scope, ra.RoleDefinitionID, principalID); err != nil {
		return err
	}
	if known {
		entry := ra.Scope + "|" + ra.RoleDefinitionID
		if prev := resourceIDs["role_assignments"]; prev != "" {
			entry = prev + ";" + entry
		}
		resourceIDs["role_assignments"] = entry
	}
	return nil
}

// revokeRoles removes the role assignments Setup recorded as created by this mechanism.
func (p *Provider) revokeRoles(ctx context.Context, ref core.MechanismRef) error {
	recorded := ref.ResourceIDs["role_assignments"]
	if recorded == "" {
		return nil
	}
	principalID := ref.ResourceIDs["service_principal_id"]
	if principalID == "" {
		principalID = ref.ResourceIDs["principal_id"]
	}
	if principalID == "" {
		return nil
	}
	if err := p.requireClients(ctx, false, true); err != nil {
		return err
	}
	for _, entry := range strings.Split(recorded, ";") {
		scope, roleDef, ok := strings.Cut(entry, "|")
		if !ok {
			continue
		}
		live, err := p.armClient.ListRoleAssignments(ctx, scope, principalID)
		if err != nil {
			if isNotFoundError(err) {
				continue
			}
			return core.ErrPermission("failed to list role assignments").WithCause(err).WithResource("scope", scope)
		}
		for _, a := range live {
			// Only the assignment made AT this scope: one inherited from above was not created here.
			if a == nil || !sameRoleDefinition(a.RoleDefinitionID, roleDef) || !sameScope(a.Scope, scope) {
				continue
			}
			id := a.ID[strings.LastIndex(a.ID, "/")+1:]
			if err := p.armClient.DeleteRoleAssignment(ctx, scope, id); err != nil && !isNotFoundError(err) {
				return core.ErrPermission("failed to delete role assignment").WithCause(err).WithResource("role-assignment", a.ID)
			}
		}
	}
	return nil
}
