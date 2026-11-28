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
	return nil
}

// GraphClient abstracts Microsoft Graph API operations.
type GraphClient interface {
	// Application operations
	GetApplication(ctx context.Context, id string) (*Application, error)
	CreateApplication(ctx context.Context, app *Application) (*Application, error)
	DeleteApplication(ctx context.Context, id string) error
	ListApplications(ctx context.Context) ([]*Application, error)

	CreateServicePrincipal(ctx context.Context, appID string) (*ServicePrincipal, error)
	// FindServicePrincipalByAppID returns nil, nil when the application has no service principal.
	FindServicePrincipalByAppID(ctx context.Context, appID string) (*ServicePrincipal, error)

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

// Application represents an Azure AD application registration. It, ServicePrincipal and FederatedIdentityCredential are also their Graph wire shapes.
type Application struct {
	ID             string   `json:"id,omitempty"`
	AppID          string   `json:"appId,omitempty"`
	DisplayName    string   `json:"displayName,omitempty"`
	IdentifierUris []string `json:"identifierUris,omitempty"`
	SignInAudience string   `json:"signInAudience,omitempty"`
	// Tags are the application's free-form Graph tags; cloudAuthAppTag marks one this tool created.
	Tags                 []string                       `json:"tags,omitempty"`
	FederatedCredentials []*FederatedIdentityCredential `json:"-"`
}

// ServicePrincipal represents an Azure AD service principal.
type ServicePrincipal struct {
	ID          string `json:"id"`
	AppID       string `json:"appId"`
	DisplayName string `json:"displayName"`
	ObjectID    string `json:"-"`
}

// FederatedIdentityCredential represents a federated identity credential.
type FederatedIdentityCredential struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Audiences   []string `json:"audiences,omitempty"`
	Description string   `json:"description,omitempty"`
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
	return func(p *Provider) { p.graphClient = client }
}

// WithARMClient sets the ARM client.
func WithARMClient(client ARMClient) ProviderOption {
	return func(p *Provider) { p.armClient = client }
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
func (p *Provider) Name() core.Cloud { return core.Azure }

// Capabilities implements core.Provider.
func (p *Provider) Capabilities() []core.Capability { return core.LifecycleCapabilities() }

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
		translated, err := k8sToFederatedCredentialSpec(s)
		if err != nil {
			return nil, err
		}
		return p.setupFederatedCredential(ctx, translated, opts)
	default:
		return nil, core.ErrValidation(fmt.Sprintf("unsupported spec type: %T", spec)).
			WithProvider(core.Azure)
	}
}

func (p *Provider) setupFederatedCredential(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions) (*core.Outputs, error) {
	switch spec.IdentityType {
	case "app_registration":
		return p.setupAppRegistrationFederated(ctx, spec, opts)
	case "managed_identity":
		return p.setupManagedIdentityFederated(ctx, spec, opts)
	default:
		return nil, core.ErrValidation("invalid identity_type")
	}
}

func (p *Provider) setupAppRegistrationFederated(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions) (*core.Outputs, error) {
	resourceIDs := make(map[string]string)
	planned := 0 // resources a dry run reports it would create or update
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
				return nil, permErr("failed to look up application by display name", err)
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
			planned++
		}

		if existing == nil && !opts.DryRun {
			app, err := p.graphClient.CreateApplication(ctx, &Application{
				DisplayName:    spec.ApplicationDisplayName,
				SignInAudience: "AzureADMyOrg",
				Tags:           []string{cloudAuthAppTag},
			})
			if err != nil {
				return nil, permErr("failed to create application", err)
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
				return nil, permErr("failed to look up service principal", err)
			}
		}
		if sp == nil {
			var err error
			if sp, err = p.graphClient.CreateServicePrincipal(ctx, appID); err != nil {
				failure := permErr("failed to create service principal", err)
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
	planned++

	if !opts.DryRun {
		// Credential names are unique per application and Graph refuses a duplicate, so a re-run must find the one it made last time rather than create.
		if !createdApp {
			existing, err := p.graphClient.ListFederatedIdentityCredentials(ctx, appObjectID)
			if err != nil {
				return nil, permErr("failed to list federated credentials", err)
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
		cred, err := p.graphClient.CreateFederatedIdentityCredential(ctx, appObjectID, &FederatedIdentityCredential{
			Name:        spec.FederatedCredentialName,
			Issuer:      spec.Issuer,
			Subject:     spec.Subject,
			Audiences:   audiencesOrDefault(spec),
			Description: "Created by cloud-auth",
		})
		if err != nil {
			failure := permErr("failed to create federated credential", err)
			if createdApp {
				return nil, undo(ctx, failure, "application/"+appObjectID, func(rctx context.Context) error {
					return p.graphClient.DeleteApplication(rctx, appObjectID)
				})
			}
			return nil, failure
		}
		resourceIDs["federated_credential_id"] = cred.ID
	}

	// Step 4: Create role assignments if specified. Failures are collected, not fatal — see roleAssignmentWarnings.
	planned += len(spec.RoleAssignments)
	var instructions []string
	if spID := resourceIDs["service_principal_id"]; !opts.DryRun && spID != "" {
		instructions = p.grantRoles(ctx, spec, spID, resourceIDs)
	}

	recordExpectedTrust(resourceIDs, spec)

	ref := core.CreateMechanismRef(core.MechanismAzureFederatedCredential, core.Azure, resourceIDs)
	ref.Owned = createdApp // Only the run that created the app owns it: a later mechanism sharing the app must not delete it from under the first

	if opts.DryRun {
		return core.DryRunOutputs(ref, fmt.Sprintf("Would create/update %d resources for Azure federated credential", planned)), nil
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

func (p *Provider) setupManagedIdentityFederated(ctx context.Context, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions) (*core.Outputs, error) {
	resourceIDs := make(map[string]string)
	planned := 0 // resources a dry run reports it would create or update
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
			return nil, permErr("could not determine whether the managed identity exists", err).WithResource("managed-identity", spec.ManagedIdentityName)
		}
	}

	if !identityExists && spec.CreateManagedIdentity {
		planned++

		if !opts.DryRun {
			// Default to eastus, should be configurable
			var err error
			mi, err = p.armClient.CreateManagedIdentity(ctx, spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName, "eastus")
			if err != nil {
				return nil, permErr("failed to create managed identity", err)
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
	planned++

	if !opts.DryRun {
		cred, err := p.armClient.CreateManagedIdentityFederatedCredential(ctx,
			spec.SubscriptionID, spec.ResourceGroup, spec.ManagedIdentityName,
			&FederatedIdentityCredential{
				Name:      spec.FederatedCredentialName,
				Issuer:    spec.Issuer,
				Subject:   spec.Subject,
				Audiences: audiencesOrDefault(spec),
			})
		if err != nil {
			failure := permErr("failed to create federated credential", err)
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

	// Step 3: Create role assignments. Failures are collected, not fatal — see roleAssignmentWarnings.
	planned += len(spec.RoleAssignments)
	var instructions []string
	if !opts.DryRun && mi != nil {
		instructions = p.grantRoles(ctx, spec, mi.PrincipalID, resourceIDs)
	}

	recordExpectedTrust(resourceIDs, spec)

	ref := core.CreateMechanismRef(core.MechanismAzureFederatedCredential, core.Azure, resourceIDs)
	ref.Owned = createdIdentity

	if opts.DryRun {
		return core.DryRunOutputs(ref, fmt.Sprintf("Would create/update %d resources for Azure federated credential", planned)), nil
	}

	return &core.Outputs{
		Ref: ref,
		Values: map[string]string{
			"client_id":                 mi.ClientID,
			"tenant_id":                 spec.TenantID,
			"federated_credential_name": spec.FederatedCredentialName,
		},
		Instructions: instructions,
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
			validators = append(validators, appExists(p.graphClient, appID))

			if credID := ref.ResourceIDs["federated_credential_id"]; credID != "" {
				validators = append(validators, federatedCredentialExists(p.graphClient, appID, credID))
			}
		}

		if identityName := ref.ResourceIDs["identity_name"]; identityName != "" {
			validators = append(validators, managedIdentityExists(p.armClient,
				ref.ResourceIDs["subscription_id"], ref.ResourceIDs["resource_group"], identityName))
		}

		// Compare the live federated identity credential against the recorded intent.
		expIssuer := ref.ResourceIDs["expected_issuer"]
		expSubject := ref.ResourceIDs["expected_subject"]
		expAudience := ref.ResourceIDs["expected_audience"]
		if expIssuer != "" || expSubject != "" || expAudience != "" {
			validators = append(validators, core.NewTrustPolicyMatchValidator(
				expIssuer, expAudience, expSubject,
				p))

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

	return core.RunValidation(ctx, ref, validators), nil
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
						return permErr("failed to delete federated credential", err)
					}
				}
			}

			// Delete application if owned
			if ref.Owned {
				if err := p.graphClient.DeleteApplication(ctx, appID); err != nil {
					if !isNotFoundError(err) {
						return permErr("failed to delete application", err)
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
					return permErr("failed to delete federated credential", err)
				}
			}

			// Delete managed identity if owned
			if ref.Owned {
				err := p.armClient.DeleteManagedIdentity(ctx,
					ref.ResourceIDs["subscription_id"],
					ref.ResourceIDs["resource_group"],
					identityName)
				if err != nil && !isNotFoundError(err) {
					return permErr("failed to delete managed identity", err)
				}
			}
		}
	}

	return nil
}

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

func appExists(client GraphClient, appID string) core.Validator {
	return core.NewCheckFunc("azure_app_exists", "Application Exists", "Checks if the Azure AD application exists", core.SeverityCritical,
		func(ctx context.Context, check *core.ValidationCheck) {
			check.Evidence["app_id"] = appID
			app, err := client.GetApplication(ctx, appID)
			if err != nil {
				check.Fail(err, "Create the application or run setup again")
				return
			}
			if app == nil {
				notVerified(check, "application", "Graph", "application")
				return
			}
			check.Status = core.CheckStatusPassed
			check.Evidence["display_name"] = app.DisplayName
		})
}

func federatedCredentialExists(client GraphClient, appID, credID string) core.Validator {
	return core.NewCheckFunc("azure_federated_cred_exists", "Federated Credential Exists", "Checks if the federated credential exists", core.SeverityCritical,
		func(ctx context.Context, check *core.ValidationCheck) {
			check.Evidence["credential_id"] = credID
			cred, err := client.GetFederatedIdentityCredential(ctx, appID, credID)
			if err != nil {
				check.Fail(err, "Create the federated credential or run setup again")
				return
			}
			if cred == nil {
				notVerified(check, "federated credential", "Graph", "credential")
				return
			}
			check.Status = core.CheckStatusPassed
			check.Evidence["issuer"] = cred.Issuer
			check.Evidence["subject"] = cred.Subject
		})
}

func managedIdentityExists(client ARMClient, subscriptionID, resourceGroup, identityName string) core.Validator {
	return core.NewCheckFunc("azure_mi_exists", "Managed Identity Exists", "Checks if the managed identity exists", core.SeverityCritical,
		func(ctx context.Context, check *core.ValidationCheck) {
			check.Evidence["identity_name"] = identityName
			mi, err := client.GetManagedIdentity(ctx, subscriptionID, resourceGroup, identityName)
			if err != nil {
				check.Fail(err, "Create the managed identity or run setup again")
				return
			}
			if mi == nil {
				notVerified(check, "managed identity", "ARM", "identity")
				return
			}
			check.Status = core.CheckStatusPassed
			check.Evidence["client_id"] = mi.ClientID
			check.Evidence["principal_id"] = mi.PrincipalID
		})
}

// notVerified marks a check skipped when a client returned a nil result with a NIL error. That is a real answer shape — a 200 with an empty body, or a client returning a zero value — and dereferencing it panics inside a validator, which is the one place that must not: a validate run over several mechanisms would take the whole command down rather than report one bad check.
func notVerified(check *core.ValidationCheck, what, api, noun string) {
	check.Status = core.CheckStatusSkipped
	check.Message = "the " + what + " was NOT verified: the " + api + " client returned no " + noun + " and no error"
	check.Remediation = "Re-run validate; if this persists the " + api + " response is not the shape this client expects."
}

func init() { core.MustRegister(New()) }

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
	want := audiencesOrDefault(spec)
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

// audiencesOrDefault returns the spec's audiences, or the token-exchange audience Entra expects when none is given.
func audiencesOrDefault(spec *core.AzureFederatedCredentialSpec) []string {
	if len(spec.Audiences) == 0 {
		return []string{"api://AzureADTokenExchange"}
	}
	return spec.Audiences
}

// grantRoles assigns the spec's roles to the principal and renders the failures as caller-visible warnings.
func (p *Provider) grantRoles(ctx context.Context, spec *core.AzureFederatedCredentialSpec, principalID string, resourceIDs map[string]string) []string {
	var errs []error
	for _, ra := range spec.RoleAssignments {
		if err := p.grantRole(ctx, ra, principalID, resourceIDs); err != nil {
			errs = append(errs, fmt.Errorf("role %s on scope %s: %w", ra.RoleDefinitionID, ra.Scope, err))
		}
	}
	return roleAssignmentWarnings(errs)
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
			return permErr("failed to list role assignments", err).WithResource("scope", scope)
		}
		for _, a := range live {
			// Only the assignment made AT this scope: one inherited from above was not created here.
			if a == nil || !sameRoleDefinition(a.RoleDefinitionID, roleDef) || !sameScope(a.Scope, scope) {
				continue
			}
			id := a.ID[strings.LastIndex(a.ID, "/")+1:]
			if err := p.armClient.DeleteRoleAssignment(ctx, scope, id); err != nil && !isNotFoundError(err) {
				return permErr("failed to delete role assignment", err).WithResource("role-assignment", a.ID)
			}
		}
	}
	return nil
}

// permErr is a permission failure from this provider, wrapping the API error that caused it.
func permErr(msg string, err error) *core.CloudAuthError {
	return core.ErrPermission(msg).WithCause(err).WithProvider(core.Azure)
}
