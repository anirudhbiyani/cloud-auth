package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"
	"github.com/google/uuid"
)

// Azure Resource Manager, through the armmsi and armauthorization SDKs: user-assigned managed identities, their federated identity credentials, and role assignments.

// msiClients are the two armmsi clients for one subscription.
type msiClients struct {
	identities  *armmsi.UserAssignedIdentitiesClient
	credentials *armmsi.FederatedIdentityCredentialsClient
}

// armRetryStatuses are the responses the ARM SDK retries: throttling and transient server failures.
var armRetryStatuses = []int{
	http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
	http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout,
}

// armClientOptions points the ARM SDK at this client's endpoint and HTTP client. The caller holds armMu.
func (c *restClient) armClientOptions() (*arm.ClientOptions, error) {
	if c.armOptions != nil {
		return c.armOptions, nil
	}
	transport, err := newPinnedTransport(c, c.armURL)
	if err != nil {
		return nil, err
	}
	c.armOptions = &arm.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			Cloud: cloud.Configuration{
				Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
					cloud.ResourceManager: {Audience: armAudience, Endpoint: c.armURL},
				},
			},
			Transport: transport,
			Retry: policy.RetryOptions{
				MaxRetries:    sdkMaxRetries,
				MaxRetryDelay: armMaxRetryDelay,
				// A response is retried by status; a request that never got one is not, so an unreachable endpoint fails at once instead of after three backoffs.
				ShouldRetry: func(resp *http.Response, err error) bool {
					return err == nil && runtime.HasStatusCode(resp, armRetryStatuses...)
				},
			},
			// The SDK refuses to send a token over plain HTTP; a fake on this machine is the one exception.
			InsecureAllowCredentialWithHTTP: isLoopbackHTTP(c.armURL),
		},
		// Left on, a failed call can make the SDK register a resource provider on the subscription — a write nobody asked for.
		DisableRPRegistration: true,
	}
	return c.armOptions, nil
}

// msi returns the identity clients for a subscription.
func (c *restClient) msi(subscriptionID string) (*msiClients, error) {
	c.armMu.Lock()
	defer c.armMu.Unlock()

	if got := c.armMSI[subscriptionID]; got != nil {
		return got, nil
	}
	opts, err := c.armClientOptions()
	if err != nil {
		return nil, err
	}
	identities, err := armmsi.NewUserAssignedIdentitiesClient(subscriptionID, lazyCredential{c}, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: building the managed identity client: %w", err)
	}
	credentials, err := armmsi.NewFederatedIdentityCredentialsClient(subscriptionID, lazyCredential{c}, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: building the federated credential client: %w", err)
	}
	if c.armMSI == nil {
		c.armMSI = make(map[string]*msiClients)
	}
	got := &msiClients{identities: identities, credentials: credentials}
	c.armMSI[subscriptionID] = got
	return got, nil
}

// roles returns the role assignment client.
func (c *restClient) roles() (*armauthorization.RoleAssignmentsClient, error) {
	c.armMu.Lock()
	defer c.armMu.Unlock()

	if c.armRoles != nil {
		return c.armRoles, nil
	}
	opts, err := c.armClientOptions()
	if err != nil {
		return nil, err
	}
	// Every call made here is addressed by scope, so the client's own subscription is never used.
	roles, err := armauthorization.NewRoleAssignmentsClient("", lazyCredential{c}, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: building the role assignment client: %w", err)
	}
	c.armRoles = roles
	return roles, nil
}

// armError turns the SDK's response error into this package's, which keeps the status and code and leaves out the request URL and unbounded body that the SDK's own text carries.
func armError(err error, resource string) error {
	if err == nil {
		return nil
	}
	var respErr *azcore.ResponseError
	if !errors.As(err, &respErr) {
		return withPrefix(err)
	}
	var raw []byte
	if respErr.RawResponse != nil {
		// The SDK has already buffered the body; this returns that copy.
		raw, _ = runtime.Payload(respErr.RawResponse)
	}
	e := newAPIError(respErr.StatusCode, raw, resource)
	if e.Code == "" {
		e.Code = respErr.ErrorCode
	}
	return e
}

// armPages drains a pager. The pager follows nextLink itself; pinnedTransport keeps it on the host, and this keeps it finite.
func armPages[T any](ctx context.Context, pager *runtime.Pager[T], resource string, each func(T)) error {
	for n := 0; pager.More(); n++ {
		if n >= maxPages {
			return fmt.Errorf("azure: listing did not end after %d pages", maxPages)
		}
		page, err := pager.NextPage(ctx)
		if err != nil {
			return armError(err, resource)
		}
		each(page)
	}
	return nil
}

func identityToDomain(i armmsi.Identity, resourceGroup string) *ManagedIdentity {
	out := &ManagedIdentity{ID: deref(i.ID), Name: deref(i.Name), ResourceGroup: resourceGroup}
	if p := i.Properties; p != nil {
		out.PrincipalID, out.ClientID = deref(p.PrincipalID), deref(p.ClientID)
	}
	return out
}

// armFICToDomain flattens the ARM shape of a federated identity credential, which nests under "properties" where Graph's is flat.
func armFICToDomain(f armmsi.FederatedIdentityCredential) *FederatedIdentityCredential {
	out := &FederatedIdentityCredential{ID: deref(f.ID), Name: deref(f.Name)}
	if p := f.Properties; p != nil {
		out.Issuer, out.Subject = deref(p.Issuer), deref(p.Subject)
		for _, a := range p.Audiences {
			out.Audiences = append(out.Audiences, deref(a))
		}
	}
	return out
}

// GetManagedIdentity reads a user-assigned managed identity.
func (c *restClient) GetManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name string) (*ManagedIdentity, error) {
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return nil, err
	}
	resp, err := msi.identities.Get(ctx, resourceGroup, name, nil)
	if err != nil {
		return nil, armError(err, name)
	}
	return identityToDomain(resp.Identity, resourceGroup), nil
}

// CreateManagedIdentity creates a user-assigned managed identity.
func (c *restClient) CreateManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name, location string) (*ManagedIdentity, error) {
	if location == "" {
		return nil, fmt.Errorf("azure: location is required to create a managed identity")
	}
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return nil, err
	}
	resp, err := msi.identities.CreateOrUpdate(ctx, resourceGroup, name, armmsi.Identity{Location: &location}, nil)
	if err != nil {
		return nil, armError(err, name)
	}
	return identityToDomain(resp.Identity, resourceGroup), nil
}

// DeleteManagedIdentity deletes a user-assigned managed identity.
func (c *restClient) DeleteManagedIdentity(ctx context.Context, subscriptionID, resourceGroup, name string) error {
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return err
	}
	_, err = msi.identities.Delete(ctx, resourceGroup, name, nil)
	return armError(err, name)
}

func (c *restClient) GetManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName, credentialName string) (*FederatedIdentityCredential, error) {
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return nil, err
	}
	resp, err := msi.credentials.Get(ctx, resourceGroup, identityName, credentialName, nil)
	if err != nil {
		return nil, armError(err, credentialName)
	}
	return armFICToDomain(resp.FederatedIdentityCredential), nil
}

func (c *restClient) CreateManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error) {
	if err := validateFIC(cred); err != nil {
		return nil, err
	}

	existing, err := c.ListManagedIdentityFederatedCredentials(ctx, subscriptionID, resourceGroup, identityName)
	if err != nil {
		return nil, fmt.Errorf("azure: counting existing federated credentials: %w", err)
	}
	if err := checkFICCapacity(len(existing), identityName); err != nil {
		return nil, err
	}

	msi, err := c.msi(subscriptionID)
	if err != nil {
		return nil, err
	}
	// ARM nests the credential under "properties"; Graph does not.
	body := armmsi.FederatedIdentityCredential{
		Properties: &armmsi.FederatedIdentityCredentialProperties{
			Issuer:    &cred.Issuer,
			Subject:   &cred.Subject,
			Audiences: to.SliceOfPtrs(cred.Audiences...),
		},
	}
	var resp armmsi.FederatedIdentityCredentialsClientCreateOrUpdateResponse
	err = c.paced(ctx, func() error {
		var err error
		resp, err = msi.credentials.CreateOrUpdate(ctx, resourceGroup, identityName, cred.Name, body, nil)
		return armError(err, cred.Name)
	})
	if err != nil {
		return nil, err
	}
	return &FederatedIdentityCredential{
		ID: deref(resp.ID), Name: cred.Name, Issuer: cred.Issuer,
		Subject: cred.Subject, Audiences: cred.Audiences,
	}, nil
}

func (c *restClient) DeleteManagedIdentityFederatedCredential(ctx context.Context, subscriptionID, resourceGroup, identityName, credentialName string) error {
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return err
	}
	_, err = msi.credentials.Delete(ctx, resourceGroup, identityName, credentialName, nil)
	return armError(err, credentialName)
}

func (c *restClient) CreateRoleAssignment(ctx context.Context, scope, roleDefinitionID, principalID string) error {
	if scope == "" || roleDefinitionID == "" || principalID == "" {
		return fmt.Errorf("azure: scope, role definition and principal are required")
	}
	roles, err := c.roles()
	if err != nil {
		return err
	}
	_, err = roles.Create(ctx, trimLeadingSlash(scope), uuid.New().String(),
		armauthorization.RoleAssignmentCreateParameters{
			Properties: &armauthorization.RoleAssignmentProperties{
				RoleDefinitionID: &roleDefinitionID,
				PrincipalID:      &principalID,
				// Without this ARM rejects a brand-new service principal with "principal does not exist", because directory replication has not caught up with the object that was just created.
				PrincipalType: to.Ptr(armauthorization.PrincipalTypeServicePrincipal),
			},
		}, nil)
	err = armError(err, scope)

	// A 409 here means the grant already exists.
	var apiErr *apiError
	if errors.As(err, &apiErr) && apiErr.Conflict() {
		return nil
	}
	return err
}

func (c *restClient) DeleteRoleAssignment(ctx context.Context, scope, roleAssignmentID string) error {
	roles, err := c.roles()
	if err != nil {
		return err
	}
	_, err = roles.Delete(ctx, trimLeadingSlash(scope), roleAssignmentID, nil)
	return armError(err, roleAssignmentID)
}

// ListRoleAssignments lists assignments at a scope, optionally for one principal.
func (c *restClient) ListRoleAssignments(ctx context.Context, scope, principalID string) ([]*RoleAssignment, error) {
	roles, err := c.roles()
	if err != nil {
		return nil, err
	}
	var opts armauthorization.RoleAssignmentsClientListForScopeOptions
	if principalID != "" {
		// The SDK appends $filter to the query verbatim, so the encoding is the caller's.
		opts.Filter = to.Ptr(url.QueryEscape(fmt.Sprintf("principalId eq '%s'", principalID)))
	}

	out := []*RoleAssignment{}
	err = armPages(ctx, roles.NewListForScopePager(trimLeadingSlash(scope), &opts), scope,
		func(page armauthorization.RoleAssignmentsClientListForScopeResponse) {
			for _, a := range page.Value {
				if a == nil {
					continue
				}
				ra := &RoleAssignment{ID: deref(a.ID)}
				if p := a.Properties; p != nil {
					ra.RoleDefinitionID, ra.PrincipalID, ra.Scope = deref(p.RoleDefinitionID), deref(p.PrincipalID), deref(p.Scope)
				}
				out = append(out, ra)
			}
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// trimLeadingSlash normalizes an ARM scope so it can be joined to the base URL without producing a double slash, which ARM answers with a confusing 400.
func trimLeadingSlash(scope string) string { return strings.TrimLeft(scope, "/") }

func (c *restClient) ListManagedIdentityFederatedCredentials(ctx context.Context, subscriptionID, resourceGroup, identityName string) ([]*FederatedIdentityCredential, error) {
	msi, err := c.msi(subscriptionID)
	if err != nil {
		return nil, err
	}

	out := []*FederatedIdentityCredential{}
	err = armPages(ctx, msi.credentials.NewListPager(resourceGroup, identityName, nil), identityName,
		func(page armmsi.FederatedIdentityCredentialsClientListResponse) {
			for _, f := range page.Value {
				if f != nil {
					out = append(out, armFICToDomain(*f))
				}
			}
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}
