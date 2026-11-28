package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	kauth "github.com/microsoft/kiota-authentication-azure-go"
	khttp "github.com/microsoft/kiota-http-go"
	msgraphsdk "github.com/microsoftgraph/msgraph-sdk-go"
	msgraphcore "github.com/microsoftgraph/msgraph-sdk-go-core"
	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/microsoftgraph/msgraph-sdk-go/models/odataerrors"
	"github.com/microsoftgraph/msgraph-sdk-go/serviceprincipals"
)

// Microsoft Graph, through msgraph-sdk-go: applications, service principals and federated identity credentials.

// graphClient builds the Graph SDK client on first use, pointed at this client's endpoint, credential and HTTP client.
func (c *restClient) graphClient() (*msgraphsdk.GraphServiceClient, error) {
	c.graphOnce.Do(func() { c.graph, c.graphErr = c.newGraphClient() })
	return c.graph, c.graphErr
}

func (c *restClient) newGraphClient() (*msgraphsdk.GraphServiceClient, error) {
	transport, err := newPinnedTransport(c, c.graphURL)
	if err != nil {
		return nil, err
	}
	// The provider attaches the token only to this host, and only over TLS unless the host is this machine.
	auth, err := kauth.NewAzureIdentityAuthenticationProviderWithScopesAndValidHosts(
		lazyCredential{c}, []string{graphScope}, []string{transport.hostname})
	if err != nil {
		return nil, fmt.Errorf("azure: building the Graph client: %w", err)
	}

	middlewares, err := khttp.GetDefaultMiddlewaresWithOptions(
		&khttp.RetryHandlerOptions{
			MaxRetries: sdkMaxRetries,
			// A POST is retried only after an answer that says it was not processed (429, 503), so a retry cannot create a second application.
			RetryUnprocessedMutationsOnly: true,
		},
		// Request bodies here are a few hundred bytes; gzip would only cost a 415 round trip against anything that does not take it.
		khttp.NewCompressionOptionsReference(false),
	)
	if err != nil {
		return nil, fmt.Errorf("azure: building the Graph client: %w", err)
	}
	options := msgraphsdk.GetDefaultClientOptions()
	middlewares = append([]khttp.Middleware{msgraphcore.NewGraphTelemetryHandler(&options)}, middlewares...)

	adapter, err := msgraphsdk.NewGraphRequestAdapterWithParseNodeFactoryAndSerializationWriterFactoryAndHttpClient(
		auth, nil, nil, &http.Client{
			Transport: khttp.NewCustomTransportWithParentTransport(transport, middlewares...),
		})
	if err != nil {
		return nil, fmt.Errorf("azure: building the Graph client: %w", err)
	}
	adapter.SetBaseUrl(c.graphURL)
	return msgraphsdk.NewGraphServiceClient(adapter), nil
}

// graphError turns the SDK's error into this package's. note is what the transport saw, for an error answer the SDK could not parse as OData.
func graphError(err error, note *responseNote, resource string) error {
	if err == nil {
		return nil
	}
	var odata *odataerrors.ODataError
	if errors.As(err, &odata) {
		e := &apiError{StatusCode: odata.ResponseStatusCode, Resource: resource}
		if e.StatusCode == 0 {
			e.StatusCode = note.status
		}
		if main := odata.GetErrorEscaped(); main != nil {
			e.Code = deref(main.GetCode())
			e.Message = redactBody(deref(main.GetMessage()))
		}
		if e.Code != "" || e.Message != "" {
			return e
		}
	}
	if note.status >= http.StatusBadRequest {
		return newAPIError(note.status, note.body, resource)
	}
	// The SDK's HTTP client wraps a transport failure with the full URL, query included; pinnedTransport has already named the endpoint without it.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return withPrefix(err)
}

// graphPages walks a Graph collection. get fetches the first page for "" and otherwise the page at the given nextLink; nextPage vets every link before it is requested.
func graphPages[R interface{ GetOdataNextLink() *string }](first string, get func(link string) (R, error), each func(R)) error {
	current, link := first, ""
	for n := 1; ; n++ {
		page, err := get(link)
		if err != nil {
			return err
		}
		if any(page) == nil {
			return nil
		}
		each(page)
		next, err := nextPage(current, deref(page.GetOdataNextLink()), n)
		if err != nil || next == "" {
			return err
		}
		current, link = next, next
	}
}

func applicationToDomain(a models.Applicationable) *Application {
	if a == nil {
		return &Application{}
	}
	return &Application{
		ID: deref(a.GetId()), AppID: deref(a.GetAppId()), DisplayName: deref(a.GetDisplayName()),
		SignInAudience: deref(a.GetSignInAudience()), Tags: a.GetTags(),
	}
}

func servicePrincipalToDomain(sp models.ServicePrincipalable) *ServicePrincipal {
	if sp == nil {
		return &ServicePrincipal{}
	}
	return &ServicePrincipal{ID: deref(sp.GetId()), AppID: deref(sp.GetAppId())}
}

func ficToDomain(f models.FederatedIdentityCredentialable) *FederatedIdentityCredential {
	if f == nil {
		return &FederatedIdentityCredential{}
	}
	return &FederatedIdentityCredential{
		ID: deref(f.GetId()), Name: deref(f.GetName()), Issuer: deref(f.GetIssuer()), Subject: deref(f.GetSubject()),
		Audiences: f.GetAudiences(), Description: deref(f.GetDescription()),
	}
}

// GetApplication reads an application by object id.
func (c *restClient) GetApplication(ctx context.Context, id string) (*Application, error) {
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	ctx, note := withResponseNote(ctx)
	out, err := g.Applications().ByApplicationId(id).Get(ctx, nil)
	if err != nil {
		return nil, graphError(err, note, id)
	}
	return applicationToDomain(out), nil
}

func (c *restClient) CreateApplication(ctx context.Context, app *Application) (*Application, error) {
	if app == nil || app.DisplayName == "" {
		return nil, fmt.Errorf("azure: application display name is required")
	}
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	body := models.NewApplication()
	body.SetDisplayName(&app.DisplayName)
	// Single tenant unless asked otherwise.
	audience := "AzureADMyOrg"
	if app.SignInAudience != "" {
		audience = app.SignInAudience
	}
	body.SetSignInAudience(&audience)
	if len(app.Tags) > 0 {
		body.SetTags(app.Tags)
	}

	ctx, note := withResponseNote(ctx)
	out, err := g.Applications().Post(ctx, body, nil)
	if err != nil {
		return nil, graphError(err, note, app.DisplayName)
	}
	return applicationToDomain(out), nil
}

// DeleteApplication deletes an application by object id.
func (c *restClient) DeleteApplication(ctx context.Context, id string) error {
	g, err := c.graphClient()
	if err != nil {
		return err
	}
	ctx, note := withResponseNote(ctx)
	return graphError(g.Applications().ByApplicationId(id).Delete(ctx, nil), note, id)
}

// ListApplications lists applications in the tenant, following Graph paging.
func (c *restClient) ListApplications(ctx context.Context) ([]*Application, error) {
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	ctx, note := withResponseNote(ctx)
	var all []*Application

	// Graph pages with @odata.nextLink.
	err = graphPages(c.graphURL,
		func(link string) (models.ApplicationCollectionResponseable, error) {
			builder := g.Applications()
			if link != "" {
				builder = builder.WithUrl(link)
			}
			page, err := builder.Get(ctx, nil)
			return page, graphError(err, note, "applications")
		},
		func(page models.ApplicationCollectionResponseable) {
			for _, a := range page.GetValue() {
				all = append(all, applicationToDomain(a))
			}
		})
	if err != nil {
		return nil, err
	}
	return all, nil
}

func (c *restClient) CreateServicePrincipal(ctx context.Context, appID string) (*ServicePrincipal, error) {
	if appID == "" {
		return nil, fmt.Errorf("azure: application id is required")
	}
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	body := models.NewServicePrincipal()
	body.SetAppId(&appID)

	ctx, note := withResponseNote(ctx)
	out, err := g.ServicePrincipals().Post(ctx, body, nil)
	if err != nil {
		return nil, graphError(err, note, appID)
	}
	return servicePrincipalToDomain(out), nil
}

func (c *restClient) GetFederatedIdentityCredential(ctx context.Context, appID, credentialID string) (*FederatedIdentityCredential, error) {
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	ctx, note := withResponseNote(ctx)
	out, err := g.Applications().ByApplicationId(appID).FederatedIdentityCredentials().
		ByFederatedIdentityCredentialId(credentialID).Get(ctx, nil)
	if err != nil {
		return nil, graphError(err, note, credentialID)
	}
	return ficToDomain(out), nil
}

func (c *restClient) ListFederatedIdentityCredentials(ctx context.Context, appID string) ([]*FederatedIdentityCredential, error) {
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	ctx, note := withResponseNote(ctx)
	all := []*FederatedIdentityCredential{}

	err = graphPages(c.graphURL,
		func(link string) (models.FederatedIdentityCredentialCollectionResponseable, error) {
			builder := g.Applications().ByApplicationId(appID).FederatedIdentityCredentials()
			if link != "" {
				builder = builder.WithUrl(link)
			}
			page, err := builder.Get(ctx, nil)
			return page, graphError(err, note, appID)
		},
		func(page models.FederatedIdentityCredentialCollectionResponseable) {
			for _, f := range page.GetValue() {
				all = append(all, ficToDomain(f))
			}
		})
	if err != nil {
		return nil, err
	}
	return all, nil
}

func (c *restClient) CreateFederatedIdentityCredential(ctx context.Context, appID string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error) {
	if err := validateFIC(cred); err != nil {
		return nil, err
	}

	existing, err := c.ListFederatedIdentityCredentials(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("azure: counting existing federated credentials: %w", err)
	}
	if err := checkFICCapacity(len(existing), appID); err != nil {
		return nil, err
	}

	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	// The id is the server's to assign.
	body := models.NewFederatedIdentityCredential()
	body.SetName(&cred.Name)
	body.SetIssuer(&cred.Issuer)
	body.SetSubject(&cred.Subject)
	body.SetAudiences(cred.Audiences)
	if cred.Description != "" {
		body.SetDescription(&cred.Description)
	}

	var out models.FederatedIdentityCredentialable
	err = c.paced(ctx, func() error {
		ctx, note := withResponseNote(ctx)
		var err error
		out, err = g.Applications().ByApplicationId(appID).FederatedIdentityCredentials().Post(ctx, body, nil)
		return graphError(err, note, cred.Name)
	})
	if err != nil {
		return nil, err
	}
	return ficToDomain(out), nil
}

func (c *restClient) DeleteFederatedIdentityCredential(ctx context.Context, appID, credentialID string) error {
	g, err := c.graphClient()
	if err != nil {
		return err
	}
	ctx, note := withResponseNote(ctx)
	return graphError(g.Applications().ByApplicationId(appID).FederatedIdentityCredentials().
		ByFederatedIdentityCredentialId(credentialID).Delete(ctx, nil), note, credentialID)
}

// checkFICCapacity refuses the credential that would exceed Azure's cap.
func checkFICCapacity(existing int, resource string) error {
	if existing < maxFederatedCredentials {
		return nil
	}
	return fmt.Errorf("azure: %s already has %d federated identity credentials, "+
		"which is the limit; delete an unused one first "+
		"(the flexible-FIC preview raises this, but is readable only through Graph or the portal — "+
		"Azure CLI, PowerShell and Terraform error on both read and write — so adopting it makes "+
		"existing infrastructure-as-code state unreadable)",
		resource, maxFederatedCredentials)
}

// validateFIC rejects a credential Azure will refuse, or worse, accept.
func validateFIC(cred *FederatedIdentityCredential) error {
	if cred == nil {
		return fmt.Errorf("azure: federated identity credential is required")
	}
	if cred.Name == "" {
		return fmt.Errorf("azure: federated identity credential name is required")
	}
	if cred.Issuer == "" || cred.Subject == "" {
		return fmt.Errorf("azure: federated identity credential issuer and subject are required")
	}
	if len(cred.Audiences) == 0 {
		return fmt.Errorf("azure: federated identity credential audiences are required")
	}

	for field, value := range map[string]string{
		"issuer":  cred.Issuer,
		"subject": cred.Subject,
		"name":    cred.Name,
	} {
		if strings.ContainsAny(value, "*?") {
			return fmt.Errorf("azure: federated identity credential %s %q contains a wildcard; "+
				"Azure matches these literally, so the credential would be created successfully "+
				"and never match any token", field, value)
		}
	}
	for _, aud := range cred.Audiences {
		if strings.ContainsAny(aud, "*?") {
			return fmt.Errorf("azure: federated identity credential audience %q contains a wildcard; "+
				"Azure matches audiences literally", aud)
		}
	}
	return nil
}

func (c *restClient) FindServicePrincipalByAppID(ctx context.Context, appID string) (*ServicePrincipal, error) {
	if appID == "" {
		return nil, fmt.Errorf("azure: application id is required")
	}
	g, err := c.graphClient()
	if err != nil {
		return nil, err
	}
	// The SDK percent-encodes the filter, which Graph requires: it rejects '+' for a space in $filter.
	filter := "appId eq '" + appID + "'"
	ctx, note := withResponseNote(ctx)
	page, err := g.ServicePrincipals().Get(ctx, &serviceprincipals.ServicePrincipalsRequestBuilderGetRequestConfiguration{
		QueryParameters: &serviceprincipals.ServicePrincipalsRequestBuilderGetQueryParameters{Filter: &filter},
	})
	if err != nil {
		return nil, graphError(err, note, appID)
	}
	if page == nil || len(page.GetValue()) == 0 {
		return nil, nil
	}
	return servicePrincipalToDomain(page.GetValue()[0]), nil
}
