package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Microsoft Graph: applications, service principals and federated identity credentials.

// GetApplication reads an application by object id.
func (c *restClient) GetApplication(ctx context.Context, id string) (*Application, error) {
	var out Application
	endpoint := fmt.Sprintf("%s/applications/%s", c.graphURL, url.PathEscape(id))
	if err := c.do(ctx, http.MethodGet, endpoint, graphScope, nil, &out, id); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateApplication registers a new application.
func (c *restClient) CreateApplication(ctx context.Context, app *Application) (*Application, error) {
	if app == nil || app.DisplayName == "" {
		return nil, fmt.Errorf("azure: application display name is required")
	}
	body := &Application{
		DisplayName:    app.DisplayName,
		IdentifierUris: app.IdentifierUris,
		SignInAudience: app.SignInAudience,
		Tags:           app.Tags,
	}
	if body.SignInAudience == "" {
		// Single tenant unless asked otherwise.
		body.SignInAudience = "AzureADMyOrg"
	}
	var out Application
	if err := c.do(ctx, http.MethodPost, c.graphURL+"/applications", graphScope, body, &out, app.DisplayName); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteApplication deletes an application by object id.
func (c *restClient) DeleteApplication(ctx context.Context, id string) error {
	endpoint := fmt.Sprintf("%s/applications/%s", c.graphURL, url.PathEscape(id))
	return c.do(ctx, http.MethodDelete, endpoint, graphScope, nil, nil, id)
}

// ListApplications lists applications in the tenant, following Graph paging.
func (c *restClient) ListApplications(ctx context.Context) ([]*Application, error) {
	endpoint := c.graphURL + "/applications"
	var all []*Application

	// Graph pages with @odata.nextLink.
	for n := 1; endpoint != ""; n++ {
		var page struct {
			Value    []*Application `json:"value"`
			NextLink string         `json:"@odata.nextLink"`
		}
		if err := c.do(ctx, http.MethodGet, endpoint, graphScope, nil, &page, "applications"); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		next, err := nextPage(endpoint, page.NextLink, n)
		if err != nil {
			return nil, err
		}
		endpoint = next
	}
	return all, nil
}

// CreateServicePrincipal creates a service principal for an application.
func (c *restClient) CreateServicePrincipal(ctx context.Context, appID string) (*ServicePrincipal, error) {
	if appID == "" {
		return nil, fmt.Errorf("azure: application id is required")
	}
	var out ServicePrincipal
	body := map[string]string{"appId": appID}
	if err := c.do(ctx, http.MethodPost, c.graphURL+"/servicePrincipals", graphScope, body, &out, appID); err != nil {
		return nil, err
	}
	out.ObjectID = out.ID
	return &out, nil
}

// GetFederatedIdentityCredential reads one credential on an application.
func (c *restClient) GetFederatedIdentityCredential(ctx context.Context, appID, credentialID string) (*FederatedIdentityCredential, error) {
	var out FederatedIdentityCredential
	endpoint := fmt.Sprintf("%s/applications/%s/federatedIdentityCredentials/%s",
		c.graphURL, url.PathEscape(appID), url.PathEscape(credentialID))
	if err := c.do(ctx, http.MethodGet, endpoint, graphScope, nil, &out, credentialID); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListFederatedIdentityCredentials lists the credentials on an application.
func (c *restClient) ListFederatedIdentityCredentials(ctx context.Context, appID string) ([]*FederatedIdentityCredential, error) {
	var page struct {
		Value []*FederatedIdentityCredential `json:"value"`
	}
	endpoint := fmt.Sprintf("%s/applications/%s/federatedIdentityCredentials",
		c.graphURL, url.PathEscape(appID))
	if err := c.do(ctx, http.MethodGet, endpoint, graphScope, nil, &page, appID); err != nil {
		return nil, err
	}
	return append([]*FederatedIdentityCredential{}, page.Value...), nil
}

// CreateFederatedIdentityCredential adds a credential to an application.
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

	// The id is the server's to assign.
	body := *cred
	body.ID = ""
	var out FederatedIdentityCredential
	endpoint := fmt.Sprintf("%s/applications/%s/federatedIdentityCredentials",
		c.graphURL, url.PathEscape(appID))
	if err := c.doPaced(ctx, http.MethodPost, endpoint, graphScope, &body, &out, cred.Name); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteFederatedIdentityCredential removes a credential from an application.
func (c *restClient) DeleteFederatedIdentityCredential(ctx context.Context, appID, credentialID string) error {
	endpoint := fmt.Sprintf("%s/applications/%s/federatedIdentityCredentials/%s",
		c.graphURL, url.PathEscape(appID), url.PathEscape(credentialID))
	return c.do(ctx, http.MethodDelete, endpoint, graphScope, nil, nil, credentialID)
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

// FindServicePrincipalByAppID implements GraphClient.
func (c *restClient) FindServicePrincipalByAppID(ctx context.Context, appID string) (*ServicePrincipal, error) {
	if appID == "" {
		return nil, fmt.Errorf("azure: application id is required")
	}
	var page struct {
		Value []ServicePrincipal `json:"value"`
	}
	// Percent-encoded, not form-encoded: Graph rejects '+' for a space in $filter.
	endpoint := c.graphURL + "/servicePrincipals?$filter=" + url.PathEscape("appId eq '"+appID+"'")
	if err := c.do(ctx, http.MethodGet, endpoint, graphScope, nil, &page, appID); err != nil {
		return nil, err
	}
	if len(page.Value) == 0 {
		return nil, nil
	}
	sp := &page.Value[0]
	sp.ObjectID = sp.ID
	return sp, nil
}
