package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
)

// Microsoft Graph, over the azcore pipeline (the Azure SDK's bearer-token, retry and transport policies): applications, service principals and federated identity credentials. The domain types are the wire shapes.

// graphShouldRetry retries a response by status, never a request that got none. A write is re-sent only after an answer that says it was not processed (429, 503), so a retry cannot create a second application; a read is also retried after a gateway timeout.
func graphShouldRetry(resp *http.Response, err error) bool {
	if err != nil || resp == nil {
		return false
	}
	if runtime.HasStatusCode(resp, http.StatusTooManyRequests, http.StatusServiceUnavailable) {
		return true
	}
	return resp.StatusCode == http.StatusGatewayTimeout && resp.Request != nil && resp.Request.Method == http.MethodGet
}

// graphPipeline builds the pipeline on first use, pointed at this client's endpoint, credential and HTTP client.
func (c *restClient) graphPipeline() (runtime.Pipeline, error) {
	c.graphOnce.Do(func() {
		transport, err := newPinnedTransport(c, c.graphURL)
		if err != nil {
			c.graphErr = err
			return
		}
		insecure := isLoopbackHTTP(c.graphURL)
		bearer := runtime.NewBearerTokenPolicy(lazyCredential{c}, []string{graphScope},
			&policy.BearerTokenOptions{InsecureAllowCredentialWithHTTP: insecure})
		c.graph = runtime.NewPipeline("cloud-auth", "", runtime.PipelineOptions{PerRetry: []policy.Policy{bearer}},
			&azcore.ClientOptions{
				Transport: transport,
				Retry: policy.RetryOptions{
					MaxRetries:    sdkMaxRetries,
					MaxRetryDelay: armMaxRetryDelay,
					ShouldRetry:   graphShouldRetry,
				},
				InsecureAllowCredentialWithHTTP: insecure,
			})
	})
	return c.graph, c.graphErr
}

// graphDo sends one request to an absolute URL and decodes a 2xx answer into out.
func (c *restClient) graphDo(ctx context.Context, method, endpoint string, body, out any, resource string) error {
	pl, err := c.graphPipeline()
	if err != nil {
		return err
	}
	req, err := runtime.NewRequest(ctx, method, endpoint)
	if err != nil {
		return withPrefix(err)
	}
	req.Raw().Header.Set("Accept", "application/json")
	if body != nil {
		if err := runtime.MarshalAsJSON(req, body); err != nil {
			return withPrefix(err)
		}
	}
	resp, err := pl.Do(req)
	if err != nil {
		// The pipeline wraps a transport failure with the full URL, query included; pinnedTransport has already named the endpoint without it.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return withPrefix(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := runtime.Payload(resp)
		return newAPIError(resp.StatusCode, raw, resource)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := runtime.UnmarshalAsJSON(resp, out); err != nil {
		return fmt.Errorf("azure: decoding the Graph response for %s: %w", resource, err)
	}
	return nil
}

// graphList walks a Graph collection, vetting every @odata.nextLink before it is requested.
func graphList[T any](ctx context.Context, c *restClient, first, resource string) ([]*T, error) {
	all := []*T{}
	current := first
	for n := 1; ; n++ {
		var page struct {
			Value    []*T   `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := c.graphDo(ctx, http.MethodGet, current, nil, &page, resource); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		next, err := nextPage(current, page.NextLink, n)
		if err != nil || next == "" {
			return all, err
		}
		current = next
	}
}

func (c *restClient) graphPath(segments ...string) string {
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return strings.TrimSuffix(c.graphURL, "/") + "/" + strings.Join(segments, "/")
}

// GetApplication reads an application by object id.
func (c *restClient) GetApplication(ctx context.Context, id string) (*Application, error) {
	out := &Application{}
	if err := c.graphDo(ctx, http.MethodGet, c.graphPath("applications", id), nil, out, id); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *restClient) CreateApplication(ctx context.Context, app *Application) (*Application, error) {
	if app == nil || app.DisplayName == "" {
		return nil, fmt.Errorf("azure: application display name is required")
	}
	// Single tenant unless asked otherwise.
	body := Application{DisplayName: app.DisplayName, SignInAudience: "AzureADMyOrg", Tags: app.Tags}
	if app.SignInAudience != "" {
		body.SignInAudience = app.SignInAudience
	}
	out := &Application{}
	if err := c.graphDo(ctx, http.MethodPost, c.graphPath("applications"), body, out, app.DisplayName); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteApplication deletes an application by object id.
func (c *restClient) DeleteApplication(ctx context.Context, id string) error {
	return c.graphDo(ctx, http.MethodDelete, c.graphPath("applications", id), nil, nil, id)
}

// ListApplications lists applications in the tenant, following Graph paging.
func (c *restClient) ListApplications(ctx context.Context) ([]*Application, error) {
	return graphList[Application](ctx, c, c.graphPath("applications"), "applications")
}

func (c *restClient) CreateServicePrincipal(ctx context.Context, appID string) (*ServicePrincipal, error) {
	if appID == "" {
		return nil, fmt.Errorf("azure: application id is required")
	}
	out := &ServicePrincipal{}
	body := map[string]string{"appId": appID}
	if err := c.graphDo(ctx, http.MethodPost, c.graphPath("servicePrincipals"), body, out, appID); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *restClient) GetFederatedIdentityCredential(ctx context.Context, appID, credentialID string) (*FederatedIdentityCredential, error) {
	out := &FederatedIdentityCredential{}
	endpoint := c.graphPath("applications", appID, "federatedIdentityCredentials", credentialID)
	if err := c.graphDo(ctx, http.MethodGet, endpoint, nil, out, credentialID); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *restClient) ListFederatedIdentityCredentials(ctx context.Context, appID string) ([]*FederatedIdentityCredential, error) {
	return graphList[FederatedIdentityCredential](ctx, c, c.graphPath("applications", appID, "federatedIdentityCredentials"), appID)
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
	// The id is the server's to assign.
	body := *cred
	body.ID = ""
	out := &FederatedIdentityCredential{}
	err = c.paced(ctx, func() error {
		return c.graphDo(ctx, http.MethodPost, c.graphPath("applications", appID, "federatedIdentityCredentials"), body, out, cred.Name)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *restClient) DeleteFederatedIdentityCredential(ctx context.Context, appID, credentialID string) error {
	return c.graphDo(ctx, http.MethodDelete, c.graphPath("applications", appID, "federatedIdentityCredentials", credentialID), nil, nil, credentialID)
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
	// Percent-encoded, which Graph requires: it rejects '+' for a space in $filter.
	endpoint := c.graphPath("servicePrincipals") + "?$filter=" + url.PathEscape("appId eq "+odataString(appID))
	var page struct {
		Value []*ServicePrincipal `json:"value"`
	}
	if err := c.graphDo(ctx, http.MethodGet, endpoint, nil, &page, appID); err != nil || len(page.Value) == 0 {
		return nil, err
	}
	return page.Value[0], nil
}
