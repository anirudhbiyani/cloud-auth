package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// This file is the concrete client behind provider/azure's interfaces.

const (
	// graphEndpoint is the Microsoft Graph v1.0 base.
	graphEndpoint = "https://graph.microsoft.com/v1.0"
	// armEndpoint is the Azure Resource Manager base.
	armEndpoint = "https://management.azure.com"

	// graphScope and armScope are the token audiences for each surface.
	graphScope = "https://graph.microsoft.com/.default"
	armScope   = "https://management.azure.com/.default"

	// armAPIVersion for user-assigned managed identities and their federated identity credentials.
	armIdentityAPIVersion = "2023-01-31"
	// armRoleAPIVersion for role assignments.
	armRoleAPIVersion = "2022-04-01"

	// requestTimeout bounds a single API call.
	requestTimeout = 30 * time.Second
	// errorBodyLimit caps a retained upstream error body.
	errorBodyLimit = 512
)

// Azure's documented limits on federated identity credentials.
const (
	// maxFederatedCredentials is the hard cap per application object or per user-assigned managed identity.
	maxFederatedCredentials = 20

	// ficCreateInterval is the minimum gap between federated-credential creations on the same resource.
	ficCreateInterval = 4 * time.Second
)

// apiError is a Graph or ARM failure with its status and Entra code preserved.
type apiError struct {
	StatusCode int
	Code       string // e.g. "Request_ResourceNotFound", "AADSTS70021"
	Message    string
	Resource   string
}

func (e *apiError) Error() string {
	name := e.Code
	if name == "" {
		name = http.StatusText(e.StatusCode)
	}
	if e.Resource != "" {
		return fmt.Sprintf("azure: %s on %s: %s", name, e.Resource, e.Message)
	}
	return fmt.Sprintf("azure: %s: %s", name, e.Message)
}

// NotFound reports absence, so Setup's create-or-update decision and the rollback do not have to recover it by matching strings.
func (e *apiError) NotFound() bool {
	return e.StatusCode == http.StatusNotFound ||
		e.Code == "Request_ResourceNotFound" || e.Code == "ResourceNotFound"
}

// Conflict reports that the resource already exists, or that a concurrent create on the same identity lost.
func (e *apiError) Conflict() bool { return e.StatusCode == http.StatusConflict }

// Clients bundles the interfaces a fully wired Azure provider needs.
type Clients struct {
	Graph GraphClient
	ARM   ARMClient
}

// restClient implements the Graph and ARM interfaces.
type restClient struct {
	http       *http.Client
	credential azcore.TokenCredential

	graphURL string
	armURL   string

	// ficPace serializes federated-credential creation.
	ficMu       sync.Mutex
	lastFIC     time.Time
	ficInterval time.Duration

	// now and sleep are injectable so the pacing can be tested without spending real seconds.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// ClientOption configures the REST client.
type ClientOption func(*restClient)

// WithHTTPClient overrides the HTTP client.
func WithHTTPClient(c *http.Client) ClientOption {
	return func(r *restClient) { r.http = c }
}

// WithCredential overrides credential resolution, skipping DefaultAzureCredential.
func WithCredential(cred azcore.TokenCredential) ClientOption {
	return func(r *restClient) { r.credential = cred }
}

// WithClientEndpoints points the client at alternative bases. For tests.
func WithClientEndpoints(graph, arm string) ClientOption {
	return func(r *restClient) { r.graphURL, r.armURL = graph, arm }
}

// NewClients resolves Azure credentials and returns Graph and ARM clients.
func NewClients(_ context.Context, opts ...ClientOption) (*Clients, error) {
	c := &restClient{
		http:        httpx.NewSTSClient(requestTimeout),
		graphURL:    graphEndpoint,
		armURL:      armEndpoint,
		ficInterval: ficCreateInterval,
		now:         time.Now,
		sleep:       httpx.Sleep,
	}
	for _, o := range opts {
		o(c)
	}

	if c.credential == nil {
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("azure: resolving credentials: %w", err)
		}
		c.credential = cred
	}
	return &Clients{Graph: c, ARM: c}, nil
}

// maxPages bounds every paged listing.
const maxPages = 1000

// nextPage vets a server-supplied nextLink before the bearer token is sent to it: it must stay on the host the listing started on.
func nextPage(current, next string, page int) (string, error) {
	if next == "" {
		return "", nil
	}
	if page >= maxPages {
		return "", fmt.Errorf("azure: listing did not end after %d pages", maxPages)
	}
	cur, err1 := url.Parse(current)
	nxt, err2 := url.Parse(next)
	if err1 != nil || err2 != nil || nxt.Scheme != cur.Scheme || nxt.Host != cur.Host {
		return "", fmt.Errorf("azure: refusing a nextLink that leaves %s", cur.Host)
	}
	return next, nil
}

// do performs one authenticated JSON call against Graph or ARM. A transport error names scheme, host and path only: the query carries operator-supplied resource ids.
func (c *restClient) do(ctx context.Context, method, endpoint, scope string, body, out any, resource string) error {
	return httpx.DoJSON(ctx, c.http, "azure", method, endpoint, httpx.RedactedPath(endpoint), func(req *http.Request) error {
		tok, err := c.credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
		if err != nil {
			return fmt.Errorf("azure: obtaining an access token for %s: %w", scope, err)
		}
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		req.Header.Set("Accept", "application/json")
		return nil
	}, body, out, func(status int, raw []byte) error { return parseAPIError(status, raw, resource) })
}

// doPaced is do for a federated-credential create, serialized and paced: Azure rejects creations on one identity that arrive too close together.
func (c *restClient) doPaced(ctx context.Context, method, endpoint, scope string, body, out any, name string) error {
	c.ficMu.Lock()
	defer c.ficMu.Unlock()

	if !c.lastFIC.IsZero() {
		if wait := c.ficInterval - c.now().Sub(c.lastFIC); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	err := c.do(ctx, method, endpoint, scope, body, out, name)
	c.lastFIC = c.now()
	return err
}

// parseAPIError decodes the two error envelopes Azure uses.
func parseAPIError(status int, raw []byte, resource string) error {
	e := &apiError{StatusCode: status, Resource: resource}

	var nested struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &nested); err == nil && (nested.Error.Code != "" || nested.Error.Message != "") {
		e.Code = nested.Error.Code
		e.Message = redact.Body(nested.Error.Message, errorBodyLimit)
		return e
	}

	var oauth struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &oauth); err == nil && oauth.Error != "" {
		e.Code = oauth.Error
		e.Message = redact.Body(oauth.Description, errorBodyLimit)
		// Entra puts the actionable identifier inside the description, not the code: every failure here is "invalid_client" or "invalid_request" until you read the AADSTS number.
		if aadsts := extractAADSTS(oauth.Description); aadsts != "" {
			e.Code = aadsts
		}
		return e
	}

	e.Message = redact.Body(strings.TrimSpace(string(raw)), errorBodyLimit)
	if e.Message == "" {
		e.Message = http.StatusText(status)
	}
	return e
}

// aadstsRE matches the first "AADSTS" and whatever digits follow it.
var aadstsRE = regexp.MustCompile(`AADSTS[0-9]*`)

// extractAADSTS pulls the AADSTSnnnnn identifier out of an Entra description.
func extractAADSTS(description string) string {
	if m := aadstsRE.FindString(description); len(m) > len("AADSTS") {
		return m
	}
	return ""
}
