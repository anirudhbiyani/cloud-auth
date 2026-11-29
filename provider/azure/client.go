package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	msgraphsdk "github.com/microsoftgraph/msgraph-sdk-go"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// This file is the concrete client behind provider/azure's interfaces: construction, the transport every SDK request passes through, pacing, and the package's error type.

const (
	// graphEndpoint is the Microsoft Graph v1.0 base.
	graphEndpoint = "https://graph.microsoft.com/v1.0"
	// armEndpoint is the Azure Resource Manager base.
	armEndpoint = "https://management.azure.com"

	// graphScope and armScope are the token audiences for each surface.
	graphScope = "https://graph.microsoft.com/.default"
	armScope   = armAudience + "/.default"
	// armAudience is what the ARM SDK appends "/.default" to.
	armAudience = "https://management.azure.com"

	// requestTimeout bounds a single HTTP attempt.
	requestTimeout = 30 * time.Second
	// errorBodyLimit caps a retained upstream error body.
	errorBodyLimit = 512
	// responseBodyLimit caps how much of any response body the SDKs read.
	responseBodyLimit = 1 << 20

	// sdkMaxRetries bounds the SDKs' own retries of throttled and transiently failing requests; armMaxRetryDelay caps one ARM backoff.
	sdkMaxRetries    = 3
	armMaxRetryDelay = 30 * time.Second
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

// restClient implements the Graph and ARM interfaces over Microsoft's SDKs.
type restClient struct {
	http       *http.Client
	credential azcore.TokenCredential

	graphURL string
	armURL   string

	// The ARM SDK clients. The identity clients are bound to a subscription, so they are built per subscription on first use.
	armMu      sync.Mutex
	armOptions *arm.ClientOptions
	armMSI     map[string]*msiClients
	armRoles   *armauthorization.RoleAssignmentsClient

	// The Graph SDK client, built on first use.
	graphOnce sync.Once
	graph     *msgraphsdk.GraphServiceClient
	graphErr  error

	// ficPace serializes federated-credential creation.
	ficMu       sync.Mutex
	lastFIC     time.Time
	ficInterval time.Duration

	// now and sleep are injectable so the pacing can be tested without spending real seconds.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

type ClientOption func(*restClient)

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

// lazyCredential hands the SDKs whatever credential the client holds when a token is needed, and names the scope when acquiring one fails.
type lazyCredential struct{ c *restClient }

func (l lazyCredential) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	tok, err := l.c.credential.GetToken(ctx, opts)
	if err != nil {
		return tok, fmt.Errorf("azure: obtaining an access token for %s: %w", strings.Join(opts.Scopes, " "), err)
	}
	return tok, nil
}

// pinnedTransport is the transport under both SDKs. It sends through the client's own HTTP client, which refuses redirects, and it refuses any request that is not for the configured endpoint.
type pinnedTransport struct {
	c *restClient
	// host is the endpoint's host with its port, hostname without.
	scheme, host, hostname string
}

func newPinnedTransport(c *restClient, base string) (*pinnedTransport, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("azure: endpoint %q is not an absolute URL", httpx.RedactedPath(base))
	}
	return &pinnedTransport{c: c, scheme: u.Scheme, host: u.Host, hostname: u.Hostname()}, nil
}

// responseNote is what the transport saw of a failed call's last response: the Graph SDK reports an error body it cannot parse as OData without the status, and isNotFoundError needs the status.
type responseNote struct {
	status int
	body   []byte
}

type responseNoteKey struct{}

// withResponseNote returns a context under which pinnedTransport records an error response.
func withResponseNote(ctx context.Context) (context.Context, *responseNote) {
	note := &responseNote{}
	return context.WithValue(ctx, responseNoteKey{}, note), note
}

// foreignHostError is the refusal to send an SDK-built request anywhere but the configured endpoint.
type foreignHostError struct{ host string }

func (e *foreignHostError) Error() string {
	return fmt.Sprintf("azure: refusing a nextLink that leaves %s", e.host)
}

// NonRetriable stops the ARM SDK's retry policy from re-sending a refused request.
func (*foreignHostError) NonRetriable() {}

// Do implements the ARM SDK's transport interface.
func (t *pinnedTransport) Do(req *http.Request) (*http.Response, error) {
	// The ARM pager requests a server-supplied nextLink verbatim with the bearer token attached, so the check nextPage makes for Graph has to hold here, below anything either SDK does.
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host {
		return nil, &foreignHostError{host: t.host}
	}

	resp, err := t.c.http.Do(req) // #nosec G704 -- the scheme and host were pinned to the configured endpoint just above
	if err != nil {
		// net/http reports the full URL; the query carries operator-supplied resource ids.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("azure: %s %s: %w", req.Method, httpx.RedactedPath(req.URL.String()), err)
	}
	// Cap the read: a misdirected endpoint should not be able to stream into memory.
	resp.Body = &cappedBody{Reader: io.LimitReader(resp.Body, responseBodyLimit), Closer: resp.Body}

	if note, ok := req.Context().Value(responseNoteKey{}).(*responseNote); ok && resp.StatusCode >= http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		note.status, note.body = resp.StatusCode, raw
		resp.Body = io.NopCloser(bytes.NewReader(raw))
	}
	return resp, nil
}

// RoundTrip implements http.RoundTripper, which is what the Graph SDK's middleware chain ends in.
func (t *pinnedTransport) RoundTrip(req *http.Request) (*http.Response, error) { return t.Do(req) }

// cappedBody is a response body that ends at responseBodyLimit.
type cappedBody struct {
	io.Reader
	io.Closer
}

// isLoopbackHTTP reports whether base is a plain-HTTP endpoint on this machine, the one case in which the SDKs are allowed to send a bearer token without TLS.
func isLoopbackHTTP(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// deref reads an optional SDK field.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// redactBody prepares upstream text for an error message: secrets scrubbed, length capped.
func redactBody(s string) string { return redact.Body(s, errorBodyLimit) }

// withPrefix marks an error that is not an API response — a refused argument, a cancelled context — as this package's.
func withPrefix(err error) error {
	if err == nil || strings.HasPrefix(err.Error(), "azure: ") {
		return err
	}
	return fmt.Errorf("azure: %w", err)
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

// paced runs one federated-credential create, serialized and paced: Azure rejects creations on one identity that arrive too close together.
func (c *restClient) paced(ctx context.Context, create func() error) error {
	c.ficMu.Lock()
	defer c.ficMu.Unlock()

	if !c.lastFIC.IsZero() {
		if wait := c.ficInterval - c.now().Sub(c.lastFIC); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	err := create()
	c.lastFIC = c.now()
	return err
}

// parseAPIError decodes the two error envelopes Azure uses.
func parseAPIError(status int, raw []byte, resource string) error {
	return newAPIError(status, raw, resource)
}

// newAPIError is parseAPIError with the concrete type, for a caller that fills in what the body left out.
func newAPIError(status int, raw []byte, resource string) *apiError {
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
