package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// This file is the concrete client behind provider/gcp's three interfaces.

const (
	// iamEndpoint serves workload identity pools, providers and service accounts.
	iamEndpoint = "https://iam.googleapis.com/v1"

	// cloudPlatformScope is the scope the admin calls need.
	cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

	// requestTimeout bounds a single API call.
	requestTimeout = 30 * time.Second
	// operationTimeout bounds the wait for a long-running operation to finish.
	operationTimeout = 2 * time.Minute
	// operationPollInterval is how often a pending operation is re-read.
	operationPollInterval = time.Second
)

// GCP's documented limits on a workload identity pool provider.
const (
	// maxAttributeMappings is the ceiling on custom attribute mappings.
	maxAttributeMappings = 50
	// maxAttributeMappingBytes is the ceiling on the total mapping expression.
	maxAttributeMappingBytes = 8192
	// GCP's per-project, per-minute rate quotas.
	wifWritesPerMinute = 60

	// maxMappedSubjectBytes is the ceiling on the resolved google.subject.
	maxMappedSubjectBytes = 127
)

// apiError is a GCP API failure with its status preserved.
type apiError struct {
	StatusCode int
	Status     string // GCP's canonical code, e.g. "NOT_FOUND", "ALREADY_EXISTS"
	Message    string
	Resource   string
}

func (e *apiError) Error() string {
	if e.Resource != "" {
		return fmt.Sprintf("gcp: %s on %s: %s", e.statusName(), e.Resource, e.Message)
	}
	return fmt.Sprintf("gcp: %s: %s", e.statusName(), e.Message)
}

func (e *apiError) statusName() string {
	if e.Status != "" {
		return e.Status
	}
	return http.StatusText(e.StatusCode)
}

// NotFound reports absence.
func (e *apiError) NotFound() bool {
	return e.StatusCode == http.StatusNotFound || e.Status == "NOT_FOUND"
}

// RateLimited reports whether a per-project quota was exceeded.
func (e *apiError) RateLimited() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.Status == "RESOURCE_EXHAUSTED"
}

// Clients bundles the interfaces a fully wired GCP provider needs.
type Clients struct {
	IAM      IAMClient
	Workload WorkloadIdentityClient
}

// restClient implements both interfaces over the REST APIs.
type restClient struct {
	http   *http.Client
	tokens oauth2.TokenSource

	// Endpoints are fields rather than constants so tests can point them at an httptest server.
	iamURL string

	// pollInterval is the LRO poll cadence, shortened by tests.
	pollInterval time.Duration

	// writeMu and lastWrite pace workload-identity mutations against the 60-per-minute project quota.
	writeMu   sync.Mutex
	lastWrite time.Time
	// writeInterval is the minimum gap between mutations.
	writeInterval time.Duration

	// now and sleep are injectable so pacing can be tested without spending real seconds.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// ClientOption configures the REST client.
type ClientOption func(*restClient)

// WithHTTPClient overrides the HTTP client.
func WithHTTPClient(c *http.Client) ClientOption {
	return func(r *restClient) { r.http = c }
}

// WithTokenSource overrides credential resolution, skipping ADC.
func WithTokenSource(ts oauth2.TokenSource) ClientOption {
	return func(r *restClient) { r.tokens = ts }
}

// WithEndpoints points the client at alternative bases. For tests.
func WithEndpoints(iam string) ClientOption {
	return func(r *restClient) { r.iamURL = iam }
}

// NewClients resolves Application Default Credentials and returns clients for the IAM and Workload Identity surfaces.
func NewClients(ctx context.Context, opts ...ClientOption) (*Clients, error) {
	c := &restClient{
		// Proxy-respecting and redirect-refusing: these are ordinary internet calls a corporate egress proxy legitimately handles, but a redirect from an admin endpoint carrying a bearer token is not something to follow.
		http:          httpx.NewSTSClient(requestTimeout),
		iamURL:        iamEndpoint,
		pollInterval:  operationPollInterval,
		writeInterval: time.Minute / wifWritesPerMinute,
		now:           time.Now,
		sleep:         httpx.Sleep,
	}
	for _, o := range opts {
		o(c)
	}

	if c.tokens == nil {
		creds, err := google.FindDefaultCredentials(context.WithoutCancel(ctx), cloudPlatformScope) // the token source outlives this call; it must not die with the first caller's context
		if err != nil {
			return nil, fmt.Errorf("gcp: resolving application default credentials: %w", err)
		}
		c.tokens = creds.TokenSource
	}
	return &Clients{IAM: c, Workload: c}, nil
}

// createAwait sends one create, paced to the project's write quota, and waits for its operation, decoding the created resource into out.
func (c *restClient) createAwait(ctx context.Context, endpoint string, body, out any, id string) error {
	c.writeMu.Lock()
	if !c.lastWrite.IsZero() {
		if wait := c.writeInterval - c.now().Sub(c.lastWrite); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				c.writeMu.Unlock()
				return err
			}
		}
	}
	var op operation
	err := c.do(ctx, http.MethodPost, endpoint, body, &op, id)
	c.lastWrite = c.now()
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	return c.await(ctx, &op, out)
}

// do performs one authenticated JSON call and decodes the result into out. A transport error names the host and path only: the query on these APIs carries resource ids supplied by the operator.
func (c *restClient) do(ctx context.Context, method, endpoint string, body, out any, resource string) error {
	return httpx.DoJSON(ctx, c.http, "gcp", method, endpoint, httpx.RedactedPath(endpoint), func(req *http.Request) error {
		tok, err := c.tokens.Token()
		if err != nil {
			return fmt.Errorf("gcp: obtaining an access token: %w", err)
		}
		tok.SetAuthHeader(req)
		req.Header.Set("Accept", "application/json")
		return nil
	}, body, out, func(status int, raw []byte) error { return annotateQuota(parseAPIError(status, raw, resource)) })
}

// parseAPIError turns a non-2xx body into *apiError, falling back to the status line when the body is not the shape GCP documents.
func parseAPIError(status int, raw []byte, resource string) error {
	var envelope struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
	}
	e := &apiError{StatusCode: status, Resource: resource}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Error.Message != "" {
		e.Message = envelope.Error.Message
		e.Status = envelope.Error.Status
		return e
	}
	e.Message = strings.TrimSpace(string(raw))
	if e.Message == "" {
		e.Message = http.StatusText(status)
	}
	return e
}

// annotateQuota names the quota behind a RESOURCE_EXHAUSTED answer.
func annotateQuota(err error) error {
	var apiErr *apiError
	if !errors.As(err, &apiErr) || !apiErr.RateLimited() {
		return err
	}

	quota := fmt.Sprintf("workload identity writes are capped at %d per project per minute",
		wifWritesPerMinute)
	apiErr.Message = fmt.Sprintf("%s (%s)", apiErr.Message, quota)
	return apiErr
}

// operation is the long-running-operation envelope the IAM API returns for pool and provider mutations.
type operation struct {
	Name  string          `json:"name"`
	Done  bool            `json:"done"`
	Error *operationError `json:"error,omitempty"`
	// Response is the created resource once Done.
	Response json.RawMessage `json:"response,omitempty"`
}

type operationError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  string `json:"status"`
}

// await polls a long-running operation to completion and decodes its response.
func (c *restClient) await(ctx context.Context, op *operation, out any) error {
	deadline := time.Now().Add(operationTimeout)
	// Poll the name from the FIRST response throughout.
	name := op.Name
	for {
		if op.Done {
			if op.Error != nil {
				return &apiError{
					StatusCode: http.StatusInternalServerError,
					Status:     op.Error.Status,
					Message:    op.Error.Message,
				}
			}
			if out != nil && len(op.Response) > 0 {
				if err := json.Unmarshal(op.Response, out); err != nil {
					return fmt.Errorf("gcp: decoding operation response: %w", err)
				}
			}
			return nil
		}
		if name == "" {
			return errors.New("gcp: operation is not done and carries no name to poll")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("gcp: operation %s did not complete within %s", name, operationTimeout)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.pollInterval):
		}

		var next operation
		if err := c.do(ctx, http.MethodGet, c.iamURL+"/"+name, nil, &next, name); err != nil {
			return err
		}
		op = &next
	}
}

// Service account and IAM policy operations.

// GetServiceAccount reads a service account by resource name (projects/{project}/serviceAccounts/{email}).
func (c *restClient) GetServiceAccount(ctx context.Context, name string) (*ServiceAccount, error) {
	var out ServiceAccount
	if err := c.do(ctx, http.MethodGet, c.iamURL+"/"+name, nil, &out, name); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateServiceAccount creates a service account in projectID.
func (c *restClient) CreateServiceAccount(ctx context.Context, projectID, accountID, displayName string) (*ServiceAccount, error) {
	endpoint := fmt.Sprintf("%s/projects/%s/serviceAccounts", c.iamURL, url.PathEscape(projectID))
	body := map[string]any{
		"accountId": accountID,
		"serviceAccount": map[string]string{
			"displayName": displayName,
		},
	}
	var out ServiceAccount
	if err := c.do(ctx, http.MethodPost, endpoint, body, &out, accountID); err != nil {
		return nil, err
	}
	return &out, nil
}

// policyVersion 3 is required for conditional bindings.
const policyVersion = 3

// GetIAMPolicy reads the IAM policy on a resource.
func (c *restClient) GetIAMPolicy(ctx context.Context, resource string) (*IAMPolicy, error) {
	endpoint := fmt.Sprintf("%s/%s:getIamPolicy", c.iamURL, resource)
	body := map[string]any{
		"options": map[string]any{"requestedPolicyVersion": policyVersion},
	}
	var out IAMPolicy
	if err := c.do(ctx, http.MethodPost, endpoint, body, &out, resource); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetIAMPolicy writes the IAM policy on a resource.
func (c *restClient) SetIAMPolicy(ctx context.Context, resource string, policy *IAMPolicy) error {
	if policy == nil {
		return fmt.Errorf("gcp: policy is required")
	}

	wire := IAMPolicy{Version: policyVersion, Etag: policy.Etag, Bindings: policy.Bindings}
	endpoint := fmt.Sprintf("%s/%s:setIamPolicy", c.iamURL, resource)
	err := c.do(ctx, http.MethodPost, endpoint, map[string]any{"policy": wire}, nil, resource)
	if isEtagConflict(err) {
		return fmt.Errorf("%w (the policy changed since it was read; re-run to retry)", err)
	}
	return err
}

// isEtagConflict reports a lost compare-and-swap, so the caller can say what actually happened instead of reporting a bare 409.
func isEtagConflict(err error) bool {
	var apiErr *apiError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusConflict &&
		strings.Contains(strings.ToLower(apiErr.Message), "etag")
}

// Workload Identity Pool and provider operations.

// GetWorkloadIdentityPool reads a pool by resource name.
func (c *restClient) GetWorkloadIdentityPool(ctx context.Context, name string) (*WorkloadIdentityPool, error) {
	var out WorkloadIdentityPool
	if err := c.do(ctx, http.MethodGet, c.iamURL+"/"+name, nil, &out, name); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateWorkloadIdentityPool creates a pool under parent and waits for it.
func (c *restClient) CreateWorkloadIdentityPool(ctx context.Context, parent, poolID string, pool *WorkloadIdentityPool) (*WorkloadIdentityPool, error) {
	if pool == nil {
		pool = &WorkloadIdentityPool{}
	}
	endpoint := fmt.Sprintf("%s/%s/workloadIdentityPools?workloadIdentityPoolId=%s",
		c.iamURL, parent, url.QueryEscape(poolID))

	// Only the writable fields are sent.
	body := &WorkloadIdentityPool{DisplayName: pool.DisplayName, Description: pool.Description, Disabled: pool.Disabled}
	var created WorkloadIdentityPool
	if err := c.createAwait(ctx, endpoint, body, &created, poolID); err != nil {
		return nil, err
	}
	if created.Name == "" {
		created.Name = fmt.Sprintf("%s/workloadIdentityPools/%s", parent, poolID)
	}
	return &created, nil
}

// DeleteWorkloadIdentityPool soft-deletes a pool and waits for it.
func (c *restClient) DeleteWorkloadIdentityPool(ctx context.Context, name string) error {
	var op operation
	if err := c.do(ctx, http.MethodDelete, c.iamURL+"/"+name, nil, &op, name); err != nil {
		return err
	}
	return c.await(ctx, &op, nil)
}

// GetWorkloadIdentityPoolProvider reads a provider by resource name.
func (c *restClient) GetWorkloadIdentityPoolProvider(ctx context.Context, name string) (*WorkloadIdentityPoolProvider, error) {
	var out WorkloadIdentityPoolProvider
	if err := c.do(ctx, http.MethodGet, c.iamURL+"/"+name, nil, &out, name); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateWorkloadIdentityPoolProvider creates a provider in a pool and waits.
func (c *restClient) CreateWorkloadIdentityPoolProvider(ctx context.Context, parent, providerID string, provider *WorkloadIdentityPoolProvider) (*WorkloadIdentityPoolProvider, error) {
	if provider == nil {
		return nil, fmt.Errorf("gcp: provider configuration is required")
	}
	if err := checkAttributeMapping(provider.AttributeMapping); err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/%s/providers?workloadIdentityPoolProviderId=%s",
		c.iamURL, parent, url.QueryEscape(providerID))

	// Only the writable fields are sent: the name and state are the server's.
	body := *provider
	body.Name, body.State = "", ""
	var created WorkloadIdentityPoolProvider
	if err := c.createAwait(ctx, endpoint, &body, &created, providerID); err != nil {
		return nil, err
	}
	if created.Name == "" {
		created.Name = fmt.Sprintf("%s/providers/%s", parent, providerID)
	}
	return &created, nil
}

// DeleteWorkloadIdentityPoolProvider soft-deletes a provider and waits.
func (c *restClient) DeleteWorkloadIdentityPoolProvider(ctx context.Context, name string) error {
	var op operation
	if err := c.do(ctx, http.MethodDelete, c.iamURL+"/"+name, nil, &op, name); err != nil {
		return err
	}
	return c.await(ctx, &op, nil)
}

// checkAttributeMapping enforces GCP's documented mapping limits before the call.
func checkAttributeMapping(mapping map[string]string) error {
	if len(mapping) == 0 {
		return nil
	}
	if len(mapping) > maxAttributeMappings {
		return fmt.Errorf("gcp: %d attribute mappings exceeds the limit of %d",
			len(mapping), maxAttributeMappings)
	}

	total := 0
	for k, v := range mapping {
		total += len(k) + len(v)
	}
	if total > maxAttributeMappingBytes {
		return fmt.Errorf("gcp: attribute mapping is %d bytes, over the %d-byte limit",
			total, maxAttributeMappingBytes)
	}

	subject, ok := mapping["google.subject"]
	if !ok {
		// google.subject is the only required mapping; without it the provider cannot name the federated principal at all.
		return fmt.Errorf("gcp: attribute_mapping must include google.subject")
	}
	// Only a literal can be measured.
	if !strings.Contains(subject, "assertion") && len(subject) > maxMappedSubjectBytes {
		return fmt.Errorf("gcp: google.subject is %d bytes, over the %d-byte limit",
			len(subject), maxMappedSubjectBytes)
	}
	return nil
}

// ListWorkloadIdentityPools enumerates the pools under a parent.
func (c *restClient) ListWorkloadIdentityPools(ctx context.Context, parent string) ([]*WorkloadIdentityPool, error) {
	var out []*WorkloadIdentityPool
	pageToken := ""

	for {
		endpoint := fmt.Sprintf("%s/%s/workloadIdentityPools", c.iamURL, parent)
		if pageToken != "" {
			endpoint += "?pageToken=" + url.QueryEscape(pageToken)
		}

		var page struct {
			WorkloadIdentityPools []*WorkloadIdentityPool `json:"workloadIdentityPools"`
			NextPageToken         string                  `json:"nextPageToken"`
		}
		if err := c.do(ctx, http.MethodGet, endpoint, nil, &page, parent); err != nil {
			return nil, err
		}
		out = append(out, page.WorkloadIdentityPools...)
		if page.NextPageToken == "" {
			return out, nil
		}
		pageToken = page.NextPageToken
	}
}

// ListWorkloadIdentityPoolProviders enumerates the providers in one pool.
func (c *restClient) ListWorkloadIdentityPoolProviders(ctx context.Context, parent string) ([]*WorkloadIdentityPoolProvider, error) {
	var out []*WorkloadIdentityPoolProvider
	pageToken := ""

	for {
		endpoint := fmt.Sprintf("%s/%s/providers", c.iamURL, parent)
		if pageToken != "" {
			endpoint += "?pageToken=" + url.QueryEscape(pageToken)
		}

		var page struct {
			WorkloadIdentityPoolProviders []*WorkloadIdentityPoolProvider `json:"workloadIdentityPoolProviders"`
			NextPageToken                 string                          `json:"nextPageToken"`
		}
		if err := c.do(ctx, http.MethodGet, endpoint, nil, &page, parent); err != nil {
			return nil, err
		}
		out = append(out, page.WorkloadIdentityPoolProviders...)
		if page.NextPageToken == "" {
			return out, nil
		}
		pageToken = page.NextPageToken
	}
}
