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

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// This file is the concrete client behind provider/gcp's two interfaces: Google's generated IAM client, plus what it leaves to the caller (write pacing, waiting on operations, error classification).

const (
	// iamEndpoint serves workload identity pools, providers and service accounts.
	iamEndpoint = "https://iam.googleapis.com/"

	// cloudPlatformScope is the scope the admin calls need.
	cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

	// requestTimeout bounds a single API call.
	requestTimeout = 30 * time.Second
	// operationTimeout bounds the wait for a long-running operation to finish.
	operationTimeout = 2 * time.Minute
	// operationPollInterval is how often a pending operation is re-read.
	operationPollInterval = time.Second

	// maxResponseBytes caps a response body: an error body is diagnostics, not a payload, and a misdirected endpoint should not be able to stream into memory.
	maxResponseBytes = 1 << 20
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

// restClient implements both interfaces over Google's generated IAM client.
type restClient struct {
	svc    *iam.Service
	tokens oauth2.TokenSource

	// The endpoint is a field rather than a constant so tests can point it at an httptest server.
	iamURL string

	// pollInterval is the LRO poll cadence, shortened by tests.
	pollInterval time.Duration

	// writeMu and lastWrite pace workload-identity mutations against the 60-per-minute project quota.
	writeMu   sync.Mutex
	lastWrite time.Time

	// sleep is injectable so pacing can be tested without spending real seconds.
	sleep func(context.Context, time.Duration) error
}

type ClientOption func(*restClient)

// WithTokenSource overrides credential resolution, skipping ADC.
func WithTokenSource(ts oauth2.TokenSource) ClientOption {
	return func(r *restClient) { r.tokens = ts }
}

// WithEndpoints points the client at an alternative base, given with or without the API's "/v1" suffix. For tests.
func WithEndpoints(iam string) ClientOption {
	return func(r *restClient) {
		r.iamURL = strings.TrimSuffix(strings.TrimSuffix(iam, "/"), "/v1") + "/"
	}
}

// NewClients resolves Application Default Credentials and returns clients for the IAM and Workload Identity surfaces.
func NewClients(ctx context.Context, opts ...ClientOption) (*Clients, error) {
	c := &restClient{
		iamURL:       iamEndpoint,
		pollInterval: operationPollInterval,
		sleep:        httpx.Sleep,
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

	// Proxy-respecting and redirect-refusing: these are ordinary internet calls a corporate egress proxy legitimately handles, but a redirect from an admin endpoint carrying a bearer token is not something to follow.
	hc := httpx.LimitResponses(httpx.NewSTSClient(requestTimeout), maxResponseBytes)
	hc.Transport = &oauth2.Transport{Source: c.tokens, Base: hc.Transport}
	// An explicit client and endpoint keep the SDK from resolving credentials of its own, and its mTLS and universe-domain environment variables from moving the calls to another host.
	svc, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint(c.iamURL))
	if err != nil {
		return nil, fmt.Errorf("gcp: building the IAM client: %w", err)
	}
	c.svc = svc
	return &Clients{IAM: c, Workload: c}, nil
}

// createAwait sends one create, paced to the project's write quota, and waits for its operation, decoding the created resource into out. The generated client paces nothing.
func (c *restClient) createAwait(ctx context.Context, create func() (*iam.Operation, error), out any, id string) error {
	c.writeMu.Lock()
	if !c.lastWrite.IsZero() {
		if wait := time.Minute/wifWritesPerMinute - time.Since(c.lastWrite); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				c.writeMu.Unlock()
				return err
			}
		}
	}
	op, err := create()
	c.lastWrite = time.Now()
	c.writeMu.Unlock()
	if err != nil {
		return fail(err, id)
	}
	return c.await(ctx, op, out)
}

// fail turns an SDK error into this package's. An API answer becomes *apiError, built from the response body because the SDK's error does not carry GCP's canonical status. A transport error names the host and path only: the query on these APIs carries resource ids supplied by the operator.
func fail(err error, resource string) error {
	var apiErr *googleapi.Error
	var urlErr *url.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &apiErr):
		return annotateQuota(parseAPIError(apiErr.Code, []byte(apiErr.Body), resource))
	case errors.As(err, &urlErr):
		redacted := *urlErr
		redacted.URL = httpx.RedactedPath(urlErr.URL)
		return fmt.Errorf("gcp: %w", &redacted)
	}
	return fmt.Errorf("gcp: %w", err)
}

// recode copies between a domain type and the SDK's type for the same resource: both are the IAM API's JSON shape.
func recode(in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// result turns an SDK answer into the domain type T, and its error into this package's.
func result[T any](got any, err error, resource string) (*T, error) {
	if err != nil {
		return nil, fail(err, resource)
	}
	out := new(T)
	if err := recode(got, out); err != nil {
		return nil, fmt.Errorf("gcp: decoding response: %w", err)
	}
	return out, nil
}

// errorBodyLimit caps how much upstream text an error carries; it is scrubbed of secret-shaped runs first, since an API can echo a request back.
const errorBodyLimit = 512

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
		e.Message = redact.Body(envelope.Error.Message, errorBodyLimit)
		e.Status = envelope.Error.Status
		return e
	}
	e.Message = redact.Body(strings.TrimSpace(string(raw)), errorBodyLimit)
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

// await polls a long-running operation to completion and decodes its response. The generated client has no waiter of its own.
func (c *restClient) await(ctx context.Context, op *iam.Operation, out any) error {
	deadline := time.Now().Add(operationTimeout)
	// Poll the name from the FIRST response throughout.
	name := op.Name
	for {
		if op.Done {
			if op.Error != nil {
				return &apiError{StatusCode: http.StatusInternalServerError, Message: redact.Body(op.Error.Message, errorBodyLimit)}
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

		// Every operation is read at v1/{name}, whichever resource it belongs to.
		next, err := c.svc.Projects.Locations.WorkloadIdentityPools.Operations.Get(name).Context(ctx).Do()
		if err != nil {
			return fail(err, name)
		}
		op = next
	}
}

// Service account and IAM policy operations.

// GetServiceAccount reads a service account by resource name (projects/{project}/serviceAccounts/{email}).
func (c *restClient) GetServiceAccount(ctx context.Context, name string) (*ServiceAccount, error) {
	got, err := c.svc.Projects.ServiceAccounts.Get(name).Context(ctx).Do()
	return result[ServiceAccount](got, err, name)
}

func (c *restClient) CreateServiceAccount(ctx context.Context, projectID, accountID, displayName string) (*ServiceAccount, error) {
	got, err := c.svc.Projects.ServiceAccounts.Create("projects/"+projectID, &iam.CreateServiceAccountRequest{
		AccountId:      accountID,
		ServiceAccount: &iam.ServiceAccount{DisplayName: displayName},
	}).Context(ctx).Do()
	return result[ServiceAccount](got, err, accountID)
}

// policyVersion 3 is required for conditional bindings.
const policyVersion = 3

func (c *restClient) GetIAMPolicy(ctx context.Context, resource string) (*IAMPolicy, error) {
	got, err := c.svc.Projects.ServiceAccounts.GetIamPolicy(resource).OptionsRequestedPolicyVersion(policyVersion).Context(ctx).Do()
	return result[IAMPolicy](got, err, resource)
}

func (c *restClient) SetIAMPolicy(ctx context.Context, resource string, policy *IAMPolicy) error {
	if policy == nil {
		return fmt.Errorf("gcp: policy is required")
	}

	var wire iam.Policy
	if err := recode(IAMPolicy{Version: policyVersion, Etag: policy.Etag, Bindings: policy.Bindings}, &wire); err != nil {
		return fmt.Errorf("gcp: encoding request: %w", err)
	}
	_, err := c.svc.Projects.ServiceAccounts.SetIamPolicy(resource, &iam.SetIamPolicyRequest{Policy: &wire}).Context(ctx).Do()
	if err = fail(err, resource); isEtagConflict(err) {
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
	got, err := c.svc.Projects.Locations.WorkloadIdentityPools.Get(name).Context(ctx).Do()
	return result[WorkloadIdentityPool](got, err, name)
}

// CreateWorkloadIdentityPool creates a pool under parent and waits for it.
func (c *restClient) CreateWorkloadIdentityPool(ctx context.Context, parent, poolID string, pool *WorkloadIdentityPool) (*WorkloadIdentityPool, error) {
	if pool == nil {
		pool = &WorkloadIdentityPool{}
	}
	// Only the writable fields are sent.
	body := &iam.WorkloadIdentityPool{DisplayName: pool.DisplayName, Description: pool.Description, Disabled: pool.Disabled}
	var created WorkloadIdentityPool
	if err := c.createAwait(ctx, func() (*iam.Operation, error) {
		return c.svc.Projects.Locations.WorkloadIdentityPools.Create(parent, body).WorkloadIdentityPoolId(poolID).Context(ctx).Do()
	}, &created, poolID); err != nil {
		return nil, err
	}
	if created.Name == "" {
		created.Name = fmt.Sprintf("%s/workloadIdentityPools/%s", parent, poolID)
	}
	return &created, nil
}

// DeleteWorkloadIdentityPool soft-deletes a pool and waits for it.
func (c *restClient) DeleteWorkloadIdentityPool(ctx context.Context, name string) error {
	op, err := c.svc.Projects.Locations.WorkloadIdentityPools.Delete(name).Context(ctx).Do()
	if err != nil {
		return fail(err, name)
	}
	return c.await(ctx, op, nil)
}

// GetWorkloadIdentityPoolProvider reads a provider by resource name.
func (c *restClient) GetWorkloadIdentityPoolProvider(ctx context.Context, name string) (*WorkloadIdentityPoolProvider, error) {
	got, err := c.svc.Projects.Locations.WorkloadIdentityPools.Providers.Get(name).Context(ctx).Do()
	return result[WorkloadIdentityPoolProvider](got, err, name)
}

// CreateWorkloadIdentityPoolProvider creates a provider in a pool and waits.
func (c *restClient) CreateWorkloadIdentityPoolProvider(ctx context.Context, parent, providerID string, provider *WorkloadIdentityPoolProvider) (*WorkloadIdentityPoolProvider, error) {
	if provider == nil {
		return nil, fmt.Errorf("gcp: provider configuration is required")
	}
	if err := checkAttributeMapping(provider.AttributeMapping); err != nil {
		return nil, err
	}

	// Only the writable fields are sent: the name and state are the server's.
	writable := *provider
	writable.Name, writable.State = "", ""
	var body iam.WorkloadIdentityPoolProvider
	if err := recode(&writable, &body); err != nil {
		return nil, fmt.Errorf("gcp: encoding request: %w", err)
	}
	var created WorkloadIdentityPoolProvider
	if err := c.createAwait(ctx, func() (*iam.Operation, error) {
		return c.svc.Projects.Locations.WorkloadIdentityPools.Providers.Create(parent, &body).WorkloadIdentityPoolProviderId(providerID).Context(ctx).Do()
	}, &created, providerID); err != nil {
		return nil, err
	}
	if created.Name == "" {
		created.Name = fmt.Sprintf("%s/providers/%s", parent, providerID)
	}
	return &created, nil
}

// DeleteWorkloadIdentityPoolProvider soft-deletes a provider and waits.
func (c *restClient) DeleteWorkloadIdentityPoolProvider(ctx context.Context, name string) error {
	op, err := c.svc.Projects.Locations.WorkloadIdentityPools.Providers.Delete(name).Context(ctx).Do()
	if err != nil {
		return fail(err, name)
	}
	return c.await(ctx, op, nil)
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

// ListWorkloadIdentityPoolProviders enumerates the providers in one pool, following page tokens.
func (c *restClient) ListWorkloadIdentityPoolProviders(ctx context.Context, parent string) ([]*WorkloadIdentityPoolProvider, error) {
	var out []*WorkloadIdentityPoolProvider
	err := c.svc.Projects.Locations.WorkloadIdentityPools.Providers.List(parent).Pages(ctx, func(page *iam.ListWorkloadIdentityPoolProvidersResponse) error {
		var got []*WorkloadIdentityPoolProvider
		if err := recode(page.WorkloadIdentityPoolProviders, &got); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
		out = append(out, got...)
		return nil
	})
	if err != nil {
		return nil, fail(err, parent)
	}
	return out, nil
}
