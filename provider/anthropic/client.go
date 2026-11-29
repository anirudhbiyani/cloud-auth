// Package anthropic manages Claude Platform workload identity federation through the Admin API.
package anthropic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	sdk "github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/anthropics/anthropic-sdk-go/packages/pagination"
	"github.com/anthropics/anthropic-sdk-go/packages/param"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// DefaultBaseURL is the Admin API host.
const DefaultBaseURL = "https://api.anthropic.com"

// Client calls the Admin API's federation endpoints through the Anthropic SDK. The resource types it returns are the SDK's.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

type ClientOption func(*Client)

// WithBaseURL overrides the API host. For tests.
func WithBaseURL(u string) ClientOption { return func(c *Client) { c.baseURL = u } }

// WithToken sets the org:admin OAuth bearer token. Defaults to $ANTHROPIC_AUTH_TOKEN.
func WithToken(t string) ClientOption { return func(c *Client) { c.token = t } }

func WithHTTPClient(h *http.Client) ClientOption {
	return func(c *Client) {
		// nil keeps the default client rather than arming a panic for the first request.
		if h != nil {
			c.http = h
		}
	}
}

// NewClient builds a client; the token comes from ANTHROPIC_AUTH_TOKEN unless given.
func NewClient(opts ...ClientOption) *Client {
	c := &Client{baseURL: DefaultBaseURL, token: os.Getenv("ANTHROPIC_AUTH_TOKEN"), http: httpx.NewSTSClient(30 * time.Second)}
	for _, o := range opts {
		o(c)
	}
	return c
}

func (c *Client) HasToken() bool { return c.token != "" }

// options configures an SDK service. The services are built directly rather than through sdk.NewClient, which would also read ANTHROPIC_API_KEY, ANTHROPIC_BASE_URL and the profile on disk; the federation endpoints take only the OAuth bearer token. One attempt per call, as before: the SDK's own retries are off.
func (c *Client) options() []option.RequestOption {
	return []option.RequestOption{
		option.WithBaseURL(c.baseURL),
		option.WithHTTPClient(httpx.LimitResponses(c.http, maxResponseBody)),
		option.WithAuthToken(c.token),
		option.WithMaxRetries(0),
	}
}

func (c *Client) serviceAccounts() sdk.OrganizationServiceAccountService {
	return sdk.NewOrganizationServiceAccountService(c.options()...)
}

func (c *Client) issuers() sdk.OrganizationFederationIssuerService {
	return sdk.NewOrganizationFederationIssuerService(c.options()...)
}

func (c *Client) rules() sdk.OrganizationFederationRuleService {
	return sdk.NewOrganizationFederationRuleService(c.options()...)
}

const (
	// maxResponseBody caps how much of a response is read: a misdirected endpoint should not be able to stream into memory.
	maxResponseBody = 1 << 20
	// maxPages bounds a listing, so a server that always names a next page cannot hold a caller forever.
	maxPages = 1000
	pageSize = 100
)

// APIError is a non-2xx Admin API response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("anthropic admin api: HTTP %d: %s", e.Status, e.Body)
}

// wrap turns an SDK error into this package's. The SDK's own text for a non-2xx is the request line and the whole response body.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var ae *sdk.Error
	if errors.As(err, &ae) {
		// The body ends up in logs and terminals: capped, and scrubbed of anything token-shaped the API may echo back.
		return &APIError{Status: ae.StatusCode, Body: redact.Body(ae.RawJSON(), 512)}
	}
	return fmt.Errorf("anthropic admin api: %s: %w", op, err)
}

// collect walks every page of a listing, starting from the first.
func collect[T any](what string, page *pagination.PageCursor[T], err error) ([]T, error) {
	var all []T
	for n := 1; ; n++ {
		if err != nil {
			return nil, wrap("listing "+what, err)
		}
		if page == nil {
			return all, nil
		}
		all = append(all, page.Data...)
		if page.NextPage != "" && n >= maxPages {
			return nil, fmt.Errorf("anthropic: listing %s did not end after %d pages", what, maxPages)
		}
		page, err = page.GetNextPage()
	}
}

// ListServiceAccounts returns the live service accounts.
func (c *Client) ListServiceAccounts(ctx context.Context) ([]sdk.ServiceAccount, error) {
	svc := c.serviceAccounts()
	page, err := svc.List(ctx, sdk.OrganizationServiceAccountListParams{Limit: sdk.Int(pageSize)})
	return collect("service accounts", page, err)
}

// CreateServiceAccount creates a developer-role service account.
func (c *Client) CreateServiceAccount(ctx context.Context, name string) (*sdk.ServiceAccount, error) {
	svc := c.serviceAccounts()
	out, err := svc.New(ctx, sdk.OrganizationServiceAccountNewParams{
		Name:             name,
		OrganizationRole: sdk.OrganizationServiceAccountNewParamsOrganizationRoleDeveloper,
	})
	return out, wrap("creating service account", err)
}

func (c *Client) GetServiceAccount(ctx context.Context, id string) (*sdk.ServiceAccount, error) {
	svc := c.serviceAccounts()
	out, err := svc.Get(ctx, id)
	return out, wrap("reading service account", err)
}

// ArchiveServiceAccount soft-deletes; idempotent, 400 while a live rule targets it.
func (c *Client) ArchiveServiceAccount(ctx context.Context, id string) error {
	svc := c.serviceAccounts()
	_, err := svc.Archive(ctx, id)
	return wrap("archiving service account", err)
}

// ListIssuers returns the live issuers.
func (c *Client) ListIssuers(ctx context.Context) ([]sdk.FederationIssuer, error) {
	svc := c.issuers()
	page, err := svc.List(ctx, sdk.OrganizationFederationIssuerListParams{Limit: sdk.Int(pageSize)})
	return collect("federation issuers", page, err)
}

// CreateIssuer registers an issuer whose keys come from its OIDC discovery document, or from jwksURL when that is set.
func (c *Client) CreateIssuer(ctx context.Context, name, issuerURL, jwksURL string) (*sdk.FederationIssuer, error) {
	jwks := sdk.OrganizationFederationIssuerNewParamsJWKSUnion{OfDiscovery: &sdk.JWKSDiscoveryParam{}}
	if jwksURL != "" {
		jwks = sdk.OrganizationFederationIssuerNewParamsJWKSUnion{OfExplicitURL: &sdk.JWKSExplicitURLParam{URL: jwksURL}}
	}
	svc := c.issuers()
	out, err := svc.New(ctx, sdk.OrganizationFederationIssuerNewParams{Name: name, IssuerURL: issuerURL, JWKS: jwks})
	return out, wrap("creating federation issuer", err)
}

func (c *Client) GetIssuer(ctx context.Context, id string) (*sdk.FederationIssuer, error) {
	svc := c.issuers()
	out, err := svc.Get(ctx, id)
	return out, wrap("reading federation issuer", err)
}

// ArchiveIssuer soft-deletes; 400 while a live rule references it.
func (c *Client) ArchiveIssuer(ctx context.Context, id string) error {
	svc := c.issuers()
	_, err := svc.Archive(ctx, id)
	return wrap("archiving federation issuer", err)
}

// ListRules returns the live rules.
func (c *Client) ListRules(ctx context.Context) ([]sdk.FederationRule, error) {
	svc := c.rules()
	page, err := svc.List(ctx, sdk.OrganizationFederationRuleListParams{Limit: sdk.Int(pageSize)})
	return collect("federation rules", page, err)
}

func (c *Client) CreateRule(ctx context.Context, r sdk.OrganizationFederationRuleNewParams) (*sdk.FederationRule, error) {
	svc := c.rules()
	out, err := svc.New(ctx, r)
	return out, wrap("creating federation rule", err)
}

func (c *Client) GetRule(ctx context.Context, id string) (*sdk.FederationRule, error) {
	svc := c.rules()
	out, err := svc.Get(ctx, id)
	return out, wrap("reading federation rule", err)
}

// ArchiveRule soft-deletes a rule; idempotent.
func (c *Client) ArchiveRule(ctx context.Context, id string) error {
	svc := c.rules()
	_, err := svc.Archive(ctx, id)
	return wrap("archiving federation rule", err)
}

// optional is the SDK's "omit when empty" for a request field.
func optional[T comparable](v T) param.Opt[T] {
	var zero T
	if v == zero {
		return param.Opt[T]{}
	}
	return param.NewOpt(v)
}
