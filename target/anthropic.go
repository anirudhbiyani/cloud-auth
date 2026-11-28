package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	anthropicconfig "github.com/anthropics/anthropic-sdk-go/config"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// The Claude Platform as a federation target.

const (
	// DefaultAnthropicEndpoint is the Claude Platform token endpoint.
	DefaultAnthropicEndpoint = "https://api.anthropic.com" + anthropicconfig.TokenEndpoint
)

// AnthropicExchanger trades an OIDC proof for a Claude Platform access token, through the Anthropic SDK's jwt-bearer exchange.
type AnthropicExchanger struct {
	endpoint   string
	httpClient *http.Client
}

type AnthropicOption func(*AnthropicExchanger)

// WithAnthropicEndpoint sets the token endpoint, or just the API base URL: the SDK posts to /v1/oauth/token under it either way. It must be https unless the host is loopback.
func WithAnthropicEndpoint(url string) AnthropicOption {
	return func(e *AnthropicExchanger) { e.endpoint = url }
}

func WithAnthropicHTTPClient(c *http.Client) AnthropicOption {
	return func(e *AnthropicExchanger) { e.httpClient = c }
}

func NewAnthropicExchanger(opts ...AnthropicOption) *AnthropicExchanger {
	e := &AnthropicExchanger{
		endpoint:   DefaultAnthropicEndpoint,
		httpClient: httpx.NewSTSClient(defaultExchangeTimeout),
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Exchange performs the jwt-bearer grant against the Claude Platform.
func (e *AnthropicExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	if tok == nil {
		return nil, fmt.Errorf("anthropic: a source proof is required")
	}
	if tok.Kind != core.OIDC {
		return nil, fmt.Errorf("%w: the Claude Platform verifies a signed JWT against an issuer's "+
			"JWKS, but the source produced a %s proof. On AWS, enable outbound identity federation "+
			"for the account (iam:EnableOutboundWebIdentityFederation) so EC2, ECS and Lambda can "+
			"mint a real OIDC token via sts:GetWebIdentityToken; failing that, use an OIDC-native "+
			"source such as EKS IRSA or GitHub Actions", core.ErrNoFirstClassPath, tok.Kind)
	}
	// The proof must be pinned to the audience this target names, checked before it leaves the process.
	t, err := bindTarget[core.AnthropicTarget]("an AnthropicTarget", tok, target)
	if err != nil {
		return nil, err
	}

	// The SDK's exchange is one request and never a retry, which is what a single-use assertion (jti) needs: re-sending it after a lost response or a 5xx turns a transient failure into a permanent jti_reused. A retry has to start from a freshly minted proof, which is the caller's to do.
	seen := &statusRecorder{base: e.httpClient.Transport}
	client := *e.httpClient
	client.Transport = seen
	minted, err := anthropicconfig.ExchangeFederationAssertion(ctx, anthropicconfig.FederationExchangeParams{
		Assertion:        tok.Reveal(),
		FederationRuleID: t.FederationRuleID,
		OrganizationID:   t.OrganizationID,
		ServiceAccountID: t.ServiceAccountID,
		WorkspaceID:      t.WorkspaceID,
		BaseURL:          strings.TrimSuffix(e.endpoint, anthropicconfig.TokenEndpoint),
		HTTPClient:       &client,
		UserAgent:        "cloud-auth",
	})
	var refused *anthropicconfig.FederationExchangeError
	switch {
	case errors.As(err, &refused) && refused.StatusCode >= 300 && refused.StatusCode < 400:
		// The SDK does not follow a redirect either; it hands back the 3xx.
		return nil, categorize(httpx.ErrRedirect, fmt.Errorf("anthropic: token exchange failed: %w", httpx.ErrRedirect))
	case errors.As(err, &refused):
		raw := &httpError{status: refused.StatusCode, body: []byte(refused.Body)}
		return nil, categorize(raw, annotateAnthropicError(raw))
	case err != nil && seen.status >= 200 && seen.status < 300:
		// A 2xx the SDK refuses: not JSON, no access_token, or a token type that is not Bearer.
		return nil, fmt.Errorf("anthropic: the token endpoint answered %d with an unusable body: %s",
			seen.status, redact.Body(err.Error(), maxErrorBody))
	case err != nil && seen.reached:
		// No usable response: DNS, dial, TLS, timeout, cancellation.
		return nil, categorize(err, fmt.Errorf("anthropic: token exchange failed: %w", err))
	case err != nil:
		// Refused before anything was sent: the SDK accepts a plain-http endpoint only on loopback.
		return nil, core.Categorize(fmt.Errorf("anthropic: %w", err), core.ErrCategoryValidation, false)
	}
	// RFC 6749 §5.1; the credential IS the bearer token, as for GCP and Azure. expires_in is required for a token we are about to cache.
	if minted.ExpiresAt == nil || !minted.ExpiresAt.After(time.Now()) {
		return nil, fmt.Errorf("anthropic: token endpoint returned no usable expires_in; refusing to cache " +
			"a token of unknown lifetime")
	}
	return &core.Credentials{Cloud: core.Anthropic, AccessToken: minted.AccessToken, Expiry: *minted.ExpiresAt}, nil
}

// statusRecorder notes whether a request left and what status came back. The SDK reports a refused 2xx body and a failed connection as the same kind of error, and they are categorized differently.
type statusRecorder struct {
	base    http.RoundTripper
	reached bool
	status  int
}

func (r *statusRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reached = true
	base := r.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err == nil {
		r.status = resp.StatusCode
	}
	return resp, err
}

// annotateAnthropicError names the failures that are not guessable from the raw response, and that an operator will actually hit.
func annotateAnthropicError(err error) error {
	var he *httpError
	if !errors.As(err, &he) {
		return err
	}
	scrubbed := redact.Body(string(he.body), 512)

	// A JWT carrying a jti is single-use by default: re-presenting one fails.
	if strings.Contains(string(he.body), "jti_reused") {
		return fmt.Errorf("anthropic: this identity token was already exchanged (jti_reused). "+
			"Identity tokens carrying a jti claim are single-use, so every exchange needs a FRESH "+
			"JWT — a retry loop or a cached proof is the usual cause. cloud-auth mints one per "+
			"exchange; if you are caching the source proof yourself, stop: %w", err)
	}

	switch he.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("anthropic: the token endpoint refused the proof (HTTP %d). The "+
			"federation rule is matched by ID and never searched, so check that THIS rule's "+
			"conditions accept this token's issuer, subject and audience: %s",
			he.status, scrubbed)
	case http.StatusNotFound:
		return fmt.Errorf("anthropic: the federation rule or service account was not found "+
			"(HTTP %d). Both are named by id, and a rule id from another organization reads "+
			"exactly the same way: %s", he.status, scrubbed)
	default:
		return fmt.Errorf("anthropic: token exchange failed: %w", err)
	}
}
