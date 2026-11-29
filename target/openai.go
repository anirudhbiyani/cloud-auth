package target

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	openaiauth "github.com/openai/openai-go/v3/auth"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// The OpenAI API platform as a federation target.

const (
	// DefaultOpenAIEndpoint is OpenAI's workload identity token endpoint (JWT mode; X.509 uses mtls.auth.openai.com).
	DefaultOpenAIEndpoint = openaiauth.TokenExchangeURL
)

// OpenAIExchanger trades an OIDC proof for an OpenAI API access token, through the OpenAI SDK's workload identity exchange.
type OpenAIExchanger struct {
	endpoint   string
	httpClient *http.Client
}

type OpenAIOption func(*OpenAIExchanger)

func WithOpenAIEndpoint(url string) OpenAIOption {
	return func(e *OpenAIExchanger) { e.endpoint = url }
}

func WithOpenAIHTTPClient(c *http.Client) OpenAIOption {
	return func(e *OpenAIExchanger) { e.httpClient = c }
}

func NewOpenAIExchanger(opts ...OpenAIOption) *OpenAIExchanger {
	e := &OpenAIExchanger{
		endpoint:   DefaultOpenAIEndpoint,
		httpClient: httpx.NewSTSClient(defaultExchangeTimeout),
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Exchange performs the RFC 8693 token exchange against OpenAI.
func (e *OpenAIExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	if tok == nil {
		return nil, fmt.Errorf("openai: a source proof is required")
	}
	if tok.Kind != core.OIDC {
		return nil, fmt.Errorf("%w: OpenAI verifies a signed JWT against the registered provider's "+
			"JWKS, but the source produced a %s proof. On AWS, enable outbound identity federation "+
			"(iam:EnableOutboundWebIdentityFederation) so EC2, ECS and Lambda can mint a real OIDC "+
			"token; failing that, use an OIDC-native source such as EKS IRSA or GitHub Actions",
			core.ErrNoFirstClassPath, tok.Kind)
	}
	t, err := bindTarget[core.OpenAITarget]("an OpenAITarget", tok, target)
	if err != nil {
		return nil, err
	}

	// The SDK builds and posts the JSON request (a scope in it would grant nothing: permissions come from the mapping) and checks the answer. It is given one exchange to do, through a client that applies this package's retries, and that client is also where the two things the SDK does not offer are supplied: an endpoint other than the default, and the token's lifetime, which GetToken does not return.
	client := &openAIClient{endpoint: e.endpoint, transport: newRetryTransport(e.httpClient, defaultMaxRetries)}
	exchange, err := openaiauth.NewWorkloadIdentityAuth(openaiauth.WorkloadIdentity{
		IdentityProviderID: t.IdentityProviderID,
		ServiceAccountID:   t.ServiceAccountID,
		Provider:           mintedJWT(tok.Reveal()),
	})
	if err != nil {
		return nil, fmt.Errorf("openai: %w", err)
	}
	accessToken, err := exchange.GetToken(ctx, client)
	switch {
	case client.transport.err != nil:
		// An HTTP or transport failure, reported from the response itself: the SDK keeps only the status and the error code.
		return nil, categorize(client.transport.err, annotateOpenAIError(client.transport.err))
	case err != nil:
		// A 2xx the SDK refuses (not JSON, no access_token, over its size limit), or an endpoint that does not parse.
		return nil, fmt.Errorf("openai: the token endpoint returned no usable token: %s", redact.Body(err.Error(), maxErrorBody))
	}

	var out struct {
		ExpiresIn int   `json:"expires_in"`
		ExpiresAt int64 `json:"expires_at"`
	}
	if err := json.Unmarshal(client.body, &out); err != nil {
		return nil, fmt.Errorf("openai: decoding the exchange response: %w", err)
	}
	// expires_at is the token's own exp claim; expires_in counts from issuance and loses transit time, so prefer the absolute one.
	expiry := time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	if out.ExpiresAt > 0 {
		expiry = time.Unix(out.ExpiresAt, 0)
	}
	if out.ExpiresAt <= 0 && out.ExpiresIn <= 0 {
		return nil, fmt.Errorf("openai: token endpoint returned no usable expiry; refusing to cache " +
			"a token of unknown lifetime")
	}
	return &core.Credentials{Cloud: core.OpenAI, AccessToken: accessToken, Expiry: expiry}, nil
}

// mintedJWT hands the SDK the proof the source already minted.
type mintedJWT string

func (mintedJWT) TokenType() openaiauth.SubjectTokenType { return openaiauth.SubjectTokenTypeJWT }

func (s mintedJWT) GetToken(context.Context, openaiauth.HTTPDoer) (string, error) {
	return string(s), nil
}

// openAIClient is the HTTP client the SDK's exchange runs on. The SDK posts to a fixed URL, so a request is re-addressed to the exchanger's endpoint; and it returns the access token alone, so the body of the 2xx is kept for its expiry.
type openAIClient struct {
	endpoint  string
	transport *retryTransport
	body      []byte
}

func (c *openAIClient) Do(req *http.Request) (*http.Response, error) {
	if c.endpoint != openaiauth.TokenExchangeURL {
		u, err := url.Parse(c.endpoint)
		if err != nil {
			return nil, fmt.Errorf("the token endpoint is not a URL: %w", err)
		}
		req = req.Clone(req.Context())
		req.URL, req.Host = u, ""
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	// Already capped at maxResponseBody by the transport.
	c.body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(c.body))
	return resp, nil
}

// annotateOpenAIError names the two documented error codes, which point at different configuration.
func annotateOpenAIError(err error) error {
	var he *httpError
	if !errors.As(err, &he) {
		return err
	}
	body := string(he.body)
	scrubbed := redact.Body(body, 512)
	switch {
	case strings.Contains(body, "invalid_grant"):
		return fmt.Errorf("openai: the provider or mapping rejected this identity (invalid_grant). "+
			"The mapping for this provider and service account must exist, be enabled, and its "+
			"attribute conditions must match the token's claims (sub is the usual key): %s", scrubbed)
	case strings.Contains(body, "invalid_subject_token"):
		return fmt.Errorf("openai: the identity token was rejected (invalid_subject_token). Check "+
			"iss and aud against the Workload Identity Provider (aud is normally %s), that the JWT "+
			"carries kid and alg, and that the provider's JWKS covers the signing key: %s",
			core.DefaultOpenAIAudience, scrubbed)
	case he.status == http.StatusUnauthorized, he.status == http.StatusForbidden:
		return fmt.Errorf("openai: the token endpoint refused the proof (HTTP %d): %s", he.status, scrubbed)
	default:
		return fmt.Errorf("openai: token exchange failed: %w", err)
	}
}
