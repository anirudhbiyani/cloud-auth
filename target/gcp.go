package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

const (
	// DefaultGCPSTSEndpoint is the GCP Security Token Service (RFC 8693).
	DefaultGCPSTSEndpoint = "https://sts.googleapis.com/v1/token"
	// DefaultGCPIAMEndpoint is the IAM Credentials API for SA impersonation.
	DefaultGCPIAMEndpoint = "https://iamcredentials.googleapis.com"

	gcpScope             = "https://www.googleapis.com/auth/cloud-platform"
	subjectTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	subjectTypeAWS4      = "urn:ietf:params:aws:token-type:aws4_request"
	grantTypeTokenExch   = "urn:ietf:params:oauth:grant-type:token-exchange"
	requestedTokenAccess = "urn:ietf:params:oauth:token-type:access_token"
)

// GCPExchanger exchanges a source proof for GCP credentials via Workload Identity Federation.
type GCPExchanger struct {
	stsEndpoint string
	iamEndpoint string
	httpClient  *http.Client
	maxRetries  int
	backoff     time.Duration
}

// GCPExchangerOption configures a GCPExchanger.
type GCPExchangerOption func(*GCPExchanger)

func WithGCPSTSEndpoint(u string) GCPExchangerOption {
	return func(e *GCPExchanger) { e.stsEndpoint = u }
}
func WithGCPIAMEndpoint(u string) GCPExchangerOption {
	return func(e *GCPExchanger) { e.iamEndpoint = u }
}
func WithGCPHTTPClient(h *http.Client) GCPExchangerOption {
	return func(e *GCPExchanger) { e.httpClient = h }
}

// NewGCPExchanger builds a GCPExchanger with defaults.
func NewGCPExchanger(opts ...GCPExchangerOption) *GCPExchanger {
	e := &GCPExchanger{
		stsEndpoint: DefaultGCPSTSEndpoint,
		iamEndpoint: DefaultGCPIAMEndpoint,
		httpClient:  httpx.NewSTSClient(defaultExchangeTimeout),
		maxRetries:  defaultMaxRetries,
		backoff:     defaultBackoff,
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

func subjectTokenType(k core.Kind) string {
	if k == core.AWSSigV4 {
		return subjectTypeAWS4
	}
	return subjectTypeJWT
}

// Exchange performs the RFC 8693 token exchange, then optional impersonation.
func (e *GCPExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	t, err := bindTarget[core.GCPTarget]("a GCPTarget", tok, target)
	if err != nil {
		return nil, err
	}
	subject := tok.Reveal()
	if tok.Kind == core.AWSSigV4 {
		// GCP STS URL-decodes the AWS proof a second time, so it must be escaped before form encoding; unescaped, every '+' in the session token turns into a space and AWS answers InvalidClientTokenId.
		subject = url.QueryEscape(subject)
	}
	form := url.Values{
		"grant_type":           {grantTypeTokenExch},
		"audience":             {t.Audience()},
		"scope":                {gcpScope},
		"requested_token_type": {requestedTokenAccess},
		"subject_token":        {subject},
		"subject_token_type":   {subjectTokenType(tok.Kind)},
	}
	body, status, err := postWithRetry(ctx, e.httpClient, e.maxRetries, e.backoff, e.stsEndpoint,
		"application/x-www-form-urlencoded", form.Encode())
	if err != nil {
		return nil, categorize(err, e.classify(status, err))
	}
	federated, err := bearerCredentials(core.GCP, "gcp: STS", "parsing STS response", status, body)
	if err != nil || t.ImpersonateServiceAccount == "" {
		return federated, err // no impersonation: direct resource access (recommended default)
	}
	return e.impersonate(ctx, federated.AccessToken, t.ImpersonateServiceAccount)
}

// impersonate exchanges the federated token for a service-account access token.
func (e *GCPExchanger) impersonate(ctx context.Context, federatedToken, sa string) (*core.Credentials, error) {
	// PathEscape the account: it reaches here from configuration, and it is being interpolated into a URL that carries a live federated token as its bearer.
	endpoint := fmt.Sprintf("%s/v1/projects/-/serviceAccounts/%s:generateAccessToken",
		e.iamEndpoint, url.PathEscape(sa))
	reqBody := fmt.Sprintf(`{"scope":[%q]}`, gcpScope)
	body, status, err := postWithRetry(ctx, e.httpClient, e.maxRetries, e.backoff, endpoint,
		"application/json", reqBody, "Authorization", "Bearer "+federatedToken)
	if err != nil {
		return nil, categorize(err, e.classify(status, err))
	}
	var out struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("gcp: parsing generateAccessToken response: %w", err)
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("gcp: generateAccessToken returned %d with no accessToken for %s",
			status, sa)
	}
	exp, err := time.Parse(time.RFC3339, out.ExpireTime)
	if err != nil {
		return nil, fmt.Errorf("gcp: generateAccessToken returned an unparseable expireTime %q "+
			"for %s: %w", out.ExpireTime, sa, err)
	}
	return &core.Credentials{Cloud: core.GCP, AccessToken: out.AccessToken, Expiry: exp}, nil
}

func (e *GCPExchanger) classify(status int, err error) error {
	var he *httpError
	if !errors.As(err, &he) {
		return fmt.Errorf("gcp: exchange failed: %w", err)
	}
	if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("gcp: STS rejected the exchange (status %d): %s: %w",
			status, redact.Body(string(he.body), maxErrorBody), core.ErrTrustMissing)
	}
	return fmt.Errorf("gcp: STS error (status %d): %s", status, redact.Body(string(he.body), maxErrorBody))
}
