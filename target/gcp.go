package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google/externalaccount"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

const (
	// DefaultGCPSTSEndpoint is the GCP Security Token Service (RFC 8693).
	DefaultGCPSTSEndpoint = "https://sts.googleapis.com/v1/token"
	// DefaultGCPIAMEndpoint is the IAM Credentials API for SA impersonation.
	DefaultGCPIAMEndpoint = "https://iamcredentials.googleapis.com"

	gcpScope           = "https://www.googleapis.com/auth/cloud-platform"
	subjectTypeJWT     = "urn:ietf:params:oauth:token-type:jwt"
	subjectTypeAWS4    = "urn:ietf:params:aws:token-type:aws4_request"
	grantTypeTokenExch = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// GCPExchanger exchanges a source proof for GCP credentials via Workload Identity Federation.
type GCPExchanger struct {
	stsEndpoint string
	iamEndpoint string
	httpClient  *http.Client
}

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

func NewGCPExchanger(opts ...GCPExchangerOption) *GCPExchanger {
	e := &GCPExchanger{
		stsEndpoint: DefaultGCPSTSEndpoint,
		iamEndpoint: DefaultGCPIAMEndpoint,
		httpClient:  httpx.NewSTSClient(defaultExchangeTimeout),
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

// mintedSubject hands the external-account library the proof the source already minted.
type mintedSubject string

func (s mintedSubject) SubjectToken(context.Context, externalaccount.SupplierOptions) (string, error) {
	return string(s), nil
}

// Exchange performs the RFC 8693 token exchange, then optional impersonation, through golang.org/x/oauth2/google/externalaccount.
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
	cfg := externalaccount.Config{
		Audience:             t.Audience(),
		SubjectTokenType:     subjectTokenType(tok.Kind),
		TokenURL:             e.stsEndpoint,
		Scopes:               []string{gcpScope},
		SubjectTokenSupplier: mintedSubject(subject),
	}
	if sa := t.ImpersonateServiceAccount; sa != "" {
		// PathEscape the account: it reaches here from configuration, and it is being interpolated into a URL that carries a live federated token as its bearer.
		cfg.ServiceAccountImpersonationURL = fmt.Sprintf("%s/v1/projects/-/serviceAccounts/%s:generateAccessToken",
			e.iamEndpoint, url.PathEscape(sa))
	}

	// The library takes its HTTP client from the context and neither retries nor returns typed errors.
	transport := newRetryTransport(e.httpClient, defaultMaxRetries)
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: transport})
	source, err := externalaccount.NewTokenSource(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("gcp: %w", err)
	}
	token, err := source.Token()
	switch {
	case transport.err != nil:
		// An HTTP or transport failure: the library's own error quotes the response body unredacted, so it is not the one reported.
		return nil, categorize(transport.err, e.classify(transport.status, transport.err))
	case err != nil:
		// The endpoints answered 2xx with something the library refuses: no usable expires_in, an unparseable expireTime, a body that is not JSON.
		return nil, fmt.Errorf("gcp: token exchange answered 2xx with an unusable body (expires_in, expireTime "+
			"or the JSON itself): %s", redact.Body(err.Error(), maxErrorBody))
	case token.AccessToken == "":
		return nil, fmt.Errorf("gcp: token exchange returned success with no access token in the body")
	case token.Expiry.IsZero():
		return nil, fmt.Errorf("gcp: token exchange returned a token with no expiry; refusing to cache " +
			"a token of unknown lifetime")
	}
	return &core.Credentials{Cloud: core.GCP, AccessToken: token.AccessToken, Expiry: token.Expiry}, nil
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
