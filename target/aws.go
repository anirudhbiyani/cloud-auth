package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// DefaultAWSSTSEndpoint is the global AWS STS endpoint.
const DefaultAWSSTSEndpoint = "https://sts.amazonaws.com"

// AWSExchanger exchanges an OIDC JWT for AWS credentials via sts:AssumeRoleWithWebIdentity.
type AWSExchanger struct {
	endpoint   string
	httpClient *http.Client
	maxRetries int
}

type AWSExchangerOption func(*AWSExchanger)

func WithAWSEndpoint(u string) AWSExchangerOption { return func(e *AWSExchanger) { e.endpoint = u } }
func WithAWSHTTPClient(h *http.Client) AWSExchangerOption {
	return func(e *AWSExchanger) { e.httpClient = h }
}
func WithAWSMaxRetries(n int) AWSExchangerOption { return func(e *AWSExchanger) { e.maxRetries = n } }

func NewAWSExchanger(opts ...AWSExchangerOption) *AWSExchanger {
	e := &AWSExchanger{
		endpoint:   DefaultAWSSTSEndpoint,
		httpClient: httpx.NewSTSClient(defaultExchangeTimeout),
		maxRetries: defaultMaxRetries,
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

// client builds the SDK client. AssumeRoleWithWebIdentity is unsigned, so the credentials are anonymous and the region only satisfies endpoint resolution: the endpoint is always e.endpoint.
func (e *AWSExchanger) client() *sts.Client {
	return sts.New(sts.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(e.endpoint),
		Credentials:  aws.AnonymousCredentials{},
		HTTPClient:   httpx.LimitResponses(e.httpClient, maxResponseBody),
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = max(e.maxRetries, 0) + 1
			// A refused redirect is an answer, not a transport failure: re-sending would hand the proof to the same redirecting endpoint again.
			o.Retryables = append([]retry.IsErrorRetryable{retry.IsErrorRetryableFunc(func(err error) aws.Ternary {
				if errors.Is(err, httpx.ErrRedirect) {
					return aws.FalseTernary
				}
				return aws.UnknownTernary
			})}, o.Retryables...)
			o.MaxBackoff = maxBackoff
			// The SDK decides what is retried; the wait is the schedule every exchanger shares, which honours Retry-After.
			o.Backoff = retry.BackoffDelayerFunc(func(attempt int, err error) (time.Duration, error) {
				var resp *http.Response
				var re *smithyhttp.ResponseError
				if errors.As(err, &re) && re.Response != nil {
					resp = re.Response.Response
				}
				return retryWait(0, defaultBackoff, attempt-1, resp), nil
			})
		}),
	})
}

// Exchange performs sts:AssumeRoleWithWebIdentity.
func (e *AWSExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	if tok == nil {
		return nil, fmt.Errorf("aws: a source proof is required")
	}
	// The concrete type carries only AWS's fields, so a caller cannot hand this exchanger an Azure tenant and have it silently ignored.
	t, ok := target.(core.AWSTarget)
	if !ok {
		return nil, fmt.Errorf("aws: expected an AWSTarget, got %T", target)
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if tok.Kind != core.OIDC {
		// Wrapped, not a plain Errorf.
		return nil, fmt.Errorf("%w: AWS AssumeRoleWithWebIdentity accepts only OIDC tokens, but the "+
			"source produced a %s proof. Enable outbound identity federation for the account "+
			"(iam:EnableOutboundWebIdentityFederation) so EC2, ECS and Lambda can mint a real OIDC "+
			"token via sts:GetWebIdentityToken; failing that, use an OIDC-native source such as EKS "+
			"IRSA, or a self-hosted OIDC broker", core.ErrNoFirstClassPath, tok.Kind)
	}
	// AssumeRoleWithWebIdentity carries no audience parameter — the aud claim lives inside the token and IAM checks it against the role's trust policy.
	if err := checkAudienceBinding(tok, t.Audience()); err != nil {
		return nil, fmt.Errorf("aws: %w", err)
	}

	in := &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(t.RoleARN),
		RoleSessionName:  aws.String(sessionName(t, tok)),
		WebIdentityToken: aws.String(tok.Reveal()),
	}
	if t.DurationSeconds != 0 {
		in.DurationSeconds = aws.Int32(t.DurationSeconds)
	}
	out, err := e.client().AssumeRoleWithWebIdentity(ctx, in)
	if err != nil {
		return nil, e.classify(err)
	}

	requestID, _ := awsmiddleware.GetRequestIDMetadata(out.ResultMetadata)
	c := out.Credentials
	// A 2xx is not proof of credentials.
	if c == nil || aws.ToString(c.AccessKeyId) == "" || aws.ToString(c.SecretAccessKey) == "" || aws.ToString(c.SessionToken) == "" {
		return nil, fmt.Errorf("aws: STS returned success with no credentials in the body "+
			"(request-id %q)", requestID)
	}
	if c.Expiration == nil || c.Expiration.IsZero() {
		return nil, fmt.Errorf("aws: STS returned credentials with no Expiration (request-id %q); "+
			"refusing to cache credentials of unknown lifetime", requestID)
	}
	return &core.Credentials{
		Cloud:           core.AWS,
		AccessKeyID:     *c.AccessKeyId,
		SecretAccessKey: *c.SecretAccessKey,
		SessionToken:    *c.SessionToken,
		Expiry:          *c.Expiration,
		STSRequestID:    requestID,
	}, nil
}

// sessionName resolves sts:RoleSessionName.
func sessionName(t core.AWSTarget, tok *core.SourceToken) string {
	if t.SessionName != "" {
		return sanitizeSessionName(t.SessionName)
	}
	if tok.Subject != "" {
		return sanitizeSessionName(tok.Subject)
	}
	return "cloud-auth"
}

// sanitizeSessionName reduces a value to what AWS accepts for a session name: [\w+=,.@-]{2,64}.
func sanitizeSessionName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '_' || r == '+' || r == '=' || r == ',' || r == '.' || r == '@' || r == '-':
			b.WriteRune(r)
		default:
			// Subjects are full of ':' and '/'; collapse rather than drop, so distinct subjects do not collide into the same session name.
			b.WriteRune('-')
		}
	}
	out := b.String()
	if len(out) > 64 {
		// Keep the tail: for "repo:org/repo:ref:refs/heads/main" the distinguishing part is at the end.
		out = out[len(out)-64:]
	}
	if len(out) < 2 {
		return "cloud-auth"
	}
	return out
}

// classify maps an SDK error to the shared error taxonomy. The SDK's text is redacted and capped: an API error message is whatever the endpoint chose to send.
func (e *AWSExchanger) classify(err error) error {
	var re *awshttp.ResponseError
	if !errors.As(err, &re) || re.HTTPStatusCode() == 0 {
		// No HTTP response at all.
		return categorize(err, fmt.Errorf("aws: exchange failed: %w", err))
	}
	status := re.HTTPStatusCode()
	if status >= 200 && status < 300 {
		// The SDK refuses a 2xx whose body is not a complete AssumeRoleWithWebIdentity result.
		return fmt.Errorf("aws: STS returned %d but no credentials could be parsed from the body "+
			"(request-id %q): %s", status, re.ServiceRequestID(), redact.Body(re.Err.Error(), maxErrorBody))
	}
	code, message := "", redact.Body(re.Err.Error(), maxErrorBody)
	var ae smithy.APIError
	if errors.As(err, &ae) {
		code, message = ae.ErrorCode(), redact.Body(ae.ErrorMessage(), maxErrorBody)
	}
	var classified error
	switch code {
	case "AccessDenied", "InvalidIdentityToken", "IDPRejectedClaim", "ExpiredTokenException":
		classified = fmt.Errorf("aws: %s: %s (request-id %s): %w", code, message, re.ServiceRequestID(), core.ErrTrustMissing)
	default:
		classified = fmt.Errorf("aws: STS error %s: %s (status %d)", code, message, status)
	}
	// categorize reads a status and a throttle code; the SDK error carries both.
	return categorize(&httpError{status: status, body: []byte(code)}, classified)
}
