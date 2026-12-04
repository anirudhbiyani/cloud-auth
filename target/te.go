// Package target contains the Target Exchangers: one per target cloud.
package target

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	retryablehttp "github.com/hashicorp/go-retryablehttp"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// maxErrorBody caps how much of an upstream response an error carries.
const maxErrorBody = 512

// maxResponseBody caps how much of an upstream response is read at all.
const maxResponseBody = 1 << 20

// maxBackoff caps a single wait, so an upstream asking for patience cannot stall a caller indefinitely.
const maxBackoff = 5 * time.Second

// Defaults every exchanger starts from.
const (
	defaultExchangeTimeout = 10 * time.Second
	defaultMaxRetries      = 2
	defaultBackoff         = 100 * time.Millisecond
)

// httpError carries the status and body of a non-2xx STS response.
type httpError struct {
	status int
	body   []byte
}

// Error redacts before formatting.
func (e *httpError) Error() string {
	return fmt.Sprintf("status %d: %s", e.status, redact.Body(string(e.body), maxErrorBody))
}

// throttleCodes are the error codes cloud STS endpoints use for rate limiting, which arrive with a 4xx status and are therefore invisible to a status-code-only rule.
var throttleCodes = []string{"Throttling", "ThrottlingException", "SlowDown",
	"TooManyRequestsException", "RequestLimitExceeded", "rateLimitExceeded"}

// propagationCodes are 4xx answers meaning "the trust is right, it is not replicated yet" — as opposed to "the trust is wrong", which is what every other 4xx here means.
var propagationCodes = []string{"AADSTS70021"}

// transientCode reports whether the body of a 4xx names a throttle or a propagation delay.
func transientCode(body string) bool {
	for _, code := range throttleCodes {
		if strings.Contains(body, code) {
			return true
		}
	}
	for _, code := range propagationCodes {
		if containsErrorCode(body, code) {
			return true
		}
	}
	return false
}

// containsErrorCode reports whether body carries code as a whole identifier.
func containsErrorCode(body, code string) bool {
	for i := 0; ; {
		j := strings.Index(body[i:], code)
		if j < 0 {
			return false
		}
		end := i + j + len(code)
		if end >= len(body) || body[end] < '0' || body[end] > '9' {
			return true
		}
		i = end
	}
}

// shouldRetry is go-retryablehttp's default policy (a transport error other than a refused redirect or a certificate, scheme, header or redirect-count failure; a 429; any 5xx but 501; never once the context is done) plus the 4xx answers whose body carries a throttle or propagation code, which no status rule can see.
func shouldRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	// A refused redirect is an answer, not a transport failure: re-sending would hand the proof to the same redirecting endpoint again.
	if errors.Is(err, httpx.ErrRedirect) {
		return false, nil
	}
	retry, checkErr := retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	if retry || checkErr != nil || err != nil || resp == nil {
		return retry, checkErr
	}
	if resp.StatusCode < 400 || resp.StatusCode >= 500 {
		return false, nil
	}
	// The body is read to find the code and put back for whoever reads the response next.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return transientCode(string(body)), nil
}

// retryWait is the wait before retry n (0-based): go-retryablehttp's jittered linear schedule, a random delay in [lo, hi) times n+1, or the Retry-After of a 429 or 503. Either is capped at maxBackoff: "Retry-After: 3600" must not park a caller that has no deadline of its own.
func retryWait(lo, hi time.Duration, n int, resp *http.Response) time.Duration {
	return min(retryablehttp.RateLimitLinearJitterBackoff(lo, hi, n, resp), maxBackoff)
}

// retryTransport lends this package's HTTP policy to a library that takes only an http.Client: every request goes through go-retryablehttp on the exchanger's own client, so it keeps the bounded retries, the response cap, the per-attempt timeout and the redirect refusal. The libraries flatten failures into text, so the last one is kept here for categorization. One per exchange; not for concurrent use.
type retryTransport struct {
	retrying retryablehttp.RoundTripper
	// wanted is the policy's last verdict: true after the final attempt means the retries ran out.
	wanted bool

	status int
	err    error
}

func newRetryTransport(client *http.Client, maxRetries int) *retryTransport {
	t := &retryTransport{}
	t.retrying.Client = &retryablehttp.Client{
		HTTPClient:   httpx.LimitResponses(client, maxResponseBody),
		Logger:       nil, // the library logs every request to stderr unless told not to
		RetryMax:     max(maxRetries, 0),
		RetryWaitMin: 0,
		RetryWaitMax: defaultBackoff,
		Backoff:      retryWait,
		CheckRetry: func(ctx context.Context, resp *http.Response, err error) (bool, error) {
			retry, checkErr := shouldRetry(ctx, resp, err)
			t.wanted = retry
			return retry, checkErr
		},
		// The last response is wanted as it is, not replaced by "giving up after N attempts".
		ErrorHandler: retryablehttp.PassthroughErrorHandler,
	}
	return t
}

// RoundTrip returns a 2xx response, or an error: an *httpError for any other status, the transport's own otherwise.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.retrying.RoundTrip(req)
	t.status, t.err = 0, nil
	if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	if resp != nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
		_ = resp.Body.Close()
		if err == nil {
			t.status = resp.StatusCode
			err = &httpError{status: resp.StatusCode, body: body}
		}
	}
	// A wait the caller's context cut short is the caller's cancellation, not an exhausted budget.
	if t.wanted && req.Context().Err() == nil {
		err = fmt.Errorf("exhausted retries: %w", err)
	}
	t.err = err
	return nil, err
}

// Do makes retryTransport the transport of an azcore pipeline, and the HTTP client of the OpenAI SDK.
func (t *retryTransport) Do(req *http.Request) (*http.Response, error) { return t.RoundTrip(req) }

// bindTarget asserts the target's concrete type (named by want in the error), validates it, and checks the proof was minted for its audience.
func bindTarget[T core.Target](want string, tok *core.SourceToken, target core.Target) (T, error) {
	t, ok := target.(T)
	if !ok {
		return t, fmt.Errorf("%s: expected %s, got %T", t.Cloud(), want, target)
	}
	if err := t.Validate(); err != nil {
		return t, err
	}
	if err := checkAudienceBinding(tok, t.Audience()); err != nil {
		return t, fmt.Errorf("%s: %w", t.Cloud(), err)
	}
	return t, nil
}

// checkAudienceBinding verifies the proof we are about to transmit was minted for the target we are about to transmit it to.
func checkAudienceBinding(tok *core.SourceToken, want string) error {
	if tok.Audience == "" || want == "" || tok.Audience == want {
		return nil
	}
	return fmt.Errorf("audience binding violation: the proof was minted for %q but this exchange "+
		"presents it to a target expecting %q; refusing to disclose it. Mint the proof with the "+
		"target's audience", tok.Audience, want)
}

// requireOIDC refuses a missing proof, and any proof that is not a signed JWT, for a target that verifies one against the issuer's JWKS. accepts says what the target takes and alternative names the OIDC-native sources to fall back on.
func requireOIDC(cloud, accepts, alternative string, tok *core.SourceToken) error {
	if tok == nil {
		return fmt.Errorf("%s: a source proof is required", cloud)
	}
	if tok.Kind != core.OIDC {
		return fmt.Errorf("%w: %s, but the source produced a %s proof. On AWS, enable outbound identity "+
			"federation for the account (iam:EnableOutboundWebIdentityFederation) so EC2, ECS and Lambda "+
			"can mint a real OIDC token via sts:GetWebIdentityToken; failing that, use an OIDC-native "+
			"source such as %s", core.ErrNoFirstClassPath, accepts, tok.Kind, alternative)
	}
	return nil
}

// categorize maps an exchange failure onto the shared taxonomy, so a caller of broker.Exchange can branch on core.CategoryOf(err) instead of matching on message text.
func categorize(raw error, classified error) error {
	if classified == nil {
		return nil
	}
	err := classified
	var he *httpError
	if !errors.As(raw, &he) {
		// No HTTP response at all: DNS, dial, TLS, timeout, cancellation.
		if errors.Is(raw, context.Canceled) || errors.Is(raw, context.DeadlineExceeded) {
			return core.Categorize(err, core.ErrCategoryTimeout, false)
		}
		return core.Categorize(err, core.ErrCategoryNetwork, true)
	}

	switch {
	case he.status == http.StatusTooManyRequests, he.status >= 400 && he.status < 500 && transientCode(string(he.body)):
		return core.Categorize(err, core.ErrCategoryRateLimit, true)
	case he.status >= 500:
		return core.Categorize(err, core.ErrCategoryNetwork, true)
	case he.status == http.StatusUnauthorized, he.status == http.StatusForbidden:
		return core.Categorize(err, core.ErrCategoryAuth, false)
	case he.status == http.StatusNotFound:
		return core.Categorize(err, core.ErrCategoryNotFound, false)
	case he.status >= 400:
		// A 400 from a token endpoint is a rejected assertion or a malformed request: configuration, not transport.
		return core.Categorize(err, core.ErrCategoryValidation, false)
	default:
		return core.Categorize(err, core.ErrCategoryInternal, false)
	}
}

// For returns the default Exchanger for a target cloud.
func For(c core.Cloud) (core.Exchanger, error) {
	switch c {
	case core.AWS:
		return NewAWSExchanger(), nil
	case core.GCP:
		return NewGCPExchanger(), nil
	case core.Azure:
		return NewAzureExchanger(), nil
	case core.Anthropic:
		return NewAnthropicExchanger(), nil
	case core.OpenAI:
		return NewOpenAIExchanger(), nil
	default:
		return nil, fmt.Errorf("cloud-auth/target: unsupported target cloud %q", c)
	}
}
