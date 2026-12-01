package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// DefaultAzureEndpoint is the Entra (Azure AD) login authority base.
const DefaultAzureEndpoint = "https://login.microsoftonline.com"

// AzureExchanger exchanges an OIDC JWT for an Entra access token via the client-credentials grant with a federated client assertion, through azidentity.ClientAssertionCredential.
type AzureExchanger struct {
	endpoint   string
	httpClient *http.Client
}

type AzureExchangerOption func(*AzureExchanger)

// WithAzureEndpoint sets the Entra authority host. It must be https: azidentity refuses any other scheme.
func WithAzureEndpoint(u string) AzureExchangerOption {
	return func(e *AzureExchanger) { e.endpoint = u }
}
func WithAzureHTTPClient(h *http.Client) AzureExchangerOption {
	return func(e *AzureExchanger) { e.httpClient = h }
}

func NewAzureExchanger(opts ...AzureExchangerOption) *AzureExchanger {
	e := &AzureExchanger{
		endpoint:   DefaultAzureEndpoint,
		httpClient: httpx.NewSTSClient(defaultExchangeTimeout),
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Exchange performs the Entra client-credentials grant with a client assertion.
func (e *AzureExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	if tok == nil {
		return nil, fmt.Errorf("azure: a source proof is required")
	}
	if tok.Kind != core.OIDC {
		return nil, fmt.Errorf("%w: Azure Entra accepts only RS256 OIDC JWTs, but the source produced a "+
			"%s proof. On AWS, enable outbound identity federation for the account "+
			"(iam:EnableOutboundWebIdentityFederation) so EC2, ECS and Lambda can mint a real OIDC "+
			"token via sts:GetWebIdentityToken; failing that, use an OIDC-native source such as EKS "+
			"IRSA, or a self-hosted OIDC broker", core.ErrNoFirstClassPath, tok.Kind)
	}
	// The default Azure audience, api://AzureADTokenExchange, is not bound to a tenant: any tenant holding a federated credential for this issuer and subject will accept the same assertion.
	t, err := bindTarget[core.AzureTarget]("an AzureTarget", tok, target)
	if err != nil {
		return nil, err
	}

	// azidentity fetches the tenant's OpenID configuration from the authority, then presents the assertion at the token endpoint that document names. Its own retries are off: every request goes through retryTransport, which applies this package's.
	transport := newRetryTransport(e.httpClient, defaultMaxRetries)
	cred, err := azidentity.NewClientAssertionCredential(t.Tenant, t.ClientID,
		func(context.Context) (string, error) { return tok.Reveal(), nil },
		&azidentity.ClientAssertionCredentialOptions{
			ClientOptions: azcore.ClientOptions{
				Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: e.endpoint},
				Transport: transport,
				Retry:     policy.RetryOptions{MaxRetries: -1},
			},
			// Instance discovery asks the public cloud whether the authority is known; an endpoint the caller chose is not looked up there.
			DisableInstanceDiscovery: e.endpoint != DefaultAzureEndpoint,
		})
	if err != nil {
		return nil, fmt.Errorf("azure: %w", err)
	}
	token, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{t.Scope}}) // the scope is required by the target's Validate
	switch {
	case transport.err != nil:
		// An HTTP or transport failure, reported from the response itself.
		return nil, categorize(transport.err, e.classify(transport.status, transport.err))
	case err != nil:
		// Every request was answered 2xx and the library refused a body. Its message can quote that body, access token included, so it is not repeated.
		return nil, fmt.Errorf("azure: Entra answered 2xx with a body the Azure SDK refused: an OpenID " +
			"configuration without endpoints, or a token response with no access_token or no usable expires_in")
	case token.Token == "" || token.ExpiresOn.IsZero():
		return nil, fmt.Errorf("azure: token endpoint returned no access_token or no usable expires_in; " +
			"refusing to cache a token of unknown lifetime")
	}
	return &core.Credentials{Cloud: core.Azure, AccessToken: token.Token, Expiry: token.ExpiresOn}, nil
}

func (e *AzureExchanger) classify(status int, err error) error {
	var he *httpError
	if !errors.As(err, &he) {
		return fmt.Errorf("azure: exchange failed: %w", err)
	}
	if status == http.StatusBadRequest || status == http.StatusUnauthorized {
		// Entra returns 400/401 for issuer/subject/audience mismatch (matched case-sensitively) and missing federated credentials.
		return fmt.Errorf("azure: Entra rejected the assertion (status %d): %s "+
			"(check case-sensitive issuer/subject/audience match and the federated identity credential): %w",
			status, redact.Body(string(he.body), maxErrorBody), core.ErrTrustMissing)
	}
	return fmt.Errorf("azure: token endpoint error (status %d): %s", status,
		redact.Body(string(he.body), maxErrorBody))
}
