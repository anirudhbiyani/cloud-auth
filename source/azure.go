package source

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
)

// DefaultAzureIMDSURL is the Azure Instance Metadata Service base.
const DefaultAzureIMDSURL = "http://169.254.169.254"

const (
	// azureManagedIdentityTimeout bounds one managed-identity mint, retries included.
	azureManagedIdentityTimeout = 30 * time.Second
	// azureManagedIdentityTryTimeout bounds one request to the identity endpoint.
	azureManagedIdentityTryTimeout = 10 * time.Second
	// azureManagedIdentityMaxBody caps what is read of an identity endpoint response.
	azureManagedIdentityMaxBody = 1 << 20
)

// Azure is the Source Identity Provider for AKS Workload Identity and for Azure managed identity: VMs and scale sets, App Service, Azure Functions and Container Apps.
type Azure struct {
	imdsURL    string
	httpClient *http.Client
	getenv     func(string) string
	readFile   func(string) ([]byte, error)
	k8sClient  k8sTokenMinter // injected for tests; nil => derive in-cluster

	// miCred, when non-nil, is the injected managed-identity credential.
	miCred azcore.TokenCredential
	// mi is the managed-identity credential built on first use, and kept: it caches the tokens it is handed.
	mi struct {
		once sync.Once
		cred azcore.TokenCredential
		err  error
	}
}

type AzureOption func(*Azure)

// WithAzureIMDSURL sets the endpoint of the instance probe that detects a VM. The managed-identity token request does not use it: azidentity addresses the identity endpoint itself (IMDS, or IDENTITY_ENDPOINT on App Service, Functions and Container Apps).
func WithAzureIMDSURL(u string) AzureOption          { return func(a *Azure) { a.imdsURL = u } }
func WithAzureHTTPClient(h *http.Client) AzureOption { return func(a *Azure) { a.httpClient = h } }
func WithAzureEnv(f func(string) string) AzureOption { return func(a *Azure) { a.getenv = f } }

// WithAzureK8sTokenClient injects a Kubernetes TokenRequest client used by the AKS Workload Identity mint path to dynamically re-mint a projected token for a requested audience.
func WithAzureK8sTokenClient(c k8sTokenMinter) AzureOption {
	return func(a *Azure) { a.k8sClient = c }
}

// WithAzureManagedIdentityCredential replaces the credential the managed-identity mint path asks for a token; the default is azidentity.NewManagedIdentityCredential. The audience rule and the check of the returned token's aud apply to whatever it returns.
func WithAzureManagedIdentityCredential(c azcore.TokenCredential) AzureOption {
	return func(a *Azure) { a.miCred = c }
}

func NewAzure(opts ...AzureOption) *Azure {
	a := &Azure{
		imdsURL:    DefaultAzureIMDSURL,
		httpClient: httpx.NewMetadataClient(2 * time.Second),
		getenv:     os.Getenv,
		readFile:   os.ReadFile,
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

// usesWorkloadIdentity reports whether the AKS Workload Identity projected token is available (the preferred cross-cloud source path).
func (a *Azure) usesWorkloadIdentity() bool {
	return a.getenv("AZURE_FEDERATED_TOKEN_FILE") != ""
}

// managedIdentitySubRuntime reports the App Service / Functions / Container Apps sub-runtime when the managed-identity token endpoint (IDENTITY_ENDPOINT + IDENTITY_HEADER) is present, or "" otherwise.
func (a *Azure) managedIdentitySubRuntime() string {
	if a.getenv("IDENTITY_ENDPOINT") == "" || a.getenv("IDENTITY_HEADER") == "" {
		return ""
	}
	switch {
	// FUNCTIONS_WORKER_RUNTIME is an app setting the Functions host requires and nothing else on the platform sets, so it tells a function app from the web app or container app it is hosted as; checked first because a function app carries WEBSITE_SITE_NAME (or CONTAINER_APP_NAME) too. Read from Microsoft's app-settings reference, not verified against a live function app.
	case a.getenv("FUNCTIONS_WORKER_RUNTIME") != "":
		return "functions"
	case a.getenv("CONTAINER_APP_NAME") != "":
		return "container-apps"
	case a.getenv("WEBSITE_SITE_NAME") != "":
		return "app-service"
	default:
		return ""
	}
}

func (a *Azure) imdsGet(ctx context.Context, path, rawQuery string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.imdsURL+path+"?"+rawQuery, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Metadata", "true")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("azure imds %s: status %d", path, resp.StatusCode)
	}
	return body, nil
}

// Detect resolves AKS Workload Identity (via env), App Service / Functions / Container Apps (via env), or a VM/VMSS (via IMDS).
func (a *Azure) Detect(ctx context.Context) (*core.Runtime, error) {
	if a.usesWorkloadIdentity() {
		return &core.Runtime{
			Cloud:       core.Azure,
			SubRuntime:  "aks-workload-identity",
			Federatable: true,
			Subject:     a.getenv("AZURE_CLIENT_ID"),
		}, nil
	}
	// Managed identity: federatable, but only for a dedicated audience; see mintManagedIdentity. The issuer and the subject (the identity's principal id) are in the token and not knowable before one is minted; AZURE_CLIENT_ID names a user-assigned identity when set.
	if sub := a.managedIdentitySubRuntime(); sub != "" {
		return &core.Runtime{
			Cloud:       core.Azure,
			SubRuntime:  sub,
			Federatable: true,
			Subject:     a.getenv("AZURE_CLIENT_ID"),
		}, nil
	}
	if _, err := a.imdsGet(ctx, "/metadata/instance", "api-version=2021-02-01"); err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrNotThisRuntime, err)
	}
	// A scale-set instance reports "vm" too. IMDS answers whether or not an identity is assigned; a VM without one is found out at Mint.
	return &core.Runtime{
		Cloud:       core.Azure,
		SubRuntime:  "vm",
		Federatable: true,
		Subject:     a.getenv("AZURE_CLIENT_ID"),
	}, nil
}

// Mint returns the projected OIDC token (AKS WI) or a managed-identity token issued for a dedicated audience (VM, App Service, Functions, Container Apps).
func (a *Azure) Mint(ctx context.Context, audience string) (*core.SourceToken, error) {
	if audience == "" {
		return nil, fmt.Errorf("azure: audience is required")
	}
	if a.usesWorkloadIdentity() {
		return a.mintFromFile(ctx, audience)
	}
	return a.mintManagedIdentity(ctx, audience)
}

// mintManagedIdentity asks the managed identity for a token whose resource is audience, and returns it as an OIDC proof.
//
// A managed identity only issues Entra access tokens, and an access token is a bearer credential for the resource it names. It is a proof of identity and nothing more only when that resource is an application that accepts no tokens: an app registration that exists to be an audience ("api://<its application id>"), or api://AzureADTokenExchange. So the audience is checked before anything is requested (managedIdentityAudience), and the token is checked after: it must be a JWT whose only aud is the one asked for.
//
// Relied on, from Microsoft's documentation, and not verified against a live tenant here:
//   - the token is an RS256 JWT signed by the tenant's keys, with sub and oid the identity's principal id;
//   - a v1 token (the default for an app registration) has iss https://sts.windows.net/<tenant>/ and aud equal to the resource requested; an application whose accessTokenAcceptedVersion is 2 gets iss https://login.microsoftonline.com/<tenant>/v2.0 and aud equal to its client id, which is why a mismatch below names that case;
//   - the application named must have a service principal in the identity's tenant, or Entra refuses (AADSTS500011);
//   - the platform caches the token (up to 24 hours on a VM), so two mints for one audience can return the same JWT. Entra tokens carry uti, not jti.
func (a *Azure) mintManagedIdentity(ctx context.Context, audience string) (*core.SourceToken, error) {
	if err := managedIdentityAudience(audience); err != nil {
		return nil, err
	}
	cred, err := a.managedIdentity()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, azureManagedIdentityTimeout)
	defer cancel()
	// The credential turns "<resource>/.default" back into the resource.
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{audience + "/.default"}})
	if err != nil {
		return nil, fmt.Errorf("azure: requesting a managed-identity token for audience %q: %w. "+
			"The audience must be the application ID URI (or client id) of an app registration that has a "+
			"service principal in this tenant, and this resource needs a managed identity assigned "+
			"(set AZURE_CLIENT_ID to choose a user-assigned one)", audience, err)
	}
	claims, err := jwt.ParseUnverified(tok.Token)
	if err != nil {
		// Fail closed: an opaque token is a credential for something, not a proof.
		return nil, fmt.Errorf("azure: the managed-identity token for audience %q is not a JWT; refusing to present it: %w", audience, err)
	}
	if len(claims.Audiences) != 1 || claims.Audiences[0] != audience {
		return nil, fmt.Errorf("azure: the managed identity returned a token with audience %v, but the proof was "+
			"requested for %q alone; refusing to present a token bound to another party. If the application "+
			"issues v2 tokens (accessTokenAcceptedVersion 2) its aud is the application's client id: use that "+
			"GUID as the target audience", claims.Audiences, audience)
	}
	out := oidcToken(tok.Token, claims, audience)
	if out.Expiry.IsZero() {
		out.Expiry = tok.ExpiresOn
	}
	return out, nil
}

// managedIdentity returns the credential to ask, building azidentity's once.
func (a *Azure) managedIdentity() (azcore.TokenCredential, error) {
	if a.miCred != nil {
		return a.miCred, nil
	}
	a.mi.once.Do(func() {
		hc := httpx.LimitResponses(a.httpClient, azureManagedIdentityMaxBody)
		// A token request is slower than the instance probe the client's own timeout is sized for.
		hc.Timeout = azureManagedIdentityTryTimeout
		opts := &azidentity.ManagedIdentityCredentialOptions{
			ClientOptions: azcore.ClientOptions{
				// The identity endpoint is link-local or loopback: the provider's own client (no proxy, no redirects), with responses capped.
				Transport: hc,
				// Fewer and shorter than azidentity's IMDS defaults (six retries, a minute each), which outlast any caller.
				Retry: policy.RetryOptions{MaxRetries: 2, TryTimeout: azureManagedIdentityTryTimeout, MaxRetryDelay: 5 * time.Second},
			},
		}
		if id := a.getenv("AZURE_CLIENT_ID"); id != "" {
			opts.ID = azidentity.ClientID(id)
		}
		cred, err := azidentity.NewManagedIdentityCredential(opts)
		if err != nil {
			a.mi.err = fmt.Errorf("azure: building the managed-identity credential: %w", err)
			return
		}
		a.mi.cred = cred
	})
	return a.mi.cred, a.mi.err
}

func (a *Azure) mintFromFile(ctx context.Context, audience string) (*core.SourceToken, error) {
	return mintProjected(ctx, "azure", "token", a.getenv("AZURE_FEDERATED_TOKEN_FILE"), a.k8sClient, a.getenv, a.readFile, audience,
		"azure: projected AKS token audience %v does not include the requested audience %q; "+
			"reconfigure the service account's projected-token audience to match the target "+
			"(via the azure.workload.identity/... annotation) or point --audience at the projected value")
}
