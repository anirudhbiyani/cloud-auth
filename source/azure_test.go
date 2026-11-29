package source

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func azureJWT(aud string) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": "RS256"}) + "." +
		enc(map[string]any{"iss": "https://oidc.aks/cluster", "sub": "system:serviceaccount:ns:sa", "aud": aud, "exp": 9999999999}) +
		".sig"
}

func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestAzureDetectAKSWorkloadIdentity(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(azureJWT("api://AzureADTokenExchange")), 0600)

	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"AZURE_FEDERATED_TOKEN_FILE": tokFile,
		"AZURE_CLIENT_ID":            "client-abc",
		"KUBERNETES_SERVICE_HOST":    "10.0.0.1",
	})))

	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.Cloud != core.Azure || rt.SubRuntime != "aks-workload-identity" {
		t.Errorf("runtime = %+v, want azure/aks-workload-identity", rt)
	}
	if !rt.Federatable {
		t.Error("AKS workload identity must be federatable")
	}
}

func TestAzureMintAKSReadsProjectedToken(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(azureJWT("api://AzureADTokenExchange")), 0600)

	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"AZURE_FEDERATED_TOKEN_FILE": tokFile,
		"KUBERNETES_SERVICE_HOST":    "10.0.0.1",
	})))

	tok, err := a.Mint(context.Background(), "api://AzureADTokenExchange")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC {
		t.Errorf("kind = %v, want OIDC", tok.Kind)
	}
	if tok.Issuer != "https://oidc.aks/cluster" {
		t.Errorf("issuer = %q", tok.Issuer)
	}
	if tok.Audience != "api://AzureADTokenExchange" {
		t.Errorf("audience = %q, want the token's real aud", tok.Audience)
	}
}

func TestAzureMintAKSRejectsAudienceMismatch(t *testing.T) {
	// The projected token's aud is fixed by the webhook.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(azureJWT("api://AzureADTokenExchange")), 0600)

	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"AZURE_FEDERATED_TOKEN_FILE": tokFile,
		"KUBERNETES_SERVICE_HOST":    "10.0.0.1",
	})))

	_, err := a.Mint(context.Background(), "sts.amazonaws.com")
	if err == nil {
		t.Fatal("expected a fail-closed error on audience mismatch, got nil")
	}
	// The message must name both the requested and the actual audience so the operator knows to reconfigure the projected token's audience.
	msg := err.Error()
	for _, want := range []string{"sts.amazonaws.com", "api://AzureADTokenExchange"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q should mention %q", msg, want)
		}
	}
}

// miJWT is shaped like the v1 access token a managed identity is issued for a custom application: the tenant is the issuer, the identity's principal id the subject.
func miJWT(aud any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": "RS256", "typ": "JWT"}) + "." +
		enc(map[string]any{
			"iss": "https://sts.windows.net/11111111-1111-1111-1111-111111111111/",
			"sub": "22222222-2222-2222-2222-222222222222",
			"oid": "22222222-2222-2222-2222-222222222222",
			"aud": aud,
			"exp": 4102444800,
		}) + ".sig"
}

// fakeManagedIdentity stands in for azidentity.ManagedIdentityCredential: it records the scopes it was asked for and answers with token, or with a JWT for the resource asked for when token is empty.
type fakeManagedIdentity struct {
	token  string
	err    error
	scopes [][]string
}

func (f *fakeManagedIdentity) GetToken(_ context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	f.scopes = append(f.scopes, opts.Scopes)
	if f.err != nil {
		return azcore.AccessToken{}, f.err
	}
	token := f.token
	if token == "" {
		token = miJWT(strings.TrimSuffix(opts.Scopes[0], "/.default"))
	}
	return azcore.AccessToken{Token: token, ExpiresOn: time.Unix(4102444800, 0)}, nil
}

// containerAppsEnv is a Container Apps environment with a managed identity assigned.
func containerAppsEnv() AzureOption {
	return WithAzureEnv(envFunc(map[string]string{
		"CONTAINER_APP_NAME": "my-app",
		"IDENTITY_ENDPOINT":  "http://localhost/token",
		"IDENTITY_HEADER":    "secret",
	}))
}

func TestAzureDetectVMViaIMDS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/metadata/instance":
			w.Write([]byte(`{"compute":{"vmId":"abc"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mi := &fakeManagedIdentity{}
	a := NewAzure(WithAzureIMDSURL(srv.URL), WithAzureHTTPClient(srv.Client()),
		WithAzureEnv(envFunc(nil)), WithAzureManagedIdentityCredential(mi))

	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "vm" {
		t.Errorf("subruntime = %q, want vm", rt.SubRuntime)
	}
	if !rt.Federatable {
		t.Error("a VM's managed identity mints a proof for a dedicated audience; it is a federation source")
	}

	// Minting a cross-cloud proof for ARM must fail closed rather than hand a live ARM access token to a third-party STS, and must not even ask for one.
	if _, err := a.Mint(context.Background(), "https://management.azure.com/"); !errors.Is(err, core.ErrNonFederatableSource) {
		t.Fatalf("Mint should refuse with ErrNonFederatableSource, got %v", err)
	}
	if len(mi.scopes) != 0 {
		t.Fatalf("the managed identity was asked for %v; a refused audience must never reach it", mi.scopes)
	}

	// A dedicated audience mints.
	tok, err := a.Mint(context.Background(), "api://33333333-3333-3333-3333-333333333333")
	if err != nil {
		t.Fatalf("Mint for a dedicated audience: %v", err)
	}
	if tok.Kind != core.OIDC || tok.Audience != "api://33333333-3333-3333-3333-333333333333" {
		t.Errorf("token = kind %v audience %q", tok.Kind, tok.Audience)
	}
}

func TestAzureDetectContainerApps(t *testing.T) {
	a := NewAzure(containerAppsEnv())
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.Cloud != core.Azure || rt.SubRuntime != "container-apps" {
		t.Errorf("runtime = %+v, want azure/container-apps", rt)
	}
	if !rt.Federatable {
		t.Error("container apps managed identity is a federation source for a dedicated audience")
	}
}

func TestAzureDetectAppService(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"WEBSITE_SITE_NAME": "my-site",
		"IDENTITY_ENDPOINT": "http://localhost/token",
		"IDENTITY_HEADER":   "secret",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "app-service" || !rt.Federatable {
		t.Errorf("runtime = %+v, want federatable app-service", rt)
	}
}

// A function app is hosted as a web app (or a container app) and carries that platform's variables too; the Functions host's own setting tells them apart.
func TestAzureDetectFunctions(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"on App Service":    {"WEBSITE_SITE_NAME": "my-func", "FUNCTIONS_WORKER_RUNTIME": "node"},
		"on Container Apps": {"CONTAINER_APP_NAME": "my-func", "FUNCTIONS_WORKER_RUNTIME": "python"},
	} {
		t.Run(name, func(t *testing.T) {
			env["IDENTITY_ENDPOINT"], env["IDENTITY_HEADER"] = "http://localhost/token", "secret"
			rt, err := NewAzure(WithAzureEnv(envFunc(env))).Detect(context.Background())
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if rt.SubRuntime != "functions" || !rt.Federatable {
				t.Errorf("runtime = %+v, want federatable functions", rt)
			}
		})
	}
	// Without the identity endpoint there is no managed identity to detect, whatever the worker setting says.
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{"FUNCTIONS_WORKER_RUNTIME": "node"})))
	if sub := a.managedIdentitySubRuntime(); sub != "" {
		t.Errorf("sub-runtime = %q with no identity endpoint, want none", sub)
	}
}

// The safety rule: a managed identity is never asked for a token that a Microsoft service would accept. The refusal comes before any request, names what to configure, and is ErrNonFederatableSource.
func TestAzureManagedIdentityRefusesMicrosoftResourceAudiences(t *testing.T) {
	refused := []string{
		// The resources named by the rule, in the spellings Entra accepts.
		"https://management.azure.com/",
		"https://management.azure.com",
		"https://management.core.windows.net/",
		"https://graph.microsoft.com",
		"https://graph.microsoft.com/",
		"https://vault.azure.net",
		"https://storage.azure.com/",
		"https://database.windows.net/",
		// Any host under the Microsoft domains.
		"https://myaccount.blob.core.windows.net",
		"https://cognitiveservices.azure.com",
		"https://servicebus.azure.net",
		"https://login.microsoftonline.com/common",
		"https://api.loganalytics.io",
		"https://myapp.azurewebsites.net",
		"https://management.usgovcloudapi.net/",
		// Case, port and a trailing dot do not get around it.
		"HTTPS://Management.Azure.Com/",
		"https://management.azure.com:443/",
		"https://management.azure.com./",
		"api://graph.microsoft.com/app",
		// Well-known first-party application ids, bare and as an api:// URI.
		"00000003-0000-0000-c000-000000000000", // Microsoft Graph
		"00000002-0000-0000-C000-000000000000", // Azure AD Graph, upper case
		"00000003-0000-0ff1-ce00-000000000000", // SharePoint Online
		"797f4846-ba00-4fd7-ba43-dac1f8f63013", // Azure Resource Manager
		"cfa8b339-82a2-471a-a3c9-0fc0be7a4093", // Key Vault
		"e406a681-f3d4-42a8-90b6-c2b029497af1", // Storage
		"022907d3-0f1b-48f7-badc-1ba6abab6d66", // SQL Database
		"api://00000003-0000-0000-c000-000000000000",
		// Not an application ID URI at all: nothing an identity in the tenant could be issued a proof for.
		"management.azure.com",
		"//graph.microsoft.com",
		"sts.amazonaws.com",
		"http://example.com/app",
		"spn:00000003-0000-0000-c000-000000000000",
		"urn:example:app",
		"https://user@example.com/app",
		"api://",
		"api://app /x",
		// A scope is not a resource.
		"api://33333333-3333-3333-3333-333333333333/.default",
		"https://management.azure.com/.default",
	}
	for _, audience := range refused {
		t.Run(audience, func(t *testing.T) {
			mi := &fakeManagedIdentity{}
			_, err := NewAzure(containerAppsEnv(), WithAzureManagedIdentityCredential(mi)).Mint(context.Background(), audience)
			if !errors.Is(err, core.ErrNonFederatableSource) {
				t.Fatalf("err = %v, want ErrNonFederatableSource", err)
			}
			if len(mi.scopes) != 0 {
				t.Errorf("the managed identity was asked for %v; a refused audience must never reach it", mi.scopes)
			}
			if !strings.Contains(err.Error(), "api://<application-id>") {
				t.Errorf("the refusal should say what audience to configure: %v", err)
			}
		})
	}
}

// What passes: custom application ID URIs, application ids, and the token-exchange audience.
func TestAzureManagedIdentityMintsForADedicatedAudience(t *testing.T) {
	for _, audience := range []string{
		"api://AzureADTokenExchange",
		"api://33333333-3333-3333-3333-333333333333",
		"api://33333333-3333-3333-3333-333333333333/cloud-auth",
		"api://contoso.example/federation",
		"33333333-3333-3333-3333-333333333333",
		"https://contoso.onmicrosoft.com/cloud-auth-federation",
		"https://federation.contoso.example",
	} {
		t.Run(audience, func(t *testing.T) {
			mi := &fakeManagedIdentity{}
			tok, err := NewAzure(containerAppsEnv(), WithAzureManagedIdentityCredential(mi)).Mint(context.Background(), audience)
			if err != nil {
				t.Fatalf("Mint: %v", err)
			}
			// The resource is the audience and nothing else: one scope, the audience with the suffix the credential strips.
			if len(mi.scopes) != 1 || len(mi.scopes[0]) != 1 || mi.scopes[0][0] != audience+"/.default" {
				t.Errorf("scopes = %v, want one request for [%s/.default]", mi.scopes, audience)
			}
			if tok.Kind != core.OIDC || tok.Value != miJWT(audience) {
				t.Errorf("token = kind %v, want the managed identity's JWT as an OIDC proof", tok.Kind)
			}
			if tok.Audience != audience {
				t.Errorf("audience = %q, want %q", tok.Audience, audience)
			}
			// From the token's claims, not a guess: the tenant is the issuer and the identity's principal the subject.
			if tok.Issuer != "https://sts.windows.net/11111111-1111-1111-1111-111111111111/" {
				t.Errorf("issuer = %q", tok.Issuer)
			}
			if tok.Subject != "22222222-2222-2222-2222-222222222222" {
				t.Errorf("subject = %q", tok.Subject)
			}
			if !tok.Expiry.Equal(time.Unix(4102444800, 0)) {
				t.Errorf("expiry = %v, want the token's exp", tok.Expiry)
			}
		})
	}
}

// Whatever the identity endpoint returns is checked before it is presented: it must be a JWT, and bound to the one audience asked for.
func TestAzureManagedIdentityFailsClosedOnTheWrongToken(t *testing.T) {
	const audience = "api://33333333-3333-3333-3333-333333333333"
	for name, tc := range map[string]struct{ token, want string }{
		"an opaque token":                  {"not-a-jwt", "not a JWT"},
		"a token for a Microsoft resource": {miJWT("https://management.azure.com/"), "refusing to present"},
		"a token for another application":  {miJWT("api://44444444-4444-4444-4444-444444444444"), "refusing to present"},
		"a token for more than was asked":  {miJWT([]string{audience, "https://graph.microsoft.com"}), "refusing to present"},
		"a token with no audience":         {miJWT(nil), "refusing to present"},
		// An application that issues v2 tokens: aud is its client id. The proof is refused and the fix is named.
		"a v2 token": {miJWT("33333333-3333-3333-3333-333333333333"), "accessTokenAcceptedVersion"},
	} {
		t.Run(name, func(t *testing.T) {
			mi := &fakeManagedIdentity{token: tc.token}
			tok, err := NewAzure(containerAppsEnv(), WithAzureManagedIdentityCredential(mi)).Mint(context.Background(), audience)
			if err == nil {
				t.Fatalf("Mint returned a token (audience %q); it must fail closed", tok.Audience)
			}
			if tok != nil {
				t.Error("a token was returned alongside the error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), tc.token) {
				t.Error("the error discloses the token it refused")
			}
		})
	}
}

// A failure at the identity endpoint (no identity assigned, or Entra does not know the application) is reported with what the audience has to be.
func TestAzureManagedIdentityExplainsACredentialFailure(t *testing.T) {
	boom := errors.New("AADSTS500011: The resource principal named api://x was not found in the tenant")
	mi := &fakeManagedIdentity{err: boom}
	_, err := NewAzure(containerAppsEnv(), WithAzureManagedIdentityCredential(mi)).Mint(context.Background(), "api://33333333-3333-3333-3333-333333333333")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the credential's error wrapped", err)
	}
	if !strings.Contains(err.Error(), "service principal in this tenant") {
		t.Errorf("err = %v, want the audience requirement spelled out", err)
	}
}

// The default credential is azidentity's, driven here against a fake App Service identity endpoint: the resource it sends is the audience, the user-assigned identity is chosen by AZURE_CLIENT_ID, and the answer comes back as the proof.
func TestAzureManagedIdentityThroughAzidentity(t *testing.T) {
	const audience = "api://33333333-3333-3333-3333-333333333333"
	var gotResource, gotClientID, gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotResource, gotClientID = r.URL.Query().Get("resource"), r.URL.Query().Get("client_id")
		gotHeader = r.Header.Get("X-IDENTITY-HEADER")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"` + miJWT(gotResource) + `","expires_on":"4102444800","resource":"` + gotResource + `","token_type":"Bearer"}`))
	}))
	defer srv.Close()

	// azidentity reads the real environment to choose the identity endpoint.
	t.Setenv("IDENTITY_ENDPOINT", srv.URL+"/msi/token")
	t.Setenv("IDENTITY_HEADER", "header-secret")
	t.Setenv("WEBSITE_SITE_NAME", "my-site")
	t.Setenv("AZURE_CLIENT_ID", "55555555-5555-5555-5555-555555555555")
	for _, unset := range []string{"AZURE_FEDERATED_TOKEN_FILE", "IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "IMDS_ENDPOINT", "FUNCTIONS_WORKER_RUNTIME"} {
		t.Setenv(unset, "")
	}

	a := NewAzure()
	rt, err := a.Detect(context.Background())
	if err != nil || rt.SubRuntime != "app-service" || rt.Subject != "55555555-5555-5555-5555-555555555555" {
		t.Fatalf("Detect = %+v, %v; want app-service with the user-assigned client id", rt, err)
	}
	tok, err := a.Mint(context.Background(), audience)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if gotResource != audience {
		t.Errorf("resource sent = %q, want the audience %q", gotResource, audience)
	}
	if gotClientID != "55555555-5555-5555-5555-555555555555" {
		t.Errorf("client_id sent = %q, want AZURE_CLIENT_ID", gotClientID)
	}
	if gotHeader != "header-secret" {
		t.Errorf("X-IDENTITY-HEADER = %q", gotHeader)
	}
	if tok.Value != miJWT(audience) || tok.Audience != audience || tok.Subject != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("token = audience %q subject %q", tok.Audience, tok.Subject)
	}

	// And the rule holds on this path too: nothing is sent for a Microsoft resource.
	gotResource = ""
	if _, err := a.Mint(context.Background(), "https://vault.azure.net"); !errors.Is(err, core.ErrNonFederatableSource) {
		t.Fatalf("err = %v, want ErrNonFederatableSource", err)
	}
	if gotResource != "" {
		t.Errorf("the identity endpoint was asked for %q", gotResource)
	}
}

// The identity endpoint has no reason to redirect, and following one would carry the identity header to another host.
func TestAzureManagedIdentityRefusesARedirect(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()

	t.Setenv("IDENTITY_ENDPOINT", srv.URL+"/msi/token")
	t.Setenv("IDENTITY_HEADER", "header-secret")
	t.Setenv("WEBSITE_SITE_NAME", "my-site")
	for _, unset := range []string{"AZURE_CLIENT_ID", "AZURE_FEDERATED_TOKEN_FILE", "IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "IMDS_ENDPOINT"} {
		t.Setenv(unset, "")
	}

	if _, err := NewAzure().Mint(context.Background(), "api://33333333-3333-3333-3333-333333333333"); err == nil {
		t.Fatal("Mint succeeded through a redirect")
	}
	if elsewhere != 0 {
		t.Errorf("the redirect was followed %d time(s)", elsewhere)
	}
}

// AKS Workload Identity (env AZURE_FEDERATED_TOKEN_FILE) must still take precedence over the managed-identity endpoint hints.
func TestAzureWorkloadIdentityPreferredOverManaged(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"AZURE_FEDERATED_TOKEN_FILE": "/var/run/secrets/token",
		"CONTAINER_APP_NAME":         "my-app",
		"IDENTITY_ENDPOINT":          "http://localhost/token",
		"IDENTITY_HEADER":            "secret",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "aks-workload-identity" {
		t.Errorf("subruntime = %q, want aks-workload-identity", rt.SubRuntime)
	}
}
