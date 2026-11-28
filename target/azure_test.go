package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
)

func azureTarget() core.AzureTarget {
	return core.AzureTarget{
		Tenant:   "11111111-1111-1111-1111-111111111111",
		ClientID: "22222222-2222-2222-2222-222222222222",
		Scope:    "https://storage.azure.com/.default",
	}
}

// fakeEntra is an Entra authority for azidentity: TLS, the tenant's OpenID configuration (which is where the library learns the token endpoint), and token for every request to that endpoint. It returns an exchanger pointed at it.
func fakeEntra(t *testing.T, token http.HandlerFunc) *AzureExchanger {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		switch {
		case r.Method == http.MethodGet && rest == "v2.0/.well-known/openid-configuration":
			base := srv.URL + "/" + tenant
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q}`,
				base+"/v2.0", base+"/oauth2/v2.0/authorize", base+"/oauth2/v2.0/token")
		case r.Method == http.MethodPost && rest == "oauth2/v2.0/token":
			token(w, r)
		default:
			t.Errorf("unexpected request to the authority: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return NewAzureExchanger(WithAzureEndpoint(srv.URL), WithAzureHTTPClient(srv.Client()))
}

func TestAzureExchangeSuccess(t *testing.T) {
	var gotAssertion, gotGrant, gotClient, gotType, gotScope string
	e := fakeEntra(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "11111111-1111-1111-1111-111111111111") {
			t.Errorf("path missing tenant: %s", r.URL.Path)
		}
		gotAssertion = r.FormValue("client_assertion")
		gotGrant = r.FormValue("grant_type")
		gotClient = r.FormValue("client_id")
		gotType = r.FormValue("client_assertion_type")
		gotScope = r.FormValue("scope")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"entra-token","expires_in":3599,"token_type":"Bearer"}`))
	})
	creds, err := e.Exchange(context.Background(), oidcTokenFor(azureTarget().Audience()), azureTarget())
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if creds.AccessToken != "entra-token" {
		t.Errorf("access token = %q", creds.AccessToken)
	}
	if gotAssertion != "eyJ.payload.sig" {
		t.Errorf("client_assertion = %q, want the minted JWT", gotAssertion)
	}
	if gotGrant != "client_credentials" {
		t.Errorf("grant_type = %q", gotGrant)
	}
	if gotClient != azureTarget().ClientID {
		t.Errorf("client_id = %q", gotClient)
	}
	if gotType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type = %q", gotType)
	}
	// The library appends the OpenID scopes to the one requested.
	if !slices.Contains(strings.Fields(gotScope), azureTarget().Scope) {
		t.Errorf("scope = %q, want it to carry %q", gotScope, azureTarget().Scope)
	}
	if creds.Expiry.Before(time.Now().Add(50*time.Minute)) || creds.Expiry.After(time.Now().Add(time.Hour)) {
		t.Errorf("expiry = %v, want about an hour from now", creds.Expiry)
	}
}

func azureOIDCToken() *core.SourceToken { return oidcTokenFor(core.DefaultAzureAudience) }

// Entra says AADSTS70021 while a new federated credential replicates; every other AADSTS code is a real rejection. The retries are this package's, applied under the library, whose own are switched off.
func TestAzureRetriesPropagationDelayOnlyAndBoundsEveryRetry(t *testing.T) {
	entraError := func(status int, description string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + description + `"}`))
		}
	}
	for _, tc := range []struct {
		name      string
		fail      http.HandlerFunc
		failures  int32 // how many times fail answers before a success
		wantCalls int32
		wantErr   bool
		wantCat   core.ErrorCategory
	}{
		{"AADSTS70021 then success", entraError(401, "AADSTS70021: No matching federated identity record found for presented assertion."), 1, 2, false, ""},
		{"AADSTS70021 forever", entraError(401, "AADSTS70021: No matching federated identity record found for presented assertion."), 99, defaultMaxRetries + 1, true, core.ErrCategoryRateLimit},
		{"AADSTS700213 wrong subject", entraError(401, "AADSTS700213: No matching federated identity record found for presented assertion subject."), 99, 1, true, core.ErrCategoryAuth},
		{"AADSTS700016 no such application", entraError(400, "AADSTS700016: Application was not found in the directory."), 99, 1, true, core.ErrCategoryValidation},
		{"503 forever", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, 99, defaultMaxRetries + 1, true, core.ErrCategoryNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			e := fakeEntra(t, func(w http.ResponseWriter, r *http.Request) {
				// Every attempt, the retried ones included, must carry the assertion.
				if r.FormValue("client_assertion") != "eyJ.payload.sig" {
					t.Errorf("attempt without the assertion: %q", r.FormValue("client_assertion"))
				}
				if atomic.AddInt32(&calls, 1) <= tc.failures {
					tc.fail(w, r)
					return
				}
				_, _ = w.Write([]byte(`{"access_token":"entra-token","expires_in":3599,"token_type":"Bearer"}`))
			})
			_, err := e.Exchange(context.Background(), azureOIDCToken(), azureTarget())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if n := atomic.LoadInt32(&calls); n != tc.wantCalls {
				t.Errorf("token endpoint called %d times, want %d", n, tc.wantCalls)
			}
			if tc.wantErr {
				if got := core.CategoryOf(err); got != tc.wantCat {
					t.Errorf("category = %q, want %q (%v)", got, tc.wantCat, err)
				}
			}
		})
	}
}

// The authority decides where the assertion is posted, so a redirect from it must not be followed, and an authority that is not https is refused before anything is sent.
func TestAzureRefusesRedirectsAndPlainHTTP(t *testing.T) {
	var reached bool
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer elsewhere.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	// The default client's redirect refusal, with the test servers' certificate trusted.
	client := httpx.NewSTSClient(defaultExchangeTimeout)
	client.Transport = redirector.Client().Transport
	_, err := NewAzureExchanger(WithAzureEndpoint(redirector.URL), WithAzureHTTPClient(client)).
		Exchange(context.Background(), azureOIDCToken(), azureTarget())
	if !errors.Is(err, httpx.ErrRedirect) {
		t.Errorf("err = %v, want the redirect refusal", err)
	}
	if reached {
		t.Error("the redirect target was contacted")
	}

	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer plain.Close()
	if _, err := NewAzureExchanger(WithAzureEndpoint(plain.URL)).
		Exchange(context.Background(), azureOIDCToken(), azureTarget()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v, want a refusal that names https", err)
	}
	if reached {
		t.Error("a plain-http authority was contacted")
	}
}

// A token response the library refuses can carry a token; the error must not repeat it.
func TestAzureDoesNotEchoATokenFromARefusedResponse(t *testing.T) {
	e := fakeEntra(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"entra-secret-token","token_type":"Bearer"}`))
	})
	creds, err := e.Exchange(context.Background(), azureOIDCToken(), azureTarget())
	if err == nil {
		t.Fatalf("a token with no lifetime was accepted: %v", creds)
	}
	if strings.Contains(err.Error(), "entra-secret-token") {
		t.Errorf("error repeats the access token: %v", err)
	}
}

func TestAzureRejectsSigV4WithBridgeGuidance(t *testing.T) {
	// The AWS-EC2 -> Azure gap: Azure accepts only RS256 OIDC, never SigV4.
	e := NewAzureExchanger()
	sigv4 := &core.SourceToken{Kind: core.AWSSigV4, Value: `{"url":"x"}`}
	_, err := e.Exchange(context.Background(), sigv4, azureTarget())
	if !errors.Is(err, core.ErrNoFirstClassPath) {
		t.Fatalf("err = %v, want ErrNoFirstClassPath", err)
	}
	msg := strings.ToLower(err.Error())
	// Cognito is no longer the advice: AWS vends a real OIDC JWT via sts:GetWebIdentityToken once outbound identity federation is enabled.
	for _, want := range []string{"outbound identity federation", "getwebidentitytoken", "irsa", "oidc"} {
		if !strings.Contains(msg, want) {
			t.Errorf("gap message should mention %q bridge option; got %q", want, err.Error())
		}
	}
}
