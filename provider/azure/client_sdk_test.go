package azure

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/internal/providerkit"
)

// What the SDKs must not be allowed to change: where a token can be sent, how errors classify and read, and how long a failing call can run.

// strangerServer is a second host. Nothing may ever be sent to it.
func strangerServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("the bearer token reached another host")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":[{"id":"planted","name":"planted"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// The Graph nextLink is requested through the SDK, so the guard is checked end to end and not only in nextPage.
func TestGraphListRefusesANextLinkOnAnotherHost(t *testing.T) {
	f := newFakeAzure(t)
	stranger, strangerCalls := strangerServer(t)
	f.handle("/v1.0/applications", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{
			"value":           []map[string]any{{"id": "a"}},
			"@odata.nextLink": stranger.URL + "/v1.0/applications?page=2",
		})
	})

	apps, err := f.client(t).ListApplications(context.Background())
	if err == nil {
		t.Fatalf("a nextLink to another host was followed: %+v", apps)
	}
	if !strings.Contains(err.Error(), "refusing a nextLink") {
		t.Errorf("error = %v", err)
	}
	if n := strangerCalls.Load(); n != 0 {
		t.Errorf("%d requests reached the other host", n)
	}
}

// The ARM SDK's pager follows nextLink on its own; the transport is what stops it.
func TestARMListRefusesANextLinkOnAnotherHost(t *testing.T) {
	f := newFakeAzure(t)
	stranger, strangerCalls := strangerServer(t)
	f.handle(identityPath("/federatedIdentityCredentials"), func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{
			"value":    []map[string]any{{"id": "cred-1", "name": "aks"}},
			"nextLink": stranger.URL + identityPath("/federatedIdentityCredentials") + "?page=2",
		})
	})

	got, err := f.client(t).ListManagedIdentityFederatedCredentials(context.Background(), testSub, testRG, testMI)
	if err == nil {
		t.Fatalf("a nextLink to another host was followed: %+v", got)
	}
	if !strings.Contains(err.Error(), "refusing a nextLink") {
		t.Errorf("error = %v", err)
	}
	if n := strangerCalls.Load(); n != 0 {
		t.Errorf("%d requests reached the other host", n)
	}
	// The refusal is final: the SDK's retry policy must not send it again.
	if n := f.calls.Load(); n != 1 {
		t.Errorf("made %d requests, want 1", n)
	}
}

// A server that always has one more page must not hold a listing open forever.
func TestARMListStopsAtThePageCap(t *testing.T) {
	f := newFakeAzure(t)
	path := identityPath("/federatedIdentityCredentials")
	f.handle(path, func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{"value": []any{}, "nextLink": f.server.URL + path + "?again=1"})
	})

	_, err := f.client(t).ListManagedIdentityFederatedCredentials(context.Background(), testSub, testRG, testMI)
	if err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Fatalf("err = %v, want the page cap", err)
	}
	if n := int(f.calls.Load()); n != maxPages {
		t.Errorf("made %d requests, want %d", n, maxPages)
	}
}

// ARM pages are all returned, on the listings that used to read only the first.
func TestARMListFollowsPaging(t *testing.T) {
	f := newFakeAzure(t)
	path := identityPath("/federatedIdentityCredentials")
	f.handle(path, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			f.json(w, http.StatusOK, map[string]any{"value": []map[string]any{{"id": "2", "name": "second"}}})
			return
		}
		f.json(w, http.StatusOK, map[string]any{
			"value":    []map[string]any{{"id": "1", "name": "first"}},
			"nextLink": f.server.URL + path + "?page=2",
		})
	})

	got, err := f.client(t).ListManagedIdentityFederatedCredentials(context.Background(), testSub, testRG, testMI)
	if err != nil {
		t.Fatalf("ListManagedIdentityFederatedCredentials: %v", err)
	}
	if len(got) != 2 || got[1].Name != "second" {
		t.Errorf("got %+v, want both pages", got)
	}
}

// The provider's create-or-update and rollback decisions read these classifications off whatever the SDKs return.
func TestSDKErrorsKeepTheirClassification(t *testing.T) {
	const secretQuery = "principal-in-the-query"

	for _, tc := range []struct {
		name         string
		status       int
		contentType  string
		body         string
		wantNotFound bool
		wantConflict bool
		wantText     string
	}{
		{
			name: "not found", status: http.StatusNotFound, contentType: "application/json",
			body:         `{"error":{"code":"Request_ResourceNotFound","message":"Resource 'thing' does not exist."}}`,
			wantNotFound: true,
			wantText:     "azure: Request_ResourceNotFound on thing: Resource 'thing' does not exist.",
		},
		{
			name: "forbidden", status: http.StatusForbidden, contentType: "application/json",
			body:     `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges."}}`,
			wantText: "azure: Authorization_RequestDenied on thing: Insufficient privileges.",
		},
		{
			name: "conflict", status: http.StatusConflict, contentType: "application/json",
			body:         `{"error":{"code":"Conflict","message":"Another object with the same value exists."}}`,
			wantConflict: true,
			wantText:     "azure: Conflict on thing: Another object with the same value exists.",
		},
		{
			// A gateway in front of the API answers in HTML; absence must still read as absence.
			name: "not found without a JSON body", status: http.StatusNotFound, contentType: "text/html",
			body:         "<html>no such page</html>",
			wantNotFound: true,
			wantText:     "azure: Not Found on thing: <html>no such page</html>",
		},
		{
			name: "not found with no body", status: http.StatusNotFound,
			wantNotFound: true,
			wantText:     "azure: Not Found on thing: Not Found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAzure(t)
			f.handle("/", func(w http.ResponseWriter, _ *http.Request) {
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			c := f.client(t)
			ctx := context.Background()

			_, graphErr := c.GetApplication(ctx, "thing")
			_, armErr := c.GetManagedIdentity(ctx, testSub, testRG, "thing")
			_, listErr := c.ListRoleAssignments(ctx, "/subscriptions/"+testSub, secretQuery)

			for surface, err := range map[string]error{"graph": graphErr, "arm": armErr} {
				if err == nil {
					t.Fatalf("%s: want an error", surface)
				}
				var apiErr *apiError
				if !errors.As(err, &apiErr) {
					t.Fatalf("%s: not an *apiError: %T %v", surface, err, err)
				}
				if apiErr.StatusCode != tc.status {
					t.Errorf("%s: StatusCode = %d, want %d", surface, apiErr.StatusCode, tc.status)
				}
				if got := providerkit.IsNotFound(err); got != tc.wantNotFound {
					t.Errorf("%s: isNotFoundError = %v, want %v (%v)", surface, got, tc.wantNotFound, err)
				}
				if got := apiErr.Conflict(); got != tc.wantConflict {
					t.Errorf("%s: Conflict = %v, want %v", surface, got, tc.wantConflict)
				}
				if err.Error() != tc.wantText {
					t.Errorf("%s: error = %q, want %q", surface, err, tc.wantText)
				}
			}

			// The SDKs' own error text carries the request URL and the whole body; ours must carry neither the token nor the query.
			for _, err := range []error{graphErr, armErr, listErr} {
				if err == nil {
					t.Fatal("want an error")
				}
				if strings.Contains(err.Error(), "test-token") || strings.Contains(err.Error(), secretQuery) {
					t.Errorf("error leaks the token or the query: %v", err)
				}
			}
		})
	}
}

// An error body is diagnostics: it is cut to errorBodyLimit however much the server sends.
func TestSDKErrorBodiesAreBounded(t *testing.T) {
	f := newFakeAzure(t)
	f.handle("/", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"code": "BadRequest", "message": strings.Repeat("x", 100_000)},
		})
	})
	c := f.client(t)

	_, graphErr := c.GetApplication(context.Background(), "thing")
	_, armErr := c.GetManagedIdentity(context.Background(), testSub, testRG, "thing")
	for surface, err := range map[string]error{"graph": graphErr, "arm": armErr} {
		if err == nil {
			t.Fatalf("%s: want an error", surface)
		}
		if len(err.Error()) > errorBodyLimit+200 {
			t.Errorf("%s: error is %d bytes long", surface, len(err.Error()))
		}
	}
}

// A 409 on a federated-credential create — Azure's answer to a concurrent create on the same identity — comes back as a conflict, not swallowed and not retried.
func TestFICCreateConflictIsReportedOnce(t *testing.T) {
	f := newFakeAzure(t)
	const appID = "00000000-0000-0000-0000-000000000000"
	var graphPosts, armPuts atomic.Int32
	conflict := map[string]any{"error": map[string]any{"code": "ConcurrentFederatedIdentityCredentialsWritesForSingleManagedIdentity", "message": "Too many writes."}}

	f.handle("/v1.0/applications/"+appID+"/federatedIdentityCredentials", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			graphPosts.Add(1)
			f.json(w, http.StatusConflict, conflict)
			return
		}
		f.json(w, http.StatusOK, map[string]any{"value": []any{}})
	})
	f.handle(identityPath("/federatedIdentityCredentials"), func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{"value": []any{}})
	})
	f.handle(identityPath("/federatedIdentityCredentials/aks"), func(w http.ResponseWriter, _ *http.Request) {
		armPuts.Add(1)
		f.json(w, http.StatusConflict, conflict)
	})

	c := f.client(t)
	_, graphErr := c.CreateFederatedIdentityCredential(context.Background(), appID, micred("aks"))
	_, armErr := c.CreateManagedIdentityFederatedCredential(context.Background(), testSub, testRG, testMI, micred("aks"))

	for surface, err := range map[string]error{"graph": graphErr, "arm": armErr} {
		var apiErr *apiError
		if !errors.As(err, &apiErr) || !apiErr.Conflict() {
			t.Errorf("%s: err = %v, want a conflict", surface, err)
		}
	}
	if graphPosts.Load() != 1 || armPuts.Load() != 1 {
		t.Errorf("creates sent: graph %d, arm %d; want one each", graphPosts.Load(), armPuts.Load())
	}
}

// The SDKs retry throttling and transient failures themselves. That must end, and must not repeat a write the server may already have performed.
func TestSDKRetriesAreBounded(t *testing.T) {
	// answer fails every request with status, asking for an immediate retry so the test does not wait out a backoff.
	answer := func(f *fakeAzure, status int) {
		f.handle("/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "0")
			w.Header().Set("Retry-After-Ms", "1")
			f.json(w, status, map[string]any{"error": map[string]any{"code": "Busy", "message": "try later"}})
		})
	}
	ctx := context.Background()

	t.Run("a throttled Graph read is retried a fixed number of times", func(t *testing.T) {
		f := newFakeAzure(t)
		answer(f, http.StatusTooManyRequests)
		if _, err := f.client(t).GetApplication(ctx, "app"); err == nil {
			t.Fatal("want an error")
		}
		if n := int(f.calls.Load()); n != 1+sdkMaxRetries {
			t.Errorf("made %d requests, want %d", n, 1+sdkMaxRetries)
		}
	})

	t.Run("a throttled ARM read is retried a fixed number of times", func(t *testing.T) {
		f := newFakeAzure(t)
		answer(f, http.StatusTooManyRequests)
		if _, err := f.client(t).GetManagedIdentity(ctx, testSub, testRG, testMI); err == nil {
			t.Fatal("want an error")
		}
		if n := int(f.calls.Load()); n != 1+sdkMaxRetries {
			t.Errorf("made %d requests, want %d", n, 1+sdkMaxRetries)
		}
	})

	// A 504 can arrive after Graph created the application; sending the POST again would create a second one.
	t.Run("a Graph create that may have happened is not repeated", func(t *testing.T) {
		f := newFakeAzure(t)
		answer(f, http.StatusGatewayTimeout)
		if _, err := f.client(t).CreateApplication(ctx, &Application{DisplayName: "x"}); err == nil {
			t.Fatal("want an error")
		}
		if n := f.calls.Load(); n != 1 {
			t.Errorf("made %d requests, want 1", n)
		}
	})

	t.Run("a non-retryable answer is not retried", func(t *testing.T) {
		f := newFakeAzure(t)
		answer(f, http.StatusForbidden)
		c := f.client(t)
		_, _ = c.GetApplication(ctx, "app")
		_, _ = c.GetManagedIdentity(ctx, testSub, testRG, testMI)
		if n := f.calls.Load(); n != 2 {
			t.Errorf("made %d requests, want one per call", n)
		}
	})
}

// roundTripFunc is an http.RoundTripper from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// Neither SDK may put the bearer token on a plain-HTTP connection to anything but this machine.
func TestTokenIsNotSentOverPlainHTTP(t *testing.T) {
	clients, err := NewClients(context.Background(),
		WithCredential(staticCredential{token: "test-token"}),
		WithClientEndpoints("http://graph.example.test/v1.0", "http://arm.example.test"),
	)
	if err != nil {
		t.Fatalf("NewClients: %v", err)
	}
	c := clients.Graph.(*restClient)
	c.http = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("the token was sent to %s", r.URL.Host)
		}
		return nil, errors.New("no network in tests")
	})}

	if _, err := c.GetApplication(context.Background(), "app"); err == nil {
		t.Error("Graph: want a refusal")
	}
	if _, err := c.GetManagedIdentity(context.Background(), testSub, testRG, testMI); err == nil {
		t.Error("ARM: want a refusal")
	}
}

// A transport failure names scheme, host and path only, and is not retried: an unreachable endpoint should fail at once.
func TestTransportErrorsAreRedactedAndImmediate(t *testing.T) {
	f := newFakeAzure(t)
	c := f.client(t)
	var attempts atomic.Int32
	c.http = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, errors.New("connection refused")
	})}

	_, err := c.ListRoleAssignments(context.Background(), "/subscriptions/"+testSub, "principal-in-the-query")
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "principal-in-the-query") || strings.Contains(err.Error(), "api-version") {
		t.Errorf("the query survived into the error: %v", err)
	}
	if !strings.Contains(err.Error(), "azure: GET "+f.server.URL+"/subscriptions/"+testSub) {
		t.Errorf("error does not name the endpoint: %v", err)
	}
	if _, err := c.FindServicePrincipalByAppID(context.Background(), "app-in-the-query"); err == nil ||
		strings.Contains(err.Error(), "app-in-the-query") {
		t.Errorf("Graph error = %v", err)
	}
	if n := attempts.Load(); n != 2 {
		t.Errorf("made %d attempts, want one per call", n)
	}
}

// A redirect is refused, as it was before the SDKs: the HTTP client under them never follows one.
func TestRedirectsAreStillRefused(t *testing.T) {
	f := newFakeAzure(t)
	stranger, strangerCalls := strangerServer(t)
	f.handle("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, stranger.URL+r.URL.Path, http.StatusFound)
	})
	c := f.client(t)

	if _, err := c.GetApplication(context.Background(), "app"); err == nil {
		t.Error("Graph followed a redirect")
	}
	if _, err := c.GetManagedIdentity(context.Background(), testSub, testRG, testMI); err == nil {
		t.Error("ARM followed a redirect")
	}
	if n := strangerCalls.Load(); n != 0 {
		t.Errorf("%d requests reached the redirect target", n)
	}
}

// The fields the provider reads survive the trip to Graph and back.
func TestGraphModelsRoundTrip(t *testing.T) {
	f := newFakeAzure(t)
	const appID = "00000000-0000-0000-0000-000000000000"
	f.handle("/v1.0/applications", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusCreated, map[string]any{
			"id": "obj", "appId": "app", "displayName": "d", "signInAudience": "AzureADMyOrg", "tags": []string{"t1"},
		})
	})
	f.handle("/v1.0/applications/"+appID+"/federatedIdentityCredentials", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			f.json(w, http.StatusOK, map[string]any{"value": []any{}})
			return
		}
		f.json(w, http.StatusCreated, map[string]any{
			"id": "fic", "name": "gh", "issuer": "https://issuer", "subject": "sub",
			"audiences": []string{"aud"}, "description": "why",
		})
	})
	c := f.client(t)
	ctx := context.Background()

	app, err := c.CreateApplication(ctx, &Application{ID: "ignored", DisplayName: "d", Tags: []string{"t1"}})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}
	if app.ID != "obj" || app.AppID != "app" || app.DisplayName != "d" || app.SignInAudience != "AzureADMyOrg" || len(app.Tags) != 1 {
		t.Errorf("application = %+v", app)
	}
	sent := f.lastJSON()
	if sent["displayName"] != "d" || sent["tags"] == nil {
		t.Errorf("create body = %s", f.body())
	}
	if _, has := sent["id"]; has {
		t.Errorf("the id is the server's to assign: %s", f.body())
	}

	cred, err := c.CreateFederatedIdentityCredential(ctx, appID, &FederatedIdentityCredential{
		ID: "ignored", Name: "gh", Issuer: "https://issuer", Subject: "sub", Audiences: []string{"aud"}, Description: "why",
	})
	if err != nil {
		t.Fatalf("CreateFederatedIdentityCredential: %v", err)
	}
	if cred.ID != "fic" || cred.Name != "gh" || cred.Issuer != "https://issuer" || cred.Subject != "sub" ||
		len(cred.Audiences) != 1 || cred.Description != "why" {
		t.Errorf("credential = %+v", cred)
	}
	sent = f.lastJSON()
	for _, field := range []string{"name", "issuer", "subject", "audiences", "description"} {
		if sent[field] == nil {
			t.Errorf("%s missing from the create body: %s", field, f.body())
		}
	}
	if _, has := sent["id"]; has {
		t.Errorf("the id is the server's to assign: %s", f.body())
	}
}
