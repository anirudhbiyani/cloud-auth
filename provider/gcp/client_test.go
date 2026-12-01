package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/providerkit"
)

// A fake GCP.

type fakeGCP struct {
	t       *testing.T
	mux     *http.ServeMux
	server  *httptest.Server
	calls   atomic.Int32
	lastReq map[string]any
}

func newFakeGCP(t *testing.T) *fakeGCP {
	t.Helper()
	f := &fakeGCP{t: t, mux: http.NewServeMux()}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			if len(raw) > 0 {
				var decoded map[string]any
				_ = json.Unmarshal(raw, &decoded)
				f.lastReq = decoded
			}
		}
		f.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGCP) handle(pattern string, fn http.HandlerFunc) { f.mux.HandleFunc(pattern, fn) }

func (f *fakeGCP) json(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		f.t.Fatalf("encode: %v", err)
	}
}

// client returns a restClient pointed at the fake, with a static token so no real credential resolution happens.
func (f *fakeGCP) client(t *testing.T) *restClient {
	t.Helper()
	base := f.server.URL
	clients, err := NewClients(context.Background(),
		WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test-token"})),
		WithEndpoints(base+"/v1"),
	)
	if err != nil {
		t.Fatalf("NewClients: %v", err)
	}
	c := clients.IAM.(*restClient)
	c.pollInterval = time.Millisecond // do not sleep a second per poll in tests
	return c
}

// A 404 must be recoverable as absence WITHOUT matching on strings.
func TestAPIErrorIsTypedNotFound(t *testing.T) {
	f := newFakeGCP(t)
	f.handle("/v1/projects/p/locations/global/workloadIdentityPools/missing", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{
				"code": 404, "status": "NOT_FOUND",
				"message": "Requested entity was not found.",
			},
		})
	})

	_, err := f.client(t).GetWorkloadIdentityPool(context.Background(),
		"projects/p/locations/global/workloadIdentityPools/missing")
	if err == nil {
		t.Fatal("want an error")
	}

	var apiErr *apiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error is not *apiError: %T", err)
	}
	if !apiErr.NotFound() {
		t.Error("NotFound() = false for a 404 NOT_FOUND")
	}
	if !providerkit.IsNotFound(err) {
		t.Error("isNotFoundError = false; the typed path did not fire")
	}
}

func TestAPIErrorDistinguishesPermissionFromAbsence(t *testing.T) {
	f := newFakeGCP(t)
	f.handle("/v1/projects/p/locations/global/workloadIdentityPools/denied", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{
				"code": 403, "status": "PERMISSION_DENIED",
				"message": "Permission iam.workloadIdentityPools.get denied.",
			},
		})
	})

	_, err := f.client(t).GetWorkloadIdentityPool(context.Background(),
		"projects/p/locations/global/workloadIdentityPools/denied")
	if err == nil {
		t.Fatal("want an error")
	}
	// This is the distinction the destructive-rollback fix depends on: a denied read is NOT evidence the pool is absent.
	if providerkit.IsNotFound(err) {
		t.Errorf("a 403 read as absence: %v", err)
	}
}

// Pool creation is a long-running operation.
func TestCreatePoolAwaitsTheOperation(t *testing.T) {
	f := newFakeGCP(t)
	const poolName = "projects/123/locations/global/workloadIdentityPools/ci"
	const opName = poolName + "/operations/op1"
	var polls atomic.Int32

	f.handle("/v1/projects/123/locations/global/workloadIdentityPools", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("workloadIdentityPoolId"); got != "ci" {
			t.Errorf("workloadIdentityPoolId = %q, want ci", got)
		}
		f.json(w, http.StatusOK, map[string]any{
			"name": opName,
			"done": false,
		})
	})
	f.handle("/v1/projects/123/locations/global/workloadIdentityPools/ci/operations/op1",
		func(w http.ResponseWriter, _ *http.Request) {
			// Pending twice, then done — the shape a real LRO has.
			if polls.Add(1) < 3 {
				f.json(w, http.StatusOK, map[string]any{"name": opName, "done": false})
				return
			}
			f.json(w, http.StatusOK, map[string]any{
				"name": opName,
				"done": true,
				"response": map[string]any{
					"name": poolName, "displayName": "CI pool", "state": "ACTIVE",
				},
			})
		})

	pool, err := f.client(t).CreateWorkloadIdentityPool(context.Background(),
		"projects/123/locations/global", "ci", &WorkloadIdentityPool{DisplayName: "CI pool"})
	if err != nil {
		t.Fatalf("CreateWorkloadIdentityPool: %v", err)
	}
	if polls.Load() < 3 {
		t.Errorf("polled %d times; the operation was not awaited to completion", polls.Load())
	}
	if pool.Name != poolName {
		t.Errorf("Name = %q, want %q", pool.Name, poolName)
	}
	if pool.State != "ACTIVE" {
		t.Errorf("State = %q, want ACTIVE", pool.State)
	}
}

// A failed operation must surface as an error, not as a successfully created resource with empty fields.
func TestAwaitSurfacesOperationFailure(t *testing.T) {
	f := newFakeGCP(t)
	f.handle("/v1/projects/123/locations/global/workloadIdentityPools", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{
			"done": true,
			"error": map[string]any{
				"code": 9, "status": "FAILED_PRECONDITION",
				"message": "the pool id is reserved by a recent soft-delete",
			},
		})
	})

	_, err := f.client(t).CreateWorkloadIdentityPool(context.Background(),
		"projects/123/locations/global", "ci", nil)
	if err == nil {
		t.Fatal("want an error from a failed operation")
	}
	if !strings.Contains(err.Error(), "soft-delete") {
		t.Errorf("error lost the cause: %v", err)
	}
}

// The etag read by GetIAMPolicy must be sent back, or two concurrent grants silently drop one — and on a service account, what gets dropped is access.
func TestSetIAMPolicySendsTheEtagBack(t *testing.T) {
	f := newFakeGCP(t)
	const resource = "projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com"

	f.handle("/v1/"+resource+":getIamPolicy", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{
			"version": 3,
			"etag":    "BwXhP0mQ1A0=",
			"bindings": []map[string]any{{
				"role":    "roles/iam.workloadIdentityUser",
				"members": []string{"principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/ci/*"},
			}},
		})
	})
	f.handle("/v1/"+resource+":setIamPolicy", func(w http.ResponseWriter, _ *http.Request) {
		f.json(w, http.StatusOK, map[string]any{"etag": "BwXhP0mQ1A0="})
	})

	c := f.client(t)
	ctx := context.Background()

	policy, err := c.GetIAMPolicy(ctx, resource)
	if err != nil {
		t.Fatalf("GetIAMPolicy: %v", err)
	}
	if policy.Etag != "BwXhP0mQ1A0=" {
		t.Fatalf("Etag = %q, want it carried through", policy.Etag)
	}
	if len(policy.Bindings) != 1 || policy.Bindings[0].Role != "roles/iam.workloadIdentityUser" {
		t.Fatalf("bindings not decoded: %+v", policy.Bindings)
	}

	if err := c.SetIAMPolicy(ctx, resource, policy); err != nil {
		t.Fatalf("SetIAMPolicy: %v", err)
	}
	sent, ok := f.lastReq["policy"].(map[string]any)
	if !ok {
		t.Fatalf("no policy in the request: %+v", f.lastReq)
	}
	if sent["etag"] != "BwXhP0mQ1A0=" {
		t.Errorf("etag = %v, want the one that was read (this is a blind overwrite otherwise)", sent["etag"])
	}
	// Version 3 or conditions on the existing policy are silently dropped.
	if v, _ := sent["version"].(float64); int(v) != policyVersion {
		t.Errorf("version = %v, want %d (a lower version discards conditional bindings)", sent["version"], policyVersion)
	}
}

// getIamPolicy must ASK for version 3, or the response omits conditions and the read-modify-write strips somebody else's condition.
func TestGetIAMPolicyRequestsVersion3(t *testing.T) {
	f := newFakeGCP(t)
	const resource = "projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com"
	// The generated client sends the option as the query parameter the API documents, not in the body.
	var asked string
	f.handle("/v1/"+resource+":getIamPolicy", func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query().Get("options.requestedPolicyVersion")
		f.json(w, http.StatusOK, map[string]any{"etag": "x"})
	})

	if _, err := f.client(t).GetIAMPolicy(context.Background(), resource); err != nil {
		t.Fatalf("GetIAMPolicy: %v", err)
	}
	if asked != fmt.Sprint(policyVersion) {
		t.Errorf("options.requestedPolicyVersion = %q, want %d", asked, policyVersion)
	}
}

// A transport failure must name where the call went without the query, which carries operator-supplied ids, and without the bearer token.
func TestTransportErrorNamesHostAndPathOnly(t *testing.T) {
	f := newFakeGCP(t)
	c := f.client(t)
	f.server.Close()

	_, err := c.CreateWorkloadIdentityPool(context.Background(), "projects/123/locations/global", "secret-pool-id", nil)
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "gcp: ") || !strings.Contains(msg, "/v1/projects/123/locations/global/workloadIdentityPools") {
		t.Errorf("error does not name the call: %v", err)
	}
	for _, leak := range []string{"secret-pool-id", "?", "test-token"} {
		if strings.Contains(msg, leak) {
			t.Errorf("error carries %q: %v", leak, err)
		}
	}
}

// An error body is diagnostics: a misdirected endpoint must not be able to stream without bound into memory or into the message.
func TestErrorBodyIsBounded(t *testing.T) {
	f := newFakeGCP(t)
	f.handle("/v1/projects/p/serviceAccounts/x", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(strings.Repeat("x", 3*maxResponseBytes)))
	})

	_, err := f.client(t).GetServiceAccount(context.Background(), "projects/p/serviceAccounts/x")
	if err == nil {
		t.Fatal("want an error")
	}
	if got := len(err.Error()); got > maxResponseBytes+1024 {
		t.Errorf("error is %d bytes; the body was not capped at %d", got, maxResponseBytes)
	}
}

// GCP's mapping limits, checked before the call.
func TestCheckAttributeMapping(t *testing.T) {
	many := map[string]string{"google.subject": "assertion.sub"}
	for i := range maxAttributeMappings {
		many[fmt.Sprintf("attribute.k%d", i)] = "assertion.x"
	}

	huge := map[string]string{"google.subject": "assertion.sub"}
	huge["attribute.big"] = strings.Repeat("a", maxAttributeMappingBytes)

	for _, tc := range []struct {
		name    string
		mapping map[string]string
		errHas  string
	}{
		{"empty is left to the API", nil, ""},
		{"a normal mapping", map[string]string{
			"google.subject":       "assertion.sub",
			"attribute.repository": "assertion.repository",
		}, ""},
		{"too many mappings", many, "exceeds the limit of 50"},
		{"mapping too large", huge, "over the 8192-byte limit"},
		{"no google.subject", map[string]string{"attribute.repo": "assertion.repository"}, "must include google.subject"},
		{"literal subject over 127 bytes", map[string]string{
			"google.subject": `"` + strings.Repeat("x", maxMappedSubjectBytes+1) + `"`,
		}, "over the 127-byte limit"},
		{"a long expression is not a long value", map[string]string{
			"google.subject": "assertion.repository + '/' + assertion.ref + '/' + " + strings.Repeat("assertion.a + ", 20) + "assertion.b",
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAttributeMapping(tc.mapping)
			if tc.errHas == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want an error containing %q", tc.errHas)
			}
			if !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("error = %q, want it to contain %q", err, tc.errHas)
			}
		})
	}
}

// An over-limit mapping must be refused before the provider is created, not after.
func TestCreateProviderChecksMappingBeforeCalling(t *testing.T) {
	f := newFakeGCP(t)
	_, err := f.client(t).CreateWorkloadIdentityPoolProvider(context.Background(),
		"projects/123/locations/global/workloadIdentityPools/ci", "gh",
		&WorkloadIdentityPoolProvider{
			AttributeMapping: map[string]string{"attribute.repo": "assertion.repository"},
			OIDC:             &OIDCProviderConfig{IssuerURI: "https://token.actions.githubusercontent.com"},
		})
	if err == nil {
		t.Fatal("want an error for a mapping with no google.subject")
	}
	if f.calls.Load() != 0 {
		t.Errorf("the provider was created anyway (%d calls)", f.calls.Load())
	}
}

// Without credentials the provider must say so — and must not claim the feature is unimplemented, which is what "client not configured" used to mean.
func TestRequireClientsReportsCredentialFailure(t *testing.T) {
	p := New()
	p.resolveFailed = errors.New("google: could not find default credentials")

	err := p.requireClients(context.Background(), true, true)
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "no usable credentials") {
		t.Errorf("error = %q, want it to name the credential problem", err)
	}
	if !core.IsCategory(err, core.ErrCategoryValidation) {
		t.Errorf("category = %v", core.CategoryOf(err))
	}
}

func TestServiceAccountAndDeleteEndpoints(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP(t)
	const sa = "projects/p/serviceAccounts/x@p.iam.gserviceaccount.com"
	const pool = "projects/1/locations/global/workloadIdentityPools/pool"
	var deleted []string

	f.handle("/v1/projects/p/serviceAccounts", func(w http.ResponseWriter, r *http.Request) {
		f.json(w, 200, map[string]any{"name": sa, "email": "x@p.iam.gserviceaccount.com"})
	})
	f.handle("/v1/"+sa, func(w http.ResponseWriter, r *http.Request) {
		f.json(w, 200, map[string]any{"name": sa, "email": "x@p.iam.gserviceaccount.com"})
	})
	f.handle("/v1/"+pool, func(w http.ResponseWriter, r *http.Request) {
		deleted = append(deleted, "pool")
		f.json(w, 200, map[string]any{"name": pool + "/operations/1", "done": true})
	})
	f.handle("/v1/"+pool+"/providers/prov", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, "provider")
			f.json(w, 200, map[string]any{"name": pool + "/providers/prov/operations/1", "done": true})
			return
		}
		f.json(w, 200, map[string]any{"name": pool + "/providers/prov", "oidc": map[string]any{"issuerUri": "https://issuer"}})
	})
	c := f.client(t)

	if got, err := c.CreateServiceAccount(ctx, "p", "x", "X"); err != nil || got.Email == "" {
		t.Fatalf("CreateServiceAccount = %+v, %v", got, err)
	}
	if f.lastReq["accountId"] != "x" {
		t.Errorf("create body = %v", f.lastReq)
	}
	if got, err := c.GetServiceAccount(ctx, sa); err != nil || got.Email == "" {
		t.Errorf("GetServiceAccount = %+v, %v", got, err)
	}
	if got, err := c.GetWorkloadIdentityPoolProvider(ctx, pool+"/providers/prov"); err != nil || got == nil {
		t.Errorf("GetWorkloadIdentityPoolProvider = %+v, %v", got, err)
	}
	for _, del := range []func() error{
		func() error { return c.DeleteWorkloadIdentityPoolProvider(ctx, pool+"/providers/prov") },
		func() error { return c.DeleteWorkloadIdentityPool(ctx, pool) },
	} {
		if err := del(); err != nil {
			t.Fatal(err)
		}
	}
	if len(deleted) != 2 {
		t.Errorf("deleted %v, want provider and pool", deleted)
	}
}

func TestListingFollowsPageTokens(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP(t)
	const parent = "projects/1/locations/global"
	f.handle("/v1/"+parent+"/workloadIdentityPools/a/providers", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			f.json(w, 200, map[string]any{"workloadIdentityPoolProviders": []map[string]any{{"name": "p1"}}, "nextPageToken": "t2"})
			return
		}
		f.json(w, 200, map[string]any{"workloadIdentityPoolProviders": []map[string]any{{"name": "p2"}}})
	})
	c := f.client(t)

	provs, err := c.ListWorkloadIdentityPoolProviders(ctx, parent+"/workloadIdentityPools/a")
	if err != nil || len(provs) != 2 {
		t.Fatalf("providers = %v, %v; want both pages", provs, err)
	}
}

// GCP's rate quotas.

type staticToken struct{}

func (staticToken) Token() (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "t", Expiry: time.Now().Add(time.Hour)}, nil
}

// GCP answers every exhausted quota with RESOURCE_EXHAUSTED, so the raw error sends an operator to check storage or CPU.
func TestQuotaErrorsNameTheQuota(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		code    string
		wantHas string
	}{
		{"429 on a workload identity write", http.StatusTooManyRequests, "RESOURCE_EXHAUSTED",
			"workload identity writes are capped at 60"},
		{"RESOURCE_EXHAUSTED without a 429", http.StatusForbidden, "RESOURCE_EXHAUSTED",
			"workload identity writes are capped at 60"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
					"code": tc.status, "message": "Quota exceeded.", "status": tc.code,
				}})
			}))
			defer srv.Close()

			clients, err := NewClients(context.Background(),
				WithTokenSource(staticToken{}),
				WithEndpoints(srv.URL))
			if err != nil {
				t.Fatalf("NewClients: %v", err)
			}
			c := clients.Workload.(*restClient)
			c.sleep = func(context.Context, time.Duration) error { return nil }

			_, err = c.GetWorkloadIdentityPool(context.Background(),
				"projects/1/locations/global/workloadIdentityPools/p")
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), tc.wantHas) {
				t.Errorf("error does not name the quota: %v", err)
			}

			var apiErr *apiError
			if !errors.As(err, &apiErr) || !apiErr.RateLimited() {
				t.Errorf("RateLimited() is false for %s", tc.code)
			}
		})
	}
}

// A non-quota error must not be annotated: telling someone about a rate limit when they have a permissions problem is worse than saying nothing.
func TestNonQuotaErrorsAreNotAnnotated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
			"code": 403, "message": "Permission denied.", "status": "PERMISSION_DENIED",
		}})
	}))
	defer srv.Close()

	clients, _ := NewClients(context.Background(),
		WithTokenSource(staticToken{}), WithEndpoints(srv.URL))
	_, err := clients.Workload.GetWorkloadIdentityPool(context.Background(),
		"projects/1/locations/global/workloadIdentityPools/p")
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "capped at") {
		t.Errorf("a permissions failure was annotated as a quota problem: %v", err)
	}
}

// Writes are serialized and paced.
func TestWorkloadIdentityWritesArePaced(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "p"})
			return
		}
		n := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if n <= old || maxInFlight.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "op", "done": true,
			"response": map[string]any{"name": "projects/1/locations/global/workloadIdentityPools/p"},
		})
	}))
	defer srv.Close()

	clients, _ := NewClients(context.Background(),
		WithTokenSource(staticToken{}), WithEndpoints(srv.URL))
	c := clients.Workload.(*restClient)

	var waited []time.Duration
	var mu sync.Mutex
	c.sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		waited = append(waited, d)
		mu.Unlock()
		return nil
	}

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := c.CreateWorkloadIdentityPool(context.Background(),
				"projects/1/locations/global", "pool", &WorkloadIdentityPool{DisplayName: "p"})
			if err != nil {
				t.Errorf("CreateWorkloadIdentityPool: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if got := maxInFlight.Load(); got > 1 {
		t.Errorf("%d writes were in flight at once; they must be serialized against the "+
			"60-per-minute project quota", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(waited) == 0 {
		t.Error("no pacing delay was applied between writes")
	}
	for _, d := range waited {
		if d > time.Minute/wifWritesPerMinute {
			t.Errorf("waited %s, longer than the %s interval", d, time.Minute/wifWritesPerMinute)
		}
	}
}

// An API can echo a request back; what it says goes into an error scrubbed and bounded.
func TestAPIErrorMessageIsRedactedAndBounded(t *testing.T) {
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOm9yZy9yZXBvIn0.c2lnbmF0dXJlLW1hdGVyaWFsLXRoYXQtaXMtc2VjcmV0"
	for _, raw := range []string{
		`{"error":{"code":400,"message":"bad assertion ` + jwt + `","status":"INVALID_ARGUMENT"}}`,
		"<html>" + jwt + strings.Repeat("x ", 4000) + "</html>",
	} {
		msg := parseAPIError(400, []byte(raw), "r").Error()
		if strings.Contains(msg, "c2lnbmF0dXJl") {
			t.Errorf("the token survived into the error: %.80s", msg)
		}
		if len(msg) > 700 {
			t.Errorf("error is %d bytes", len(msg))
		}
	}
}
