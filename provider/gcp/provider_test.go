package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/providerkit"
)

// recordingWIF answers existence probes however the test wants and records every destructive call.
type recordingWIF struct {
	// WorkloadIdentityClient is embedded so this fake keeps compiling when the interface gains a method it does not care about — this file is about rollback, not enumeration, and an unimplemented method it never calls should not make it a compile error.
	WorkloadIdentityClient

	poolGetErr       error
	providerGetErr   error
	createProvErr    error
	deleteErr        error
	onCreateProv     func() // runs inside the provider create, e.g. to cancel the caller's context
	deleteCtxErr     error  // the context error the pool delete saw
	deletedPools     []string
	deletedProviders []string

	liveProvider *WorkloadIdentityPoolProvider   // what an existence probe returns; empty when nil
	remaining    []*WorkloadIdentityPoolProvider // the pool's other providers, as Delete lists them
}

func (r *recordingWIF) ListWorkloadIdentityPoolProviders(context.Context, string) ([]*WorkloadIdentityPoolProvider, error) {
	return r.remaining, nil
}

func (r *recordingWIF) GetWorkloadIdentityPool(context.Context, string) (*WorkloadIdentityPool, error) {
	return &WorkloadIdentityPool{}, r.poolGetErr
}
func (r *recordingWIF) CreateWorkloadIdentityPool(context.Context, string, string, *WorkloadIdentityPool) (*WorkloadIdentityPool, error) {
	return &WorkloadIdentityPool{}, nil
}
func (r *recordingWIF) DeleteWorkloadIdentityPool(ctx context.Context, name string) error {
	r.deletedPools = append(r.deletedPools, name)
	r.deleteCtxErr = ctx.Err()
	return r.deleteErr
}
func (r *recordingWIF) GetWorkloadIdentityPoolProvider(context.Context, string) (*WorkloadIdentityPoolProvider, error) {
	if r.liveProvider != nil {
		return r.liveProvider, r.providerGetErr
	}
	return &WorkloadIdentityPoolProvider{}, r.providerGetErr
}
func (r *recordingWIF) CreateWorkloadIdentityPoolProvider(context.Context, string, string, *WorkloadIdentityPoolProvider) (*WorkloadIdentityPoolProvider, error) {
	if r.onCreateProv != nil {
		r.onCreateProv()
	}
	return nil, r.createProvErr
}
func (r *recordingWIF) DeleteWorkloadIdentityPoolProvider(_ context.Context, name string) error {
	r.deletedProviders = append(r.deletedProviders, name)
	return nil
}

// setupIAM covers the two policy calls Setup makes.
type setupIAM struct {
	IAMClient
	policy *IAMPolicy
	setErr error
	set    *IAMPolicy // the last policy written
}

func (s *setupIAM) GetIAMPolicy(context.Context, string) (*IAMPolicy, error) { return s.policy, nil }
func (s *setupIAM) SetIAMPolicy(_ context.Context, _ string, p *IAMPolicy) error {
	s.set = p
	return s.setErr
}

func scopedSpec() *core.GCPWorkloadIdentityPoolSpec {
	return &core.GCPWorkloadIdentityPoolSpec{
		ProjectID:           "proj",
		ProjectNumber:       "123456789012",
		PoolID:              "prod-pool",
		ProviderID:          "gh",
		ProviderType:        "oidc",
		OIDCIssuerURL:       "https://token.actions.githubusercontent.com",
		ServiceAccountEmail: "deployer@proj.iam.gserviceaccount.com",
		AttributeCondition:  `assertion.repository == "myorg/myrepo"`,
		SubjectScope:        "repo:myorg/myrepo:ref:refs/heads/main",
	}
}

// A pool that already existed must survive a later failure.
func TestRollbackLeavesAPreexistingPool(t *testing.T) {
	wif := &recordingWIF{
		// The pool is visible, so this run does not create it.
		providerGetErr: core.ErrNotFound("resource", "x"),
		createProvErr:  errors.New("provider create failed"),
	}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))

	_, err := p.Setup(context.Background(), scopedSpec(), core.SetupOptions{})
	if err == nil {
		t.Fatal("want the create failure to surface")
	}
	if len(wif.deletedPools) != 0 {
		t.Fatalf("deleted a pool this run did not create: %v", wif.deletedPools)
	}
	if !strings.Contains(err.Error(), "failed to create workload identity provider") {
		t.Errorf("unexpected error: %v", err)
	}
}

// A caller that cancels mid-setup must not orphan the pool this run created: the rollback runs on a detached context.
func TestPoolRollbackSurvivesACancelledCaller(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wif := &recordingWIF{
		poolGetErr:     notFound,
		providerGetErr: notFound,
		createProvErr:  context.Canceled,
		onCreateProv:   cancel,
	}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))

	if _, err := p.Setup(ctx, scopedSpec(), core.SetupOptions{}); err == nil {
		t.Fatal("want the create failure to surface")
	}
	if len(wif.deletedPools) != 1 {
		t.Fatalf("deleted pools = %v, want the one this run created", wif.deletedPools)
	}
	if wif.deleteCtxErr != nil {
		t.Errorf("the pool delete ran on a dead context: %v", wif.deleteCtxErr)
	}
}

// A rollback that itself fails must say so.
func TestFailedRollbackReportsTheOrphan(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	wif := &recordingWIF{
		poolGetErr:     notFound,
		providerGetErr: notFound,
		createProvErr:  errors.New("provider create failed"),
		deleteErr:      errors.New("delete denied"),
	}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))

	_, err := p.Setup(context.Background(), scopedSpec(), core.SetupOptions{})
	if err == nil {
		t.Fatal("want an error")
	}
	var rb *core.RollbackError
	if !errors.As(err, &rb) {
		t.Fatalf("want a RollbackError naming the orphan, got %T: %v", err, err)
	}
	if len(rb.OrphanedResources) != 1 {
		t.Errorf("orphaned resources = %v, want the pool it could not delete", rb.OrphanedResources)
	}
}

// The legitimate case: the probe says clearly that the pool was absent, this run created it, and then the provider create failed — so the pool it created is its to clean up.
func TestRollbackRemovesAPoolItDidCreate(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	wif := &recordingWIF{
		poolGetErr:     notFound,
		providerGetErr: notFound,
		createProvErr:  errors.New("provider create failed"),
	}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))

	if _, err := p.Setup(context.Background(), scopedSpec(), core.SetupOptions{}); err == nil {
		t.Fatal("want the create failure to surface")
	}
	if len(wif.deletedPools) != 1 {
		t.Fatalf("a pool created by this run should be rolled back; deletions = %v", wif.deletedPools)
	}
}

// A live run had the binding refused after pool and provider were created, and left both ACTIVE: the last step failing must unwind the earlier ones.
func TestRollbackWhenTheBindingIsRefused(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	wif := &recordingWIF{poolGetErr: notFound, providerGetErr: notFound}
	iam := &setupIAM{policy: &IAMPolicy{}, setErr: errors.New("INVALID_ARGUMENT: invalid principalSet member")}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(iam))

	_, err := p.Setup(context.Background(), scopedSpec(), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "failed to set service account IAM policy") {
		t.Fatalf("want the binding failure to surface, got %v", err)
	}
	if len(wif.deletedProviders) != 1 {
		t.Errorf("the provider this run created should be rolled back; deletions = %v", wif.deletedProviders)
	}
	if len(wif.deletedPools) != 1 {
		t.Errorf("the pool this run created should be rolled back; deletions = %v", wif.deletedPools)
	}
}

// Delete must take the impersonation binding with it: a live run left principal://…/<pool>/subject/… members on the service account after the pool was gone, and a soft-deleted pool can be undeleted.
func TestDeleteRevokesImpersonation(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/prod-pool"
	iam := &setupIAM{policy: &IAMPolicy{Bindings: []*IAMBinding{
		{Role: "roles/iam.workloadIdentityUser", Members: []string{
			"principal://iam.googleapis.com/" + pool + "/subject/repo:myorg/myrepo:ref:refs/heads/main",
			"principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/other/*",
		}},
		{Role: "roles/viewer", Members: []string{"user:someone@example.com"}},
	}}}
	p := New(WithWorkloadIdentityClient(&recordingWIF{}), WithIAMClient(iam))

	ref := core.MechanismRef{Type: core.MechanismGCPWorkloadIdentityPool, Owned: true, ResourceIDs: map[string]string{
		"pool_name": pool, "provider_name": pool + "/providers/gh",
		"project_id": "proj", "service_account_email": "deployer@proj.iam.gserviceaccount.com",
	}}
	if err := p.Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if iam.set == nil {
		t.Fatal("the policy was not rewritten")
	}
	var wiu []string
	for _, b := range iam.set.Bindings {
		if b.Role == "roles/iam.workloadIdentityUser" {
			wiu = b.Members
		}
	}
	if len(wiu) != 1 || !strings.Contains(wiu[0], "/other/") {
		t.Errorf("workloadIdentityUser members = %v; only this pool's member should be gone", wiu)
	}
	if len(iam.set.Bindings) != 2 {
		t.Errorf("bindings = %d, want the other pool's and the viewer binding kept", len(iam.set.Bindings))
	}
}

// Success must not roll anything back.
func TestNoRollbackOnSuccess(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	wif := &recordingWIF{poolGetErr: notFound, providerGetErr: notFound}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))

	if _, err := p.Setup(context.Background(), scopedSpec(), core.SetupOptions{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if len(wif.deletedPools) != 0 {
		t.Errorf("deleted a pool on the success path: %v", wif.deletedPools)
	}
}

// One pool serves a whole cluster. Deleting one ServiceAccount's mechanism must leave the pool and every other mechanism's member alone.
func TestDeleteLeavesASharedPoolAndOtherMembers(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/k8s-prod"
	mine := "principal://iam.googleapis.com/" + pool + "/subject/system:serviceaccount:ns:a"
	theirs := "principal://iam.googleapis.com/" + pool + "/subject/system:serviceaccount:ns:b"
	iam := &setupIAM{policy: &IAMPolicy{Bindings: []*IAMBinding{
		{Role: "roles/iam.workloadIdentityUser", Members: []string{mine, theirs}},
	}}}
	wif := &recordingWIF{remaining: []*WorkloadIdentityPoolProvider{{Name: pool + "/providers/ns-b", State: "ACTIVE"}}}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(iam))

	ref := core.MechanismRef{Type: core.MechanismGCPWorkloadIdentityPool, Owned: true, ResourceIDs: map[string]string{
		"pool_name": pool, "provider_name": pool + "/providers/ns-a",
		"project_id": "proj", "service_account_email": "sa@proj.iam.gserviceaccount.com",
		"created_pool": "true", "impersonation_member": mine,
	}}
	if err := p.Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(wif.deletedPools) != 0 {
		t.Errorf("deleted a pool another provider still uses: %v", wif.deletedPools)
	}
	if len(wif.deletedProviders) != 1 || !strings.HasSuffix(wif.deletedProviders[0], "/ns-a") {
		t.Errorf("deleted providers = %v, want only ns-a", wif.deletedProviders)
	}
	if iam.set == nil || len(iam.set.Bindings) != 1 || len(iam.set.Bindings[0].Members) != 1 || iam.set.Bindings[0].Members[0] != theirs {
		t.Errorf("policy after Delete = %+v, want only the other mechanism's member kept", iam.set)
	}

	// Once the pool is empty, the mechanism that created it takes it down.
	wif.remaining = nil
	if err := p.Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(wif.deletedPools) != 1 {
		t.Errorf("deleted pools = %v, want the now-empty created pool", wif.deletedPools)
	}
}

// Reusing a provider that trusts a different issuer would bind the service account to someone else's workloads while reporting success.
func TestSetupRefusesAnExistingProviderThatDiffers(t *testing.T) {
	spec := scopedSpec()
	wif := &recordingWIF{liveProvider: &WorkloadIdentityPoolProvider{
		OIDC:               &OIDCProviderConfig{IssuerURI: "https://other-cluster.example"},
		AttributeCondition: spec.AttributeCondition,
	}}
	iam := &setupIAM{policy: &IAMPolicy{}}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(iam))

	_, err := p.Setup(context.Background(), spec, core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "differs from the spec") {
		t.Fatalf("Setup err = %v, want a conflict", err)
	}
	if iam.set != nil {
		t.Error("the service account was bound despite the conflict")
	}

	// The same provider, matching the spec, is reused.
	wif.liveProvider.OIDC.IssuerURI = spec.OIDCIssuerURL
	if _, err := p.Setup(context.Background(), spec, core.SetupOptions{}); err != nil {
		t.Fatalf("Setup with a matching provider: %v", err)
	}
}

// "404" inside a refusal's text (a project number, a resource name) is not absence.
func TestNotFoundIsTypedNotTextual(t *testing.T) {
	if providerkit.IsNotFound(errors.New("403 permission denied on projects/140400000000/serviceAccounts/x")) {
		t.Error("a 403 whose message contains 404 was treated as not-found")
	}
	if !providerkit.IsNotFound(&apiError{StatusCode: 404}) {
		t.Error("a typed 404 was not treated as not-found")
	}
}

// The first quoted literal survives a rewrite like `… || true`; the whole condition does not.
func TestAttributeConditionValidatorCatchesARewrite(t *testing.T) {
	const recorded = `assertion.sub == "system:serviceaccount:ns:a"`
	wif := &recordingWIF{liveProvider: &WorkloadIdentityPoolProvider{AttributeCondition: recorded + ` || true`}}
	v := attributeConditionUnchanged(wif, "p", recorded)

	if got := v.Validate(context.Background(), core.MechanismRef{}); got.Status != core.CheckStatusFailed {
		t.Errorf("status = %s, want failed for a widened condition", got.Status)
	}
	wif.liveProvider.AttributeCondition = recorded
	if got := v.Validate(context.Background(), core.MechanismRef{}); got.Status != core.CheckStatusPassed {
		t.Errorf("status = %s, want passed for the recorded condition", got.Status)
	}
}

type failingSAIAM struct{ setupIAM }

func (f *failingSAIAM) GetServiceAccount(context.Context, string) (*ServiceAccount, error) {
	return nil, core.ErrNotFound("service-account", "x")
}
func (f *failingSAIAM) CreateServiceAccount(context.Context, string, string, string) (*ServiceAccount, error) {
	return nil, errors.New("quota exceeded")
}

// A pool and provider created by this run must not outlive a failed service-account step.
func TestRollbackWhenTheServiceAccountCannotBeCreated(t *testing.T) {
	notFound := core.ErrNotFound("resource", "x")
	wif := &recordingWIF{poolGetErr: notFound, providerGetErr: notFound}
	spec := scopedSpec()
	spec.CreateServiceAccount = true
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&failingSAIAM{}))

	if _, err := p.Setup(context.Background(), spec, core.SetupOptions{}); err == nil {
		t.Fatal("want the service-account failure")
	}
	if len(wif.deletedProviders) != 1 || len(wif.deletedPools) != 1 {
		t.Errorf("deleted providers=%v pools=%v, want the created provider and pool rolled back", wif.deletedProviders, wif.deletedPools)
	}
}

// A ref is data: one whose provider_name points at another kind of resource must not become a DELETE of it.
func TestDeleteRefusesAForeignResourceName(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/prod-pool"
	wif := &recordingWIF{}
	p := New(WithWorkloadIdentityClient(wif), WithIAMClient(&setupIAM{policy: &IAMPolicy{}}))
	ref := core.MechanismRef{Type: core.MechanismGCPWorkloadIdentityPool, ResourceIDs: map[string]string{
		"pool_name": pool, "provider_name": "projects/proj/serviceAccounts/victim@proj.iam.gserviceaccount.com",
	}}
	if err := p.Delete(context.Background(), ref, core.DeleteOptions{}); err == nil {
		t.Error("Delete accepted a provider_name that is not a provider")
	}
	if len(wif.deletedProviders)+len(wif.deletedPools) != 0 {
		t.Errorf("Delete issued deletes: %v %v", wif.deletedProviders, wif.deletedPools)
	}
}

// A library must not panic on a supported call, and must not report a vacuous pass.

// unreachable returns a provider whose client resolution has already failed.
func unreachable() *Provider {
	p := New()
	p.resolveFailed = errors.New("test: credentials deliberately unavailable")
	return p
}

func TestNoExportedMethodPanicsWithoutClients(t *testing.T) {
	// A short deadline: some of these reach for real credentials, and a host without them can spend a long time in a resolver.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	ref := testRef()

	calls := map[string]func() error{
		"Setup": func() error {
			_, err := unreachable().Setup(ctx, unsupportedSpec{}, core.SetupOptions{})
			return err
		},
		"Delete": func() error {
			return unreachable().Delete(ctx, ref, core.DeleteOptions{})
		},
		"TrustPolicy": func() error {
			_, err := unreachable().TrustPolicy(ctx, ref)
			return err
		},
	}

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s panicked on an unconfigured provider: %v", name, r)
				}
			}()
			if err := call(); err == nil {
				t.Errorf("%s returned no error on an unconfigured provider", name)
			}
		})
	}
}

// Validate is separated out because its contract is the opposite of the others': an error is NOT required.
func TestValidateNeverReportsAVacuousPass(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Validate panicked on an unconfigured provider: %v", r)
		}
	}()

	report, err := unreachable().Validate(ctx, testRef(), core.ValidateOptions{})
	if err != nil {
		return // refusing outright is a fine answer
	}
	if report == nil {
		t.Fatal("Validate returned no report and no error")
	}
	if report.IsValid() && report.IsComplete() && !report.HasChecks() {
		t.Error("Validate reported a clean bill of health with no checks run — " +
			"\"nothing failed\" is not \"everything passed\"")
	}
}

// The claim the old comment made, now actually tested: init() registers this provider into the default registry, which is how core.Setup and friends reach it.
func TestProviderIsReachableThroughTheDefaultRegistry(t *testing.T) {
	p, err := core.DefaultRegistry.GetLifecycleProvider(core.GCP)
	if err != nil {
		t.Fatalf("provider is not in the default registry: %v", err)
	}
	if p == nil {
		t.Fatal("registry returned a nil provider")
	}
	if _, ok := p.(*Provider); !ok {
		t.Errorf("registry holds a %T, want *Provider from this package", p)
	}
	if p.Name() != core.GCP {
		t.Errorf("registered under %q, want %q", p.Name(), core.GCP)
	}
}

// testRef is a mechanism reference carrying THIS cloud's resource ids.
func testRef() core.MechanismRef {
	return core.MechanismRef{
		ID:       "test-ref",
		Provider: New().Name(),
		ResourceIDs: map[string]string{
			"pool_name":             "projects/1/locations/global/workloadIdentityPools/p",
			"provider_name":         "projects/1/locations/global/workloadIdentityPools/p/providers/x",
			"service_account_email": "sa@proj.iam.gserviceaccount.com",
			"project_id":            "proj",
			"project_number":        "123456789012",
		},
	}
}

// unsupportedSpec is deliberately a spec no provider handles: Setup must reject it cleanly rather than reaching a client.
type unsupportedSpec struct{}

func (unsupportedSpec) Type() core.MechanismType   { return core.MechanismType("unsupported") }
func (unsupportedSpec) Validate() error            { return nil }
func (unsupportedSpec) SourceProvider() core.Cloud { return core.Cloud("none") }
func (unsupportedSpec) TargetProvider() core.Cloud { return core.Cloud("none") }

// fakeIssuerTransport answers every discovery and JWKS request itself, so unit tests never dial a real issuer and the OIDC-discovery and clock-skew checks pass against whatever issuer a test records.
type fakeIssuerTransport struct{}

func (fakeIssuerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	origin := r.URL.Scheme + "://" + r.URL.Host
	var body any
	switch r.URL.Path {
	case "/keys":
		body = map[string]any{"keys": []map[string]string{{"kid": "k1", "kty": "RSA"}}}
	default:
		// Mirror the issuer the request was made to, including any path prefix before the well-known suffix.
		issuer := origin + strings.TrimSuffix(r.URL.Path, "/.well-known/openid-configuration")
		body = map[string]string{"issuer": issuer, "jwks_uri": origin + "/keys"}
	}
	b, _ := json.Marshal(body)
	h := http.Header{}
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func TestMain(m *testing.M) {
	core.DefaultValidationHTTPClient = &http.Client{Transport: fakeIssuerTransport{}}
	os.Exit(m.Run())
}
