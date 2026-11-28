package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// The three existence validators had no tests.

type validatorGraph struct {
	GraphClient
	app     *Application
	cred    *FederatedIdentityCredential
	appErr  error
	credErr error
}

func (s validatorGraph) GetApplication(context.Context, string) (*Application, error) {
	return s.app, s.appErr
}
func (s validatorGraph) GetFederatedIdentityCredential(context.Context, string, string) (*FederatedIdentityCredential, error) {
	return s.cred, s.credErr
}

type validatorARM struct {
	ARMClient
	mi    *ManagedIdentity
	miErr error
}

func (s validatorARM) GetManagedIdentity(context.Context, string, string, string) (*ManagedIdentity, error) {
	return s.mi, s.miErr
}

func TestAppExistsValidator(t *testing.T) {
	ref := core.MechanismRef{ID: "r"}

	t.Run("present", func(t *testing.T) {
		v := &appExistsValidator{
			client: validatorGraph{app: &Application{ID: "app-1", DisplayName: "deploy"}},
			appID:  "app-1",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusPassed {
			t.Errorf("status = %v, want passed", check.Status)
		}
		if check.Evidence["display_name"] != "deploy" {
			t.Errorf("evidence = %v, want the app named", check.Evidence)
		}
	})

	t.Run("absent", func(t *testing.T) {
		v := &appExistsValidator{
			client: validatorGraph{appErr: errors.New("Request_ResourceNotFound")},
			appID:  "app-1",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusFailed {
			t.Fatalf("status = %v, want failed", check.Status)
		}
		// Critical, and the severity is what decides whether the report is invalid: only Error and above count.
		if check.Severity != core.SeverityCritical {
			t.Errorf("severity = %v, want critical — a missing application means nothing "+
				"can authenticate", check.Severity)
		}
		if check.Remediation == "" {
			t.Error("a failed check with no remediation tells nobody what to do")
		}
		if check.Evidence["error"] == nil {
			t.Error("the cause was not recorded as evidence")
		}
	})
}

func TestFederatedCredentialExistsValidator(t *testing.T) {
	ref := core.MechanismRef{ID: "r"}

	t.Run("present records the trust it found", func(t *testing.T) {
		v := &federatedCredentialExistsValidator{
			client: validatorGraph{cred: &FederatedIdentityCredential{
				Name: "gh", Issuer: "https://token.actions.githubusercontent.com",
				Subject: "repo:myorg/myrepo:ref:refs/heads/main",
			}},
			appID: "app-1", credID: "cred-1",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusPassed {
			t.Fatalf("status = %v", check.Status)
		}
		// The issuer and subject go into evidence, which is what makes a passing check reviewable rather than merely green.
		if check.Evidence["issuer"] == nil || check.Evidence["subject"] == nil {
			t.Errorf("evidence = %v, want the issuer and subject recorded", check.Evidence)
		}
	})

	t.Run("absent", func(t *testing.T) {
		v := &federatedCredentialExistsValidator{
			client: validatorGraph{credErr: errors.New("not found")},
			appID:  "app-1", credID: "cred-1",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusFailed {
			t.Errorf("status = %v, want failed", check.Status)
		}
		if check.Severity != core.SeverityCritical {
			t.Errorf("severity = %v, want critical", check.Severity)
		}
	})
}

func TestManagedIdentityExistsValidator(t *testing.T) {
	ref := core.MechanismRef{ID: "r"}

	t.Run("present", func(t *testing.T) {
		v := &managedIdentityExistsValidator{
			client: validatorARM{mi: &ManagedIdentity{
				Name: "uami", ClientID: "client-1", PrincipalID: "principal-1",
			}},
			subscriptionID: "sub", resourceGroup: "rg", identityName: "uami",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusPassed {
			t.Errorf("status = %v, want passed", check.Status)
		}
	})

	t.Run("absent", func(t *testing.T) {
		v := &managedIdentityExistsValidator{
			client:         validatorARM{miErr: errors.New("ResourceNotFound")},
			subscriptionID: "sub", resourceGroup: "rg", identityName: "uami",
		}
		check := v.Validate(context.Background(), ref)
		if check.Status != core.CheckStatusFailed {
			t.Errorf("status = %v, want failed", check.Status)
		}
	})
}

// Every validator must identify itself, or a report's checks cannot be told apart and --format json is unparseable by check.
func TestValidatorIdentityIsPopulated(t *testing.T) {
	validators := []core.Validator{
		&appExistsValidator{client: validatorGraph{}},
		&federatedCredentialExistsValidator{client: validatorGraph{}},
		&managedIdentityExistsValidator{client: validatorARM{}},
		core.NewSubjectBreadthValidator(nil),
	}

	seen := map[string]bool{}
	for _, v := range validators {
		if v.ID() == "" || v.Name() == "" || v.Description() == "" {
			t.Errorf("%T has an empty ID, Name or Description", v)
		}
		if seen[v.ID()] {
			t.Errorf("%T reuses the id %q; two checks with one id cannot be told apart", v, v.ID())
		}
		seen[v.ID()] = true

		// And the check it produces must carry that identity, not just the validator.
		check := v.Validate(context.Background(), core.MechanismRef{ID: "r"})
		if check.ID != v.ID() {
			t.Errorf("%T produced a check with id %q, want %q", v, check.ID, v.ID())
		}
	}
}

// Capabilities is what `cloud-auth providers` prints and what the registry filters on, so an empty or inconsistent set makes the provider invisible.
func TestCapabilities(t *testing.T) {
	p := New()
	caps := p.Capabilities()
	if len(caps) == 0 {
		t.Fatal("no capabilities declared")
	}

	for _, want := range []core.Capability{
		core.CapabilitySetup, core.CapabilityValidate,
		core.CapabilityDelete, core.CapabilityDryRun,
	} {
		if !slices.Contains(caps, want) {
			t.Errorf("capability %v is not declared, but the provider implements it", want)
		}
	}
}

// A client returning a nil object with a NIL error is a real answer shape — a 200 with an empty body, or a client returning a zero value — and every one of these validators dereferenced it.
func TestValidatorsSurviveANilResultWithNoError(t *testing.T) {
	ref := core.MechanismRef{ID: "r"}

	for name, v := range map[string]core.Validator{
		"application":          &appExistsValidator{client: validatorGraph{}, appID: "app-1"},
		"federated credential": &federatedCredentialExistsValidator{client: validatorGraph{}, appID: "a", credID: "c"},
		"managed identity":     &managedIdentityExistsValidator{client: validatorARM{}, identityName: "uami"},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("the %s validator panicked on a nil result: %v", name, r)
				}
			}()

			check := v.Validate(context.Background(), ref)
			if check.Status != core.CheckStatusSkipped {
				t.Errorf("status = %v, want skipped — nothing was verified", check.Status)
			}
			if !strings.Contains(check.Message, "NOT verified") {
				t.Errorf("message = %q, want it to say plainly that nothing was checked",
					check.Message)
			}
		})
	}
}

// Validate assembles the validator set from what the ref actually records.
func TestValidateBuildsItsChecksFromTheRef(t *testing.T) {
	p := New(
		WithGraphClient(validatorGraph{
			app:  &Application{ID: "obj-1", DisplayName: "deploy"},
			cred: &FederatedIdentityCredential{ID: "fic-1", Issuer: "https://i", Subject: "s"},
		}),
		WithARMClient(validatorARM{mi: &ManagedIdentity{Name: "uami", PrincipalID: "p"}}),
	)

	for _, tc := range []struct {
		name  string
		ids   map[string]string
		names []string
	}{
		{
			name: "application only",
			ids:  map[string]string{"app_object_id": "obj-1"},
			// No credential id recorded, so no credential check — and the report must not imply the credential was verified.
			names: []string{"Application Exists", "OIDC provider configuration", "Clock skew"},
		},
		{
			name: "application and credential",
			ids: map[string]string{
				"app_object_id":           "obj-1",
				"federated_credential_id": "fic-1",
			},
			names: []string{"Application Exists", "Federated Credential Exists", "OIDC provider configuration", "Clock skew"},
		},
		{
			name:  "managed identity",
			ids:   map[string]string{"identity_name": "uami", "subscription_id": "s", "resource_group": "rg"},
			names: []string{"Managed Identity Exists", "OIDC provider configuration", "Clock skew"},
		},
		{
			name: "recorded intent adds the trust and breadth checks",
			ids: map[string]string{
				"app_object_id":     "obj-1",
				"expected_issuer":   "https://token.actions.githubusercontent.com",
				"expected_subject":  "repo:acme/api:ref:refs/heads/main",
				"expected_audience": "api://AzureADTokenExchange",
			},
			names: []string{"Application Exists", "Trust Policy Match", "Subject Breadth", "OIDC provider configuration", "Clock skew"},
		},
		{
			// A type this provider does not own contributes no validators.
			name:  "unknown mechanism type",
			ids:   map[string]string{"app_object_id": "obj-1"},
			names: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			typ := core.MechanismAzureFederatedCredential
			if tc.name == "unknown mechanism type" {
				typ = core.MechanismAWSRoleTrustOIDC
			}

			report, err := p.Validate(context.Background(),
				core.MechanismRef{ID: "r", Type: typ, ResourceIDs: tc.ids},
				core.ValidateOptions{})
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if len(report.Checks) != len(tc.names) {
				var got []string
				for _, c := range report.Checks {
					got = append(got, c.Name)
				}
				t.Fatalf("checks = %v, want %v", got, tc.names)
			}
			for i, want := range tc.names {
				if report.Checks[i].Name != want {
					t.Errorf("check %d = %q, want %q", i, report.Checks[i].Name, want)
				}
			}
		})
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
		"GrantedPolicies": func() error {
			_, err := unreachable().GrantedPolicies(ctx, ref)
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
	p, err := core.GetLifecycleProviderFromRegistry(core.Azure)
	if err != nil {
		t.Fatalf("provider is not in the default registry: %v", err)
	}
	if p == nil {
		t.Fatal("registry returned a nil provider")
	}
	if _, ok := p.(*Provider); !ok {
		t.Errorf("registry holds a %T, want *Provider from this package", p)
	}
	if p.Name() != core.Azure {
		t.Errorf("registered under %q, want %q", p.Name(), core.Azure)
	}
}

// testRef is a mechanism reference carrying THIS cloud's resource ids.
func testRef() core.MechanismRef {
	return core.MechanismRef{
		ID:       "test-ref",
		Provider: New().Name(),
		ResourceIDs: map[string]string{
			"app_object_id":           "00000000-0000-0000-0000-000000000000",
			"federated_credential_id": "cred",
			"identity_name":           "uami",
			"subscription_id":         "22222222-2222-2222-2222-222222222222",
			"resource_group":          "rg",
			"tenant_id":               "11111111-1111-1111-1111-111111111111",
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
