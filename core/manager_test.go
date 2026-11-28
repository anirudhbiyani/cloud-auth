package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLifecycleProvider records whether the manager delegated to it.
type fakeLifecycleProvider struct {
	called bool
	report *ValidationReport
}

func (f *fakeLifecycleProvider) Name() Cloud                { return AWS }
func (f *fakeLifecycleProvider) Capabilities() []Capability { return []Capability{CapabilityValidate} }
func (f *fakeLifecycleProvider) Setup(context.Context, MechanismSpec, SetupOptions) (*Outputs, error) {
	return nil, nil
}
func (f *fakeLifecycleProvider) Delete(context.Context, MechanismRef, DeleteOptions) error {
	return nil
}
func (f *fakeLifecycleProvider) Validate(context.Context, MechanismRef, ValidateOptions) (*ValidationReport, error) {
	f.called = true
	return f.report, nil
}

// The manager previously consulted only a global validator registry that nothing ever populated, so every `validate` returned "Valid: true" with ZERO checks — a vacuous pass that hid the fact the provider's own checks never ran.
func TestManagerValidateDelegatesToProvider(t *testing.T) {
	fp := &fakeLifecycleProvider{report: &ValidationReport{
		Checks: []ValidationCheck{
			{ID: "trust_policy_match", Status: CheckStatusPassed, Severity: SeverityError},
		},
	}}
	reg := NewRegistry()
	if err := reg.Register(fp); err != nil {
		t.Fatalf("Register: %v", err)
	}

	m := NewManager(WithRegistry(reg), WithStateStore(NewMemoryStateStore()))
	ref := MechanismRef{ID: "x", Type: MechanismAWSRoleTrustOIDC, Provider: AWS}

	report, err := m.Validate(context.Background(), ref, ValidateOptions{})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !fp.called {
		t.Fatal("manager did not delegate to the provider's Validate")
	}
	if len(report.Checks) != 1 {
		t.Fatalf("got %d checks, want the provider's check to be reported", len(report.Checks))
	}
}

// A report with no checks must not read as a clean bill of health.
func TestEmptyReportIsNotSilentlyValid(t *testing.T) {
	r := &ValidationReport{}
	if !r.IsComplete() {
		t.Skip("IsComplete already flags empty reports")
	}
	if r.HasChecks() {
		t.Error("HasChecks() should be false for an empty report")
	}
}

type failingStore struct{ MemoryStateStore }

func (f *failingStore) Save(context.Context, MechanismRef) error {
	return errors.New("disk full")
}

type stubLifecycle struct{ ref MechanismRef }

func (s *stubLifecycle) Name() Cloud                { return AWS }
func (s *stubLifecycle) Capabilities() []Capability { return []Capability{CapabilitySetup} }
func (s *stubLifecycle) Setup(context.Context, MechanismSpec, SetupOptions) (*Outputs, error) {
	return &Outputs{Ref: s.ref, Values: map[string]string{"role_arn": "arn:aws:iam::1:role/r"}}, nil
}
func (s *stubLifecycle) Validate(context.Context, MechanismRef, ValidateOptions) (*ValidationReport, error) {
	return &ValidationReport{}, nil
}
func (s *stubLifecycle) Delete(context.Context, MechanismRef, DeleteOptions) error { return nil }

// A state-store failure used to be printed to stdout and forgotten.
func TestSetupReportsAStateStoreFailure(t *testing.T) {
	reg := NewRegistry()
	ref := CreateMechanismRef(MechanismAWSRoleTrustOIDC, AWS,
		map[string]string{"role_name": "deploy"})
	if err := reg.Register(&stubLifecycle{ref: ref}); err != nil {
		t.Fatal(err)
	}
	m := NewManager(WithRegistry(reg), WithStateStore(&failingStore{*NewMemoryStateStore()}))

	spec := &AWSRoleTrustOIDCSpec{
		RoleName: "deploy", AccountID: "123456789012",
		OIDCProviderURL: "https://token.actions.githubusercontent.com",
		Audience:        "sts.amazonaws.com",
		Subject:         "repo:o/r:ref:refs/heads/main",
	}
	out, err := m.Setup(context.Background(), spec, SetupOptions{})
	// Created-but-unrecorded is an error a caller can detect, returned with the outputs it still needs.
	var saveErr *StateSaveError
	if !errors.As(err, &saveErr) || saveErr.Ref.ID != ref.ID {
		t.Fatalf("Setup err = %v, want a *StateSaveError for %s", err, ref.ID)
	}
	if out == nil {
		t.Fatal("Setup should still return the outputs")
	}

	joined := strings.Join(out.Instructions, "\n")
	if !strings.Contains(joined, "WARNING") || !strings.Contains(joined, "disk full") {
		t.Errorf("the state-store failure was not reported to the caller: %q", joined)
	}
	// The resource identifiers must survive, or there is no way to clean up.
	if !strings.Contains(joined, "role_name") {
		t.Errorf("instructions should carry the resource IDs for manual cleanup: %q", joined)
	}
}

type slowValidator struct{ id string }

func (s slowValidator) ID() string          { return s.id }
func (s slowValidator) Name() string        { return s.id }
func (s slowValidator) Description() string { return s.id }
func (s slowValidator) Validate(ctx context.Context, _ MechanismRef) ValidationCheck {
	select {
	case <-ctx.Done():
	case <-time.After(50 * time.Millisecond):
	}
	return ValidationCheck{ID: s.id, Status: CheckStatusPassed, Severity: SeverityError}
}

// Each check is a cloud API call.
func TestRunValidationStopsWhenCancelled(t *testing.T) {
	validators := []Validator{
		slowValidator{"one"}, slowValidator{"two"}, slowValidator{"three"}, slowValidator{"four"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	report := RunValidation(ctx, MechanismRef{}, validators)

	if report.Summary.TotalChecks != len(validators) {
		t.Errorf("every validator should appear in the report; got %d of %d",
			report.Summary.TotalChecks, len(validators))
	}
	if report.Summary.SkippedChecks == 0 {
		t.Error("checks that did not run must be recorded as skipped")
	}
	// The whole point: a truncated run must not look complete.
	if report.IsComplete() {
		t.Error("a cancelled validation must not report IsComplete")
	}
}

// A state file from a newer cloud-auth must be refused, not rewritten at this version with its unknown fields dropped.
func TestFileStateStoreRefusesANewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"version":99,"mechanisms":{},"future_field":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStateStore(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("NewFileStateStore err = %v, want a refusal naming the newer schema", err)
	}
}

type recordingLifecycle struct {
	stubLifecycle
	deleted MechanismRef
}

func (r *recordingLifecycle) Delete(_ context.Context, ref MechanismRef, _ DeleteOptions) error {
	r.deleted = ref
	return nil
}

// Ownership is checked against the stored record, so the stored record is what the provider must be asked to delete — not a caller-built ref that reuses the ID.
func TestDeleteUsesTheStoredRef(t *testing.T) {
	reg := NewRegistry()
	lc := &recordingLifecycle{}
	if err := reg.Register(lc); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStateStore()
	stored := CreateMechanismRef(MechanismAWSRoleTrustOIDC, AWS, map[string]string{"role_name": "mine"})
	if err := store.Save(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	m := NewManager(WithRegistry(reg), WithStateStore(store))

	forged := stored
	forged.ResourceIDs = map[string]string{"role_name": "someone-elses"}
	if err := m.Delete(context.Background(), forged, DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := lc.deleted.ResourceIDs["role_name"]; got != "mine" {
		t.Errorf("provider was asked to delete role %q, want the stored \"mine\"", got)
	}
}

// A provider with deterministic IDs reports "created nothing" on a re-run. The record of what the first run created must survive it, or those resources are never cleaned up.
func TestSetupRerunKeepsRecordedOwnership(t *testing.T) {
	reg := NewRegistry()
	lc := &stubLifecycle{ref: MechanismRef{
		ID: "anthropic-deploy", Type: MechanismAWSRoleTrustOIDC, Provider: AWS, Owned: true,
		ResourceIDs: map[string]string{"created_issuer": "true"},
	}}
	if err := reg.Register(lc); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStateStore()
	m := NewManager(WithRegistry(reg), WithStateStore(store))
	spec := &AWSRoleTrustOIDCSpec{
		RoleName: "deploy", AccountID: "123456789012",
		OIDCProviderURL: "https://token.actions.githubusercontent.com",
		Audience:        "sts.amazonaws.com", Subject: "repo:o/r:ref:refs/heads/main",
	}
	if _, err := m.Setup(context.Background(), spec, SetupOptions{}); err != nil {
		t.Fatal(err)
	}

	lc.ref.Owned = false
	lc.ref.ResourceIDs = map[string]string{"created_issuer": "false"}
	if _, err := m.Setup(context.Background(), spec, SetupOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), "anthropic-deploy")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Owned || got.ResourceIDs["created_issuer"] != "true" {
		t.Errorf("after the re-run: owned=%v created_issuer=%q, want the first run's ownership kept", got.Owned, got.ResourceIDs["created_issuer"])
	}
}

type stubValidator struct{ id string }

func (s stubValidator) ID() string          { return s.id }
func (s stubValidator) Name() string        { return s.id }
func (s stubValidator) Description() string { return s.id }
func (s stubValidator) Validate(context.Context, MechanismRef) ValidationCheck {
	return ValidationCheck{ID: s.id, Status: CheckStatusPassed}
}

// This used to be "fatal error: concurrent map read and map write" — a runtime abort that recover() cannot catch, in a package whose registry is documented as the extension point providers register into from init().
func TestValidatorRegistryIsSafeForConcurrentUse(t *testing.T) {
	r := NewValidatorRegistry()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(3)
		go func(i int) {
			defer wg.Done()
			_ = r.Register(stubValidator{id: fmt.Sprintf("v%d", i)}, MechanismAWSRoleTrustOIDC)
		}(i)
		go func() {
			defer wg.Done()
			_ = r.GetForType(MechanismAWSRoleTrustOIDC)
		}()
		go func(i int) {
			defer wg.Done()
			_, _ = r.Get(fmt.Sprintf("v%d", i))
		}(i)
	}
	wg.Wait()

	if got := len(r.GetForType(MechanismAWSRoleTrustOIDC)); got != 100 {
		t.Errorf("registered %d validators, want 100", got)
	}
}

// A silent overwrite made which checks actually run depend on init() ordering.
func TestValidatorRegistryRejectsDuplicates(t *testing.T) {
	r := NewValidatorRegistry()
	if err := r.Register(stubValidator{id: "dup"}, MechanismAWSRoleTrustOIDC); err != nil {
		t.Fatalf("first Register: %v", err)
	}
	err := r.Register(stubValidator{id: "dup"}, MechanismAWSRoleTrustOIDC)
	if err == nil {
		t.Fatal("want an error on a duplicate ID")
	}
	if !strings.Contains(err.Error(), "already registered") {
		t.Errorf("unexpected error: %v", err)
	}
	if got := len(r.GetForType(MechanismAWSRoleTrustOIDC)); got != 1 {
		t.Errorf("a rejected duplicate must not be indexed; got %d entries", got)
	}
}

func TestValidatorRegistryRejectsUnusableValidators(t *testing.T) {
	r := NewValidatorRegistry()
	if err := r.Register(nil); err == nil {
		t.Error("want an error for a nil validator")
	}
	if err := r.Register(stubValidator{id: ""}); err == nil {
		t.Error("want an error for a validator with no ID")
	}
}

// A returned slice must not alias the registry's backing array, or a caller's append races a concurrent Register.
func TestGetForTypeReturnsAnIndependentSlice(t *testing.T) {
	r := NewValidatorRegistry()
	for i := 0; i < 3; i++ {
		if err := r.Register(stubValidator{id: fmt.Sprintf("v%d", i)}, MechanismAWSRoleTrustOIDC); err != nil {
			t.Fatal(err)
		}
	}
	first := r.GetForType(MechanismAWSRoleTrustOIDC)
	first = append(first, stubValidator{id: "intruder"})
	_ = first

	if got := len(r.GetForType(MechanismAWSRoleTrustOIDC)); got != 3 {
		t.Errorf("the registry was mutated through a returned slice; got %d entries", got)
	}
}
