package vault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// fakeVault records the calls made against it.
type fakeVault struct {
	VaultClient

	order []string

	authMethod     *AuthMethod
	readAuthErr    error
	enableErr      error
	writeRoleErr   error
	deleteErrs     map[string]error
	writePolicyOK  bool
	roles          []string // what ListRoleNames reports as still on the mount
	prevJWTRole    *JWTRole // what ReadJWTRole reports; nil means no such role
	writePolicyErr error
	restoredRole   *JWTRole
}

// missing is what the real client returns for a 404.
type missing struct{}

func (missing) Error() string  { return "404" }
func (missing) NotFound() bool { return true }

func (f *fakeVault) ReadJWTRole(context.Context, string, string) (*JWTRole, error) {
	if f.prevJWTRole == nil {
		return nil, missing{}
	}
	return f.prevJWTRole, nil
}

func (f *fakeVault) ReadAWSRole(context.Context, string, string) (*AWSRole, error) {
	return nil, missing{}
}

func (f *fakeVault) ListRoleNames(context.Context, string) ([]string, error) {
	return f.roles, nil
}

func newFakeVault() *fakeVault {
	return &fakeVault{deleteErrs: map[string]error{}}
}

func (f *fakeVault) record(op string) { f.order = append(f.order, op) }

func (f *fakeVault) ReadAuthMethod(context.Context, string) (*AuthMethod, error) {
	f.record("read-auth")
	return f.authMethod, f.readAuthErr
}

func (f *fakeVault) EnableAuthMethod(context.Context, string, string, *AuthMethodConfig) error {
	f.record("enable-auth")
	return f.enableErr
}

func (f *fakeVault) DisableAuthMethod(context.Context, string) error {
	f.record("disable-auth")
	return f.deleteErrs["disable-auth"]
}

func (f *fakeVault) WriteJWTConfig(context.Context, string, *JWTAuthConfig) error {
	f.record("write-jwt-config")
	return nil
}

func (f *fakeVault) WriteJWTRole(_ context.Context, _, _ string, role *JWTRole) error {
	f.record("write-jwt-role")
	if role == f.prevJWTRole {
		f.restoredRole = role
	}
	return f.writeRoleErr
}

func (f *fakeVault) DeleteJWTRole(context.Context, string, string) error {
	f.record("delete-jwt-role")
	return f.deleteErrs["delete-jwt-role"]
}

func (f *fakeVault) WriteAWSConfig(context.Context, string, *AWSAuthConfig) error {
	f.record("write-aws-config")
	return nil
}

func (f *fakeVault) WriteAWSRole(context.Context, string, string, *AWSRole) error {
	f.record("write-aws-role")
	return f.writeRoleErr
}

func (f *fakeVault) DeleteAWSRole(context.Context, string, string) error {
	f.record("delete-aws-role")
	return f.deleteErrs["delete-aws-role"]
}

func (f *fakeVault) WritePolicy(context.Context, string, string) error {
	f.record("write-policy")
	if f.writePolicyErr != nil {
		return f.writePolicyErr
	}
	f.writePolicyOK = true
	return nil
}

func (f *fakeVault) DeletePolicy(context.Context, string) error {
	f.record("delete-policy")
	return f.deleteErrs["delete-policy"]
}

func jwtSpec() *VaultBrokerSpec {
	return &VaultBrokerSpec{
		VaultAddress:   "https://vault.example.com:8200",
		AuthMethodPath: "jwt-github",
		AuthMethodType: "jwt",
		RoleName:       "github-actions",
		JWTConfig: &JWTAuthConfig{
			OIDCDiscoveryURL: "https://token.actions.githubusercontent.com",
			BoundIssuer:      "https://token.actions.githubusercontent.com",
		},
		JWTRole: &JWTRole{
			RoleType:       "jwt",
			BoundAudiences: []string{"https://github.com/myorg"},
			UserClaim:      "actor",
			TokenPolicies:  []string{"deploy"},
		},
		Source: core.GitHubOIDC,
	}
}

func TestVaultSpecValidation(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*VaultBrokerSpec)
		wantErr string
	}{
		{"valid jwt", func(*VaultBrokerSpec) {}, ""},
		{"no address", func(s *VaultBrokerSpec) { s.VaultAddress = "" }, "vault_address is required"},
		{"no auth path", func(s *VaultBrokerSpec) { s.AuthMethodPath = "" }, "auth_method_path"},
		{"no role name", func(s *VaultBrokerSpec) { s.RoleName = "" }, "role_name"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := jwtSpec()
			tc.mutate(s)
			err := s.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want valid, got %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("want %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// The mechanism type is the string loadSpec dispatches on, so it is part of the file format and must not drift.
func TestVaultMechanismTypeIsStable(t *testing.T) {
	if got := (&VaultBrokerSpec{}).Type(); got != "vault_broker" {
		t.Errorf("Type() = %q, want vault_broker: this string is the on-disk format", got)
	}
	if MechanismVaultBroker != "vault_broker" {
		t.Errorf("MechanismVaultBroker = %q", MechanismVaultBroker)
	}
}

// The auth method is only enabled when it is absent.
func TestVaultSetupEnablesTheAuthMethodOnlyWhenAbsent(t *testing.T) {
	absent := newFakeVault()
	absent.readAuthErr = errors.New("404 not found")
	if _, err := New(WithVaultClient(absent)).Setup(context.Background(), jwtSpec(), core.SetupOptions{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !contains(absent.order, "enable-auth") {
		t.Errorf("an absent auth method should be enabled; calls = %v", absent.order)
	}

	present := newFakeVault()
	present.authMethod = &AuthMethod{Type: "jwt", Path: "jwt-github"}
	if _, err := New(WithVaultClient(present)).Setup(context.Background(), jwtSpec(), core.SetupOptions{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if contains(present.order, "enable-auth") {
		t.Errorf("an existing auth method must not be re-enabled (it would reset its "+
			"configuration); calls = %v", present.order)
	}
}

func TestVaultSetupWritesTheRoleForItsAuthType(t *testing.T) {
	jwt := newFakeVault()
	jwt.readAuthErr = errors.New("not found")
	if _, err := New(WithVaultClient(jwt)).Setup(context.Background(), jwtSpec(), core.SetupOptions{}); err != nil {
		t.Fatal(err)
	}
	if !contains(jwt.order, "write-jwt-role") {
		t.Errorf("a jwt spec should write a jwt role; calls = %v", jwt.order)
	}
	if contains(jwt.order, "write-aws-role") {
		t.Errorf("a jwt spec must not write an aws role; calls = %v", jwt.order)
	}

	awsFake := newFakeVault()
	awsFake.readAuthErr = errors.New("not found")
	spec := jwtSpec()
	spec.AuthMethodType = "aws"
	spec.JWTConfig, spec.JWTRole = nil, nil
	spec.AWSConfig = &AWSAuthConfig{}
	spec.AWSRole = &AWSRole{}
	if _, err := New(WithVaultClient(awsFake)).Setup(context.Background(), spec, core.SetupOptions{}); err != nil {
		t.Fatal(err)
	}
	if !contains(awsFake.order, "write-aws-role") {
		t.Errorf("an aws spec should write an aws role; calls = %v", awsFake.order)
	}
}

func TestVaultDryRunMakesNoCalls(t *testing.T) {
	f := newFakeVault()
	if _, err := New(WithVaultClient(f)).Setup(context.Background(), jwtSpec(),
		core.SetupOptions{DryRun: true}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	for _, op := range f.order {
		if op != "read-auth" {
			t.Errorf("dry run performed a mutating call %q; calls = %v", op, f.order)
		}
	}
}

func TestVaultSetupRejectsAForeignSpec(t *testing.T) {
	_, err := New(WithVaultClient(newFakeVault())).
		Setup(context.Background(), &core.AWSRoleTrustOIDCSpec{}, core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "unsupported spec type") {
		t.Errorf("want an unsupported-spec error, got %v", err)
	}
}

func TestVaultSetupSurfacesAWriteFailure(t *testing.T) {
	f := newFakeVault()
	f.readAuthErr = errors.New("not found")
	f.writeRoleErr = errors.New("permission denied")
	if _, err := New(WithVaultClient(f)).Setup(context.Background(), jwtSpec(), core.SetupOptions{}); err == nil {
		t.Fatal("a failed role write must surface")
	}
}

// Delete tries both role kinds because the ref does not record which was used.
func TestVaultDeleteAttemptsBothRoleKinds(t *testing.T) {
	f := newFakeVault()
	ref := core.MechanismRef{
		ResourceIDs: map[string]string{"auth_path": "jwt-github", "role_name": "r"},
	}
	if err := New(WithVaultClient(f)).Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, want := range []string{"delete-jwt-role", "delete-aws-role"} {
		if !contains(f.order, want) {
			t.Errorf("Delete should attempt %s; calls = %v", want, f.order)
		}
	}
}

// The auth method is shared infrastructure, so it is only disabled for a mechanism cloud-auth created.
func TestVaultDeleteDisablesTheAuthMethodOnlyWhenOwned(t *testing.T) {
	owned := newFakeVault()
	ref := core.MechanismRef{
		Owned:       true,
		ResourceIDs: map[string]string{"auth_path": "jwt-github", "role_name": "r"},
	}
	if err := New(WithVaultClient(owned)).Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if !contains(owned.order, "disable-auth") {
		t.Errorf("an owned mechanism's auth method should be disabled; calls = %v", owned.order)
	}

	notOwned := newFakeVault()
	ref.Owned = false
	if err := New(WithVaultClient(notOwned)).Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if contains(notOwned.order, "disable-auth") {
		t.Errorf("a mechanism cloud-auth did not create must keep its auth method "+
			"(it is shared infrastructure); calls = %v", notOwned.order)
	}
}

func TestVaultDeleteDryRunMakesNoCalls(t *testing.T) {
	f := newFakeVault()
	ref := core.MechanismRef{Owned: true, ResourceIDs: map[string]string{"auth_path": "p", "role_name": "r"}}
	if err := New(WithVaultClient(f)).Delete(context.Background(), ref, core.DeleteOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.order) != 0 {
		t.Errorf("dry run deleted things: %v", f.order)
	}
}

func TestVaultProviderIdentity(t *testing.T) {
	p := New()
	if p.Name() != core.Vault {
		t.Errorf("Name() = %s", p.Name())
	}
	if !slices.Contains(p.Capabilities(), core.CapabilitySetup) {
		t.Error("should advertise setup")
	}
}

// A library must not panic on a supported call with nothing configured.
func TestVaultNoPanicWithoutAClient(t *testing.T) {
	ctx := context.Background()
	ref := core.MechanismRef{ResourceIDs: map[string]string{"auth_path": "p", "role_name": "r"}}

	calls := map[string]func() error{
		"Setup": func() error {
			_, err := New().Setup(ctx, jwtSpec(), core.SetupOptions{})
			return err
		},
		"Delete": func() error { return New().Delete(ctx, ref, core.DeleteOptions{}) },
		"Validate": func() error {
			_, err := New().Validate(ctx, ref, core.ValidateOptions{})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s panicked with no client: %v", name, r)
				}
			}()
			if err := call(); err == nil {
				t.Errorf("%s returned no error with no client configured", name)
			}
		})
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// A dry run must work with no client at all: it describes a plan, and requiring Vault credentials to be told what would happen defeats the purpose.
func TestVaultDryRunNeedsNoClient(t *testing.T) {
	out, err := New().Setup(context.Background(), jwtSpec(), core.SetupOptions{DryRun: true})
	if err != nil {
		t.Fatalf("a dry run must not require a client: %v", err)
	}
	if out == nil || out.Values["plan"] == "" {
		t.Errorf("a dry run should describe a plan, got %+v", out)
	}
}

// The role is the trust. A refused delete must surface, not be reported as a successful Delete with the role still live.
func TestVaultDeleteReportsARefusedRoleDelete(t *testing.T) {
	f := newFakeVault()
	f.deleteErrs["delete-jwt-role"] = errors.New("403 permission denied")
	ref := core.MechanismRef{Owned: true, ResourceIDs: map[string]string{
		"auth_path": "jwt-github", "role_name": "r", "auth_type": "jwt",
	}}
	if err := New(WithVaultClient(f)).Delete(context.Background(), ref, core.DeleteOptions{}); err == nil {
		t.Error("Delete succeeded although the role could not be deleted")
	}
	if contains(f.order, "disable-auth") {
		t.Errorf("Delete went on to disable the mount; calls = %v", f.order)
	}
}

// Unmounting removes every role on the mount, so it happens only when none is left.
func TestVaultDeleteKeepsAMountOtherRolesUse(t *testing.T) {
	f := newFakeVault()
	f.roles = []string{"another-teams-role"}
	ref := core.MechanismRef{Owned: true, ResourceIDs: map[string]string{
		"auth_path": "jwt-github", "role_name": "r", "auth_type": "jwt",
	}}
	if err := New(WithVaultClient(f)).Delete(context.Background(), ref, core.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if contains(f.order, "disable-auth") {
		t.Errorf("disabled a mount that still carries %v; calls = %v", f.roles, f.order)
	}
}

// A "#" in a role name must stay part of the name: unescaped it truncates the path, and a delete of "prod#-staging" becomes a delete of "prod".
func TestVaultPathsEscapeNames(t *testing.T) {
	if got, want := authRolePath("jwt/github", "prod#-staging"), "auth/jwt/github/role/prod%23-staging"; got != want {
		t.Errorf("authRolePath = %q, want %q", got, want)
	}
	if got, want := mountPath("/jwt/git?hub/"), "jwt/git%3Fhub"; got != want {
		t.Errorf("mountPath = %q, want %q", got, want)
	}
	spec := &VaultBrokerSpec{VaultAddress: "https://v", AuthMethodPath: "jwt/../sys", AuthMethodType: "jwt", RoleName: "r", JWTRole: &JWTRole{}}
	if err := spec.Validate(); err == nil {
		t.Error("a mount path with a dot segment validated")
	}
}

// A failure on a mount that was already there undoes what this run wrote onto it: a new role is removed, a replaced role gets its previous definition back, and the overwritten config is named.
func TestVaultSetupRollsBackOnAPreexistingMount(t *testing.T) {
	for name, prev := range map[string]*JWTRole{"new role": nil, "replaced role": {RoleType: "jwt"}} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVault()
			f.authMethod = &AuthMethod{Type: "jwt"}
			f.prevJWTRole = prev
			f.writePolicyErr = errors.New("permission denied")
			spec := jwtSpec()
			spec.PolicyDocument = `path "secret/*" { capabilities = ["read"] }`

			_, err := (&Provider{client: f}).Setup(context.Background(), spec, core.SetupOptions{})
			var rb *core.RollbackError
			if !errors.As(err, &rb) {
				t.Fatalf("err = %v, want a RollbackError naming the overwritten config", err)
			}
			if len(rb.CleanedResources) != 1 || !strings.Contains(strings.Join(rb.OrphanedResources, " "), "/config") {
				t.Errorf("cleaned %v, orphaned %v", rb.CleanedResources, rb.OrphanedResources)
			}
			if prev == nil && f.order[len(f.order)-1] != "delete-jwt-role" {
				t.Errorf("order %v, want the new role deleted", f.order)
			}
			if prev != nil && f.restoredRole != prev {
				t.Error("the previous role definition was not written back")
			}
			for _, op := range f.order {
				if op == "disable-auth" {
					t.Error("a mount this run did not enable was disabled")
				}
			}
		})
	}
}

func TestVaultValidateRefusesARecordWithNothingToCheck(t *testing.T) {
	if _, err := (&Provider{client: newFakeVault()}).Validate(context.Background(), core.MechanismRef{ID: "m"}, core.ValidateOptions{}); err == nil {
		t.Error("an empty record validated")
	}
}

// A library must not panic on a supported call, and must not report a vacuous pass.

// unreachable returns a provider whose client resolution has already failed.
func unreachable() *Provider {
	p := New()
	p.resolveFailed = errors.New("test: VAULT_ADDR deliberately unset")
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
	p, err := core.GetLifecycleProviderFromRegistry(core.Vault)
	if err != nil {
		t.Fatalf("provider is not in the default registry: %v", err)
	}
	if p == nil {
		t.Fatal("registry returned a nil provider")
	}
	if _, ok := p.(*Provider); !ok {
		t.Errorf("registry holds a %T, want *Provider from this package", p)
	}
	if p.Name() != core.Vault {
		t.Errorf("registered under %q, want %q", p.Name(), core.Vault)
	}
}

// testRef is a mechanism reference carrying THIS cloud's resource ids.
func testRef() core.MechanismRef {
	return core.MechanismRef{
		ID:       "test-ref",
		Provider: New().Name(),
		ResourceIDs: map[string]string{
			"auth_path":     "jwt",
			"role_name":     "some-role",
			"mount_path":    "aws",
			"policy_name":   "some-policy",
			"engine_path":   "aws",
			"vault_address": "https://vault.example.com",
		},
	}
}

// unsupportedSpec is deliberately a spec no provider handles: Setup must reject it cleanly rather than reaching a client.
type unsupportedSpec struct{}

func (unsupportedSpec) Type() core.MechanismType   { return core.MechanismType("unsupported") }
func (unsupportedSpec) Validate() error            { return nil }
func (unsupportedSpec) SourceProvider() core.Cloud { return core.Cloud("none") }
func (unsupportedSpec) TargetProvider() core.Cloud { return core.Cloud("none") }
