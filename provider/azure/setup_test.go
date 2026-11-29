package azure

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// listingGraph is a Graph fake that lists what it was given and has no other behaviour.
type listingGraph struct {
	GraphClient
	apps    []*Application
	creds   map[string][]*FederatedIdentityCredential
	appsErr error
	credErr map[string]error
}

func (l *listingGraph) ListApplications(context.Context) ([]*Application, error) {
	return l.apps, l.appsErr
}

func (l *listingGraph) ListFederatedIdentityCredentials(_ context.Context, appID string) ([]*FederatedIdentityCredential, error) {
	if err := l.credErr[appID]; err != nil {
		return nil, err
	}
	return l.creds[appID], nil
}

// The app-registration half of Setup, the counterpart to the managed-identity tests.

type recordingGraph struct {
	GraphClient

	existing  *Application      // returned by GetApplication when non-nil
	sp        *ServicePrincipal // returned by FindServicePrincipalByAppID
	getErr    error
	spErr     error
	credErr   error
	deleteErr error

	listed   []*Application                 // returned by ListApplications
	ficsOn   []*FederatedIdentityCredential // returned by ListFederatedIdentityCredentials
	created  []string                       // resource types created, in order
	deleted  []string                       // object ids deleted, in order
	sawCred  *FederatedIdentityCredential
	credApp  string // the app id CreateFederatedIdentityCredential was addressed with
	appSeqNo int
}

func (g *recordingGraph) GetApplication(context.Context, string) (*Application, error) {
	if g.getErr != nil {
		return nil, g.getErr
	}
	return g.existing, nil
}

func (g *recordingGraph) ListApplications(context.Context) ([]*Application, error) {
	return g.listed, nil
}

func (g *recordingGraph) CreateApplication(_ context.Context, app *Application) (*Application, error) {
	g.appSeqNo++
	g.created = append(g.created, "application")
	return &Application{
		ID:          "obj-1",
		AppID:       "client-1",
		DisplayName: app.DisplayName,
	}, nil
}

func (g *recordingGraph) DeleteApplication(_ context.Context, id string) error {
	g.deleted = append(g.deleted, id)
	return g.deleteErr
}

func (g *recordingGraph) FindServicePrincipalByAppID(context.Context, string) (*ServicePrincipal, error) {
	return g.sp, nil
}

func (g *recordingGraph) CreateServicePrincipal(context.Context, string) (*ServicePrincipal, error) {
	if g.spErr != nil {
		return nil, g.spErr
	}
	g.created = append(g.created, "service-principal")
	return &ServicePrincipal{ID: "sp-1"}, nil
}

func (g *recordingGraph) CreateFederatedIdentityCredential(_ context.Context, appID string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error) {
	if g.credErr != nil {
		return nil, g.credErr
	}
	g.created = append(g.created, "federated-credential")
	g.credApp = appID
	g.sawCred = cred
	return &FederatedIdentityCredential{ID: "fic-1"}, nil
}

func (g *recordingGraph) ListFederatedIdentityCredentials(context.Context, string) ([]*FederatedIdentityCredential, error) {
	return g.ficsOn, nil
}

func (g *recordingGraph) DeleteFederatedIdentityCredential(_ context.Context, _, credID string) error {
	g.deleted = append(g.deleted, credID)
	return nil
}

func appSpec(mutate func(*core.AzureFederatedCredentialSpec)) *core.AzureFederatedCredentialSpec {
	s := &core.AzureFederatedCredentialSpec{
		IdentityType:            "app_registration",
		TenantID:                "11111111-1111-1111-1111-111111111111",
		ApplicationDisplayName:  "cloud-auth-deploy",
		FederatedCredentialName: "github-main",
		Issuer:                  "https://token.actions.githubusercontent.com",
		Subject:                 "repo:acme/api:ref:refs/heads/main",
	}
	if mutate != nil {
		mutate(s)
	}
	return s
}

func setupApp(t *testing.T, g *recordingGraph, a ARMClient, spec *core.AzureFederatedCredentialSpec, opts core.SetupOptions) (*core.Outputs, error) {
	t.Helper()
	p := New(WithGraphClient(g), WithARMClient(a))
	return p.Setup(context.Background(), spec, opts)
}

// A live re-run created a second registration with the same display name, and the first run's cleanup then left it behind.
func TestSetupAppRegistrationReusesAnExistingApp(t *testing.T) {
	g := &recordingGraph{listed: []*Application{{ID: "obj-0", AppID: "client-0", DisplayName: "cloud-auth-deploy", Tags: []string{cloudAuthAppTag}}}}
	out, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	for _, c := range g.created {
		if c == "application" {
			t.Fatalf("created a second application; %v", g.created)
		}
	}
	if g.credApp != "obj-0" {
		t.Errorf("credential addressed to %q, want the existing app obj-0", g.credApp)
	}
	if out.Ref.Owned {
		t.Error("an application this run did not create must not be owned, or Delete removes it")
	}

	// Second re-run: the credential exists too. Graph refuses a duplicate name, so it has to be found, not created.
	g = &recordingGraph{
		listed: []*Application{{ID: "obj-0", AppID: "client-0", DisplayName: "cloud-auth-deploy", Tags: []string{cloudAuthAppTag}}},
		sp:     &ServicePrincipal{ID: "sp-0", AppID: "client-0"},
		ficsOn: []*FederatedIdentityCredential{{
			ID: "fic-0", Name: "github-main", Issuer: appSpec(nil).Issuer, Subject: appSpec(nil).Subject,
			Audiences: []string{"api://AzureADTokenExchange"},
		}},
	}
	out, err = setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup with everything in place: %v", err)
	}
	if len(g.created) != 0 {
		t.Errorf("created %v; everything was already there", g.created)
	}
	if out.Ref.ResourceIDs["federated_credential_id"] != "fic-0" || out.Ref.ResourceIDs["service_principal_id"] != "sp-0" {
		t.Errorf("re-run resolved %v, want the existing fic-0 and sp-0", out.Ref.ResourceIDs)
	}

	// Two of the same name is ambiguous, and guessing would attach a trust to somebody else's app.
	g = &recordingGraph{listed: []*Application{
		{ID: "obj-0", DisplayName: "cloud-auth-deploy"}, {ID: "obj-1", DisplayName: "cloud-auth-deploy"}}}
	if _, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{}); err == nil ||
		!strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("two apps of the same name: err = %v, want ambiguous", err)
	}
}

func TestSetupAppRegistrationCreatesAllThreeObjects(t *testing.T) {
	g := &recordingGraph{}
	out, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	want := []string{"application", "service-principal", "federated-credential"}
	if strings.Join(g.created, ",") != strings.Join(want, ",") {
		t.Errorf("created %v, want %v in that order", g.created, want)
	}
	// The credential must be addressed by the OBJECT id, not the client id.
	if g.credApp != "obj-1" {
		t.Errorf("credential addressed to %q, want the object id obj-1", g.credApp)
	}
	if !out.Ref.Owned {
		t.Error("Ref.Owned = false — we created the application, so delete may reclaim it")
	}
	// Azure's own default audience, applied because the spec named none.
	if got := g.sawCred.Audiences; len(got) != 1 || got[0] != "api://AzureADTokenExchange" {
		t.Errorf("audiences = %v, want the Azure default", got)
	}
	if out.Ref.ResourceIDs["expected_subject"] != "repo:acme/api:ref:refs/heads/main" {
		t.Errorf("intent not recorded: %v", out.Ref.ResourceIDs)
	}
}

// Rollback.
func TestSetupAppRegistrationRollsBackWhatItCreated(t *testing.T) {
	boom := errors.New("insufficient privileges")

	for name, g := range map[string]*recordingGraph{
		"service principal fails": {spErr: boom},
		"credential fails":        {credErr: boom},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{}); err == nil {
				t.Fatal("want an error")
			}
			if len(g.deleted) != 1 || g.deleted[0] != "obj-1" {
				t.Errorf("deleted %v, want the application we created rolled back", g.deleted)
			}
		})
	}
}

func TestSetupAppRegistrationNeverDeletesAPreexistingApplication(t *testing.T) {
	g := &recordingGraph{
		existing: &Application{ID: "theirs", AppID: "their-client"},
		credErr:  errors.New("insufficient privileges"),
	}
	spec := appSpec(func(s *core.AzureFederatedCredentialSpec) {
		s.ApplicationDisplayName = ""
		s.ApplicationID = "their-client"
	})

	if _, err := setupApp(t, g, &recordingARM{}, spec, core.SetupOptions{}); err == nil {
		t.Fatal("want an error")
	}
	if len(g.deleted) != 0 {
		t.Errorf("deleted %v — the application was the operator's, not ours", g.deleted)
	}
}

// Graph exposes appId and id as different identifiers.
func TestSetupAppRegistrationRefusesAnApplicationWithNoObjectID(t *testing.T) {
	g := &recordingGraph{existing: &Application{AppID: "their-client"}}
	spec := appSpec(func(s *core.AzureFederatedCredentialSpec) {
		s.ApplicationDisplayName = ""
		s.ApplicationID = "their-client"
	})

	_, err := setupApp(t, g, &recordingARM{}, spec, core.SetupOptions{})
	if err == nil {
		t.Fatal("want an error, not a credential call against an empty id")
	}
	if !strings.Contains(err.Error(), "object id") {
		t.Errorf("error = %v, want it to name the missing object id", err)
	}
}

func TestSetupAppRegistrationDryRunCreatesNothing(t *testing.T) {
	g := &recordingGraph{}
	out, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{DryRun: true})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if len(g.created) != 0 || len(g.deleted) != 0 {
		t.Errorf("dry run touched the tenant: created=%v deleted=%v", g.created, g.deleted)
	}
	if out.Values["plan"] == "" {
		t.Error("a dry run must still say what it would do")
	}
}

func TestSetupRejectsAnUnknownIdentityType(t *testing.T) {
	spec := appSpec(func(s *core.AzureFederatedCredentialSpec) { s.IdentityType = "service_account" })
	if _, err := setupApp(t, &recordingGraph{}, &recordingARM{}, spec, core.SetupOptions{}); err == nil {
		t.Fatal("want an error for an unknown identity_type")
	}
}

// Delete.
func TestDeleteIsIdempotentAndRespectsOwnership(t *testing.T) {
	ref := func(owned bool) core.MechanismRef {
		return core.MechanismRef{
			Type:  core.MechanismAzureFederatedCredential,
			Owned: owned,
			ResourceIDs: map[string]string{
				"app_object_id":           "obj-1",
				"federated_credential_id": "fic-1",
			},
		}
	}

	t.Run("owned deletes the application too", func(t *testing.T) {
		g := &recordingGraph{}
		p := New(WithGraphClient(g), WithARMClient(&recordingARM{}))
		if err := p.Delete(context.Background(), ref(true), core.DeleteOptions{}); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if strings.Join(g.deleted, ",") != "fic-1,obj-1" {
			t.Errorf("deleted %v, want the credential then the application", g.deleted)
		}
	})

	t.Run("not owned leaves the application alone", func(t *testing.T) {
		g := &recordingGraph{}
		p := New(WithGraphClient(g), WithARMClient(&recordingARM{}))
		if err := p.Delete(context.Background(), ref(false), core.DeleteOptions{}); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if strings.Join(g.deleted, ",") != "fic-1" {
			t.Errorf("deleted %v — the application was not ours", g.deleted)
		}
	})

	t.Run("dry run deletes nothing", func(t *testing.T) {
		g := &recordingGraph{}
		p := New(WithGraphClient(g), WithARMClient(&recordingARM{}))
		if err := p.Delete(context.Background(), ref(true), core.DeleteOptions{DryRun: true}); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if len(g.deleted) != 0 {
			t.Errorf("dry run deleted %v", g.deleted)
		}
	})
}

// A display name is predictable and anyone who can register an application can take it first. Only an application this tool tagged is adopted by name.
func TestSetupAppRegistrationRefusesAnUntaggedAppOfTheSameName(t *testing.T) {
	g := &recordingGraph{listed: []*Application{{ID: "obj-x", AppID: "client-x", DisplayName: "cloud-auth-deploy"}}}
	if _, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{}); err == nil {
		t.Fatal("Setup adopted an application cloud-auth did not create")
	}
	if len(g.created) != 0 {
		t.Errorf("created %v on an application that was refused", g.created)
	}
}

// A credential of the same name that trusts a different subject must not be passed off as this spec's.
func TestSetupAppRegistrationRefusesADifferingCredentialOfTheSameName(t *testing.T) {
	g := &recordingGraph{
		listed: []*Application{{ID: "obj-0", AppID: "client-0", DisplayName: "cloud-auth-deploy", Tags: []string{cloudAuthAppTag}}},
		sp:     &ServicePrincipal{ID: "sp-0", AppID: "client-0"},
		ficsOn: []*FederatedIdentityCredential{{
			ID: "fic-0", Name: "github-main", Issuer: appSpec(nil).Issuer, Subject: "repo:someone/else:ref:refs/heads/main",
			Audiences: []string{"api://AzureADTokenExchange"},
		}},
	}
	_, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "differs from the spec") {
		t.Fatalf("Setup err = %v, want a conflict", err)
	}
}

// A cleanup that fails must name what it left behind rather than vanish.
func TestSetupAppRegistrationReportsAFailedRollback(t *testing.T) {
	g := &recordingGraph{credErr: errors.New("boom"), deleteErr: errors.New("throttled")}
	_, err := setupApp(t, g, &recordingARM{}, appSpec(nil), core.SetupOptions{})
	var rb *core.RollbackError
	if !errors.As(err, &rb) || len(rb.OrphanedResources) != 1 || rb.OrphanedResources[0] != "application/obj-1" {
		t.Fatalf("err = %v, want a RollbackError orphaning application/obj-1", err)
	}
}

func TestValidateRefusesARecordWithNothingToCheck(t *testing.T) {
	ref := core.MechanismRef{ID: "m", Type: core.MechanismAzureFederatedCredential}
	if _, err := (&Provider{}).Validate(context.Background(), ref, core.ValidateOptions{}); err == nil {
		t.Error("an empty record validated")
	}
}

// The managed-identity setup path — the one an AKS workload uses — had no test at all.

// recordingARM records every mutation so a test can assert what was and was not done, including on the rollback paths.
type recordingARM struct {
	ARMClient

	existing *ManagedIdentity

	created         []string
	deleted         []string
	createdCreds    []string
	roleAssignments []string

	deletedCreds []string

	held               []*RoleAssignment // what ListRoleAssignments reports
	deletedAssignments []string

	getIdentityErr    error
	createIdentityErr error
	createCredErr     error
	roleAssignErr     error
}

func (r *recordingARM) GetManagedIdentity(_ context.Context, _, _, name string) (*ManagedIdentity, error) {
	if r.getIdentityErr != nil {
		return nil, r.getIdentityErr
	}
	if r.existing != nil && r.existing.Name == name {
		return r.existing, nil
	}
	return nil, core.ErrNotFound("managed-identity", name)
}

func (r *recordingARM) ListRoleAssignments(_ context.Context, scope, _ string) ([]*RoleAssignment, error) {
	var out []*RoleAssignment
	for _, a := range r.held {
		if a.Scope == scope {
			out = append(out, a)
		}
	}
	return out, nil
}

func (r *recordingARM) DeleteRoleAssignment(_ context.Context, _, id string) error {
	r.deletedAssignments = append(r.deletedAssignments, id)
	return nil
}

func (r *recordingARM) DeleteManagedIdentityFederatedCredential(_ context.Context, _, _, _, credName string) error {
	r.deletedCreds = append(r.deletedCreds, credName)
	return nil
}

func (r *recordingARM) CreateManagedIdentity(_ context.Context, _, rg, name, location string) (*ManagedIdentity, error) {
	if r.createIdentityErr != nil {
		return nil, r.createIdentityErr
	}
	r.created = append(r.created, name)
	return &ManagedIdentity{
		ID: "/subscriptions/sub/resourceGroups/" + rg + "/providers/Microsoft.ManagedIdentity/" +
			"userAssignedIdentities/" + name,
		Name: name, ResourceGroup: rg,
		ClientID: "client-" + name, PrincipalID: "principal-" + name,
	}, nil
}

func (r *recordingARM) DeleteManagedIdentity(_ context.Context, _, _, name string) error {
	r.deleted = append(r.deleted, name)
	return nil
}

func (r *recordingARM) CreateManagedIdentityFederatedCredential(_ context.Context, _, _, _ string, cred *FederatedIdentityCredential) (*FederatedIdentityCredential, error) {
	if r.createCredErr != nil {
		return nil, r.createCredErr
	}
	r.createdCreds = append(r.createdCreds, cred.Name)
	out := *cred
	out.ID = "cred-" + cred.Name
	return &out, nil
}

func (r *recordingARM) CreateRoleAssignment(_ context.Context, scope, roleDef, principal string) error {
	if r.roleAssignErr != nil {
		return r.roleAssignErr
	}
	r.roleAssignments = append(r.roleAssignments, roleDef+"@"+scope+"/"+principal)
	return nil
}

func miSpec(mutate func(*core.AzureFederatedCredentialSpec)) *core.AzureFederatedCredentialSpec {
	s := &core.AzureFederatedCredentialSpec{
		TenantID:                "11111111-1111-1111-1111-111111111111",
		SubscriptionID:          "22222222-2222-2222-2222-222222222222",
		ResourceGroup:           "rg",
		IdentityType:            "managed_identity",
		ManagedIdentityName:     "aks-ledger",
		CreateManagedIdentity:   true,
		FederatedCredentialName: "payments",
		Issuer:                  "https://oidc.prod-aks.azure.com/tenant/",
		Subject:                 "system:serviceaccount:payments:ledger",
		Audiences:               []string{core.DefaultAzureAudience},
		Source:                  core.Kubernetes,
	}
	if mutate != nil {
		mutate(s)
	}
	return s
}

func TestSetupManagedIdentityCreatesAndRecordsIntent(t *testing.T) {
	arm := &recordingARM{}
	outputs, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(nil), core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if len(arm.created) != 1 || len(arm.createdCreds) != 1 {
		t.Fatalf("created identities %v, credentials %v", arm.created, arm.createdCreds)
	}

	// Ownership gates deletion.
	if !outputs.Ref.Owned {
		t.Error("Owned = false for an identity this run created")
	}

	// The intent has to be recorded, or the trust-policy validator has nothing to compare the live credential against and reports skipped forever.
	for key, want := range map[string]string{
		"expected_issuer":   "https://oidc.prod-aks.azure.com/tenant/",
		"expected_subject":  "system:serviceaccount:payments:ledger",
		"expected_audience": core.DefaultAzureAudience,
	} {
		if got := outputs.Ref.ResourceIDs[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	// Entra matches case-sensitively, so the recorded values must be verbatim.
	if outputs.Ref.ResourceIDs["expected_subject"] != miSpec(nil).Subject {
		t.Error("the recorded subject was normalized; Entra compares it case-sensitively")
	}
}

// The rollback that matters: an identity created by this run, whose federated credential then fails, must be removed.
func TestSetupManagedIdentityRollsBackAnIdentityItCreated(t *testing.T) {
	arm := &recordingARM{createCredErr: errors.New("Authorization_RequestDenied")}

	_, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(nil), core.SetupOptions{})
	if err == nil {
		t.Fatal("want an error when the federated credential cannot be created")
	}

	if len(arm.created) != 1 {
		t.Fatalf("created = %v", arm.created)
	}
	if len(arm.deleted) != 1 || arm.deleted[0] != "aks-ledger" {
		t.Errorf("deleted = %v; an identity created by this run must be rolled back when the "+
			"credential fails", arm.deleted)
	}
}

// The other half, and the one that would be destructive if wrong: a PRE-EXISTING identity must never be deleted by a failed run.
func TestSetupManagedIdentityNeverDeletesAPreexistingIdentity(t *testing.T) {
	arm := &recordingARM{
		existing: &ManagedIdentity{
			Name: "aks-ledger", ResourceGroup: "rg",
			ID: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/" +
				"userAssignedIdentities/aks-ledger",
			ClientID: "client-x", PrincipalID: "principal-x",
		},
		createCredErr: errors.New("Authorization_RequestDenied"),
	}

	_, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(nil), core.SetupOptions{})
	if err == nil {
		t.Fatal("want an error")
	}
	if len(arm.deleted) != 0 {
		t.Errorf("deleted %v — a pre-existing identity was destroyed by a failed run, and other "+
			"workloads may federate through it", arm.deleted)
	}
	if len(arm.created) != 0 {
		t.Errorf("created %v when the identity already existed", arm.created)
	}
}

// An identity that does not exist and was not asked to be created is a not-found, not a silent creation.
func TestSetupManagedIdentityRefusesWhenAbsentAndNotAskedToCreate(t *testing.T) {
	arm := &recordingARM{}
	_, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(func(s *core.AzureFederatedCredentialSpec) {
			s.CreateManagedIdentity = false
		}), core.SetupOptions{})
	if err == nil {
		t.Fatal("want a not-found error")
	}
	if !core.IsCategory(err, core.ErrCategoryNotFound) {
		t.Errorf("category = %v, want not_found", core.CategoryOf(err))
	}
	if len(arm.created) != 0 {
		t.Errorf("created %v without being asked to", arm.created)
	}
}

// A failed role assignment must NOT fail the setup — the trust is established and working — but it must be surfaced, because the identity can now authenticate without the permissions the spec asked for.
func TestRoleAssignmentFailuresAreWarnedNotFatal(t *testing.T) {
	arm := &recordingARM{roleAssignErr: errors.New("Authorization_RequestDenied")}

	outputs, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(func(s *core.AzureFederatedCredentialSpec) {
			s.RoleAssignments = []core.AzureRoleAssignment{
				{RoleDefinitionID: "/roleDefinitions/reader", Scope: "/subscriptions/sub"},
			}
		}), core.SetupOptions{})
	if err != nil {
		t.Fatalf("a failed role assignment aborted the setup: %v", err)
	}
	if outputs == nil {
		t.Fatal("no outputs")
	}
	if len(arm.createdCreds) != 1 {
		t.Error("the federated credential was not created")
	}
}

func TestRoleAssignmentWarnings(t *testing.T) {
	if got := roleAssignmentWarnings(nil); got != nil {
		t.Errorf("no failures should produce no warnings, got %v", got)
	}

	warnings := roleAssignmentWarnings([]error{
		errors.New("role reader on scope /subscriptions/sub: denied"),
		errors.New("role writer on scope /subscriptions/sub: denied"),
	})
	if len(warnings) != 3 {
		t.Fatalf("got %d lines, want a header plus one per failure: %v", len(warnings), warnings)
	}
	// The header has to say what the state actually is, not just that something failed: the identity exists and can authenticate, without the permissions.
	if !strings.Contains(warnings[0], "can authenticate without having the permissions") {
		t.Errorf("the warning does not say what the resulting state is: %q", warnings[0])
	}
}

// A dry run must not create anything, and must still produce a plan naming every resource it would touch.
func TestSetupManagedIdentityDryRunCreatesNothing(t *testing.T) {
	arm := &recordingARM{}
	outputs, err := New(WithGraphClient(&listingGraph{}), WithARMClient(arm)).
		Setup(context.Background(), miSpec(func(s *core.AzureFederatedCredentialSpec) {
			s.RoleAssignments = []core.AzureRoleAssignment{
				{RoleDefinitionID: "/roleDefinitions/reader", Scope: "/subscriptions/sub"},
			}
		}), core.SetupOptions{DryRun: true})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if len(arm.created) != 0 || len(arm.createdCreds) != 0 || len(arm.roleAssignments) != 0 {
		t.Errorf("a dry run mutated: identities %v, credentials %v, roles %v",
			arm.created, arm.createdCreds, arm.roleAssignments)
	}
	// Three planned actions: the identity, the credential, the role assignment.
	if !strings.Contains(outputs.Values["plan"], "3 resources") {
		t.Errorf("plan = %q, want it to name every resource it would touch",
			outputs.Values["plan"])
	}
	// A dry run creates nothing, so it owns nothing.
	if outputs.Ref.Owned {
		t.Error("a dry run reported ownership of a resource it did not create")
	}
}

func TestRecordExpectedTrust(t *testing.T) {
	t.Run("a nil spec is a no-op", func(t *testing.T) {
		ids := map[string]string{}
		recordExpectedTrust(ids, nil)
		if len(ids) != 0 {
			t.Errorf("ids = %v", ids)
		}
	})

	t.Run("empty fields are not recorded as empty strings", func(t *testing.T) {
		// An empty recorded value is not the same as an unrecorded one: the validator treats a missing expectation as "nothing to compare" and skips, while an empty one would compare against "" and fail.
		ids := map[string]string{}
		recordExpectedTrust(ids, &core.AzureFederatedCredentialSpec{})
		if len(ids) != 0 {
			t.Errorf("ids = %v, want nothing recorded for an empty spec", ids)
		}
	})

	t.Run("only the first audience is recorded", func(t *testing.T) {
		ids := map[string]string{}
		recordExpectedTrust(ids, &core.AzureFederatedCredentialSpec{
			Issuer: "https://issuer", Subject: "sub",
			Audiences: []string{"first", "second"},
		})
		if ids["expected_audience"] != "first" {
			t.Errorf("expected_audience = %q", ids["expected_audience"])
		}
	})
}

// A pre-existing identity is not deleted, so the federated credential is the only thing standing between "deleted" and "still trusted": Delete must remove it.
func TestDeleteManagedIdentityRemovesTheFederatedCredential(t *testing.T) {
	arm := &recordingARM{existing: &ManagedIdentity{Name: "aks-ledger", ClientID: "c", PrincipalID: "p"}}
	p := New(WithGraphClient(&listingGraph{}), WithARMClient(arm))
	spec := miSpec(func(s *core.AzureFederatedCredentialSpec) { s.CreateManagedIdentity = false })

	out, err := p.Setup(context.Background(), spec, core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := p.Delete(context.Background(), out.Ref, core.DeleteOptions{Force: true}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(arm.deletedCreds) != 1 || arm.deletedCreds[0] != spec.FederatedCredentialName {
		t.Errorf("deleted credentials = %v, want [%s]", arm.deletedCreds, spec.FederatedCredentialName)
	}
	if len(arm.deleted) != 0 {
		t.Errorf("pre-existing identity was deleted: %v", arm.deleted)
	}

	// A ref written before the name was recorded carries only the ARM id.
	arm.deletedCreds = nil
	legacy := out.Ref
	legacy.ResourceIDs = map[string]string{
		"identity_name":           "aks-ledger",
		"federated_credential_id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/aks-ledger/federatedIdentityCredentials/old-cred",
	}
	if err := p.Delete(context.Background(), legacy, core.DeleteOptions{Force: true}); err != nil {
		t.Fatalf("Delete legacy: %v", err)
	}
	if len(arm.deletedCreds) != 1 || arm.deletedCreds[0] != "old-cred" {
		t.Errorf("legacy deleted credentials = %v, want [old-cred]", arm.deletedCreds)
	}
}

// A failed lookup is not "absent": creating over an identity that exists would mark it owned and let a later delete or rollback remove it.
func TestSetupManagedIdentityLookupFailureIsNotAbsence(t *testing.T) {
	arm := &recordingARM{getIdentityErr: errors.New("429 too many requests")}
	p := New(WithGraphClient(&listingGraph{}), WithARMClient(arm))

	if _, err := p.Setup(context.Background(), miSpec(nil), core.SetupOptions{}); err == nil {
		t.Fatal("Setup succeeded although the identity lookup failed")
	}
	if len(arm.created) != 0 || len(arm.deleted) != 0 {
		t.Errorf("created=%v deleted=%v, want neither", arm.created, arm.deleted)
	}
}

// Delete removes the role assignments Setup created, and leaves one the identity already held.
func TestDeleteRevokesOnlyTheRoleAssignmentsSetupCreated(t *testing.T) {
	const scope = "/subscriptions/sub"
	arm := &recordingARM{
		existing: &ManagedIdentity{Name: "aks-ledger", ClientID: "c", PrincipalID: "p"},
		held:     []*RoleAssignment{{ID: scope + "/providers/Microsoft.Authorization/roleAssignments/pre", RoleDefinitionID: "/roleDefinitions/reader", Scope: scope}},
	}
	p := New(WithGraphClient(&listingGraph{}), WithARMClient(arm))
	out, err := p.Setup(context.Background(), miSpec(func(s *core.AzureFederatedCredentialSpec) {
		s.CreateManagedIdentity = false
		s.RoleAssignments = []core.AzureRoleAssignment{
			{RoleDefinitionID: "/roleDefinitions/reader", Scope: scope},      // already held
			{RoleDefinitionID: "/roleDefinitions/contributor", Scope: scope}, // new
		}
	}), core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if len(arm.roleAssignments) != 1 || !strings.HasPrefix(arm.roleAssignments[0], "/roleDefinitions/contributor") {
		t.Fatalf("created assignments = %v, want only contributor", arm.roleAssignments)
	}

	// The live state now holds both.
	arm.held = append(arm.held, &RoleAssignment{ID: scope + "/providers/Microsoft.Authorization/roleAssignments/new", RoleDefinitionID: "/roleDefinitions/contributor", Scope: scope})
	if err := p.Delete(context.Background(), out.Ref, core.DeleteOptions{Force: true}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(arm.deletedAssignments) != 1 || arm.deletedAssignments[0] != "new" {
		t.Errorf("deleted assignments = %v, want only the one Setup created", arm.deletedAssignments)
	}
}

// The managed-identity path needs ARM, not Graph; without ARM it must say so rather than dereference a nil client.
func TestSetupManagedIdentityWithoutARMIsAnErrorNotAPanic(t *testing.T) {
	p := New(WithGraphClient(&listingGraph{}))
	p.resolveFailed = errors.New("no ambient credentials") // keep the test off the network
	if _, err := p.Setup(context.Background(), miSpec(nil), core.SetupOptions{}); err == nil {
		t.Error("Setup succeeded without an ARM client")
	}
}
