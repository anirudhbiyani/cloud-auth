package azure

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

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
