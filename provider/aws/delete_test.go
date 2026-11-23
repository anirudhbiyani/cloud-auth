package aws

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// deleteIAM is an in-memory IAM that records every mutation, so a test can assert what Delete did and did not touch.
type deleteIAM struct {
	IAMClient
	roles    map[string]*Role
	attached map[string][]string
	oidc     map[string]bool
	calls    []string

	failAttach string   // policy ARN whose attach is refused
	clientIDs  []string // the OIDC provider's audiences; sts.amazonaws.com when nil
}

func (f *deleteIAM) GetRole(_ context.Context, n string) (*Role, error) {
	if r, ok := f.roles[n]; ok {
		snapshot := *r // IAM returns a snapshot, not a live view
		return &snapshot, nil
	}
	return nil, errors.New("NoSuchEntity: role not found")
}
func (f *deleteIAM) ListRoles(context.Context) ([]*Role, error) {
	var out []*Role
	for _, r := range f.roles {
		out = append(out, r)
	}
	return out, nil
}
func (f *deleteIAM) UpdateAssumeRolePolicy(_ context.Context, n, p string) error {
	f.calls = append(f.calls, "UpdateAssumeRolePolicy "+n)
	f.roles[n].AssumeRolePolicyDocument = p
	return nil
}
func (f *deleteIAM) DeleteRole(_ context.Context, n string) error {
	f.calls = append(f.calls, "DeleteRole "+n)
	delete(f.roles, n)
	return nil
}
func (f *deleteIAM) DetachRolePolicy(_ context.Context, n, a string) error {
	f.calls = append(f.calls, "DetachRolePolicy "+a)
	f.attached[n] = nil
	return nil
}
func (f *deleteIAM) ListAttachedRolePolicies(_ context.Context, n string) ([]string, error) {
	return f.attached[n], nil
}
func (f *deleteIAM) ListRolePolicies(context.Context, string) ([]string, error) { return nil, nil }
func (f *deleteIAM) AttachRolePolicy(_ context.Context, n, a string) error {
	if a == f.failAttach {
		return errors.New("AccessDenied")
	}
	f.attached[n] = append(f.attached[n], a)
	return nil
}
func (f *deleteIAM) ListOpenIDConnectProviders(context.Context) ([]string, error) {
	var out []string
	for arn := range f.oidc {
		out = append(out, arn)
	}
	return out, nil
}
func (f *deleteIAM) GetOpenIDConnectProvider(_ context.Context, arn string) (*OIDCProvider, error) {
	ids := f.clientIDs
	if ids == nil {
		ids = []string{"sts.amazonaws.com"}
	}
	return &OIDCProvider{ARN: arn, URL: strings.SplitN(arn, "oidc-provider/", 2)[1], ClientIDList: ids}, nil
}
func (f *deleteIAM) DeleteOpenIDConnectProvider(_ context.Context, arn string) error {
	f.calls = append(f.calls, "DeleteOpenIDConnectProvider")
	delete(f.oidc, arn)
	return nil
}

const (
	delGHProviderARN = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	ec2Trust         = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
)

func ghTrust() string {
	return `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"` + delGHProviderARN + `"}}]}`
}

// Setup on a role and OIDC provider that already existed must leave both in place on Delete: the role gets its previous trust policy back, nothing else is touched.
func TestDeleteLeavesPreexistingRoleAndProvider(t *testing.T) {
	f := &deleteIAM{
		roles: map[string]*Role{"legacy": {
			ARN: "arn:aws:iam::111122223333:role/legacy", RoleName: "legacy", AssumeRolePolicyDocument: ec2Trust,
		}},
		attached: map[string][]string{"legacy": {"arn:aws:iam::aws:policy/Unrelated"}},
		oidc:     map[string]bool{delGHProviderARN: true},
	}
	p := New(WithIAMClient(f))
	out, err := p.Setup(context.Background(), &core.AWSRoleTrustOIDCSpec{
		RoleName: "legacy", AccountID: "111122223333",
		OIDCProviderURL: "https://token.actions.githubusercontent.com", Audience: "sts.amazonaws.com",
		Subject: "repo:org/repo:ref:refs/heads/main", Source: core.Cloud("github_oidc"),
	}, core.SetupOptions{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if f.roles["legacy"].AssumeRolePolicyDocument == ec2Trust {
		t.Fatal("Setup did not update the trust policy; the test proves nothing")
	}

	f.calls = nil
	if err := p.Delete(context.Background(), out.Ref, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := strings.Join(f.calls, ","); got != "UpdateAssumeRolePolicy legacy" {
		t.Errorf("Delete calls = %q, want only the trust-policy restore", got)
	}
	if r := f.roles["legacy"]; r == nil || r.AssumeRolePolicyDocument != ec2Trust {
		t.Errorf("role after Delete = %+v, want the original trust policy restored", r)
	}
	if !f.oidc[delGHProviderARN] || len(f.attached["legacy"]) != 1 {
		t.Error("pre-existing OIDC provider or attached policy was removed")
	}
}

func ownedRef() core.MechanismRef {
	return core.MechanismRef{ID: "m", Type: core.MechanismAWSRoleTrustOIDC, Owned: true, ResourceIDs: map[string]string{
		"role_name": "mine", "oidc_provider_arn": delGHProviderARN,
		"created_role": "true", "created_oidc_provider": "true",
	}}
}

// A provider this mechanism created is still shared once a later mechanism reuses it.
func TestDeleteKeepsCreatedProviderWhileAnotherRoleTrustsIt(t *testing.T) {
	f := &deleteIAM{
		roles:    map[string]*Role{"mine": {RoleName: "mine"}, "other": {RoleName: "other", AssumeRolePolicyDocument: ghTrust()}},
		attached: map[string][]string{},
		oidc:     map[string]bool{delGHProviderARN: true},
	}
	p := New(WithIAMClient(f))
	if err := p.Delete(context.Background(), ownedRef(), core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := f.roles["mine"]; ok {
		t.Error("created role was not deleted")
	}
	if !f.oidc[delGHProviderARN] {
		t.Error("OIDC provider deleted while role \"other\" still trusts it")
	}

	delete(f.roles, "other")
	f.roles["mine"] = &Role{RoleName: "mine"}
	if err := p.Delete(context.Background(), ownedRef(), core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if f.oidc[delGHProviderARN] {
		t.Error("created, now-unused OIDC provider was left behind")
	}
}

// A ref from before ownership was recorded, naming a role without the managed-by tag, must fail rather than delete the role or claim success.
func TestDeleteLegacyRefRefusesUntaggedRole(t *testing.T) {
	f := &deleteIAM{
		roles:    map[string]*Role{"legacy": {RoleName: "legacy", AssumeRolePolicyDocument: ghTrust()}},
		attached: map[string][]string{},
		oidc:     map[string]bool{delGHProviderARN: true},
	}
	legacy := core.MechanismRef{ID: "m", Type: core.MechanismAWSRoleTrustOIDC, Owned: true, ResourceIDs: map[string]string{
		"role_name": "legacy", "oidc_provider_arn": delGHProviderARN,
	}}
	p := New(WithIAMClient(f))
	if err := p.Delete(context.Background(), legacy, core.DeleteOptions{}); err == nil {
		t.Error("Delete succeeded on a role cloud-auth cannot prove it created")
	}
	if len(f.calls) != 0 {
		t.Errorf("Delete mutated IAM: %v", f.calls)
	}

	// The same ref on a role CreateRole tagged is deleted, provider left alone (not recorded as created).
	f.roles["legacy"].Tags = map[string]string{"managed-by": "cloud-auth"}
	if err := p.Delete(context.Background(), legacy, core.DeleteOptions{}); err != nil {
		t.Fatalf("Delete tagged legacy role: %v", err)
	}
	if _, ok := f.roles["legacy"]; ok || !f.oidc[delGHProviderARN] {
		t.Errorf("roles=%v oidc=%v, want role gone and provider kept", f.roles, f.oidc)
	}
}

func legacyRoleIAM() *deleteIAM {
	return &deleteIAM{
		roles: map[string]*Role{"legacy": {
			ARN: "arn:aws:iam::111122223333:role/legacy", RoleName: "legacy", AssumeRolePolicyDocument: ec2Trust,
		}},
		attached: map[string][]string{"legacy": {"arn:aws:iam::aws:policy/Unrelated"}},
		oidc:     map[string]bool{delGHProviderARN: true},
	}
}

func legacyRoleSpec() *core.AWSRoleTrustOIDCSpec {
	return &core.AWSRoleTrustOIDCSpec{
		RoleName: "legacy", AccountID: "111122223333",
		OIDCProviderURL: "https://token.actions.githubusercontent.com", Audience: "sts.amazonaws.com",
		Subject: "repo:org/repo:ref:refs/heads/main", Source: core.Cloud("github_oidc"),
	}
}

// A failed setup on a role that already existed must put it back: the trust policy it had, and only the attachments it had.
func TestSetupRollbackRestoresAPreexistingRole(t *testing.T) {
	f := legacyRoleIAM()
	f.failAttach = "arn:aws:iam::aws:policy/Second"
	spec := legacyRoleSpec()
	spec.PolicyARNs = []string{"arn:aws:iam::aws:policy/First", f.failAttach}

	if _, err := New(WithIAMClient(f)).Setup(context.Background(), spec, core.SetupOptions{}); err == nil {
		t.Fatal("want the attach failure")
	}
	if got := f.roles["legacy"]; got == nil || got.AssumeRolePolicyDocument != ec2Trust {
		t.Errorf("role after rollback = %+v, want the original trust policy restored", got)
	}
	if !slices.Contains(f.calls, "DetachRolePolicy arn:aws:iam::aws:policy/First") {
		t.Errorf("calls = %v, want the policy this run attached detached again", f.calls)
	}
	if slices.Contains(f.calls, "DeleteRole legacy") {
		t.Error("rollback deleted a role it did not create")
	}
}

// Reusing a provider that does not list the audience produces a trust STS will never honour; setup must say so instead of succeeding.
func TestSetupRefusesAReusedProviderWithoutTheAudience(t *testing.T) {
	f := legacyRoleIAM()
	f.clientIDs = []string{"some-other-audience"}

	_, err := New(WithIAMClient(f)).Setup(context.Background(), legacyRoleSpec(), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "does not list audience") {
		t.Fatalf("Setup err = %v, want the missing audience named", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("Setup changed IAM before refusing: %v", f.calls)
	}
}
