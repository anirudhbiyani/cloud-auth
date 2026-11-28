package aws

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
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

// Round-trip: the policy this package GENERATES, read back through the parser it also owns, into the detector that judges it.

func idpRoleSpec(require bool) *core.AWSRoleTrustOIDCSpec {
	return &core.AWSRoleTrustOIDCSpec{
		RoleName: "deploy", AccountID: "123456789012",
		OIDCProviderURL:          "https://token.actions.githubusercontent.com",
		Audience:                 "sts.amazonaws.com",
		Subject:                  "repo:myorg/myrepo:ref:refs/heads/main",
		SubjectCondition:         "StringEquals",
		RequireIdPAuthorizedRole: require,
		Source:                   core.GitHubOIDC,
	}
}

func TestBuildTrustPolicyEmitsTheCondition(t *testing.T) {
	doc, err := buildTrustPolicy(
		"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
		idpRoleSpec(true))
	if err != nil {
		t.Fatalf("buildTrustPolicy: %v", err)
	}

	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(encoded), core.IdPAuthorizedRoleConditionKey) {
		t.Fatalf("the condition is absent:\n%s", encoded)
	}
	// A Bool condition, not a String one: the key answers "did the IdP authorize this role", and the comparison against the claim is STS's.
	if !strings.Contains(string(encoded), `"Bool":{"`+core.IdPAuthorizedRoleConditionKey+`":"true"}`) {
		t.Errorf("the condition is not a Bool:\n%s", encoded)
	}
}

// Off by default.
func TestBuildTrustPolicyOmitsTheConditionByDefault(t *testing.T) {
	doc, err := buildTrustPolicy(
		"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
		idpRoleSpec(false))
	if err != nil {
		t.Fatalf("buildTrustPolicy: %v", err)
	}
	encoded, _ := json.Marshal(doc)
	if strings.Contains(string(encoded), core.IdPAuthorizedRoleConditionKey) {
		t.Errorf("the condition appeared without being asked for:\n%s", encoded)
	}
}

// The generated policy, read back, must reach the detector — a generator and a parser that disagree produce a policy nothing can explain.
func TestIdPAuthorizedRoleRoundTrip(t *testing.T) {
	doc, err := buildTrustPolicy(
		"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
		idpRoleSpec(true))
	if err != nil {
		t.Fatalf("buildTrustPolicy: %v", err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	tp := readPolicy(t, string(encoded))

	var found bool
	for _, c := range tp.Conditions {
		if c.Claim == core.IdPAuthorizedRoleConditionKey {
			found = true
			if c.Operator != "Bool" || c.Value != "true" {
				t.Errorf("condition = %+v, want Bool/true", c)
			}
		}
	}
	if !found {
		t.Fatalf("the parser dropped the condition it just generated: %+v", tp.Conditions)
	}

	const role = "arn:aws:iam::123456789012:role/deploy"
	const subject = "repo:myorg/myrepo:ref:refs/heads/main"
	tok := &core.SourceToken{
		Kind: core.OIDC, Issuer: "https://token.actions.githubusercontent.com",
		Subject: subject, Audience: "sts.amazonaws.com",
	}

	t.Run("a token carrying the role validates", func(t *testing.T) {
		for _, f := range core.Explain(core.ExplainInput{
			Trust: tp, Token: tok, TargetRole: role,
			IdPAuthorizedRoles: []string{role},
		}) {
			if strings.HasPrefix(f.Detector, "idp-authorized-role") {
				t.Errorf("unexpected finding: %s — %s", f.Detector, f.Summary)
			}
		}
	})

	t.Run("a token missing the claim is diagnosed", func(t *testing.T) {
		var found bool
		for _, f := range core.Explain(core.ExplainInput{
			Trust: tp, Token: tok, TargetRole: role,
		}) {
			if f.Detector == "idp-authorized-role-missing" {
				found = true
			}
		}
		if !found {
			t.Error("a policy requiring the condition and a token without the claim produced " +
				"no named diagnosis")
		}
	})
}

// The claim is a string OR an array of role ARNs, and both shapes must read.
func TestIdPRoleClaimShapes(t *testing.T) {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	mk := func(claim any) string {
		return enc(map[string]any{"alg": "RS256"}) + "." +
			enc(map[string]any{
				"iss": "https://token.actions.githubusercontent.com",
				"sub": "repo:o/r:ref:refs/heads/main", "aud": "sts.amazonaws.com",
				core.IdPAuthorizedRoleClaim: claim,
			}) + ".sig"
	}

	for _, tc := range []struct {
		name  string
		claim any
		want  int
	}{
		{"single string", "arn:aws:iam::1:role/a", 1},
		{"array", []string{"arn:aws:iam::1:role/a", "arn:aws:iam::1:role/b"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jwt.StringOrSliceClaim(mk(tc.claim), core.IdPAuthorizedRoleClaim)
			if err != nil {
				t.Fatalf("reading the claim: %v", err)
			}
			if len(got) != tc.want {
				t.Errorf("got %d roles, want %d: %v", len(got), tc.want, got)
			}
		})
	}

	t.Run("absent is not an error", func(t *testing.T) {
		token := enc(map[string]any{"alg": "RS256"}) + "." +
			enc(map[string]any{"iss": "https://x", "sub": "s", "aud": "a"}) + ".sig"
		got, err := jwt.StringOrSliceClaim(token, core.IdPAuthorizedRoleClaim)
		if err != nil {
			t.Fatalf("an absent claim should not be an error: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("got %v, want nothing", got)
		}
	})
}

// The thumbprint must be computed from the certificate the issuer actually presents.
func TestThumbprintIsComputedFromTheServedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	// httptest serves a self-signed certificate — the same shape as an issuer behind a private CA, which is what WithThumbprintTLSConfig is for.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	p := New(WithThumbprintTLSConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))

	got, err := p.oidcThumbprint(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("oidcThumbprint: %v", err)
	}

	// Recompute independently from the server's own certificate.
	chain := srv.TLS.Certificates
	if len(chain) == 0 || len(chain[0].Certificate) == 0 {
		t.Fatal("test server has no certificate")
	}
	sum := sha1.Sum(chain[0].Certificate[len(chain[0].Certificate)-1])
	want := hex.EncodeToString(sum[:])

	if got != want {
		t.Errorf("thumbprint = %s, want %s (the served certificate's SHA-1)", got, want)
	}
	if got == strings.Repeat("0", 40) {
		t.Error("returned the old placeholder")
	}
	if len(got) != 40 {
		t.Errorf("thumbprint should be 40 hex characters, got %d", len(got))
	}
}

// An unreachable or non-TLS issuer is an error, never a placeholder.
func TestThumbprintFailsClosed(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer plain.Close()

	cases := map[string]string{
		"http issuer cannot be pinned": plain.URL,
		"unreachable host":             "https://127.0.0.1:1/",
		"not a url":                    "https://not a host::/",
		"empty":                        "",
	}
	for name, issuer := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := New().oidcThumbprint(context.Background(), issuer)
			if err == nil {
				t.Fatalf("want an error, got thumbprint %q", got)
			}
			if got != "" {
				t.Errorf("must return no thumbprint alongside an error, got %q", got)
			}
		})
	}
}

// The chain is verified by default.
func TestThumbprintVerifiesTheChainByDefault(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	_, err := New().oidcThumbprint(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("an untrusted certificate must not be pinned silently")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error should explain the verification failure, got %v", err)
	}
}

func TestThumbprintRespectsContextCancellation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().oidcThumbprint(ctx, srv.URL); err == nil {
		t.Fatal("want an error for a cancelled context")
	}
}

// Guard against a future edit weakening the handshake.
func TestThumbprintRequiresModernTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS11}
	srv.StartTLS()
	defer srv.Close()

	if _, err := New().oidcThumbprint(context.Background(), srv.URL); err == nil {
		t.Error("a TLS 1.1-only issuer should be refused")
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
	p, err := core.DefaultRegistry.GetLifecycleProvider(core.AWS)
	if err != nil {
		t.Fatalf("provider is not in the default registry: %v", err)
	}
	if p == nil {
		t.Fatal("registry returned a nil provider")
	}
	if _, ok := p.(*Provider); !ok {
		t.Errorf("registry holds a %T, want *Provider from this package", p)
	}
	if p.Name() != core.AWS {
		t.Errorf("registered under %q, want %q", p.Name(), core.AWS)
	}
}

// testRef is a mechanism reference carrying THIS cloud's resource ids.
func testRef() core.MechanismRef {
	return core.MechanismRef{
		ID:       "test-ref",
		Provider: New().Name(),
		ResourceIDs: map[string]string{
			"role_name":         "some-role",
			"role_arn":          "arn:aws:iam::123456789012:role/some-role",
			"account_id":        "123456789012",
			"oidc_provider_arn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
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
