package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// stubIAM implements just enough of IAMClient for the trust-policy and granted-policy lookups; every other method fails loudly if called.
type stubIAM struct {
	IAMClient
	role         *Role
	roleErr      error
	attached     []string
	attachedErr  error
	inline       []string
	inlineErr    error
	gotRoleNames []string
}

func (s *stubIAM) GetRole(_ context.Context, name string) (*Role, error) {
	s.gotRoleNames = append(s.gotRoleNames, name)
	return s.role, s.roleErr
}
func (s *stubIAM) ListAttachedRolePolicies(context.Context, string) ([]string, error) {
	return s.attached, s.attachedErr
}
func (s *stubIAM) ListRolePolicies(context.Context, string) ([]string, error) {
	return s.inline, s.inlineErr
}

func ref(role string) core.MechanismRef {
	return core.MechanismRef{
		ID:          "test",
		Type:        core.MechanismAWSRoleTrustOIDC,
		ResourceIDs: map[string]string{"role_name": role},
	}
}

const ghPolicy = `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
      "StringLike":   {"token.actions.githubusercontent.com:sub": "repo:myorg/myrepo:*"}
    }
  }]
}`

func TestTrustPolicyParsesLiveRolePolicy(t *testing.T) {
	p := &Provider{client: &stubIAM{role: &Role{RoleName: "r", AssumeRolePolicyDocument: ghPolicy}}}

	tp, err := p.TrustPolicy(context.Background(), ref("r"))
	if err != nil {
		t.Fatalf("TrustPolicy: %v", err)
	}
	// The ARN names the provider; the ISSUER is the https URL a token carries.
	if tp.Issuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("issuer = %q, want the https issuer URL derived from the ARN", tp.Issuer)
	}
	if len(tp.Audiences) != 1 || tp.Audiences[0] != "sts.amazonaws.com" {
		t.Errorf("audiences = %v", tp.Audiences)
	}
	if len(tp.Subjects) != 1 || tp.Subjects[0] != "repo:myorg/myrepo:*" {
		t.Errorf("subjects = %v", tp.Subjects)
	}
	if tp.Raw == "" {
		t.Error("Raw should carry the original document as evidence")
	}
}

func TestTrustPolicyHandlesScalarAndArrayForms(t *testing.T) {
	// IAM accepts a bare string or an array in Principal.Federated and in condition values.
	const arrayForm = `{
      "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": ["accounts.google.com"]},
        "Condition": {"StringEquals": {
           "accounts.google.com:oaud": ["sts.amazonaws.com", "other"],
           "accounts.google.com:sub":  "109876543210"
        }}
      }]
    }`
	p := &Provider{client: &stubIAM{role: &Role{AssumeRolePolicyDocument: arrayForm}}}
	tp, err := p.TrustPolicy(context.Background(), ref("r"))
	if err != nil {
		t.Fatalf("TrustPolicy: %v", err)
	}
	if tp.Issuer != "https://accounts.google.com" {
		t.Errorf("issuer = %q", tp.Issuer)
	}
	// :oaud is the audience key for Google (":aud" maps to azp there), so it must be collected too or the audience check would find nothing.
	if len(tp.Audiences) != 2 {
		t.Errorf("audiences = %v, want both entries from the array", tp.Audiences)
	}
	if len(tp.Subjects) != 1 || tp.Subjects[0] != "109876543210" {
		t.Errorf("subjects = %v", tp.Subjects)
	}
}

func TestTrustPolicyErrors(t *testing.T) {
	t.Run("propagates GetRole failure", func(t *testing.T) {
		p := &Provider{client: &stubIAM{roleErr: errors.New("AccessDenied")}}
		if _, err := p.TrustPolicy(context.Background(), ref("r")); err == nil {
			t.Error("expected an error when the role cannot be read")
		}
	})
	t.Run("rejects malformed policy json", func(t *testing.T) {
		p := &Provider{client: &stubIAM{role: &Role{AssumeRolePolicyDocument: "{not json"}}}
		if _, err := p.TrustPolicy(context.Background(), ref("r")); err == nil {
			t.Error("expected an error on unparseable policy")
		}
	})
	t.Run("requires a role name in the ref", func(t *testing.T) {
		p := &Provider{client: &stubIAM{}}
		if _, err := p.TrustPolicy(context.Background(), core.MechanismRef{ID: "x"}); err == nil {
			t.Error("expected an error when the ref carries no role_name")
		}
	})
}

func TestGrantedPoliciesCombinesAttachedAndInline(t *testing.T) {
	p := &Provider{client: &stubIAM{
		attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		inline:   []string{"inline-extra"},
	}}
	got, err := p.GrantedPolicies(context.Background(), ref("r"))
	if err != nil {
		t.Fatalf("GrantedPolicies: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want both the attached ARN and the inline policy", got)
	}
}

// The whole point of the wiring: the core validators must actually run against the provider rather than reporting "skipped".
func TestProviderSatisfiesValidationSources(t *testing.T) {
	var _ core.TrustPolicySource = (*Provider)(nil)
	var _ core.GrantedPolicySource = (*Provider)(nil)

	p := &Provider{client: &stubIAM{
		role:     &Role{AssumeRolePolicyDocument: ghPolicy},
		attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
	}}
	v := core.NewTrustPolicyMatchValidator(
		"https://token.actions.githubusercontent.com", "sts.amazonaws.com",
		"repo:myorg/myrepo:*", // what ghPolicy grants: the match is strict, so the recorded subject is the pattern itself
		p)
	check := v.Validate(context.Background(), ref("r"))
	if check.Status != core.CheckStatusPassed {
		t.Errorf("trust check = %s, want passed (message=%q)", check.Status, check.Message)
	}

	pv := core.NewPermissionsValidator(
		[]string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		p)
	if got := pv.Validate(context.Background(), ref("r")); got.Status != core.CheckStatusPassed {
		t.Errorf("permissions check = %s, want passed (message=%q)", got.Status, got.Message)
	}
}

// End-to-end: Provider.Validate must now actually run the trust-policy and permission checks, not just "role exists".
func TestValidateRunsTrustAndPermissionChecks(t *testing.T) {
	fullRef := core.MechanismRef{
		ID:   "m1",
		Type: core.MechanismAWSRoleTrustOIDC,
		ResourceIDs: map[string]string{
			"role_name":            "r",
			"expected_issuer":      "https://token.actions.githubusercontent.com",
			"expected_audience":    "sts.amazonaws.com",
			"expected_subject":     "repo:myorg/myrepo:*", // what ghPolicy grants
			"expected_policy_arns": "arn:aws:iam::aws:policy/ReadOnlyAccess",
		},
	}

	t.Run("healthy mechanism validates and is complete", func(t *testing.T) {
		p := &Provider{client: &stubIAM{
			role:     &Role{RoleName: "r", AssumeRolePolicyDocument: ghPolicy},
			attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		}}
		rep, err := p.Validate(context.Background(), fullRef, core.ValidateOptions{})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if !rep.IsValid() {
			t.Errorf("IsValid()=false; failed=%+v", rep.FailedChecks())
		}
		if !rep.IsComplete() {
			t.Errorf("IsComplete()=false; skipped=%+v", rep.SkippedChecks())
		}
	})

	t.Run("widened trust policy is detected", func(t *testing.T) {
		// Someone replaced the scoped subject with a wildcard — the confused deputy hole.
		const widened = `{"Statement":[{"Effect":"Allow",
			"Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
			"Condition":{"StringEquals":{"x:aud":"sts.amazonaws.com"},"StringLike":{"x:sub":"*"}}}]}`
		p := &Provider{client: &stubIAM{
			role:     &Role{RoleName: "r", AssumeRolePolicyDocument: widened},
			attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		}}
		rep, _ := p.Validate(context.Background(), fullRef, core.ValidateOptions{})
		if rep.IsValid() {
			t.Error("a wide-open subject condition must fail validation")
		}
	})

	t.Run("detached policy is detected", func(t *testing.T) {
		p := &Provider{client: &stubIAM{
			role:     &Role{RoleName: "r", AssumeRolePolicyDocument: ghPolicy},
			attached: nil, // policy was detached out-of-band
		}}
		rep, _ := p.Validate(context.Background(), fullRef, core.ValidateOptions{})
		if rep.IsValid() {
			t.Error("a missing expected policy must fail validation")
		}
	})

	t.Run("legacy ref without expectations degrades to skipped, not failed", func(t *testing.T) {
		legacy := core.MechanismRef{
			ID: "old", Type: core.MechanismAWSRoleTrustOIDC,
			ResourceIDs: map[string]string{"role_name": "r"},
		}
		p := &Provider{client: &stubIAM{role: &Role{RoleName: "r", AssumeRolePolicyDocument: ghPolicy}}}
		rep, err := p.Validate(context.Background(), legacy, core.ValidateOptions{})
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if !rep.IsValid() {
			t.Errorf("a pre-existing mechanism must not fail merely for lacking recorded intent: %+v", rep.FailedChecks())
		}
	})
}

// decode the generated policy into something assertable.
type builtPolicy struct {
	Statement []struct {
		Principal map[string]string            `json:"Principal"`
		Condition map[string]map[string]string `json:"Condition"`
	} `json:"Statement"`
}

func build(t *testing.T, spec *core.AWSRoleTrustOIDCSpec, arn string) builtPolicy {
	t.Helper()
	doc, err := buildTrustPolicy(arn, spec)
	if err != nil {
		t.Fatalf("buildTrustPolicy: %v", err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var bp builtPolicy
	if err := json.Unmarshal(raw, &bp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, raw)
	}
	if len(bp.Statement) != 1 {
		t.Fatalf("want 1 statement, got %d", len(bp.Statement))
	}
	return bp
}

// The condition key prefix is the OIDC PROVIDER NAME (host+path), never the provider ARN.
func TestTrustPolicyConditionKeysUseProviderNameNotARN(t *testing.T) {
	spec := &core.AWSRoleTrustOIDCSpec{
		OIDCProviderURL:  "https://token.actions.githubusercontent.com",
		Audience:         "sts.amazonaws.com",
		Subject:          "repo:myorg/myrepo:ref:refs/heads/main",
		SubjectCondition: "StringEquals",
		Source:           core.GitHubOIDC,
	}
	bp := build(t, spec, "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com")

	keys := map[string]string{}
	for _, byKey := range bp.Statement[0].Condition {
		for k, v := range byKey {
			keys[k] = v
		}
	}
	if got, ok := keys["token.actions.githubusercontent.com:aud"]; !ok || got != "sts.amazonaws.com" {
		t.Errorf("missing/incorrect aud condition key; got keys %v", keys)
	}
	if got, ok := keys["token.actions.githubusercontent.com:sub"]; !ok || got != spec.Subject {
		t.Errorf("missing/incorrect sub condition key; got keys %v", keys)
	}
	for k := range keys {
		if strings.HasPrefix(k, "arn:") {
			t.Errorf("condition key %q is built from the ARN; IAM would never populate it", k)
		}
	}
}

func TestTrustPolicyEKSIssuerWithPath(t *testing.T) {
	// An EKS issuer has a path component; the whole host+path is the prefix.
	spec := &core.AWSRoleTrustOIDCSpec{
		OIDCProviderURL: "https://oidc.eks.us-east-1.amazonaws.com/id/ABC123",
		Audience:        "sts.amazonaws.com",
		Subject:         "system:serviceaccount:ns:sa",
	}
	bp := build(t, spec, "arn:aws:iam::1:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC123")
	found := false
	for _, byKey := range bp.Statement[0].Condition {
		if _, ok := byKey["oidc.eks.us-east-1.amazonaws.com/id/ABC123:sub"]; ok {
			found = true
		}
	}
	if !found {
		t.Errorf("EKS sub condition key not built from host+path: %+v", bp.Statement[0].Condition)
	}
}

// Google is a BUILT-IN AWS identity provider: the principal is the bare issuer host, not a provider ARN.
func TestTrustPolicyGooglePrincipalIsBareHost(t *testing.T) {
	spec := &core.AWSRoleTrustOIDCSpec{
		OIDCProviderURL: "https://accounts.google.com",
		Audience:        "sts.amazonaws.com",
		Subject:         "109876543210987654321",
	}
	bp := build(t, spec, "") // no provider ARN exists for a built-in IdP
	if got := bp.Statement[0].Principal["Federated"]; got != "accounts.google.com" {
		t.Errorf("Federated principal = %q, want the bare host accounts.google.com", got)
	}
}

// For accounts.google.com the :aud key maps to the token's azp claim whenever azp is set — and GCE service-account tokens set it.
func TestTrustPolicyGooglePinsAudienceWithOaud(t *testing.T) {
	spec := &core.AWSRoleTrustOIDCSpec{
		OIDCProviderURL: "https://accounts.google.com",
		Audience:        "sts.amazonaws.com",
		Subject:         "109876543210987654321",
	}
	bp := build(t, spec, "")

	keys := map[string]string{}
	for _, byKey := range bp.Statement[0].Condition {
		for k, v := range byKey {
			keys[k] = v
		}
	}
	if got, ok := keys["accounts.google.com:oaud"]; !ok || got != "sts.amazonaws.com" {
		t.Errorf("audience must be pinned with :oaud for Google; got %v", keys)
	}
	if got, ok := keys["accounts.google.com:aud"]; ok && got == "sts.amazonaws.com" {
		t.Errorf(":aud must NOT be pinned to the audience for Google (it maps to azp); got %v", keys)
	}
	if got, ok := keys["accounts.google.com:sub"]; !ok || got != spec.Subject {
		t.Errorf("sub must be pinned; got %v", keys)
	}
}

func TestNeedsOIDCProviderResource(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"https://accounts.google.com", false}, // built-in
		{"https://cognito-identity.amazonaws.com", false},
		{"https://token.actions.githubusercontent.com", true},
		{"https://oidc.eks.us-east-1.amazonaws.com/id/A", true},
	}
	for _, tc := range tests {
		if got := needsOIDCProviderResource(tc.url); got != tc.want {
			t.Errorf("needsOIDCProviderResource(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// A spec with no subject must not produce a policy at all.
func TestTrustPolicyRefusesUnscopedSubject(t *testing.T) {
	spec := &core.AWSRoleTrustOIDCSpec{
		RoleName:        "deploy",
		AccountID:       "123456789012",
		OIDCProviderURL: "https://token.actions.githubusercontent.com",
		Audience:        "sts.amazonaws.com",
		Source:          core.GitHubOIDC,
		// Subject deliberately omitted.
	}
	doc, err := buildTrustPolicy("arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com", spec)
	if err == nil {
		raw, _ := json.Marshal(doc)
		t.Fatalf("built a world-assumable trust policy instead of refusing: %s", raw)
	}
	if !strings.Contains(err.Error(), "no subject condition") {
		t.Errorf("error should name the problem, got: %v", err)
	}
}

// The escape hatch still works, and still emits no sub condition — the point is that reaching it takes a deliberate flag, not an omission.
func TestTrustPolicyAllowsUnscopedWhenExplicit(t *testing.T) {
	spec := &core.AWSRoleTrustOIDCSpec{
		RoleName:              "internal-idp-role",
		AccountID:             "123456789012",
		OIDCProviderURL:       "https://idp.internal.example.com",
		Audience:              "sts.amazonaws.com",
		AllowUnscopedSubject:  true,
		UnscopedJustification: "issuer is operated by us and mints tokens for one workload only",
	}
	bp := build(t, spec, "arn:aws:iam::123456789012:oidc-provider/idp.internal.example.com")
	for op, kv := range bp.Statement[0].Condition {
		for key := range kv {
			if strings.HasSuffix(key, ":sub") {
				t.Errorf("%s pinned %s but the spec opted out of subject scoping", op, key)
			}
		}
	}
}

// The parser matched on the claim suffix "across any operator" and threw the operator away.

type policyIAM struct {
	IAMClient
	doc string
}

func (f *policyIAM) GetRole(_ context.Context, name string) (*Role, error) {
	return &Role{RoleName: name, ARN: "arn:aws:iam::123456789012:role/" + name,
		AssumeRolePolicyDocument: f.doc}, nil
}

func readPolicy(t *testing.T, doc string) *core.TrustPolicy {
	t.Helper()
	p := New(WithIAMClient(&policyIAM{doc: doc}))
	tp, err := p.TrustPolicy(context.Background(), core.MechanismRef{
		ID: "r", ResourceIDs: map[string]string{"role_name": "r"},
	})
	if err != nil {
		t.Fatalf("TrustPolicy: %v", err)
	}
	return tp
}

func TestTrustPolicyRetainsTheConditionOperator(t *testing.T) {
	const doc = `{
	  "Version": "2012-10-17",
	  "Statement": [{
	    "Effect": "Allow",
	    "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
	    "Action": "sts:AssumeRoleWithWebIdentity",
	    "Condition": {
	      "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
	      "StringLike": {"token.actions.githubusercontent.com:sub": "repo:myorg/myrepo:*"}
	    }
	  }]
	}`

	tp := readPolicy(t, doc)

	subs := conditionsFor(tp, "sub")
	if len(subs) != 1 {
		t.Fatalf("got %d subject conditions, want 1", len(subs))
	}
	if subs[0].Operator != "StringLike" {
		t.Errorf("subject operator = %q, want StringLike", subs[0].Operator)
	}

	auds := conditionsFor(tp, "aud", "oaud")
	if len(auds) != 1 || auds[0].Operator != "StringEquals" {
		t.Errorf("audience conditions = %+v, want one StringEquals", auds)
	}

	// The flattened views stay populated: the existing validators compare membership and do not care how a value is matched.
	if len(tp.Subjects) != 1 || tp.Subjects[0] != "repo:myorg/myrepo:*" {
		t.Errorf("Subjects = %v", tp.Subjects)
	}
	if len(tp.Audiences) != 1 {
		t.Errorf("Audiences = %v", tp.Audiences)
	}
}

// The two policies this test compares differ ONLY in the operator, and mean opposite things.
func TestOppositePoliciesAreDistinguishable(t *testing.T) {
	policy := func(operator string) string {
		return `{"Version":"2012-10-17","Statement":[{
		  "Effect":"Allow",
		  "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
		  "Action":"sts:AssumeRoleWithWebIdentity",
		  "Condition":{"` + operator + `":{"token.actions.githubusercontent.com:sub":"repo:myorg/myrepo:*"}}
		}]}`
	}

	wideOpen := readPolicy(t, policy("StringLike"))
	silentlyDead := readPolicy(t, policy("StringEquals"))

	subject := func(tp *core.TrustPolicy) core.TrustCondition {
		t.Helper()
		subs := conditionsFor(tp, "sub")
		if len(subs) != 1 {
			t.Fatalf("got %d subject conditions, want 1: %+v", len(subs), subs)
		}
		return subs[0]
	}
	open, dead := subject(wideOpen), subject(silentlyDead)

	// Both carry the same pattern; only the operator says whether it is expanded.
	if !strings.ContainsAny(open.Value, "*?") || !strings.ContainsAny(dead.Value, "*?") {
		t.Errorf("both conditions hold a wildcard: StringLike %+v, StringEquals %+v", open, dead)
	}
	// StringLike + trailing wildcard: too wide.
	if open.Operator != "StringLike" {
		t.Errorf("operator = %q; StringLike must survive parsing, or the pattern reads as matching nothing", open.Operator)
	}
	// StringEquals + the same value: matches nothing at all.
	if dead.Operator != "StringEquals" {
		t.Errorf("operator = %q; StringEquals compares literally and must not read as a pattern that matches", dead.Operator)
	}
}

// Iteration over the operator map is random, so a diff that reorders itself between runs would be unreadable.
func TestConditionOrderIsStable(t *testing.T) {
	const doc = `{"Version":"2012-10-17","Statement":[{
	  "Effect":"Allow",
	  "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
	  "Action":"sts:AssumeRoleWithWebIdentity",
	  "Condition":{
	    "StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},
	    "StringLike":{"token.actions.githubusercontent.com:sub":["repo:a/b:*","repo:c/d:*"]},
	    "ForAllValues:StringEquals":{"token.actions.githubusercontent.com:sub":"repo:e/f:main"}
	  }
	}]}`

	first := readPolicy(t, doc).Conditions
	for range 20 {
		got := readPolicy(t, doc).Conditions
		if len(got) != len(first) {
			t.Fatalf("condition count changed: %d then %d", len(first), len(got))
		}
		for i := range got {
			if got[i] != first[i] {
				t.Fatalf("condition order changed at %d:\n first: %+v\n then:  %+v",
					i, first[i], got[i])
			}
		}
	}
}

// A Deny does not grant trust, and folding one into the allowed set would report a restriction as a permission.
func TestDenyStatementsAreIgnored(t *testing.T) {
	const doc = `{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow",
	   "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
	   "Action":"sts:AssumeRoleWithWebIdentity",
	   "Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:a/b:ref:refs/heads/main"}}},
	  {"Effect":"Deny",
	   "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
	   "Action":"sts:AssumeRoleWithWebIdentity",
	   "Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:evil/*"}}}
	]}`

	tp := readPolicy(t, doc)
	for _, c := range tp.Conditions {
		if c.Value == "repo:evil/*" {
			t.Error("a Deny condition was collected as though it granted trust")
		}
	}
	if len(conditionsFor(tp, "sub")) != 1 {
		t.Errorf("got %d subject conditions, want 1", len(conditionsFor(tp, "sub")))
	}
}

const (
	fedPrincipal = `"Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	pinnedStmt   = `{"Effect": "Allow", ` + fedPrincipal + `, "Action": "sts:AssumeRoleWithWebIdentity",
	  "Condition": {"StringEquals": {
	    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
	    "token.actions.githubusercontent.com:sub": "repo:myorg/myrepo:ref:refs/heads/main"}}}`
)

// Statements grant independently: a second one that pins only the audience admits every subject, whatever the first pins.
func TestTrustPolicySeesAnAudienceOnlyStatement(t *testing.T) {
	tp := readPolicy(t, `{"Statement": [`+pinnedStmt+`, {"Effect": "Allow", `+fedPrincipal+`,
	  "Action": "sts:AssumeRoleWithWebIdentity",
	  "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}`)

	if !slices.Contains(tp.Subjects, "*") {
		t.Errorf("subjects = %v, want the unpinned statement reported as \"*\"", tp.Subjects)
	}
}

// StringNotEquals names who is kept out; reading its value as the granted subject reports a wide-open trust as exact.
func TestTrustPolicyDoesNotReadANegationAsAGrant(t *testing.T) {
	tp := readPolicy(t, `{"Statement": [{"Effect": "Allow", `+fedPrincipal+`,
	  "Action": "sts:AssumeRoleWithWebIdentity",
	  "Condition": {
	    "StringEquals":    {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
	    "StringNotEquals": {"token.actions.githubusercontent.com:sub": "repo:myorg/myrepo:ref:refs/heads/main"}}}]}`)

	if len(tp.Subjects) != 1 || tp.Subjects[0] != "*" {
		t.Errorf("subjects = %v, want [*]: a negated subject admits everything else", tp.Subjects)
	}
}

// conditionsFor returns the parsed conditions on the named claims.
func conditionsFor(tp *core.TrustPolicy, claims ...string) []core.TrustCondition {
	var out []core.TrustCondition
	for _, c := range tp.Conditions {
		if slices.Contains(claims, c.Claim) {
			out = append(out, c)
		}
	}
	return out
}

// A document that is already JSON is not decoded a second time: that would rewrite a literal "%2F" or "+" inside a condition value.
func TestURLDecodeIfNeededLeavesJSONAlone(t *testing.T) {
	const doc = `{"Statement":[{"Condition":{"StringEquals":{"x:sub":"a%2Fb+c"}}}]}`
	if got, err := urlDecodeIfNeeded(doc); err != nil || got != doc {
		t.Errorf("JSON was rewritten: %q, %v", got, err)
	}
	if got, err := urlDecodeIfNeeded(url.QueryEscape(doc)); err != nil || got != doc {
		t.Errorf("an encoded document was not decoded: %q, %v", got, err)
	}
}

// A role that trusts a second identity provider must not read as trusting only the first.
func TestTrustPolicyReportsEveryFederatedPrincipal(t *testing.T) {
	const doc = `{"Statement":[
	 {"Effect":"Allow","Principal":{"Federated":["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com","arn:aws:iam::123456789012:oidc-provider/evil.example.com"]},
	  "Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:o/r:ref:refs/heads/main"}}}]}`
	p := New(WithIAMClient(&policyIAM{doc: doc}))
	tp, err := p.TrustPolicy(context.Background(), core.MechanismRef{ResourceIDs: map[string]string{"role_name": "r"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tp.Issuer, "token.actions.githubusercontent.com") || !strings.Contains(tp.Issuer, "evil.example.com") {
		t.Errorf("Issuer = %q, want both identity providers named", tp.Issuer)
	}
}
