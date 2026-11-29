package core

import (
	"strings"
	"testing"
)

func TestAWSSpecRequiresSubjectScope(t *testing.T) {
	base := func() *AWSRoleTrustOIDCSpec {
		return &AWSRoleTrustOIDCSpec{
			RoleName:        "deploy",
			AccountID:       "123456789012",
			OIDCProviderURL: "https://token.actions.githubusercontent.com",
			Audience:        "sts.amazonaws.com",
			Source:          GitHubOIDC,
		}
	}

	tests := []struct {
		name    string
		mutate  func(*AWSRoleTrustOIDCSpec)
		wantErr string
	}{
		{"no subject is rejected", func(s *AWSRoleTrustOIDCSpec) {}, "subject is required"},
		{"blank subject is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "   " }, "subject is required"},
		{"star subject is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "*" }, "admits any workload"},
		{"star-colon-star is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "*:*" }, "admits any workload"},
		{"question-star is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "?*" }, "admits any workload"},
		{
			"opt-out without a justification is rejected",
			func(s *AWSRoleTrustOIDCSpec) { s.AllowUnscopedSubject = true },
			"requires unscoped_justification",
		},
		// The bar is the breadth score, not a list of spellings: these leave the tenant open just as "*" does.
		{"any-repository subject is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "repo:*" }, "admits any workload"},
		{"wildcard owner is rejected", func(s *AWSRoleTrustOIDCSpec) { s.Subject = "repo:*/*:ref:refs/heads/main" }, "admits any workload"},
		{
			"a tenant-open subject with the opt-in but no justification is rejected",
			func(s *AWSRoleTrustOIDCSpec) { s.Subject = "repo:*"; s.AllowUnscopedSubject = true },
			"requires unscoped_justification",
		},
		{
			"a tenant-open subject with the opt-in and a justification is accepted",
			func(s *AWSRoleTrustOIDCSpec) {
				s.Subject = "repo:*"
				s.AllowUnscopedSubject = true
				s.UnscopedJustification = "public read-only bucket"
			},
			"",
		},
		{
			"a real subject is accepted",
			func(s *AWSRoleTrustOIDCSpec) { s.Subject = "repo:myorg/myrepo:ref:refs/heads/main" },
			"",
		},
		{
			"a scoped wildcard is accepted",
			func(s *AWSRoleTrustOIDCSpec) {
				s.Subject = "repo:myorg/myrepo:*"
				s.SubjectCondition = "StringLike"
			},
			"",
		},
		{
			"a justified opt-out is accepted",
			func(s *AWSRoleTrustOIDCSpec) {
				s.AllowUnscopedSubject = true
				s.UnscopedJustification = "single-tenant issuer we operate"
			},
			"",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(s)
			err := s.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want valid, got %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want an error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("want an error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func gcpBase() *GCPWorkloadIdentityPoolSpec {
	return &GCPWorkloadIdentityPoolSpec{
		ProjectID:           "my-project",
		ProjectNumber:       "123456789012",
		PoolID:              "gh-pool",
		ProviderID:          "gh",
		ProviderType:        "oidc",
		OIDCIssuerURL:       "https://token.actions.githubusercontent.com",
		ServiceAccountEmail: "deployer@my-project.iam.gserviceaccount.com",
	}
}

// Two independent gates: the pool provider decides who may federate, the IAM binding decides who may then impersonate.
func TestGCPSpecRequiresBothGates(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*GCPWorkloadIdentityPoolSpec)
		wantErr string
	}{
		{"neither gate", func(s *GCPWorkloadIdentityPoolSpec) {}, "attribute_condition is required"},
		{
			"condition but no impersonation scope",
			func(s *GCPWorkloadIdentityPoolSpec) {
				s.AttributeCondition = `assertion.repository == "myorg/myrepo"`
			},
			"subject_scope or attribute_scope is required",
		},
		{
			"both scopes at once",
			func(s *GCPWorkloadIdentityPoolSpec) {
				s.AttributeCondition = `assertion.repository == "myorg/myrepo"`
				s.SubjectScope = "repo:myorg/myrepo:ref:refs/heads/main"
				s.AttributeScope = "repository/myorg/myrepo"
			},
			"mutually exclusive",
		},
		{
			"opt-out without a reason",
			func(s *GCPWorkloadIdentityPoolSpec) { s.AllowWholePoolImpersonation = true },
			"requires unscoped_justification",
		},
		{
			"both gates set",
			func(s *GCPWorkloadIdentityPoolSpec) {
				s.AttributeCondition = `assertion.repository == "myorg/myrepo"`
				s.SubjectScope = "repo:myorg/myrepo:ref:refs/heads/main"
			},
			"",
		},
		{
			"attribute scope is an acceptable alternative",
			func(s *GCPWorkloadIdentityPoolSpec) {
				s.AttributeCondition = `assertion.repository == "myorg/myrepo"`
				s.AttributeScope = "repository/myorg/myrepo"
			},
			"",
		},
		{
			"justified opt-out",
			func(s *GCPWorkloadIdentityPoolSpec) {
				s.AllowWholePoolImpersonation = true
				s.UnscopedJustification = "pool has exactly one provider and one workload"
			},
			"",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := gcpBase()
			tc.mutate(s)
			err := s.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want valid, got %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want an error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("want an error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// The IAM member string is what actually grants impersonation.
func TestImpersonationPrincipalIsScoped(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/gh-pool"
	const base = "principalSet://iam.googleapis.com/" + pool

	s := gcpBase()
	s.SubjectScope = "repo:myorg/myrepo:ref:refs/heads/main"
	// principal://, not principalSet://: a live SetIamPolicy refused the set form for a single subject.
	if got, want := s.ImpersonationPrincipal(pool), "principal://iam.googleapis.com/"+pool+"/subject/repo:myorg/myrepo:ref:refs/heads/main"; got != want {
		t.Errorf("subject scope:\n got %s\nwant %s", got, want)
	}

	s = gcpBase()
	s.AttributeScope = "repository/myorg/myrepo"
	if got, want := s.ImpersonationPrincipal(pool), base+"/attribute.repository/myorg/myrepo"; got != want {
		t.Errorf("attribute scope:\n got %s\nwant %s", got, want)
	}

	// Only reachable once Validate has demanded a justification.
	s = gcpBase()
	s.AllowWholePoolImpersonation = true
	if got, want := s.ImpersonationPrincipal(pool), base+"/*"; got != want {
		t.Errorf("opt-out:\n got %s\nwant %s", got, want)
	}
}

// Regression: the shared flag parser defaulted audience to sts.amazonaws.com for every mechanism type, so a GCP pool provider was created accepting the one audience every GitHub Actions run can request.
func TestGCPSpecDoesNotInheritTheAWSAudience(t *testing.T) {
	s := gcpBase()
	for _, aud := range s.AllowedAudiences {
		if aud == "sts.amazonaws.com" {
			t.Error("a GCP pool provider must not accept the AWS STS audience by default")
		}
	}
}

// These six validators existed, were exported, and were called from nowhere — so account_id was never checked to be twelve digits, tenant_id was never a UUID, and an http:// issuer was accepted into a trust policy.
func TestSpecsRejectMalformedIdentifiers(t *testing.T) {
	awsSpec := func(mut func(*AWSRoleTrustOIDCSpec)) error {
		s := &AWSRoleTrustOIDCSpec{
			RoleName: "deploy", AccountID: "123456789012",
			OIDCProviderURL: "https://token.actions.githubusercontent.com",
			Audience:        "sts.amazonaws.com",
			Subject:         "repo:o/r:ref:refs/heads/main",
		}
		mut(s)
		return s.Validate()
	}

	tests := []struct {
		name    string
		mut     func(*AWSRoleTrustOIDCSpec)
		wantErr string
	}{
		{"valid", func(*AWSRoleTrustOIDCSpec) {}, ""},
		{"account id too short", func(s *AWSRoleTrustOIDCSpec) { s.AccountID = "123" }, "invalid AWS account ID"},
		{"account id not numeric", func(s *AWSRoleTrustOIDCSpec) { s.AccountID = "12345678901a" }, "invalid AWS account ID"},
		{
			"http issuer cannot be pinned",
			func(s *AWSRoleTrustOIDCSpec) { s.OIDCProviderURL = "http://token.actions.githubusercontent.com" },
			"must use HTTPS",
		},
		{
			"issuer with no host",
			func(s *AWSRoleTrustOIDCSpec) { s.OIDCProviderURL = "https://" },
			"no host",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := awsSpec(tc.mut)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want valid, got %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want an error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("want %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// GovCloud and China role ARNs were rejected outright by an arn:aws:-only regex.
func TestRoleARNCoversEveryPartition(t *testing.T) {
	for _, arn := range []string{
		"arn:aws:iam::123456789012:role/deploy",
		"arn:aws-us-gov:iam::123456789012:role/deploy",
		"arn:aws-cn:iam::123456789012:role/deploy",
		"arn:aws-iso:iam::123456789012:role/path/deploy",
	} {
		if err := ValidateAWSRoleARN(arn); err != nil {
			t.Errorf("ValidateAWSRoleARN(%q) = %v, want nil", arn, err)
		}
	}
	for _, arn := range []string{
		"arn:aws:iam::123:role/deploy",       // account too short
		"arn:aws:s3:::bucket",                // not a role
		"arn:aws:iam::123456789012:user/bob", // not a role
		"deploy",
	} {
		if err := ValidateAWSRoleARN(arn); err == nil {
			t.Errorf("ValidateAWSRoleARN(%q) = nil, want an error", arn)
		}
	}
}

func TestAzureSpecValidatesItsIdentifiers(t *testing.T) {
	base := func() *AzureFederatedCredentialSpec {
		return &AzureFederatedCredentialSpec{
			TenantID:                "11111111-1111-1111-1111-111111111111",
			IdentityType:            "app_registration",
			ApplicationID:           "22222222-2222-2222-2222-222222222222",
			FederatedCredentialName: "cred",
			Issuer:                  "https://token.actions.githubusercontent.com",
			Subject:                 "repo:o/r:ref:refs/heads/main",
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("the valid shape must pass: %v", err)
	}

	s := base()
	s.TenantID = "common"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "multi-tenant alias") {
		t.Errorf("a multi-tenant alias must be refused, got %v", err)
	}

	s = base()
	s.ApplicationID = "my-app"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "Azure UUID") {
		t.Errorf("a non-UUID application id must be refused, got %v", err)
	}

	s = base()
	s.Issuer = "http://issuer.example.com"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Errorf("an http issuer must be refused, got %v", err)
	}
}
