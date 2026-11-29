package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
)

var refNow = time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

// firstFinding returns the joined messages so tests can assert on substrings.
func joinFindings(ds []diagnosis) string {
	var b strings.Builder
	for _, d := range ds {
		fmt.Fprintln(&b, d.String())
	}
	return b.String()
}

func federatableRT() *core.Runtime {
	return &core.Runtime{Cloud: core.AWS, SubRuntime: "eks-irsa", Federatable: true}
}

func TestDiagnoseDetectionFailed(t *testing.T) {
	p := preflight{detectErr: fmt.Errorf("no supported runtime detected"), now: refNow}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "could not detect a source runtime") {
		t.Errorf("want detection-failure message, got:\n%s", out)
	}
}

func TestDiagnoseNonFederatableRuntime(t *testing.T) {
	p := preflight{
		runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "eks-pod-identity", Federatable: false},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "not federatable") || !strings.Contains(out, "eks-pod-identity") {
		t.Errorf("want non-federatable message naming the sub-runtime, got:\n%s", out)
	}
}

func TestDiagnoseMintNonFederatable(t *testing.T) {
	p := preflight{
		runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "eks-pod-identity", Federatable: true},
		mintErr: fmt.Errorf("mint: %w", core.ErrNonFederatableSource),
		target:  core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: "aud"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "cannot produce a federatable token") {
		t.Errorf("want ErrNonFederatableSource message, got:\n%s", out)
	}
}

func TestDiagnoseNoFirstClassPath(t *testing.T) {
	p := preflight{
		runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "ec2", Federatable: true},
		mintErr: fmt.Errorf("bridge: %w", core.ErrNoFirstClassPath),
		target:  core.AzureTarget{Tenant: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222", Scope: "https://storage.azure.com/.default", TokenAudience: "api://AzureADTokenExchange"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "no first-class keyless path") {
		t.Errorf("want ErrNoFirstClassPath message, got:\n%s", out)
	}
	// AWS has a first-class remedy now, so the guidance must name it rather than send the operator off to build a bridge.
	if !strings.Contains(out, "outbound identity federation") {
		t.Errorf("want AWS outbound-federation guidance, got:\n%s", out)
	}
	if strings.Contains(out, "OIDC bridge") {
		t.Errorf("AWS guidance should no longer recommend building a bridge, got:\n%s", out)
	}
}

// A source with no first-class remedy still gets the generic bridge guidance.
func TestDiagnoseNoFirstClassPathNonAWS(t *testing.T) {
	p := preflight{
		runtime: &core.Runtime{Cloud: core.GCP, SubRuntime: "gce", Federatable: true},
		mintErr: fmt.Errorf("bridge: %w", core.ErrNoFirstClassPath),
		target:  core.AzureTarget{Tenant: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222", Scope: "https://storage.azure.com/.default", TokenAudience: "api://AzureADTokenExchange"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "OIDC bridge") {
		t.Errorf("want generic bridge guidance, got:\n%s", out)
	}
}

func TestDiagnoseAudienceMismatch(t *testing.T) {
	p := preflight{
		runtime: federatableRT(),
		token:   &core.SourceToken{Audience: "wrong-aud"},
		target:  core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: "right-aud"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "audience mismatch") || !strings.Contains(out, "wrong-aud") || !strings.Contains(out, "right-aud") {
		t.Errorf("want audience-mismatch message with both values, got:\n%s", out)
	}
}

func TestDiagnoseAudienceMissing(t *testing.T) {
	p := preflight{
		runtime: federatableRT(),
		token:   &core.SourceToken{Audience: ""},
		target:  core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: "right-aud"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "no audience") {
		t.Errorf("want audience-missing message, got:\n%s", out)
	}
}

func TestDiagnoseExpiredToken(t *testing.T) {
	p := preflight{
		runtime: federatableRT(),
		token:   &core.SourceToken{Audience: "aud", Expiry: refNow.Add(-time.Minute)},
		target:  core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x", TokenAudience: "aud"},
		now:     refNow,
		skew:    30 * time.Second,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "expired") || !strings.Contains(out, "clock") {
		t.Errorf("want expiry/clock-skew message, got:\n%s", out)
	}
}

func TestDiagnoseAzureCaseSensitivity(t *testing.T) {
	p := preflight{
		runtime: federatableRT(),
		token:   &core.SourceToken{Audience: "api://AzureADTokenExchange"},
		target:  core.AzureTarget{Tenant: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222", Scope: "https://storage.azure.com/.default", TokenAudience: "api://azureadtokenexchange"},
		now:     refNow,
	}
	out := joinFindings(diagnose(p))
	if !strings.Contains(out, "Azure case-sensitivity") {
		t.Errorf("want Azure case-sensitivity message, got:\n%s", out)
	}
}

func TestDiagnoseHappyPath(t *testing.T) {
	p := preflight{
		runtime: federatableRT(),
		token:   &core.SourceToken{Audience: "aud", Expiry: refNow.Add(time.Hour)},
		target:  core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/x", TokenAudience: "aud"},
		now:     refNow,
		skew:    30 * time.Second,
	}
	ds := diagnose(p)
	out := joinFindings(ds)
	if strings.Contains(out, "✗") {
		t.Errorf("happy path should have no failures, got:\n%s", out)
	}
	if !strings.Contains(out, "minted successfully") || !strings.Contains(out, "audience matches") {
		t.Errorf("want success findings, got:\n%s", out)
	}
	// The proof kind decides which target-side trust applies, so "it minted" on its own is not enough for an operator to act on.
	if !strings.Contains(out, "kind ") {
		t.Errorf("want the minted proof kind reported, got:\n%s", out)
	}
}

func TestExchangeAdvisoryPerCloud(t *testing.T) {
	cases := []struct {
		target core.Target
		want   string
	}{
		{core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/x"}, "AssumeRoleWithWebIdentity"},
		{core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/p"}, "workload identity pool"},
		{core.AzureTarget{Tenant: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222", Scope: "s"}, "federated identity credential"},
		{core.AnthropicTarget{FederationRuleID: "fdrl_x"}, "federation rule"},
		{core.OpenAITarget{IdentityProviderID: "wip_x", ServiceAccountID: "sa_x"}, "identity provider"},
	}
	for _, c := range cases {
		got := exchangeAdvisory(c.target)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s advisory missing %q, got:\n%s", c.target.Cloud(), c.want, got)
		}
	}
}

func TestWriteDiagnosesAdvisoryOnlyWhenMintOK(t *testing.T) {
	// Mint failed => no exchange advisory should be printed.
	var b strings.Builder
	p := preflight{
		runtime: federatableRT(),
		mintErr: fmt.Errorf("boom"),
		target:  core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r", TokenAudience: "aud"},
		now:     refNow,
	}
	writeDiagnoses(&b, p, diagnose(p))
	if strings.Contains(b.String(), "AssumeRoleWithWebIdentity") {
		t.Errorf("advisory must not appear when mint failed, got:\n%s", b.String())
	}
}

// bridgeGuidance was dead code: it was reached only from the mint-error path, and no source returns ErrNoFirstClassPath — sources return ErrNonFederatableSource, the exchangers return ErrNoFirstClassPath, and doctor never calls an exchanger.
func TestDoctorWarnsWhenTheTargetWillNotAcceptTheProofKind(t *testing.T) {
	sigv4 := &core.SourceToken{
		Kind: core.AWSSigV4, Value: "signed-request",
		Issuer: "https://sts.amazonaws.com", Subject: "arn:aws:iam::1:role/instance",
		Audience: "sts.amazonaws.com", Expiry: time.Now().Add(time.Hour),
	}

	for _, tc := range []struct {
		name     string
		target   core.Target
		wantWarn bool
		msgHas   string
	}{
		{
			name:     "SigV4 at AWS is refused",
			target:   core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/deploy"},
			wantWarn: true, msgHas: "sts:GetWebIdentityToken",
		},
		{
			name: "SigV4 at Azure is refused",
			target: core.AzureTarget{
				Tenant:   "11111111-1111-1111-1111-111111111111",
				ClientID: "22222222-2222-2222-2222-222222222222",
				Scope:    "https://management.azure.com/.default",
			},
			wantWarn: true, msgHas: "EKS IRSA",
		},
		{
			// GCP's STS verifies a SigV4 proof by calling GetCallerIdentity.
			name: "SigV4 at GCP is fine",
			target: core.GCPTarget{
				WorkloadIdentityPool: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
			},
			wantWarn: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok := *sigv4
			tok.Audience = tc.target.Audience()
			p := preflight{
				runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "ec2", Federatable: true},
				target:  tc.target, token: &tok,
				now: time.Now(), skew: defaultClockSkew,
			}

			var found bool
			var message string
			for _, d := range diagnose(p) {
				if strings.Contains(d.Message, "will not accept") {
					found, message = true, d.Message
					break
				}
			}
			if found != tc.wantWarn {
				t.Fatalf("warned = %v, want %v", found, tc.wantWarn)
			}
			if tc.msgHas != "" && !strings.Contains(message, tc.msgHas) {
				t.Errorf("the guidance does not name %q: %s", tc.msgHas, message)
			}
		})
	}
}

// An OIDC proof is what every target wants; warning about it would be noise on the common path.
func TestNoProofKindWarningForOIDC(t *testing.T) {
	target := core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/deploy"}
	p := preflight{
		runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "eks-irsa", Federatable: true},
		target:  target,
		token: &core.SourceToken{
			Kind: core.OIDC, Audience: target.Audience(),
			Issuer: "https://oidc.eks/x", Subject: "system:serviceaccount:ns:sa",
			Expiry: time.Now().Add(time.Hour),
		},
		now: time.Now(), skew: defaultClockSkew,
	}
	for _, d := range diagnose(p) {
		if strings.Contains(d.Message, "will not accept") {
			t.Errorf("warned about an OIDC proof: %s", d.Message)
		}
	}
}

// GCP accepts SigV4, but doctor must still name it as the legacy path and point at the standard one.
func TestDoctorNamesTheLegacyPathWhenGCPAcceptsSigV4(t *testing.T) {
	target := core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x"}
	p := preflight{
		runtime: &core.Runtime{Cloud: core.AWS, SubRuntime: "ec2", Federatable: true},
		target:  target,
		token: &core.SourceToken{Kind: core.AWSSigV4, Value: "signed-request", Subject: "arn:aws:iam::1:role/instance",
			Audience: target.Audience(), Expiry: time.Now().Add(time.Hour)},
		now: time.Now(), skew: defaultClockSkew,
	}
	for _, d := range diagnose(p) {
		if strings.Contains(d.Message, "legacy path") {
			if !d.OK || !strings.Contains(d.Message, "EnableOutboundWebIdentityFederation") {
				t.Fatalf("legacy diagnosis = %+v", d)
			}
			return
		}
	}
	t.Fatal("doctor did not name the legacy SigV4 path for a GCP target")
}

// A managed identity asked for a Microsoft resource is refused by the source, and doctor must pass on the source's reason: the fix is the audience, not a different runtime.
func TestDiagnoseAzureManagedIdentityAudienceRefusal(t *testing.T) {
	azure := source.NewAzure(source.WithAzureEnv(func(k string) string {
		return map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1/t", "IDENTITY_HEADER": "h", "WEBSITE_SITE_NAME": "s"}[k]
	}))
	rt, err := azure.Detect(context.Background())
	if err != nil || !rt.Federatable {
		t.Fatalf("Detect = %+v, %v; want a federatable app-service runtime", rt, err)
	}
	const audience = "https://management.azure.com/"
	_, mintErr := azure.Mint(context.Background(), audience)
	if !errors.Is(mintErr, core.ErrNonFederatableSource) {
		t.Fatalf("mint err = %v, want ErrNonFederatableSource", mintErr)
	}

	out := joinFindings(diagnose(preflight{
		runtime: rt,
		mintErr: mintErr,
		target:  core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/x", TokenAudience: audience},
		now:     refNow,
	}))
	for _, want := range []string{"azure/app-service", "management.azure.com", "api://<application-id>"} {
		if !strings.Contains(out, want) {
			t.Errorf("the finding should mention %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Switch to an OIDC-native source") {
		t.Errorf("the finding still tells a managed-identity user to change runtime:\n%s", out)
	}
}

// What doctor prints about a detected runtime, where the name alone does not say what it needs.
func TestRuntimeNotes(t *testing.T) {
	for name, tc := range map[string]struct {
		rt   core.Runtime
		want string
	}{
		"azure vm":            {core.Runtime{Cloud: core.Azure, SubRuntime: "vm", Federatable: true}, "dedicated audience"},
		"azure functions":     {core.Runtime{Cloud: core.Azure, SubRuntime: "functions", Federatable: true}, "dedicated audience"},
		"aks":                 {core.Runtime{Cloud: core.Azure, SubRuntime: "aks-workload-identity", Federatable: true}, ""},
		"eks pod identity":    {core.Runtime{Cloud: core.AWS, SubRuntime: "eks-pod-identity", Federatable: true}, "sts:GetWebIdentityToken"},
		"eks irsa":            {core.Runtime{Cloud: core.AWS, SubRuntime: "eks-irsa", Federatable: true}, ""},
		"gcp":                 {core.Runtime{Cloud: core.GCP, SubRuntime: "gke", Federatable: true}, ""},
		"github actions":      {core.Runtime{Cloud: core.GitHubOIDC, SubRuntime: "actions", Federatable: true}, ""},
		"azure container app": {core.Runtime{Cloud: core.Azure, SubRuntime: "container-apps", Federatable: true}, "Microsoft resource is refused"},
	} {
		t.Run(name, func(t *testing.T) {
			got := runtimeNote(&tc.rt)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("note = %q, want it to contain %q", got, tc.want)
			}
			var buf bytes.Buffer
			printRuntime(&buf, &tc.rt, nil)
			if tc.want != "" && !strings.Contains(buf.String(), tc.want) {
				t.Errorf("printRuntime does not carry the note:\n%s", buf.String())
			}
		})
	}
}
