package source

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

func TestAWSDetectEC2ViaIMDS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			// IMDS echoes the granted TTL; the SDK dates the session token by it.
			w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "300")
			w.Write([]byte("tok"))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("arn:aws:sts::123:assumed-role/foo/i-abc"))
	}))
	defer srv.Close()

	a := NewAWS(
		WithAWSEnv(envFunc(nil)),
		WithAWSIMDS(newIMDSClient(srv.URL, srv.Client())),
	)
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "ec2" || !rt.Federatable {
		t.Errorf("runtime = %+v, want federatable ec2", rt)
	}
}

func TestAWSDetectIRSA(t *testing.T) {
	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/token",
		"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "eks-irsa" || !rt.Federatable {
		t.Errorf("runtime = %+v, want federatable eks-irsa", rt)
	}
}

// podIdentityEnv is what the EKS Pod Identity agent's webhook sets on a pod.
func podIdentityEnv() AWSOption {
	return WithAWSEnv(envFunc(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     "http://169.254.170.23/v1/credentials",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
	}))
}

// EKS Pod Identity gives the pod role credentials, and a principal with credentials can ask STS for an OIDC token: it is federatable through outbound identity federation, like EC2.
func TestAWSDetectPodIdentityFederatable(t *testing.T) {
	rt, err := NewAWS(podIdentityEnv()).Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "eks-pod-identity" {
		t.Errorf("subruntime = %q, want eks-pod-identity", rt.SubRuntime)
	}
	if !rt.Federatable {
		t.Error("EKS Pod Identity mints through sts:GetWebIdentityToken and must be flagged federatable")
	}
}

func TestAWSMintPodIdentityUsesOutboundFederation(t *testing.T) {
	f := &fakeSTS{token: stsJWT("api://AzureADTokenExchange")}
	a := NewAWS(podIdentityEnv(), WithAWSWebIdentityTokenAPI(f))

	tok, err := a.Mint(context.Background(), "api://AzureADTokenExchange")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC {
		t.Errorf("kind = %v, want OIDC", tok.Kind)
	}
	if want := "arn:aws:iam::123456789012:role/DataProcessingRole"; tok.Subject != want {
		t.Errorf("subject = %q, want the token's own sub %q", tok.Subject, want)
	}
	if f.calls != 1 || len(f.got.Audience) != 1 || f.got.Audience[0] != "api://AzureADTokenExchange" {
		t.Errorf("STS was asked %d time(s) for %v, want once for the one audience", f.calls, f.got)
	}
}

// The proof selection is the one EC2, ECS and Lambda have: auto falls back to SigV4 when the account has the feature off, oidc refuses instead, sigv4 never asks STS.
func TestAWSMintPodIdentityFollowsTheProofSelection(t *testing.T) {
	static := WithAWSCredentials(credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", "secret", "session"))

	t.Run("auto falls back with the account prerequisite unmet", func(t *testing.T) {
		f := &fakeSTS{err: &ststypes.OutboundWebIdentityFederationDisabledException{}}
		tok, err := NewAWS(podIdentityEnv(), WithAWSWebIdentityTokenAPI(f), static).Mint(context.Background(), "sts.googleapis.com")
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		if tok.Kind != core.AWSSigV4 {
			t.Errorf("kind = %v, want the SigV4 fallback", tok.Kind)
		}
	})
	t.Run("oidc refuses rather than fall back", func(t *testing.T) {
		disabled := &ststypes.OutboundWebIdentityFederationDisabledException{}
		f := &fakeSTS{err: disabled}
		_, err := NewAWS(podIdentityEnv(), WithAWSWebIdentityTokenAPI(f), static, WithAWSProof(AWSProofOIDC)).
			Mint(context.Background(), "api://AzureADTokenExchange")
		if !errors.As(err, &disabled) {
			t.Fatalf("err = %v, want the STS refusal surfaced", err)
		}
	})
	t.Run("sigv4 never asks STS", func(t *testing.T) {
		f := &fakeSTS{token: stsJWT("sts.googleapis.com")}
		tok, err := NewAWS(podIdentityEnv(), WithAWSWebIdentityTokenAPI(f), static, WithAWSProof(AWSProofSigV4)).
			Mint(context.Background(), "sts.googleapis.com")
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		if tok.Kind != core.AWSSigV4 || f.calls != 0 {
			t.Errorf("kind = %v with %d STS call(s), want SigV4 and none", tok.Kind, f.calls)
		}
	})
}

// A pod with both IRSA and Pod Identity configured keeps presenting its projected token, as before.
func TestAWSIRSAStillWinsOverPodIdentity(t *testing.T) {
	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE":        "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
		"AWS_ROLE_ARN":                       "arn:aws:iam::123:role/pod",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "eks-irsa" {
		t.Errorf("subruntime = %q, want eks-irsa", rt.SubRuntime)
	}
}

func TestAWSMintIRSAReadsTokenFile(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(gcpJWT("sts.amazonaws.com")), 0600) // reuse a valid JWT shape

	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE": tokFile,
		"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
	})))
	tok, err := a.Mint(context.Background(), "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC {
		t.Errorf("IRSA token kind = %v, want OIDC", tok.Kind)
	}
	if tok.Audience != "sts.amazonaws.com" {
		t.Errorf("audience = %q, want the projected token's real aud", tok.Audience)
	}
}

func TestAWSMintIRSARejectsAudienceMismatch(t *testing.T) {
	// The projected SA token's aud is fixed by the pod's projected volume.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(gcpJWT("sts.amazonaws.com")), 0600)

	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE": tokFile,
		"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
	})))
	_, err := a.Mint(context.Background(), "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws")
	if err == nil {
		t.Fatal("expected fail-closed error on audience mismatch, got nil")
	}
	if !strings.Contains(err.Error(), "sts.amazonaws.com") {
		t.Errorf("error %q should name the token's actual audience", err.Error())
	}
}

func TestAWSMintEC2ProducesSigV4Proof(t *testing.T) {
	// No env hints => EC2 path. Inject static creds so signing is offline+deterministic.
	a := NewAWS(
		WithAWSEnv(envFunc(nil)),
		WithAWSRegion("us-east-1"),
		WithAWSCredentials(credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "session-tok")),
		// Pin the proof.
		WithAWSProof(AWSProofSigV4),
	)
	tok, err := a.Mint(context.Background(), "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.AWSSigV4 {
		t.Fatalf("kind = %v, want AWSSigV4", tok.Kind)
	}
	// The serialized proof must be a replayable GetCallerIdentity request that carries a SigV4 Authorization header.
	if !strings.Contains(tok.Value, "GetCallerIdentity") {
		t.Errorf("proof missing GetCallerIdentity action: %s", tok.Value)
	}
	if !strings.Contains(tok.Value, "AWS4-HMAC-SHA256") {
		t.Errorf("proof missing SigV4 Authorization: %s", tok.Value)
	}
}

var _ aws.CredentialsProvider = credentials.NewStaticCredentialsProvider("", "", "")

func TestAWSDetectLambda(t *testing.T) {
	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_LAMBDA_FUNCTION_NAME": "my-fn",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "lambda" {
		t.Errorf("subruntime = %q, want lambda", rt.SubRuntime)
	}
	if !rt.Federatable {
		t.Error("lambda must be federatable")
	}
}

func TestAWSMintLambdaUsesSigV4(t *testing.T) {
	// Lambda reuses the SigV4 GetCallerIdentity proof path (same as EC2/ECS).
	a := NewAWS(
		WithAWSEnv(envFunc(map[string]string{
			"AWS_LAMBDA_FUNCTION_NAME": "my-fn",
		})),
		WithAWSRegion("us-east-1"),
		WithAWSCredentials(credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "session-tok")),
		// Pin the proof.
		WithAWSProof(AWSProofSigV4),
	)
	tok, err := a.Mint(context.Background(), "//iam.googleapis.com/x")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.AWSSigV4 {
		t.Fatalf("kind = %v, want AWSSigV4", tok.Kind)
	}
	if !strings.Contains(tok.Value, "GetCallerIdentity") {
		t.Errorf("proof missing GetCallerIdentity: %s", tok.Value)
	}
}

func TestEC2SubjectIsTheInstanceProfileARN(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:instance-profile/web"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "300")
			_, _ = w.Write([]byte("tok"))
			return
		}
		_, _ = w.Write([]byte(`{"Code":"Success","InstanceProfileArn":"` + arn + `","InstanceProfileId":"AIPA"}`))
	}))
	defer srv.Close()
	a := NewAWS(WithAWSEnv(envFunc(nil)),
		WithAWSIMDS(newIMDSClient(srv.URL, srv.Client())))
	rt, err := a.Detect(context.Background())
	if err != nil || rt.Subject != arn {
		t.Fatalf("subject = %q, err = %v", rt.Subject, err)
	}
}
