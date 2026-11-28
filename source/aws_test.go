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
	"github.com/anirudhbiyani/cloud-auth/internal/imds"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

func TestAWSDetectEC2ViaIMDS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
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
		WithAWSIMDS(imds.New(imds.WithBaseURL(srv.URL), imds.WithHTTPClient(srv.Client()))),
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

func TestAWSDetectPodIdentityNonFederatable(t *testing.T) {
	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "eks-pod-identity" {
		t.Errorf("subruntime = %q, want eks-pod-identity", rt.SubRuntime)
	}
	if rt.Federatable {
		t.Error("EKS Pod Identity must be flagged NON-federatable")
	}
}

func TestAWSMintPodIdentityRejectedWithGuidance(t *testing.T) {
	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
	})))
	_, err := a.Mint(context.Background(), "sts.amazonaws.com")
	if !errors.Is(err, core.ErrNonFederatableSource) {
		t.Fatalf("err = %v, want ErrNonFederatableSource", err)
	}
	// The message must point the user at an OIDC-native source.
	if !strings.Contains(strings.ToLower(err.Error()), "irsa") {
		t.Errorf("error should guide user to IRSA/OIDC; got %q", err.Error())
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
			_, _ = w.Write([]byte("tok"))
			return
		}
		_, _ = w.Write([]byte(`{"Code":"Success","InstanceProfileArn":"` + arn + `","InstanceProfileId":"AIPA"}`))
	}))
	defer srv.Close()
	a := NewAWS(WithAWSEnv(envFunc(nil)),
		WithAWSIMDS(imds.New(imds.WithBaseURL(srv.URL), imds.WithHTTPClient(srv.Client()))))
	rt, err := a.Detect(context.Background())
	if err != nil || rt.Subject != arn {
		t.Fatalf("subject = %q, err = %v", rt.Subject, err)
	}
}

func TestGitHubResolverReportsARename(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/repositories/1", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	// The default client refuses redirects, as production does.
	r := NewGitHubNamespaceResolver(WithGitHubAPI(srv.URL))
	state, detail, err := r.Resolve(context.Background(), "myorg/oldname")
	if err != nil || state != core.NamespaceUnknown || !strings.Contains(detail, "renamed") {
		t.Fatalf("state = %q, detail = %q, err = %v", state, detail, err)
	}
}
