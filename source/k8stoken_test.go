package source

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func decodeJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// fakeTokenRequestServer returns an httptest server that mints a JWT (via gcpJWT) whose aud is the requested audience.
func fakeTokenRequestServer(t *testing.T, wantPath string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantPath != "" && r.URL.Path != wantPath {
			t.Errorf("path = %q, want %q", r.URL.Path, wantPath)
		}
		var body struct {
			Spec struct {
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		if err := decodeJSON(r, &body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		aud := ""
		if len(body.Spec.Audiences) > 0 {
			aud = body.Spec.Audiences[0]
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON(gcpJWT(aud))))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAWSMintIRSAFallsBackToTokenRequest(t *testing.T) {
	// The projected token's aud is "sts.amazonaws.com" but the caller wants a GCP target audience.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(gcpJWT("sts.amazonaws.com")), 0600)

	srv := fakeTokenRequestServer(t, "/api/v1/namespaces/ns/serviceaccounts/sa/token")
	client := testTokenRequestClient(t, srv, "pod-token", "ns", "sa", certPEM(srv.Certificate()))

	want := "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws"
	a := NewAWS(
		WithAWSEnv(envFunc(map[string]string{
			"AWS_WEB_IDENTITY_TOKEN_FILE": tokFile,
			"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
		})),
		WithAWSK8sTokenClient(client),
	)
	tok, err := a.Mint(context.Background(), want)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC {
		t.Errorf("kind = %v, want OIDC", tok.Kind)
	}
	if tok.Audience != want {
		t.Errorf("audience = %q, want %q", tok.Audience, want)
	}
}

func TestAWSMintIRSAPrefersFileTokenWhenAudienceMatches(t *testing.T) {
	// When the file token already matches, we should NOT call TokenRequest.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(gcpJWT("sts.amazonaws.com")), 0600)

	srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("TokenRequest should not be called when file token audience matches")
		w.WriteHeader(http.StatusInternalServerError)
	})
	client := testTokenRequestClient(t, srv, "t", "ns", "sa", certPEM(srv.Certificate()))

	a := NewAWS(
		WithAWSEnv(envFunc(map[string]string{
			"AWS_WEB_IDENTITY_TOKEN_FILE": tokFile,
			"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
		})),
		WithAWSK8sTokenClient(client),
	)
	tok, err := a.Mint(context.Background(), "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Value != gcpJWT("sts.amazonaws.com") {
		t.Errorf("expected the on-disk file token verbatim")
	}
}

func TestAzureMintAKSFallsBackToTokenRequest(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(azureJWT("api://AzureADTokenExchange")), 0600)

	srv := fakeTokenRequestServer(t, "/api/v1/namespaces/ns/serviceaccounts/sa/token")
	client := testTokenRequestClient(t, srv, "pod-token", "ns", "sa", certPEM(srv.Certificate()))

	a := NewAzure(
		WithAzureEnv(envFunc(map[string]string{
			"AZURE_FEDERATED_TOKEN_FILE": tokFile,
			"KUBERNETES_SERVICE_HOST":    "10.0.0.1",
		})),
		WithAzureK8sTokenClient(client),
	)
	tok, err := a.Mint(context.Background(), "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Audience != "sts.amazonaws.com" {
		t.Errorf("audience = %q, want sts.amazonaws.com", tok.Audience)
	}
}

func TestAWSMintIRSAStillFailsClosedWithoutTokenRequest(t *testing.T) {
	// No k8s client injected and not in-cluster => keep the fail-closed error.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	os.WriteFile(tokFile, []byte(gcpJWT("sts.amazonaws.com")), 0600)

	a := NewAWS(WithAWSEnv(envFunc(map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE": tokFile,
		"AWS_ROLE_ARN":                "arn:aws:iam::123:role/pod",
	})))
	_, err := a.Mint(context.Background(), "some-other-audience")
	if err == nil {
		t.Fatal("expected fail-closed error when TokenRequest is unavailable")
	}
}

// With no client injected, the namespace and service account come from the projected token's sub and the API server from the pod's environment and volume.
func TestMintProjectedDerivesTheInClusterClient(t *testing.T) {
	srv := fakeTokenRequestServer(t, "/api/v1/namespaces/ns/serviceaccounts/sa/token")
	getenv, volume := inClusterFakes(t, srv, "pod-token", certPEM(srv.Certificate()))
	readFile := func(path string) ([]byte, error) {
		if path == "/projected/token" {
			return []byte(azureJWT("api://AzureADTokenExchange")), nil
		}
		return volume(path)
	}

	tok, err := mintProjected(context.Background(), "azure", "token", "/projected/token", nil, getenv, readFile,
		"sts.amazonaws.com", "token audience %v is not %q")
	if err != nil {
		t.Fatalf("mintProjected: %v", err)
	}
	if tok.Audience != "sts.amazonaws.com" || tok.Value != gcpJWT("sts.amazonaws.com") {
		t.Errorf("got audience %q, want the token minted for sts.amazonaws.com", tok.Audience)
	}

	// Outside a cluster the same call fails closed with the caller's message.
	_, err = mintProjected(context.Background(), "azure", "token", "/projected/token", nil, envFunc(nil), readFile,
		"sts.amazonaws.com", "token audience %v is not %q")
	if err == nil || !strings.Contains(err.Error(), `is not "sts.amazonaws.com"`) {
		t.Errorf("err = %v, want the fail-closed audience error", err)
	}
}

// A service-account name is a DNS subdomain, so dots are valid; nothing that could add a path segment is.
func TestNamespaceAndServiceAccountNames(t *testing.T) {
	noFile := func(string) ([]byte, error) { return nil, errors.New("no file") }
	for subject, want := range map[string]bool{
		"system:serviceaccount:prod:app.worker":                  true,
		"system:serviceaccount:prod:app":                         true,
		"system:serviceaccount:prod:app..x":                      false,
		"system:serviceaccount:prod:.app":                        false,
		"system:serviceaccount:prod:a/b":                         false,
		"system:serviceaccount:pr.od:app":                        false,
		"system:serviceaccount:prod:" + strings.Repeat("a", 254): false,
	} {
		if _, _, ok := namespaceAndServiceAccount(noFile, subject); ok != want {
			t.Errorf("%q: accepted = %t, want %t", subject, ok, want)
		}
	}
}
