package source

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func gcpJWT(aud string) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": "RS256"}) + "." +
		enc(map[string]any{"iss": "https://accounts.google.com", "sub": "sa-unique-id", "aud": aud, "exp": 9999999999}) +
		".sig"
}

func fakeGCPMetadata(t *testing.T, requireFlavor bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requireFlavor && r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// The real metadata server echoes this back, and the client now requires it — that round trip is what distinguishes the metadata server from anything else answering on metadata.google.internal.
		w.Header().Set("Metadata-Flavor", "Google")
		switch r.URL.Path {
		case "/computeMetadata/v1/":
			w.Write([]byte("ok"))
		case "/computeMetadata/v1/instance/service-accounts/default/email":
			w.Write([]byte("sa@proj.iam.gserviceaccount.com"))
		case "/computeMetadata/v1/instance/service-accounts/default/identity":
			w.Write([]byte(gcpJWT(r.URL.Query().Get("audience"))))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGCPDetect(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(func(string) string { return "" }))

	rt, err := g.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.Cloud != core.GCP || rt.SubRuntime != "gce" {
		t.Errorf("runtime = %+v, want gcp/gce", rt)
	}
	if !rt.Federatable {
		t.Error("GCP runtime must be federatable")
	}
	if rt.Subject != "sa@proj.iam.gserviceaccount.com" {
		t.Errorf("subject = %q", rt.Subject)
	}
}

func TestGCPDetectGKE(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(func(k string) string {
			if k == "KUBERNETES_SERVICE_HOST" {
				return "10.0.0.1"
			}
			return ""
		}))
	rt, err := g.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "gke" {
		t.Errorf("subruntime = %q, want gke", rt.SubRuntime)
	}
}

func TestGCPDetectNotHere(t *testing.T) {
	// A server that 404s the metadata root simulates "not on GCP".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(func(string) string { return "" }))
	_, err := g.Detect(context.Background())
	if !errors.Is(err, core.ErrNotThisRuntime) {
		t.Errorf("err = %v, want ErrNotThisRuntime", err)
	}
}

func TestGCPMintPinsAudience(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(func(string) string { return "" }))

	tok, err := g.Mint(context.Background(), "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC {
		t.Errorf("kind = %v, want OIDC", tok.Kind)
	}
	if tok.Audience != "sts.amazonaws.com" {
		t.Errorf("audience = %q, want the pinned audience", tok.Audience)
	}
	if tok.Issuer != "https://accounts.google.com" || tok.Subject != "sa-unique-id" {
		t.Errorf("claims not parsed: iss=%q sub=%q", tok.Issuer, tok.Subject)
	}
	if tok.Value == "" {
		t.Error("token value (the JWT) must be set")
	}
}

func TestGCPDetectCloudRun(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(envFunc(map[string]string{"K_SERVICE": "my-service"})))
	rt, err := g.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "cloud-run" {
		t.Errorf("subruntime = %q, want cloud-run", rt.SubRuntime)
	}
	if rt.Cloud != core.GCP || !rt.Federatable {
		t.Errorf("runtime = %+v, want federatable gcp", rt)
	}
}

func TestGCPDetectCloudFunctions(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(envFunc(map[string]string{"FUNCTION_TARGET": "handler"})))
	rt, err := g.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "cloud-functions" {
		t.Errorf("subruntime = %q, want cloud-functions", rt.SubRuntime)
	}
}

func TestGCPCloudRunMintUsesMetadataIdentity(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(envFunc(map[string]string{"K_SERVICE": "my-service"})))
	tok, err := g.Mint(context.Background(), "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok.Kind != core.OIDC || tok.Audience != "sts.amazonaws.com" {
		t.Errorf("token = %+v", tok)
	}
}

// GKE hint (KUBERNETES_SERVICE_HOST) must still win over the serverless hints, preserving the existing detection ordering.
func TestGCPDetectGKEStillPreferredOverServerless(t *testing.T) {
	srv := fakeGCPMetadata(t, true)
	g := NewGCP(WithGCPMetadataURL(srv.URL), WithGCPHTTPClient(srv.Client()),
		WithGCPEnv(envFunc(map[string]string{
			"KUBERNETES_SERVICE_HOST": "10.0.0.1",
			"K_SERVICE":               "should-not-win",
		})))
	rt, err := g.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "gke" {
		t.Errorf("subruntime = %q, want gke", rt.SubRuntime)
	}
}

// metadata.google.internal is a DNS name, and a name can be hijacked.
func TestGCPRefusesAServerThatDoesNotEchoMetadataFlavor(t *testing.T) {
	spoof := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Serves plausible content, but is not the metadata server.
		switch {
		case strings.HasSuffix(r.URL.Path, "/identity"):
			_, _ = w.Write([]byte(gcpJWT("sts.amazonaws.com")))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer spoof.Close()

	g := NewGCP(WithGCPMetadataURL(spoof.URL), WithGCPHTTPClient(spoof.Client()),
		WithGCPEnv(envFunc(nil)))

	if _, err := g.Detect(context.Background()); err == nil {
		t.Fatal("Detect accepted a server that is not the metadata service")
	}

	_, err := g.Mint(context.Background(), "sts.amazonaws.com")
	if err == nil {
		t.Fatal("Mint accepted a token from a server that is not the metadata service")
	}
	if !strings.Contains(err.Error(), "Metadata-Flavor") {
		t.Errorf("error should name the failed check, got %v", err)
	}
}
