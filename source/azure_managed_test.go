package source

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestAzureDetectContainerApps(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"CONTAINER_APP_NAME": "my-app",
		"IDENTITY_ENDPOINT":  "http://localhost/token",
		"IDENTITY_HEADER":    "secret",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.Cloud != core.Azure || rt.SubRuntime != "container-apps" {
		t.Errorf("runtime = %+v, want azure/container-apps", rt)
	}
	// Managed identity vends Entra access tokens, not assertions another cloud can verify.
	if rt.Federatable {
		t.Error("container apps managed identity is NOT a federation source")
	}
}

func TestAzureDetectAppService(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"WEBSITE_SITE_NAME": "my-site",
		"IDENTITY_ENDPOINT": "http://localhost/token",
		"IDENTITY_HEADER":   "secret",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "app-service" {
		t.Errorf("subruntime = %q, want app-service", rt.SubRuntime)
	}
}

// Mint must refuse: the caller is asking for a cross-cloud proof, and this runtime cannot produce one.
func TestAzureMintRefusesManagedIdentity(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"CONTAINER_APP_NAME": "my-app",
		"IDENTITY_ENDPOINT":  "http://localhost/token",
		"IDENTITY_HEADER":    "secret",
	})))
	_, err := a.Mint(context.Background(), "api://target")
	if !errors.Is(err, core.ErrNonFederatableSource) {
		t.Fatalf("want ErrNonFederatableSource, got %v", err)
	}
	if !strings.Contains(err.Error(), "AKS Workload Identity") {
		t.Errorf("error should name the path that does work, got %v", err)
	}
}

// AKS Workload Identity (env AZURE_FEDERATED_TOKEN_FILE) must still take precedence over the managed-identity endpoint hints.
func TestAzureWorkloadIdentityPreferredOverManaged(t *testing.T) {
	a := NewAzure(WithAzureEnv(envFunc(map[string]string{
		"AZURE_FEDERATED_TOKEN_FILE": "/var/run/secrets/token",
		"CONTAINER_APP_NAME":         "my-app",
		"IDENTITY_ENDPOINT":          "http://localhost/token",
		"IDENTITY_HEADER":            "secret",
	})))
	rt, err := a.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.SubRuntime != "aks-workload-identity" {
		t.Errorf("subruntime = %q, want aks-workload-identity", rt.SubRuntime)
	}
}
