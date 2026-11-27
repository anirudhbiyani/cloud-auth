package vault

import (
	"context"
	"net/http"
	"testing"
)

// Each call must reach the endpoint and verb Vault serves it on.
func TestClientEndpointsForRolesPoliciesAndListing(t *testing.T) {
	ctx := context.Background()
	f := newFakeVaultServer(t)
	c := f.client(t)

	for _, tc := range []struct {
		name         string
		call         func() error
		method, path string
	}{
		{"delete jwt role", func() error { return c.DeleteJWTRole(ctx, "jwt", "r") }, http.MethodDelete, "/v1/auth/jwt/role/r"},
		{"write aws role", func() error { return c.WriteAWSRole(ctx, "aws", "r", &AWSRole{}) }, http.MethodPost, "/v1/auth/aws/role/r"},
		{"delete aws role", func() error { return c.DeleteAWSRole(ctx, "aws", "r") }, http.MethodDelete, "/v1/auth/aws/role/r"},
		{"delete policy", func() error { return c.DeletePolicy(ctx, "p") }, http.MethodDelete, "/v1/sys/policies/acl/p"},
	} {
		if err := tc.call(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := f.last(); got.Method != tc.method || got.Path != tc.path {
			t.Errorf("%s: %s %s, want %s %s", tc.name, got.Method, got.Path, tc.method, tc.path)
		}
	}
	if err := c.WriteAWSRole(ctx, "aws", "r", nil); err == nil {
		t.Error("a nil role was accepted")
	}
}

func TestClientReadsDecodeTheDataEnvelope(t *testing.T) {
	ctx := context.Background()
	f := newFakeVaultServer(t)
	c := f.client(t)
	f.respond(func(r *recordedRequest, w http.ResponseWriter) {
		switch r.Path {
		case "/v1/auth/jwt/config":
			writeJSON(w, 200, map[string]any{"data": map[string]any{"bound_issuer": "https://issuer"}})
		case "/v1/auth/aws/role/r":
			writeJSON(w, 200, map[string]any{"data": map[string]any{"auth_type": "iam"}})
		case "/v1/sys/policies/acl/p":
			writeJSON(w, 200, map[string]any{"data": map[string]any{"policy": "path \"x\" {}"}})
		case "/v1/sys/auth":
			writeJSON(w, 200, map[string]any{"data": map[string]any{"jwt-github/": map[string]any{"type": "jwt"}}})
		case "/v1/auth/jwt/role":
			writeJSON(w, 200, map[string]any{"data": map[string]any{"keys": []string{"a", "b"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	if cfg, err := c.ReadJWTConfig(ctx, "jwt"); err != nil || cfg.BoundIssuer != "https://issuer" {
		t.Errorf("ReadJWTConfig = %+v, %v", cfg, err)
	}
	if role, err := c.ReadAWSRole(ctx, "aws", "r"); err != nil || role == nil {
		t.Errorf("ReadAWSRole = %+v, %v", role, err)
	}
	if doc, err := c.ReadPolicy(ctx, "p"); err != nil || doc == "" {
		t.Errorf("ReadPolicy = %q, %v", doc, err)
	}
	mounts, err := c.ListAuthMethods(ctx)
	if err != nil || mounts["jwt-github"] == nil || mounts["jwt-github"].Type != "jwt" {
		t.Errorf("ListAuthMethods = %+v, %v", mounts, err)
	}
	if names, err := c.ListRoleNames(ctx, "jwt"); err != nil || len(names) != 2 {
		t.Errorf("ListRoleNames = %v, %v", names, err)
	}
	// A mount with no roles answers 404 to a list; that is "none", not a failure.
	if names, err := c.ListRoleNames(ctx, "empty"); err != nil || names != nil {
		t.Errorf("ListRoleNames on an empty mount = %v, %v", names, err)
	}
	// A missing role must be recognisable as missing, or setup's rollback cannot tell "new" from "unreadable".
	if _, err := c.ReadAWSRole(ctx, "aws", "absent"); !isNotFoundError(err) {
		t.Errorf("ReadAWSRole on a missing role = %v, want a not-found error", err)
	}
}
