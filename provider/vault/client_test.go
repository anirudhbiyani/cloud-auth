package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// A fake Vault speaking the real API shapes: the /v1 prefix, the X-Vault-Token header, the {"data": ...} envelope on reads and the {"errors": [...]} envelope on failures.

type fakeVaultServer struct {
	t      *testing.T
	server *httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
	handler  func(*recordedRequest, http.ResponseWriter)
}

type recordedRequest struct {
	Method    string
	Path      string
	Query     string
	Token     string
	Namespace string
	Body      map[string]any
}

func newFakeVaultServer(t *testing.T) *fakeVaultServer {
	t.Helper()
	f := &fakeVaultServer{t: t}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recordedRequest{
			Method:    r.Method,
			Path:      r.URL.Path,
			Query:     r.URL.RawQuery,
			Token:     r.Header.Get(tokenHeader),
			Namespace: r.Header.Get(namespaceHeader),
		}
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			_ = json.Unmarshal(raw, &rec.Body)
		}

		f.mu.Lock()
		f.requests = append(f.requests, rec)
		handler := f.handler
		f.mu.Unlock()

		if handler != nil {
			handler(&rec, w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeVaultServer) respond(fn func(*recordedRequest, http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handler = fn
}

func (f *fakeVaultServer) last() recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		f.t.Fatal("no request was made")
	}
	return f.requests[len(f.requests)-1]
}

func (f *fakeVaultServer) client(t *testing.T, opts ...ClientOption) *restClient {
	t.Helper()
	all := append([]ClientOption{
		WithAddress(f.server.URL),
		WithToken("test-token"),
	}, opts...)
	c, err := NewClient(all...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c.(*restClient)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// The endpoints Vault actually serves, several of which are not the obvious guess.
func TestRequestPaths(t *testing.T) {
	for _, tc := range []struct {
		name       string
		call       func(*restClient) error
		wantMethod string
		wantPath   string
		why        string
	}{
		{
			name:       "enable auth method",
			call:       func(c *restClient) error { return c.EnableAuthMethod(t.Context(), "jwt", "jwt", nil) },
			wantMethod: http.MethodPost,
			wantPath:   "/v1/sys/auth/jwt",
		},
		{
			name:       "read auth method reads the MOUNT, not sys/auth",
			call:       func(c *restClient) error { _, err := c.ReadAuthMethod(t.Context(), "jwt"); return err },
			wantMethod: http.MethodGet,
			wantPath:   "/v1/sys/mounts/auth/jwt",
			why:        "sys/auth/<path> is write-only; the readable form is sys/mounts/auth/<path>",
		},
		{
			name:       "JWT role uses the SINGULAR role",
			call:       func(c *restClient) error { return c.WriteJWTRole(t.Context(), "jwt", "ci", &JWTRole{UserClaim: "sub"}) },
			wantMethod: http.MethodPost,
			wantPath:   "/v1/auth/jwt/role/ci",
		},
		{
			name: "JWT config",
			call: func(c *restClient) error {
				return c.WriteJWTConfig(t.Context(), "jwt", &JWTAuthConfig{BoundIssuer: "https://x"})
			},
			wantMethod: http.MethodPost,
			wantPath:   "/v1/auth/jwt/config",
		},
		{
			name: "AWS auth config is config/client",
			call: func(c *restClient) error {
				return c.WriteAWSConfig(t.Context(), "aws", &AWSAuthConfig{STSRegion: "us-east-1"})
			},
			wantMethod: http.MethodPost,
			wantPath:   "/v1/auth/aws/config/client",
			why:        "the AWS auth method has several config endpoints; the others configure nothing that matters here",
		},
		{
			name: "policies live under sys/policies/acl",
			call: func(c *restClient) error {
				return c.WritePolicy(t.Context(), "ci", "path \"secret/*\" { capabilities = [\"read\"] }")
			},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/sys/policies/acl/ci",
		},
		{
			name:       "a trailing slash on a mount does not double up",
			call:       func(c *restClient) error { return c.DisableAuthMethod(t.Context(), "/jwt/") },
			wantMethod: http.MethodDelete,
			wantPath:   "/v1/sys/auth/jwt",
			why:        "Vault treats jwt and jwt/ as one mount, but a doubled slash is a 404",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeVaultServer(t)
			f.respond(func(_ *recordedRequest, w http.ResponseWriter) {
				writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"type": "jwt"}})
			})

			if err := tc.call(f.client(t)); err != nil {
				t.Fatalf("call: %v", err)
			}
			got := f.last()
			if got.Method != tc.wantMethod || got.Path != tc.wantPath {
				t.Errorf("%s %s, want %s %s\n%s", got.Method, got.Path, tc.wantMethod, tc.wantPath, tc.why)
			}
		})
	}
}

// Every request must carry the token, and the Enterprise namespace when one is configured.
func TestHeaders(t *testing.T) {
	f := newFakeVaultServer(t)
	c := f.client(t, WithNamespace("team-a"))

	if err := c.DisableAuthMethod(t.Context(), "jwt"); err != nil {
		t.Fatalf("call: %v", err)
	}
	got := f.last()
	if got.Token != "test-token" {
		t.Errorf("%s = %q, want the configured token", tokenHeader, got.Token)
	}
	if got.Namespace != "team-a" {
		t.Errorf("%s = %q, want team-a", namespaceHeader, got.Namespace)
	}
}

// No namespace configured means no header at all, not an empty one.
func TestNoNamespaceHeaderWhenUnset(t *testing.T) {
	f := newFakeVaultServer(t)
	if err := f.client(t).DisableAuthMethod(t.Context(), "jwt"); err != nil {
		t.Fatalf("call: %v", err)
	}
	if got := f.last().Namespace; got != "" {
		t.Errorf("%s = %q, want it absent", namespaceHeader, got)
	}
}

// Vault answers a missing path with 404 and an EMPTY errors array, and a denied one with 403. Conflating them is how a create-or-update decision goes wrong.
func TestErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         any
		wantNotFound bool
		wantSealed   bool
	}{
		{"missing path", http.StatusNotFound, map[string]any{"errors": []string{}}, true, false},
		{"permission denied", http.StatusForbidden,
			map[string]any{"errors": []string{"permission denied"}}, false, false},
		{"sealed", http.StatusServiceUnavailable,
			map[string]any{"errors": []string{"Vault is sealed"}}, false, true},
		{"standby", http.StatusServiceUnavailable,
			map[string]any{"errors": []string{"Vault is in standby mode"}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeVaultServer(t)
			f.respond(func(_ *recordedRequest, w http.ResponseWriter) {
				writeJSON(w, tc.status, tc.body)
			})

			_, err := f.client(t).ReadJWTRole(t.Context(), "jwt", "ci")
			if err == nil {
				t.Fatal("want an error")
			}
			var apiErr *apiError
			if !errors.As(err, &apiErr) {
				t.Fatalf("not an *apiError: %T", err)
			}
			if apiErr.NotFound() != tc.wantNotFound {
				t.Errorf("NotFound() = %v, want %v", apiErr.NotFound(), tc.wantNotFound)
			}
			if sealed := apiErr.StatusCode == http.StatusServiceUnavailable; sealed != tc.wantSealed {
				t.Errorf("sealed = %v, want %v — a sealed Vault is not a misconfiguration, "+
					"and reporting it as one sends the operator to read their policy",
					sealed, tc.wantSealed)
			}
			if apiErr.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tc.status)
			}
		})
	}
}

// Vault echoes request material into some errors, and a token in one is a live credential.
func TestErrorBodyIsRedacted(t *testing.T) {
	const token = "hvs.CAESIJlonGSecretTokenMaterialThatIsLongEnoughToLookLikeACredential1234"
	f := newFakeVaultServer(t)
	f.respond(func(_ *recordedRequest, w http.ResponseWriter) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"errors": []string{"permission denied for token " + token},
		})
	})

	_, err := f.client(t).ReadJWTRole(t.Context(), "jwt", "ci")
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "SecretTokenMaterialThatIsLongEnoughToLookLikeACredential1234") {
		t.Errorf("the token survived into the error: %v", err)
	}
	// ...but the error must stay diagnosable.
	if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("error is no longer diagnosable: %v", err)
	}
}

// A successful write answers 204 with no body.
func TestEmptyResponseIsNotAnError(t *testing.T) {
	f := newFakeVaultServer(t)
	f.respond(func(_ *recordedRequest, w http.ResponseWriter) {
		w.WriteHeader(http.StatusNoContent)
	})
	if err := f.client(t).WriteJWTRole(t.Context(), "jwt", "ci", &JWTRole{UserClaim: "sub"}); err != nil {
		t.Errorf("a 204 write was reported as an error: %v", err)
	}
}

// VAULT_ADDR and VAULT_TOKEN are the documented configuration and there is no discovery chain behind them.
func TestNewClientRequiresAddressAndToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []ClientOption
		errHas string
	}{
		{"no address", []ClientOption{WithAddress(""), WithToken("t")}, "VAULT_ADDR is not set"},
		{"no token", []ClientOption{WithAddress("https://vault.example.com"), WithToken("")}, "VAULT_TOKEN is not set"},
		{"not a URL", []ClientOption{WithAddress("://nope"), WithToken("t")}, "VAULT_ADDR"},
		{"wrong scheme", []ClientOption{WithAddress("ftp://vault.example.com"), WithToken("t")}, "must be http or https"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClient(tc.opts...); err == nil {
				t.Fatal("want an error")
			} else if !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("error = %q, want it to contain %q", err, tc.errHas)
			}
		})
	}
}

// Without configuration the provider must say so, and must not claim the feature is unimplemented — which is what "client not configured" used to mean.
func TestRequireClientReportsConfigurationFailure(t *testing.T) {
	p := New()
	p.resolveFailed = errors.New("vault: VAULT_ADDR is not set")

	err := p.requireClient()
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "could not reach Vault") {
		t.Errorf("error = %q, want it to name the configuration problem", err)
	}
	if !core.IsCategory(err, core.ErrCategoryValidation) {
		t.Errorf("category = %v", core.CategoryOf(err))
	}
}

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
