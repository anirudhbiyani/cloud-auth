package anthropic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// The Admin API's wire shapes, as the fake serves them. The client decodes them into the SDK's types.
type ServiceAccount struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	OrganizationRole string  `json:"organization_role"`
	ArchivedAt       *string `json:"archived_at"`
}

type Issuer struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	IssuerURL  string         `json:"issuer_url"`
	JWKS       map[string]any `json:"jwks,omitempty"`
	ArchivedAt *string        `json:"archived_at"`
}

type RuleMatch struct {
	SubjectPrefix string            `json:"subject_prefix,omitempty"`
	Audience      string            `json:"audience,omitempty"`
	Claims        map[string]string `json:"claims,omitempty"`
	Condition     string            `json:"condition,omitempty"`
}

type RuleTarget struct {
	Type             string `json:"type"`
	ServiceAccountID string `json:"service_account_id"`
}

// Rule is both the create request, which names one workspace_id, and the response, which lists workspace_ids.
type Rule struct {
	ID                     string     `json:"id,omitempty"`
	Name                   string     `json:"name"`
	IssuerID               string     `json:"issuer_id"`
	Match                  RuleMatch  `json:"match"`
	Target                 RuleTarget `json:"target"`
	WorkspaceID            string     `json:"workspace_id,omitempty"`
	WorkspaceIDs           []string   `json:"workspace_ids"`
	AppliesToAllWorkspaces bool       `json:"applies_to_all_workspaces"`
	OAuthScope             string     `json:"oauth_scope"`
	TokenLifetimeSeconds   int        `json:"token_lifetime_seconds,omitempty"`
	ArchivedAt             *string    `json:"archived_at"`
}

// fakeAdmin is the Admin API's federation surface: three collections, create/list/get/archive, 400 on archiving a referenced parent.
type fakeAdmin struct {
	mu       sync.Mutex
	sas      []ServiceAccount
	issuers  []Issuer
	rules    []Rule
	failRule bool // make rule creation fail, to exercise rollback
	n        int
}

func (f *fakeAdmin) id(prefix string) string { f.n++; return fmt.Sprintf("%s_%03d", prefix, f.n) }

func (f *fakeAdmin) handler(t *testing.T) http.Handler {
	archived := "2026-01-01T00:00:00Z"
	live := func(a *string) bool { return a == nil }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("authorization") != "Bearer tok" || r.Header.Get("anthropic-version") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/v1/organizations/")
		parts := strings.Split(p, "/")
		// The SDK decodes a response only when it is declared as JSON, as the API's are.
		write := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		page := func(items any) { write(map[string]any{"data": items, "next_page": ""}) }
		switch {
		case parts[0] == "service_accounts" && len(parts) == 1 && r.Method == http.MethodGet:
			var out []ServiceAccount
			for _, s := range f.sas {
				if live(s.ArchivedAt) {
					out = append(out, s)
				}
			}
			page(out)
		case parts[0] == "service_accounts" && len(parts) == 1:
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			sa := ServiceAccount{ID: f.id("svac"), Name: in["name"], OrganizationRole: in["organization_role"]}
			f.sas = append(f.sas, sa)
			write(sa)
		case parts[0] == "service_accounts" && len(parts) == 2:
			for _, s := range f.sas {
				if s.ID == parts[1] {
					write(s)
					return
				}
			}
			http.NotFound(w, r)
		case parts[0] == "service_accounts" && parts[2] == "archive":
			for _, rl := range f.rules {
				if rl.Target.ServiceAccountID == parts[1] && live(rl.ArchivedAt) {
					http.Error(w, `{"error":"referenced by a live rule"}`, http.StatusBadRequest)
					return
				}
			}
			for i := range f.sas {
				if f.sas[i].ID == parts[1] {
					f.sas[i].ArchivedAt = &archived
					write(f.sas[i])
					return
				}
			}
			http.NotFound(w, r)
		case parts[0] == "federation_issuers" && len(parts) == 1 && r.Method == http.MethodGet:
			var out []Issuer
			for _, s := range f.issuers {
				if live(s.ArchivedAt) {
					out = append(out, s)
				}
			}
			page(out)
		case parts[0] == "federation_issuers" && len(parts) == 1:
			var in Issuer
			_ = json.NewDecoder(r.Body).Decode(&in)
			in.ID = f.id("fdis")
			f.issuers = append(f.issuers, in)
			write(in)
		case parts[0] == "federation_issuers" && len(parts) == 2:
			for _, s := range f.issuers {
				if s.ID == parts[1] {
					write(s)
					return
				}
			}
			http.NotFound(w, r)
		case parts[0] == "federation_issuers" && parts[2] == "archive":
			for _, rl := range f.rules {
				if rl.IssuerID == parts[1] && live(rl.ArchivedAt) {
					http.Error(w, `{"error":"referenced by a live rule"}`, http.StatusBadRequest)
					return
				}
			}
			for i := range f.issuers {
				if f.issuers[i].ID == parts[1] {
					f.issuers[i].ArchivedAt = &archived
					write(f.issuers[i])
					return
				}
			}
			http.NotFound(w, r)
		case parts[0] == "federation_rules" && len(parts) == 1 && r.Method == http.MethodGet:
			var out []Rule
			for _, s := range f.rules {
				if live(s.ArchivedAt) {
					out = append(out, s)
				}
			}
			page(out)
		case parts[0] == "federation_rules" && len(parts) == 1:
			if f.failRule {
				http.Error(w, `{"error":"invalid_request_error"}`, http.StatusBadRequest)
				return
			}
			var in Rule
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Match.SubjectPrefix == "" && len(in.Match.Claims) == 0 && in.Match.Condition == "" {
				http.Error(w, "match needs a matcher", http.StatusBadRequest)
				return
			}
			in.ID = f.id("fdrl")
			if in.WorkspaceID != "" {
				in.WorkspaceIDs, in.WorkspaceID = []string{in.WorkspaceID}, ""
			}
			f.rules = append(f.rules, in)
			write(in)
		case parts[0] == "federation_rules" && len(parts) == 2:
			for _, s := range f.rules {
				if s.ID == parts[1] {
					write(s)
					return
				}
			}
			http.NotFound(w, r)
		case parts[0] == "federation_rules" && parts[2] == "archive":
			for i := range f.rules {
				if f.rules[i].ID == parts[1] {
					f.rules[i].ArchivedAt = &archived
					write(f.rules[i])
					return
				}
			}
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func newProvider(t *testing.T, f *fakeAdmin) *Provider {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return New(WithClient(NewClient(WithBaseURL(srv.URL), WithToken("tok"), WithHTTPClient(srv.Client()))))
}

func spec() *core.AnthropicFederationSpec {
	return &core.AnthropicFederationSpec{
		OrganizationID: "00000000-0000-0000-0000-000000000000", ServiceAccountName: "deploy-bot",
		IssuerURL: "https://token.actions.githubusercontent.com", RuleName: "gha-main",
		SubjectPrefix: "repo:o/r:ref:refs/heads/main", Audience: "https://api.anthropic.com",
		WorkspaceID: "wrkspc_01", OAuthScope: "workspace:inference", Source: core.GitHubOIDC,
	}
}

func liveCount[T any](items []T, archived func(T) *string) int {
	n := 0
	for _, it := range items {
		if archived(it) == nil {
			n++
		}
	}
	return n
}

// Setup creates all three, a re-run creates nothing and lands on the same ids, validate passes, delete archives all three.
func TestLifecycle(t *testing.T) {
	f := &fakeAdmin{}
	p := newProvider(t, f)
	ctx := context.Background()
	s := spec()
	if err := s.Validate(); err != nil {
		t.Fatalf("spec: %v", err)
	}

	out, err := p.Setup(ctx, s, core.SetupOptions{})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	ids := out.Ref.ResourceIDs
	if !strings.HasPrefix(ids[keyRule], "fdrl_") || !strings.HasPrefix(ids[keyIssuer], "fdis_") || !strings.HasPrefix(ids[keySA], "svac_") {
		t.Fatalf("resource ids = %v", ids)
	}
	if !out.Ref.Owned || ids[keyCreatedIssuer] != "true" || ids[keyCreatedSA] != "true" {
		t.Errorf("ownership not recorded: owned=%v ids=%v", out.Ref.Owned, ids)
	}
	if f.rules[0].OAuthScope != "workspace:inference" || f.rules[0].Match.Audience != s.Audience || f.rules[0].Target.Type != "service_account" {
		t.Errorf("rule sent = %+v", f.rules[0])
	}
	if f.issuers[0].Name != "token-actions-githubusercontent-com" || f.issuers[0].JWKS["type"] != "discovery" {
		t.Errorf("issuer sent = %+v", f.issuers[0])
	}
	if !strings.Contains(strings.Join(out.Instructions, "\n"), "--federation-rule "+ids[keyRule]) {
		t.Errorf("instructions do not hand back the exec command: %v", out.Instructions)
	}

	again, err := p.Setup(ctx, s, core.SetupOptions{})
	if err != nil {
		t.Fatalf("re-run: %v", err)
	}
	for _, k := range []string{keyRule, keyIssuer, keySA} {
		if again.Ref.ResourceIDs[k] != ids[k] {
			t.Errorf("re-run %s = %s, first run %s", k, again.Ref.ResourceIDs[k], ids[k])
		}
	}
	if len(f.rules) != 1 || len(f.issuers) != 1 || len(f.sas) != 1 {
		t.Fatalf("re-run created duplicates: %d rules %d issuers %d sas", len(f.rules), len(f.issuers), len(f.sas))
	}
	if again.Ref.Owned {
		t.Error("a re-run that reused the rule claims to own it")
	}

	report, err := p.Validate(ctx, out.Ref, core.ValidateOptions{})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if report.Summary.FailedChecks != 0 || report.Summary.PassedChecks != 5 {
		t.Fatalf("validate: %+v", report.Checks)
	}

	if err := p.Delete(ctx, out.Ref, core.DeleteOptions{OwnedOnly: true}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if liveCount(f.rules, func(r Rule) *string { return r.ArchivedAt }) != 0 ||
		liveCount(f.issuers, func(i Issuer) *string { return i.ArchivedAt }) != 0 ||
		liveCount(f.sas, func(s ServiceAccount) *string { return s.ArchivedAt }) != 0 {
		t.Errorf("delete left live resources: %+v %+v %+v", f.rules, f.issuers, f.sas)
	}
}

// An existing issuer for the URL is reused, and a shared issuer survives delete because another rule still references it.
func TestReusesAnExistingIssuerAndKeepsItOnDelete(t *testing.T) {
	f := &fakeAdmin{issuers: []Issuer{{ID: "fdis_pre", Name: "gh", IssuerURL: "https://token.actions.githubusercontent.com"}}}
	f.rules = []Rule{{ID: "fdrl_other", Name: "other", IssuerID: "fdis_pre", Target: RuleTarget{Type: "service_account", ServiceAccountID: "svac_x"}}}
	p := newProvider(t, f)
	out, err := p.Setup(context.Background(), spec(), core.SetupOptions{})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if out.Ref.ResourceIDs[keyIssuer] != "fdis_pre" || out.Ref.ResourceIDs[keyCreatedIssuer] != "false" {
		t.Fatalf("issuer not reused: %v", out.Ref.ResourceIDs)
	}
	if err := p.Delete(context.Background(), out.Ref, core.DeleteOptions{OwnedOnly: true}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if f.issuers[0].ArchivedAt != nil {
		t.Error("a pre-existing issuer was archived")
	}
}

// Rule creation failing must archive the service account and issuer this run created.
func TestRollbackWhenTheRuleIsRefused(t *testing.T) {
	f := &fakeAdmin{failRule: true}
	p := newProvider(t, f)
	_, err := p.Setup(context.Background(), spec(), core.SetupOptions{})
	var rb *core.RollbackError
	if err == nil || !asRollback(err, &rb) {
		t.Fatalf("err = %v, want a RollbackError", err)
	}
	if f.sas[0].ArchivedAt == nil || f.issuers[0].ArchivedAt == nil {
		t.Errorf("rollback left resources live: sa=%v issuer=%v", f.sas[0].ArchivedAt, f.issuers[0].ArchivedAt)
	}
}

func asRollback(err error, target **core.RollbackError) bool {
	rb, ok := err.(*core.RollbackError)
	if ok {
		*target = rb
	}
	return ok
}

// A same-named rule bound to something else is a conflict, never silently adopted.
func TestSameNameDifferentBindingIsAConflict(t *testing.T) {
	f := &fakeAdmin{rules: []Rule{{ID: "fdrl_x", Name: "gha-main", IssuerID: "fdis_other", Target: RuleTarget{ServiceAccountID: "svac_other"}}}}
	p := newProvider(t, f)
	_, err := p.Setup(context.Background(), spec(), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "pick another rule_name") {
		t.Fatalf("err = %v, want a conflict", err)
	}
}

// Without a token nothing but --dry-run may proceed, and the hint names the login that mints one.
func TestRequiresAnAdminToken(t *testing.T) {
	p := New(WithClient(NewClient(WithToken(""))))
	if _, err := p.Setup(context.Background(), spec(), core.SetupOptions{DryRun: true}); err != nil {
		t.Fatalf("dry-run needs no token: %v", err)
	}
	_, err := p.Setup(context.Background(), spec(), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "org:admin") {
		t.Fatalf("err = %v, want the org:admin hint", err)
	}
}

func TestSpecValidation(t *testing.T) {
	for name, mutate := range map[string]func(*core.AnthropicFederationSpec){
		"no matcher":     func(s *core.AnthropicFederationSpec) { s.SubjectPrefix = "" },
		"bad name":       func(s *core.AnthropicFederationSpec) { s.RuleName = "Has Caps" },
		"http issuer":    func(s *core.AnthropicFederationSpec) { s.IssuerURL = "http://x.example" },
		"admin scope":    func(s *core.AnthropicFederationSpec) { s.OAuthScope = "org:admin" },
		"no workspace":   func(s *core.AnthropicFederationSpec) { s.WorkspaceID = "" },
		"both workspace": func(s *core.AnthropicFederationSpec) { s.AppliesToAllWorkspaces = true },
		"short lifetime": func(s *core.AnthropicFederationSpec) { s.TokenLifetimeSeconds = 30 },
	} {
		s := spec()
		mutate(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
}

// A rule of the same name with a broader match must not be reused as if it were this spec's.
func TestSetupRefusesAnExistingRuleThatDiffers(t *testing.T) {
	f := &fakeAdmin{}
	p := newProvider(t, f)
	if _, err := p.Setup(context.Background(), spec(), core.SetupOptions{}); err != nil {
		t.Fatalf("first setup: %v", err)
	}
	// An identical re-run reuses the rule.
	if _, err := p.Setup(context.Background(), spec(), core.SetupOptions{}); err != nil {
		t.Fatalf("identical re-run: %v", err)
	}

	f.mu.Lock()
	f.rules[0].Match.SubjectPrefix = "repo:"
	f.mu.Unlock()
	_, err := p.Setup(context.Background(), spec(), core.SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "differs from the spec") {
		t.Fatalf("Setup err = %v, want a conflict naming the difference", err)
	}
}

// An error body is capped and scrubbed before it becomes an error string.
func TestAPIErrorBodyIsRedactedAndCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"echo":"Bearer sk-ant-oat01-` + strings.Repeat("A", 60) + `","pad":"` + strings.Repeat("x ", 100_000) + `"}`))
	}))
	defer srv.Close()

	_, err := NewClient(WithBaseURL(srv.URL), WithToken("tok")).ListIssuers(context.Background())
	if err == nil {
		t.Fatal("want the 400")
	}
	if msg := err.Error(); len(msg) > 2048 || strings.Contains(msg, strings.Repeat("A", 60)) {
		t.Errorf("error is %d bytes and/or carries the echoed token: %.200s", len(msg), msg)
	}
}

// The SDK reads ANTHROPIC_API_KEY and ANTHROPIC_BASE_URL when a whole client is built from the environment; the federation endpoints take only the OAuth token, at the host this client was given.
func TestClientIgnoresTheSDKEnvironment(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-api03-from-the-environment")
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
	var apiKey, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiKey, auth = r.Header.Get("x-api-key"), r.Header.Get("authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[],"next_page":null}`))
	}))
	defer srv.Close()
	if _, err := NewClient(WithBaseURL(srv.URL), WithToken("tok")).ListRules(context.Background()); err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if apiKey != "" || auth != "Bearer tok" {
		t.Errorf("x-api-key = %q, authorization = %q; want only the bearer token", apiKey, auth)
	}
}

// A listing follows next_page to the end, gives up on a server that never ends it, and a failing call is made once: the SDK's own retries are off.
func TestListingPagesAreFollowedAndBoundedAndNothingIsRetried(t *testing.T) {
	var calls int
	mode := "two pages"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("limit") != "100" {
			t.Errorf("limit = %q, want 100", r.URL.Query().Get("limit"))
		}
		switch {
		case mode == "failing":
			w.WriteHeader(http.StatusServiceUnavailable)
		case mode == "endless":
			_, _ = w.Write([]byte(`{"data":[{"id":"svac_n","name":"n"}],"next_page":"again"}`))
		case r.URL.Query().Get("page") == "":
			_, _ = w.Write([]byte(`{"data":[{"id":"svac_1","name":"one"}],"next_page":"p2"}`))
		case r.URL.Query().Get("page") == "p2":
			_, _ = w.Write([]byte(`{"data":[{"id":"svac_2","name":"two"}],"next_page":null}`))
		default:
			t.Errorf("unexpected page %q", r.URL.Query().Get("page"))
		}
	}))
	defer srv.Close()
	c := NewClient(WithBaseURL(srv.URL), WithToken("tok"))

	got, err := c.ListServiceAccounts(context.Background())
	if err != nil || len(got) != 2 || got[0].ID != "svac_1" || got[1].Name != "two" {
		t.Fatalf("two pages: %+v, %v", got, err)
	}

	mode, calls = "endless", 0
	if _, err := c.ListServiceAccounts(context.Background()); err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Errorf("endless listing: err = %v, want the page cap", err)
	}
	if calls != maxPages {
		t.Errorf("endless listing made %d calls, want %d", calls, maxPages)
	}

	mode, calls = "failing", 0
	_, err = c.ListServiceAccounts(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusServiceUnavailable {
		t.Errorf("failing listing: err = %v, want an APIError carrying the 503", err)
	}
	if calls != 1 {
		t.Errorf("a failing call was made %d times, want 1", calls)
	}
}

// fakeIssuerTransport answers every discovery and JWKS request itself, so unit tests never dial a real issuer and the OIDC-discovery and clock-skew checks pass against whatever issuer a test records.
type fakeIssuerTransport struct{}

func (fakeIssuerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	origin := r.URL.Scheme + "://" + r.URL.Host
	var body any
	switch r.URL.Path {
	case "/keys":
		body = map[string]any{"keys": []map[string]string{{"kid": "k1", "kty": "RSA"}}}
	default:
		// Mirror the issuer the request was made to, including any path prefix before the well-known suffix.
		issuer := origin + strings.TrimSuffix(r.URL.Path, "/.well-known/openid-configuration")
		body = map[string]string{"issuer": issuer, "jwks_uri": origin + "/keys"}
	}
	b, _ := json.Marshal(body)
	h := http.Header{}
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func TestMain(m *testing.M) {
	core.DefaultValidationHTTPClient = &http.Client{Transport: fakeIssuerTransport{}}
	os.Exit(m.Run())
}
