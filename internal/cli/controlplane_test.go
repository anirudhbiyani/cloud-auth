package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// Characterisation tests for the four option parsers.

// Every long flag setup accepts, with the field it must land in.
func TestParseSetupOptsBindsEveryStringFlag(t *testing.T) {
	for flag, field := range map[string]string{
		"--file": "specFile", "--state": "statePath", "--type": "mechType",
		"--source": "source", "--audience": "audience", "--subject": "subject",
		"--issuer": "issuer", "--unscoped-justification": "unscopedJustification",
		"--attribute-condition": "attributeCondition", "--subject-scope": "subjectScope",
		"--attribute-scope": "attributeScope", "--role-name": "roleName",
		"--account-id": "accountID", "--oidc-url": "oidcURL", "--policy-arns": "policyARNs",
		"--project-id": "projectID", "--project-number": "projectNumber",
		"--pool-id": "poolID", "--provider-id": "providerID", "--provider-type": "providerType",
		"--aws-account-id": "awsAccountID", "--service-account": "serviceAccount",
		"--tenant-id": "tenantID", "--identity-type": "identityType", "--app-name": "appName",
		"--app-id": "appID", "--identity-name": "identityName", "--resource-group": "resourceGroup",
		"--subscription-id": "subscriptionID", "--credential-name": "credentialName",
		"--cluster-name": "clusterName", "--k8s-namespace": "k8sNamespace",
		"--k8s-sa-name": "k8sSAName", "--target-cloud": "targetCloud",
	} {
		t.Run(flag, func(t *testing.T) {
			args := []string{flag, "sentinel"}
			// --file and --type are mutually exclusive, and one is required.
			if flag != "--file" && flag != "--type" {
				args = append(args, "--type", "aws-oidc")
			}
			opts, err := parseSetupOpts(args)
			if err != nil {
				t.Fatalf("parseSetupOpts(%v): %v", args, err)
			}
			got := reflect.ValueOf(*opts).FieldByName(field).String()
			if got != "sentinel" {
				t.Errorf("%s landed in %s = %q, want %q", flag, field, got, "sentinel")
			}
		})
	}
}

func TestParseSetupOptsBindsEveryBoolFlag(t *testing.T) {
	for flag, field := range map[string]string{
		"--dry-run": "dryRun", "--force": "force", "--verbose": "verbose",
		"--require-idp-authorized-role":    "requireIdPAuthorizedRole",
		"--allow-unscoped-subject":         "allowUnscopedSubject",
		"--allow-whole-pool-impersonation": "allowWholePoolImpersonation",
		"--create-k8s-sa":                  "createK8sSA",
	} {
		t.Run(flag, func(t *testing.T) {
			opts, err := parseSetupOpts([]string{"--type", "aws-oidc", flag})
			if err != nil {
				t.Fatalf("parseSetupOpts: %v", err)
			}
			if !reflect.ValueOf(*opts).FieldByName(field).Bool() {
				t.Errorf("%s did not set %s", flag, field)
			}
			// And it must stay false when absent, rather than defaulting on.
			base, err := parseSetupOpts([]string{"--type", "aws-oidc"})
			if err != nil {
				t.Fatal(err)
			}
			if reflect.ValueOf(*base).FieldByName(field).Bool() {
				t.Errorf("%s defaults to true", field)
			}
		})
	}
}

func TestParseSetupOptsShortAliases(t *testing.T) {
	opts, err := parseSetupOpts([]string{"-f", "spec.yaml", "-v"})
	if err != nil {
		t.Fatalf("parseSetupOpts: %v", err)
	}
	if opts.specFile != "spec.yaml" || !opts.verbose {
		t.Errorf("-f/-v did not bind: %+v", opts)
	}
}

func TestParseSetupOptsDefaults(t *testing.T) {
	opts, err := parseSetupOpts([]string{"--type", "aws-oidc"})
	if err != nil {
		t.Fatalf("parseSetupOpts: %v", err)
	}
	if opts.statePath != core.DefaultStateStorePath() {
		t.Errorf("statePath = %q, want the default store path", opts.statePath)
	}
	// No audience default: this parser is shared by every mechanism type and sts.amazonaws.com is only ever right for AWS.
	if opts.audience != "" {
		t.Errorf("audience = %q, want empty — defaulting it here mis-scopes GCP", opts.audience)
	}
}

func TestParseSetupOptsInputModeRules(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"neither":       {[]string{}, "either --file or --type is required"},
		"both":          {[]string{"--file", "s.yaml", "--type", "aws-oidc"}, "mutually exclusive"},
		"unknown":       {[]string{"--type", "aws-oidc", "--nope"}, "flag provided but not defined"},
		"missing value": {[]string{"--type"}, "flag needs an argument"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseSetupOpts(tc.args)
			if err == nil {
				t.Fatalf("want an error for %v", tc.args)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// The equals form.
func TestParseSetupOptsAcceptsBothFlagForms(t *testing.T) {
	for _, args := range [][]string{
		{"--type=aws-oidc"},
		{"--type", "aws-oidc"},
		{"-type=aws-oidc"},
	} {
		opts, err := parseSetupOpts(args)
		if err != nil {
			t.Fatalf("parseSetupOpts(%v): %v", args, err)
		}
		if opts.mechType != "aws-oidc" {
			t.Errorf("parseSetupOpts(%v): mechType = %q", args, opts.mechType)
		}
	}

	if _, err := parseSetupOpts([]string{"--type", "aws-oidc", "stray"}); err == nil ||
		!strings.Contains(err.Error(), "unexpected argument: stray") {
		t.Errorf("error = %v, want a positional argument refused", err)
	}
}

func TestParseValidateOpts(t *testing.T) {
	t.Run("full", func(t *testing.T) {
		opts, err := parseValidateOpts([]string{
			"--ref", "r-1", "--include-token-test", "--timeout", "90s",
			"--state", "/tmp/s.json", "-v",
		})
		if err != nil {
			t.Fatalf("parseValidateOpts: %v", err)
		}
		want := validateOpts{refID: "r-1", includeTokenTest: true,
			timeout: 90 * time.Second, statePath: "/tmp/s.json", verbose: true}
		if *opts != want {
			t.Errorf("got %+v, want %+v", *opts, want)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		opts, err := parseValidateOpts([]string{"--ref", "r-1"})
		if err != nil {
			t.Fatalf("parseValidateOpts: %v", err)
		}
		if opts.timeout != 30*time.Second {
			t.Errorf("timeout = %v, want 30s", opts.timeout)
		}
		if opts.statePath != core.DefaultStateStorePath() {
			t.Errorf("statePath = %q", opts.statePath)
		}
	})

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"ref required":    {[]string{}, "--ref is required"},
		"bad duration":    {[]string{"--ref", "r", "--timeout", "soon"}, "invalid timeout duration"},
		"missing ref arg": {[]string{"--ref"}, "flag needs an argument"},
		"unknown":         {[]string{"--ref", "r", "--x"}, "flag provided but not defined"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseValidateOpts(tc.args); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseDeleteOpts(t *testing.T) {
	opts, err := parseDeleteOpts([]string{
		"--ref", "r-1", "--dry-run", "--force", "-y", "--state", "/tmp/s.json", "-v",
	})
	if err != nil {
		t.Fatalf("parseDeleteOpts: %v", err)
	}
	want := deleteOpts{refID: "r-1", dryRun: true, force: true, yes: true,
		statePath: "/tmp/s.json", verbose: true}
	if *opts != want {
		t.Errorf("got %+v, want %+v", *opts, want)
	}

	// --yes and -y are the same flag; the long form must work too.
	long, err := parseDeleteOpts([]string{"--ref", "r", "--yes"})
	if err != nil || !long.yes {
		t.Errorf("--yes did not bind: %+v %v", long, err)
	}

	if _, err := parseDeleteOpts([]string{}); err == nil ||
		!strings.Contains(err.Error(), "--ref is required") {
		t.Errorf("error = %v, want --ref required", err)
	}
}

func TestParseListOpts(t *testing.T) {
	opts, err := parseListOpts([]string{
		"--type", "aws-oidc", "--provider", "aws", "-o", "json", "--state", "/tmp/s.json",
	})
	if err != nil {
		t.Fatalf("parseListOpts: %v", err)
	}
	want := listOpts{mechType: "aws-oidc", provider: "aws",
		output: "json", statePath: "/tmp/s.json"}
	if *opts != want {
		t.Errorf("got %+v, want %+v", *opts, want)
	}

	def, err := parseListOpts(nil)
	if err != nil {
		t.Fatalf("parseListOpts(nil): %v", err)
	}
	if def.output != "table" {
		t.Errorf("output default = %q, want table", def.output)
	}

	long, err := parseListOpts([]string{"--output", "json"})
	if err != nil || long.output != "json" {
		t.Errorf("--output did not bind: %+v %v", long, err)
	}
}

// `--subject "repo:myorg/myrepo:*"` — the value this project's own README used to suggest — passed every gate with no warning, because validateSubjectScope tests exact membership in {"*", "?*", "*:*", "**"}.

// setupWith runs a dry-run setup with the given subject and extra flags, returning what reached stdout and stderr.
func setupWith(t *testing.T, subject string, extra ...string) (stdout, stderr string, err error) {
	t.Helper()
	// Off-cloud, the SDK's credential chain ends by probing IMDS and waiting out its retries; this is a test of the CLI, not of the network.
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	state := filepath.Join(t.TempDir(), "state.json")
	args := append([]string{
		"--type", "aws-oidc",
		"--role-name", "r",
		"--account-id", "123456789012",
		"--oidc-url", "https://token.actions.githubusercontent.com",
		"--subject", subject,
		"--source", "github",
		"--dry-run",
		"--state", state,
	}, extra...)

	stderr, _ = captureStderr(t, func() error {
		stdout, err = captureStdout(t, func() error {
			return cmdSetup(context.Background(), args)
		})
		return nil
	})
	return stdout, stderr, err
}

func TestSetupWarnsOnBroadSubjects(t *testing.T) {
	for _, tc := range []struct {
		name        string
		subject     string
		wantErr     bool
		stderrHas   string
		stderrLacks string
	}{
		{
			name:        "an exact subject says nothing",
			subject:     "repo:myorg/myrepo:ref:refs/heads/main",
			stderrLacks: "breadth",
		},
		{
			name:      "a trailing wildcard warns about forks",
			subject:   "repo:myorg/myrepo:*",
			stderrHas: "pull request from a FORK",
		},
		{
			name:      "an org-wide subject names the organisation",
			subject:   "repo:myorg/*",
			stderrHas: `every repository in the "myorg" organisation`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, err := setupWith(t, tc.subject)
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			if tc.stderrHas != "" && !strings.Contains(stderr, tc.stderrHas) {
				t.Errorf("stderr does not contain %q:\n%s", tc.stderrHas, stderr)
			}
			if tc.stderrLacks != "" && strings.Contains(stderr, tc.stderrLacks) {
				t.Errorf("stderr should not mention %q:\n%s", tc.stderrLacks, stderr)
			}
		})
	}
}

// Critical breadth is refused, and the refusal has to name the override rather than leaving someone to find it.
func TestSetupRefusesCriticalBreadth(t *testing.T) {
	_, _, err := setupWith(t, "repo:*")
	if err == nil {
		t.Fatal("want a refusal for a subject admitting every tenant of the issuer")
	}
	for _, want := range []string{
		"critical breadth",
		"--allow-unscoped-subject",
		"--unscoped-justification",
		"shared-IdP guardrail", // the context that makes this a live problem
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q:\n%v", want, err)
		}
	}
}

// The override exists so the decision is recorded, not so it can be waved through — but when it is passed, setup must proceed.
func TestSetupAcceptsCriticalBreadthWithAJustification(t *testing.T) {
	_, _, err := setupWith(t, "repo:*",
		"--allow-unscoped-subject",
		"--unscoped-justification", "internal issuer we operate; every token equally trusted")
	if err != nil {
		t.Fatalf("the recorded override should let setup proceed: %v", err)
	}
}

// A wildcard silently upgraded the IAM operator to one that honours it, so the same flag both widened the trust and made the widening take effect.
func TestSetupAnnouncesTheStringLikeFlip(t *testing.T) {
	_, stderr, err := setupWith(t, "repo:myorg/myrepo:*")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !strings.Contains(stderr, "StringLike") {
		t.Errorf("the operator switch was not announced:\n%s", stderr)
	}

	_, stderr, err = setupWith(t, "repo:myorg/myrepo:ref:refs/heads/main")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if strings.Contains(stderr, "StringLike") {
		t.Errorf("no wildcard, so there is no operator switch to announce:\n%s", stderr)
	}
}

// Warnings must not pollute stdout, which is the result.
func TestBreadthWarningsGoToStderr(t *testing.T) {
	stdout, _, err := setupWith(t, "repo:myorg/*")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if strings.Contains(stdout, "breadth") || strings.Contains(stdout, "StringLike") {
		t.Errorf("diagnostics reached stdout:\n%s", stdout)
	}
}

// Only specs carrying a single subject condition are scored.
func TestOnlySubjectBearingSpecsAreScored(t *testing.T) {
	if _, ok := subjectOf(&core.AWSRoleTrustOIDCSpec{Subject: "repo:o/r:*"}); !ok {
		t.Error("an AWS role trust spec should be scorable")
	}
	if _, ok := subjectOf(&core.AzureFederatedCredentialSpec{Subject: "repo:o/r:*"}); !ok {
		t.Error("an Azure federated credential spec should be scorable")
	}
	if _, ok := subjectOf(&core.GCPWorkloadIdentityPoolSpec{AttributeCondition: "assertion.sub=='x'"}); ok {
		t.Error("a GCP pool spec has no single subject; scoring one would be a pretend analysis")
	}
}

// The CLI must not be able to express an accidentally-unscoped trust, and must be able to express a deliberate one.
func TestSetupFlagsGovernSubjectScoping(t *testing.T) {
	base := []string{
		"--type", "aws-oidc",
		"--role-name", "deploy",
		"--account-id", "123456789012",
		"--oidc-url", "https://token.actions.githubusercontent.com",
		"--source", "github",
	}

	tests := []struct {
		name    string
		extra   []string
		wantErr string
	}{
		{"no subject", nil, "subject is required"},
		{
			"opt-out without a reason",
			[]string{"--allow-unscoped-subject"},
			"requires unscoped_justification",
		},
		{
			"subject given",
			[]string{"--subject", "repo:myorg/myrepo:ref:refs/heads/main"},
			"",
		},
		{
			"opt-out with a reason",
			[]string{"--allow-unscoped-subject", "--unscoped-justification", "issuer is ours"},
			"",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := parseSetupOpts(append(append([]string{}, base...), tc.extra...))
			if err != nil {
				t.Fatalf("parseSetupOpts: %v", err)
			}
			spec, err := buildSpecFromFlags(opts)
			if err != nil {
				t.Fatalf("buildSpecFromFlags: %v", err)
			}

			err = spec.Validate()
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

// The help text has always advertised "Spec file (YAML or JSON)".
func TestLoadSpecAcceptsYAMLAndJSON(t *testing.T) {
	dir := t.TempDir()

	yamlSpec := `
type: aws_role_trust_oidc
role_name: deploy
account_id: "123456789012"
oidc_provider_url: https://token.actions.githubusercontent.com
audience: sts.amazonaws.com
subject: repo:myorg/myrepo:ref:refs/heads/main
source: github_oidc
policy_arns:
  - arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
`
	jsonSpec := `{
  "type": "aws_role_trust_oidc",
  "role_name": "deploy",
  "account_id": "123456789012",
  "oidc_provider_url": "https://token.actions.githubusercontent.com",
  "audience": "sts.amazonaws.com",
  "subject": "repo:myorg/myrepo:ref:refs/heads/main",
  "source": "github_oidc",
  "policy_arns": ["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"]
}`

	for name, content := range map[string]string{"spec.yaml": yamlSpec, "spec.json": jsonSpec} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			spec, err := loadSpec(path)
			if err != nil {
				t.Fatalf("loadSpec: %v", err)
			}
			if err := spec.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			aws, ok := spec.(*core.AWSRoleTrustOIDCSpec)
			if !ok {
				t.Fatalf("got %T, want the AWS spec type", spec)
			}
			// Both formats must produce the same spec, including the nested list — a decoder that silently dropped policy_arns would still "work".
			if aws.RoleName != "deploy" || aws.Subject != "repo:myorg/myrepo:ref:refs/heads/main" {
				t.Errorf("scalar fields not decoded: %+v", aws)
			}
			if len(aws.PolicyARNs) != 1 {
				t.Errorf("policy_arns = %v, want one entry", aws.PolicyARNs)
			}
		})
	}
}

// Feeding a federation config to --file used to say "spec must include 'type' field", which describes the symptom rather than the mistake.
func TestLoadSpecRecognisesAFederationConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud-auth.yaml")
	cfg := `
version: 1
source:
  detect: auto
targets:
  - name: prod
    cloud: aws
    role: arn:aws:iam::123456789012:role/reader
    audience: sts.amazonaws.com
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadSpec(path)
	if err == nil {
		t.Fatal("a federation config is not a mechanism spec")
	}
	for _, want := range []string{"federation config", "config-validate"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should point at the right flag (%q): %v", want, err)
		}
	}
}

func TestLoadSpecRejectsAnUnknownType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte("type: not_a_mechanism\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSpec(path); err == nil {
		t.Fatal("want an error for an unknown mechanism type")
	}
}

// `list --output json` is what a script reads.

// captureStdout runs fn with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	return capture(t, &os.Stdout, fn)
}

// stateFile writes a state document and returns its path.
func stateFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	return path
}

func TestListJSONIsAlwaysValidJSON(t *testing.T) {
	populated := `{
	  "version": 1,
	  "mechanisms": {
	    "aws_role_trust_oidc-aws-abc123": {
	      "id": "aws_role_trust_oidc-aws-abc123",
	      "type": "aws_role_trust_oidc",
	      "provider": "aws",
	      "owned": true,
	      "created_at": "2026-08-01T00:00:00Z"
	    }
	  }
	}`

	for _, tc := range []struct {
		name  string
		state string
		want  int
	}{
		{"empty state", `{"version":1,"mechanisms":{}}`, 0},
		{"one mechanism", populated, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := stateFile(t, tc.state)
			out, err := captureStdout(t, func() error {
				return cmdList(context.Background(), []string{"--state", path, "--output", "json"})
			})
			if err != nil {
				t.Fatalf("cmdList: %v", err)
			}

			var refs []map[string]any
			if err := json.Unmarshal([]byte(out), &refs); err != nil {
				t.Fatalf("output is not valid JSON (%v):\n%s", err, out)
			}
			if len(refs) != tc.want {
				t.Errorf("got %d mechanisms, want %d", len(refs), tc.want)
			}
			// Empty must marshal as [], never null: a consumer doing `for _, m := range parsed` should not have to special-case it.
			if tc.want == 0 && !strings.Contains(out, "[]") {
				t.Errorf("empty list should render as [], got:\n%s", out)
			}
		})
	}
}

func TestListTablePrintsAVisibleRule(t *testing.T) {
	path := stateFile(t, `{
	  "version": 1,
	  "mechanisms": {
	    "aws_role_trust_oidc-aws-abc123": {
	      "id": "aws_role_trust_oidc-aws-abc123",
	      "type": "aws_role_trust_oidc",
	      "provider": "aws",
	      "owned": true,
	      "created_at": "2026-08-01T00:00:00Z"
	    }
	  }
	}`)

	out, err := captureStdout(t, func() error {
		return cmdList(context.Background(), []string{"--state", path, "--output", "table"})
	})
	if err != nil {
		t.Fatalf("cmdList: %v", err)
	}
	if strings.ContainsRune(out, '\x00') {
		t.Error("table output contains NUL bytes; the separator is not a rule")
	}
	if !strings.Contains(out, strings.Repeat("-", 100)) {
		t.Errorf("no 100-character rule in table output:\n%q", out)
	}
}

// The empty case still reads well for a human.
func TestListTableSaysSoWhenEmpty(t *testing.T) {
	path := stateFile(t, `{"version":1,"mechanisms":{}}`)
	out, err := captureStdout(t, func() error {
		return cmdList(context.Background(), []string{"--state", path, "--output", "table"})
	})
	if err != nil {
		t.Fatalf("cmdList: %v", err)
	}
	if !strings.Contains(out, "No mechanisms found") {
		t.Errorf("want the human-readable empty message, got:\n%q", out)
	}
}

func TestHelpIsNotAFailure(t *testing.T) {
	for _, cmd := range []string{"setup", "doctor", "exchange"} {
		if _, err := captureStdout(t, func() error { return run([]string{cmd, "--help"}) }); err != nil {
			t.Errorf("%s --help = %v, want nil", cmd, err)
		}
	}
	// A bad flag is an ordinary error on every command, never the validation-failure exit.
	if err := run([]string{"doctor", "--bogus"}); err == nil {
		t.Error("doctor --bogus succeeded")
	}
	if err := run([]string{"doctor", "--format", "xml"}); err == nil || !strings.Contains(err.Error(), "--format") {
		t.Errorf("doctor --format xml = %v", err)
	}
}

func TestDescribeAcceptsStateBeforeOrAfterTheID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := core.NewFileStateStore(path)
	if err := s.Save(context.Background(), core.MechanismRef{ID: "m1", ResourceIDs: map[string]string{"b": "2", "a": "1"}}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--state", path, "m1"}, {"m1", "--state", path}, {"m1", "--state=" + path}} {
		out, err := captureStdout(t, func() error { return run(append([]string{"describe"}, args...)) })
		if err != nil {
			t.Errorf("describe %v: %v", args, err)
		}
		if strings.Index(out, "a: 1") > strings.Index(out, "b: 2") {
			t.Errorf("resources not in key order:\n%s", out)
		}
	}
}

func TestDeleteWithClosedStdinFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := core.NewFileStateStore(path)
	if err := s.Save(context.Background(), core.MechanismRef{ID: "m1", Provider: core.AWS}); err != nil {
		t.Fatal(err)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = devnull
	defer func() { os.Stdin = old; _ = devnull.Close() }()

	_, err = captureStderr(t, func() error { return run([]string{"delete", "--state", path, "--ref", "m1"}) })
	if err == nil || !strings.Contains(err.Error(), "no confirmation") {
		t.Errorf("delete with no answer on stdin = %v, want a refusal", err)
	}
	if _, err := s.Get(context.Background(), "m1"); err != nil {
		t.Errorf("the record was removed anyway: %v", err)
	}
}

func TestInformationalCommandsRun(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "cloud-auth.yaml")
	body := "version: 1\ntargets:\n  - name: prod\n    cloud: aws\n    role: arn:aws:iam::123456789012:role/deploy\n"
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"version":         {[]string{"version"}, "anthropic"},
		"providers":       {[]string{"providers"}, "aws"},
		"help":            {[]string{"help"}, "Usage:"},
		"config-validate": {[]string{"config-validate", "--config", cfg}, "prod"},
	} {
		out, err := captureStdout(t, func() error { return run(tc.args) })
		if err != nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: err = %v, output lacks %q:\n%s", name, err, tc.want, out)
		}
	}
	if err := run([]string{"config-validate", "--config", filepath.Join(t.TempDir(), "absent.yaml")}); err == nil {
		t.Error("config-validate on a missing file succeeded")
	}
}

// A validation failure is deliberately a different exit code from an operational one, so a pipeline can tell "the trust is misconfigured" from "the run itself broke" without parsing stderr.

func TestValidationFailureIsDistinguishable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantIsVF   bool
		wantSubstr string
	}{
		{
			name:       "a validation failure",
			err:        errValidationFailed(errors.New("2 of 5 checks failed")),
			wantIsVF:   true,
			wantSubstr: "2 of 5 checks failed",
		},
		{
			name:     "an operational error",
			err:      errors.New("failed to list mechanisms"),
			wantIsVF: false,
		},
		{
			name:       "a validation failure wrapped further up",
			err:        fmt.Errorf("validate: %w", errValidationFailed(errors.New("unverified"))),
			wantIsVF:   true,
			wantSubstr: "unverified",
		},
		{
			name:     "an operational error wrapping a validation-shaped message",
			err:      fmt.Errorf("checks failed: %w", errors.New("network unreachable")),
			wantIsVF: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var vf validationFailure
			got := errors.As(tc.err, &vf)
			if got != tc.wantIsVF {
				t.Fatalf("errors.As = %v, want %v (exit code would be %d, want %d)",
					got, tc.wantIsVF, exitCodeFor(got), exitCodeFor(tc.wantIsVF))
			}
			// The cause must survive: a caller reading stderr still needs to know what failed, not just that something did.
			if tc.wantSubstr != "" {
				if msg := tc.err.Error(); !strings.Contains(msg, tc.wantSubstr) {
					t.Errorf("message %q lost the cause %q", msg, tc.wantSubstr)
				}
			}
		})
	}
}

// The two codes must actually differ, or the distinction is decorative.
func TestExitCodesAreDistinct(t *testing.T) {
	if exitError == exitValidationError {
		t.Fatalf("exitError and exitValidationError are both %d", exitError)
	}
	if exitError == 0 || exitValidationError == 0 {
		t.Error("a failure exit code must not be 0")
	}
}

func exitCodeFor(isValidationFailure bool) int {
	if isValidationFailure {
		return exitValidationError
	}
	return exitError
}

// Every shipped example must load and validate.
func TestShippedExamplesValidate(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.json"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no examples found; this test is meant to cover them")
	}

	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("stat: %v", err)
			}
			spec, err := loadSpec(path)
			if err != nil {
				t.Fatalf("loadSpec: %v", err)
			}
			if err := spec.Validate(); err != nil {
				t.Fatalf("%s does not validate: %v", path, err)
			}
		})
	}
}

// A misspelled key must fail the load, not be dropped: the mechanism would be created without the field the operator thought they set.
func TestLoadSpecRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.yaml")
	body := "type: aws_role_trust_oidc\nrole_name: deploy\naccount_id: \"123456789012\"\n" +
		"oidc_provider_url: https://token.actions.githubusercontent.com\naudience: sts.amazonaws.com\n" +
		"subjct: repo:myorg/myrepo:ref:refs/heads/main\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSpec(path); err == nil {
		t.Error("loadSpec accepted a spec with the misspelled key `subjct`")
	}
}

// Error() leaves the details out, so the hint a provider attaches reaches the user only if the CLI prints it under the error line.
func TestErrorDetailsReachStderr(t *testing.T) {
	err := fmt.Errorf("setup: %w", core.ErrValidation("AWS IAM client not configured").
		WithProvider(core.AWS).
		WithDetail("note", "nothing was created").
		WithDetail("hint", "Configure AWS credentials (env, shared config, or SSO), or use --dry-run"))
	var stderr strings.Builder
	printError(&stderr, err)
	want := "Error: setup: [aws:validation] AWS IAM client not configured\n" +
		"  hint: Configure AWS credentials (env, shared config, or SSO), or use --dry-run\n" +
		"  note: nothing was created\n"
	if stderr.String() != want {
		t.Errorf("stderr:\n%s\nwant:\n%s", stderr.String(), want)
	}

	stderr.Reset()
	printError(&stderr, errors.New("plain failure"))
	if stderr.String() != "Error: plain failure\n" {
		t.Errorf("an error without details printed %q", stderr.String())
	}
}

// providers takes no arguments; a stray one is refused like on every other command, not silently ignored.
func TestProvidersRejectsArguments(t *testing.T) {
	for _, args := range [][]string{{"--bogus"}, {"extra"}} {
		if err := cmdProviders(t.Context(), args); err == nil {
			t.Errorf("providers %v: want an error", args)
		}
	}
	if err := cmdProviders(t.Context(), nil); err != nil {
		t.Errorf("providers: %v", err)
	}
}
