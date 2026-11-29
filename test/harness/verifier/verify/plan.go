// Package verify holds the cloud-independent core of the harness verifier: the targets.json plan model, runtime self-selection, sentinel-error mapping, the case runner (over an injected exchanger), credential redaction, and the machine-readable report.
package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/anirudhbiyani/cloud-auth/config"
	"github.com/anirudhbiyani/cloud-auth/core"
)

// Environment variables the verifier reads for its plan.
const (
	// EnvTargetsInline carries the targets.json document itself.
	EnvTargetsInline = "CLOUD_AUTH_TARGETS_JSON"
	// EnvTargetsFile overrides the --targets flag with a path.
	EnvTargetsFile = "CLOUD_AUTH_TARGETS_FILE"
)

// Expect values for a case outcome.
const (
	ExpectSuccess = "success"
	ExpectError   = "error"
)

// Canonical source-runtime keys.
const (
	RuntimeAWSEC2            = "aws-ec2"
	RuntimeAWSECS            = "aws-ecs"
	RuntimeAWSLambda         = "aws-lambda"
	RuntimeAWSEKSIRSA        = "aws-eks-irsa"
	RuntimeAWSEKSPodIdentity = "aws-eks-pod-identity"
	RuntimeGCPGCE            = "gcp-gce"
	RuntimeGCPGKE            = "gcp-gke"
	RuntimeGCPCloudRun       = "gcp-cloud-run"
	RuntimeAzureAKSWI        = "azure-aks-workload-identity"
	RuntimeAzureVM           = "azure-vm"
	// Azure managed identity outside a VM; like azure-vm, a case here needs a dedicated audience (api://<application-id>).
	RuntimeAzureAppService    = "azure-app-service"
	RuntimeAzureFunctions     = "azure-functions"
	RuntimeAzureContainerApps = "azure-container-apps"
)

// runtimeAliases maps every spelling the harness may use (contract prose says "AKS-WI", stage-1 outputs say "aks-workload-identity", cloud-auth's own detector says "aks-workload-identity") onto one canonical key.
var runtimeAliases = map[string]string{
	// AWS
	"aws-ec2": RuntimeAWSEC2, "ec2": RuntimeAWSEC2,
	"aws-ecs": RuntimeAWSECS, "ecs": RuntimeAWSECS,
	"aws-lambda": RuntimeAWSLambda, "lambda": RuntimeAWSLambda,
	"aws-eks-irsa": RuntimeAWSEKSIRSA, "eks-irsa": RuntimeAWSEKSIRSA,
	"aws-eks": RuntimeAWSEKSIRSA, "irsa": RuntimeAWSEKSIRSA,
	"aws-eks-pod-identity": RuntimeAWSEKSPodIdentity, "eks-pod-identity": RuntimeAWSEKSPodIdentity,
	// GCP
	"gcp-gce": RuntimeGCPGCE, "gce": RuntimeGCPGCE, "gcp-vm": RuntimeGCPGCE,
	"gcp-gke": RuntimeGCPGKE, "gke": RuntimeGCPGKE,
	"gcp-cloud-run": RuntimeGCPCloudRun, "cloud-run": RuntimeGCPCloudRun,
	// Azure
	"azure-aks-workload-identity": RuntimeAzureAKSWI, "aks-workload-identity": RuntimeAzureAKSWI,
	"azure-aks-wi": RuntimeAzureAKSWI, "aks-wi": RuntimeAzureAKSWI,
	"azure-aks": RuntimeAzureAKSWI, "aks": RuntimeAzureAKSWI,
	"azure-vm": RuntimeAzureVM, "azure-vmss": RuntimeAzureVM,
	"azure-app-service": RuntimeAzureAppService, "app-service": RuntimeAzureAppService,
	"azure-functions": RuntimeAzureFunctions, "azure-function": RuntimeAzureFunctions,
	"azure-container-apps": RuntimeAzureContainerApps, "container-apps": RuntimeAzureContainerApps,
}

// sentinels maps the names the contract uses in expect_error onto the real sentinel errors.
var sentinels = map[string]error{
	"errnofirstclasspath":     core.ErrNoFirstClassPath,
	"errtrustmissing":         core.ErrTrustMissing,
	"errnonfederatablesource": core.ErrNonFederatableSource,
	"errnotthisruntime":       core.ErrNotThisRuntime,
}

// Plan is the merged state/targets.json the driver produces from the stage-2 outputs of every cloud.
type Plan struct {
	RunID string `json:"run_id"`
	Cases []Case `json:"cases"`
}

// Case is one source→target pair from the matrix.
type Case struct {
	Name string `json:"name"`
	// Expect is "success" or "error".
	Expect string `json:"expect"`
	// ExpectError names the sentinel a case with expect="error" must match, e.g. "ErrNoFirstClassPath" for the documented AWS-EC2→Azure gap.
	ExpectError string `json:"expect_error,omitempty"`
	// SourceRuntime is the canonical runtime this case runs on.
	SourceRuntime string     `json:"source_runtime"`
	Target        TargetSpec `json:"target"`
	// Probe optionally names a post-exchange check that the credentials really work.
	Probe string `json:"probe,omitempty"`
	// AWSProof pins the AWS source proof for this case ("sigv4" or "oidc"); empty leaves auto. A SigV4 trust must be tested with SigV4 whatever the account's outbound-federation state.
	AWSProof string `json:"aws_proof,omitempty"`
}

// TargetSpec is the JSON form of core.Target.
type TargetSpec struct {
	Cloud    string `json:"cloud"`
	Audience string `json:"audience"`

	// AWS
	Role string `json:"role,omitempty"`

	// GCP
	WorkloadIdentityPool string `json:"workload_identity_pool,omitempty"`
	Impersonate          string `json:"impersonate_service_account,omitempty"`

	// Azure
	Tenant   string `json:"tenant,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`

	// Anthropic (service_account_id is shared with OpenAI)
	FederationRuleID string `json:"federation_rule_id,omitempty"`
	OrganizationID   string `json:"organization_id,omitempty"`
	ServiceAccountID string `json:"service_account_id,omitempty"`
	WorkspaceID      string `json:"workspace_id,omitempty"`

	// OpenAI
	IdentityProviderID string `json:"identity_provider_id,omitempty"`

	// Bucket is the GCS bucket the gcs-get-object probe reads; not part of the target binding.
	Bucket string `json:"bucket,omitempty"`
}

// Target converts the spec into the core binding the broker consumes.
func (s TargetSpec) Target() (core.Target, error) {
	cloud, err := core.ParseFederationTarget(s.Cloud)
	if err != nil {
		return nil, err
	}
	return config.Target{
		Audience:                  s.Audience,
		Role:                      s.Role,
		WorkloadIdentityPool:      s.WorkloadIdentityPool,
		ImpersonateServiceAccount: s.Impersonate,
		Tenant:                    s.Tenant,
		ClientID:                  s.ClientID,
		Scope:                     s.Scope,
		FederationRule:            s.FederationRuleID,
		Organization:              s.OrganizationID,
		Workspace:                 s.WorkspaceID,
		ServiceAccountID:          s.ServiceAccountID,
		IdentityProvider:          s.IdentityProviderID,
	}.Build(cloud)
}

// CanonicalRuntime normalizes a source-runtime spelling to its canonical key, returning "" when the value is not a runtime this harness knows about.
func CanonicalRuntime(s string) string {
	k := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	return runtimeAliases[k]
}

// RuntimeKey derives the canonical runtime key from cloud-auth's own detection result.
func RuntimeKey(rt *core.Runtime) string {
	if rt == nil {
		return ""
	}
	return CanonicalRuntime(string(rt.Cloud) + "-" + rt.SubRuntime)
}

// SelectCases returns the cases whose source_runtime matches runtime.
func SelectCases(cases []Case, runtime string) []Case {
	key := CanonicalRuntime(runtime)
	if key == "" {
		return nil
	}
	var out []Case
	for _, c := range cases {
		if CanonicalRuntime(c.SourceRuntime) == key {
			out = append(out, c)
		}
	}
	return out
}

// SentinelFor maps an expect_error name to the sentinel error it denotes.
func SentinelFor(name string) (error, bool) {
	err, ok := sentinels[strings.ToLower(strings.TrimSpace(name))]
	return err, ok
}

// SentinelNames lists the accepted expect_error values, for error messages.
func SentinelNames() []string {
	return []string{"ErrNoFirstClassPath", "ErrTrustMissing", "ErrNonFederatableSource", "ErrNotThisRuntime"}
}

// LoadPlan parses and validates a targets.json document.
func LoadPlan(data []byte) (*Plan, error) {
	var p Plan
	// Unknown keys are tolerated: the driver may add provenance fields, and a stricter decode would couple the verifier to the driver's bookkeeping.
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("verify: parsing targets.json: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks the plan is internally consistent and executable.
func (p *Plan) Validate() error {
	if len(p.Cases) == 0 {
		return errors.New("verify: targets.json has no cases")
	}
	seen := make(map[string]bool, len(p.Cases))
	for i, c := range p.Cases {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("verify: case %d %q: %w", i, c.Name, err)
		}
		if seen[c.Name] {
			return fmt.Errorf("verify: duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
	}
	return nil
}

func (c Case) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("name is required")
	}
	if CanonicalRuntime(c.SourceRuntime) == "" {
		return fmt.Errorf("unknown source_runtime %q", c.SourceRuntime)
	}
	switch c.AWSProof {
	case "", "auto", "oidc", "sigv4":
	default:
		return fmt.Errorf("aws_proof %q: want auto, oidc, or sigv4", c.AWSProof)
	}
	switch c.Expect {
	case ExpectSuccess:
		if c.ExpectError != "" {
			return errors.New("expect_error is meaningless with expect=success")
		}
	case ExpectError:
		if c.ExpectError == "" {
			return fmt.Errorf("expect=error requires expect_error (one of %s)",
				strings.Join(SentinelNames(), ", "))
		}
		if _, ok := SentinelFor(c.ExpectError); !ok {
			return fmt.Errorf("unknown sentinel %q (want one of %s)",
				c.ExpectError, strings.Join(SentinelNames(), ", "))
		}
	default:
		return fmt.Errorf("expect must be %q or %q, got %q", ExpectSuccess, ExpectError, c.Expect)
	}
	return c.Target.validate()
}

func (s TargetSpec) validate() error {
	t, err := s.Target()
	if err != nil {
		return fmt.Errorf("target cloud: %w", err)
	}
	if s.Audience == "" {
		return errors.New("target audience is required and must be pinned per target")
	}
	// The core targets already know their required fields and formats; reuse that.
	return t.Validate()
}

// ErrPlanNotFound means no targets.json was supplied by env or file.
var ErrPlanNotFound = errors.New("verify: no targets.json found")

// ResolvePlan loads the plan from, in order: the inline env document, the env path override, then path.
func ResolvePlan(getenv func(string) string, path string) (*Plan, string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if inline := strings.TrimSpace(getenv(EnvTargetsInline)); inline != "" {
		p, err := LoadPlan([]byte(inline))
		return p, "$" + EnvTargetsInline, err
	}
	if p := strings.TrimSpace(getenv(EnvTargetsFile)); p != "" {
		path = p
	}
	if path == "" {
		return nil, "", ErrPlanNotFound
	}
	// #nosec G304 -- plan path is supplied by the harness driver (--targets).
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, path, fmt.Errorf("%w: %s (set $%s or $%s)", ErrPlanNotFound, path, EnvTargetsInline, EnvTargetsFile)
	}
	if err != nil {
		return nil, path, fmt.Errorf("verify: reading %s: %w", path, err)
	}
	plan, err := LoadPlan(data)
	return plan, path, err
}
