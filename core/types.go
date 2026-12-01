// Package core provides the types and interfaces for cross-cloud authentication lifecycle management.
package core

import (
	"encoding/json"
	"maps"
	"time"
)

// Capability represents a feature supported by a provider or mechanism.
type Capability string

const (
	CapabilitySetup          Capability = "setup"
	CapabilityValidate       Capability = "validate"
	CapabilityDelete         Capability = "delete"
	CapabilityDryRun         Capability = "dry_run"
	CapabilityFederationOIDC Capability = "federation_oidc"
)

// Cloud (aws/gcp/azure/okta/github_oidc/kubernetes) and its constants are defined in federation.go — the single provider enum for the whole module.

// MechanismType identifies the type of cross-cloud auth mechanism.
type MechanismType string

const (
	MechanismAWSRoleTrustOIDC            MechanismType = "aws_role_trust_oidc"
	MechanismGCPWorkloadIdentityPool     MechanismType = "gcp_workload_identity_pool"
	MechanismAzureFederatedCredential    MechanismType = "azure_federated_credential"
	MechanismK8sServiceAccountFederation MechanismType = "k8s_service_account_federation"
	// MechanismAnthropicFederation represents a Claude Platform federation rule: issuer + rule + service account.
	MechanismAnthropicFederation MechanismType = "anthropic_federation"
)

// MechanismRef is a stable reference to a created mechanism instance.
type MechanismRef struct {
	ID string `json:"id"`

	Type MechanismType `json:"type"`

	Provider Cloud `json:"provider"`

	ResourceIDs map[string]string `json:"resource_ids"`

	CreatedAt time.Time `json:"created_at"`

	// Owned indicates whether the mechanism was created by cloud-auth and can be safely deleted.
	Owned bool `json:"owned"`

	// Version tracks schema version for migration purposes.
	Version int `json:"version"`
}

// clone returns a copy that shares no map with r, so a caller mutating a ref it saved or was handed cannot reach a store's records.
func (r MechanismRef) clone() MechanismRef {
	r.ResourceIDs = maps.Clone(r.ResourceIDs)
	return r
}

// Outputs contains non-secret outputs from a mechanism setup operation.
type Outputs struct {
	Ref MechanismRef `json:"ref"`

	// Values contains non-secret output values.
	Values map[string]string `json:"values,omitempty"`

	// Instructions contains human-readable setup instructions if manual steps needed.
	Instructions []string `json:"instructions,omitempty"`
}

// Severity indicates the severity level of a validation check.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityError    Severity = "error"
	SeverityCritical Severity = "critical"
)

// Rank returns the ordinal severity, for comparisons.
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityError:
		return 3
	case SeverityCritical:
		return 4
	default:
		// Unknown severities are treated as the most serious: an unrecognized value should fail loudly rather than be silently discounted.
		return 4
	}
}

// CheckStatus indicates the result of a validation check.
type CheckStatus string

const (
	CheckStatusPassed  CheckStatus = "passed"
	CheckStatusFailed  CheckStatus = "failed"
	CheckStatusSkipped CheckStatus = "skipped"
	CheckStatusUnknown CheckStatus = "unknown"
)

// ValidationCheck represents a single validation check result.
type ValidationCheck struct {
	ID string `json:"id"`

	Name string `json:"name"`

	Description string `json:"description"`

	Status CheckStatus `json:"status"`

	// Severity indicates how serious a failure would be.
	Severity Severity `json:"severity"`

	Evidence map[string]interface{} `json:"evidence,omitempty"`

	// Message is a short human-readable summary of the outcome — in particular what was NOT verified when a check is skipped.
	Message string `json:"message,omitempty"`

	Remediation string `json:"remediation,omitempty"`

	Duration time.Duration `json:"duration"`
}

// ValidationReport contains the results of validating a mechanism.
type ValidationReport struct {
	Ref         MechanismRef      `json:"ref"`
	Checks      []ValidationCheck `json:"checks"`
	Summary     ValidationSummary `json:"summary"`
	ValidatedAt time.Time         `json:"validated_at"`
}

type ValidationSummary struct {
	TotalChecks   int  `json:"total_checks"`
	PassedChecks  int  `json:"passed_checks"`
	FailedChecks  int  `json:"failed_checks"`
	SkippedChecks int  `json:"skipped_checks"`
	IsValid       bool `json:"is_valid"`
}

// IsValid reports whether no check failed at error severity or above.
func (r *ValidationReport) IsValid() bool {
	for _, check := range r.Checks {
		if check.Status == CheckStatusFailed && check.Severity.Rank() >= SeverityError.Rank() {
			return false
		}
	}
	return true
}

// IsComplete reports whether every check that matters actually ran.
func (r *ValidationReport) IsComplete() bool {
	for _, check := range r.Checks {
		if check.Severity.Rank() < SeverityError.Rank() {
			continue
		}
		if check.Status == CheckStatusSkipped || check.Status == CheckStatusUnknown {
			return false
		}
	}
	return true
}

func (r *ValidationReport) HasChecks() bool { return len(r.Checks) > 0 }

// SkippedChecks returns the checks that did not run, so callers can report what was left unverified rather than silently treating it as fine.
func (r *ValidationReport) SkippedChecks() []ValidationCheck {
	var skipped []ValidationCheck
	for _, check := range r.Checks {
		if check.Status == CheckStatusSkipped || check.Status == CheckStatusUnknown {
			skipped = append(skipped, check)
		}
	}
	return skipped
}

func (r *ValidationReport) FailedChecks() []ValidationCheck {
	var failed []ValidationCheck
	for _, check := range r.Checks {
		if check.Status == CheckStatusFailed {
			failed = append(failed, check)
		}
	}
	return failed
}

func (r MechanismRef) String() string {
	data, _ := json.Marshal(r)
	return string(data)
}

type SetupOptions struct {
	// DryRun if true, makes no changes and reports the plan in Outputs.Values["plan"].
	DryRun bool

	// Force if true, overwrite existing resources.
	Force bool

	// Tags to apply to created resources.
	Tags map[string]string
}

type ValidateOptions struct {
	// IncludeTokenTest if true, attempts actual token acquisition.
	IncludeTokenTest bool

	Timeout time.Duration
}

type DeleteOptions struct {
	// DryRun if true, makes no changes.
	DryRun bool

	// Force if true, delete even non-owned resources.
	Force bool

	// OwnedOnly if true (default), only delete resources created by cloud-auth.
	OwnedOnly bool
}
