package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Validator performs validation checks on mechanisms.
type Validator interface {
	// ID returns the unique identifier for this validator.
	ID() string

	// Name returns a human-readable name.
	Name() string

	// Description returns what this validator checks.
	Description() string

	// Validate performs the validation check.
	Validate(ctx context.Context, ref MechanismRef) ValidationCheck
}

// TrustCondition is one condition a trust policy places on a claim, with the operator that evaluates it.
type TrustCondition struct {
	// Operator is the provider's condition operator, verbatim: "StringEquals", "StringLike", "ForAllValues:StringEquals", and so on.
	Operator string
	// Claim is the normalized claim name: "sub", "aud", or "oaud".
	Claim string
	// Value is the pattern or literal the operator compares against.
	Value string
}

// IsPattern reports whether Value contains wildcard characters.
func (c TrustCondition) IsPattern() bool {
	return strings.ContainsAny(c.Value, "*?")
}

// HonoursWildcards reports whether Operator actually expands a wildcard.
func (c TrustCondition) HonoursWildcards() bool {
	op := c.Operator
	if i := strings.LastIndex(op, ":"); i >= 0 {
		op = op[i+1:] // strip a ForAllValues:/ForAnyValue: qualifier
	}
	return strings.HasSuffix(op, "Like") || strings.HasSuffix(op, "LikeIfExists")
}

// TrustPolicy is the live, provider-neutral trust configuration of a mechanism: who is trusted to assume it, for which audience, and scoped to which subjects.
type TrustPolicy struct {
	// Issuer is the trusted OIDC issuer (or federated principal).
	Issuer string
	// Audiences are the accepted `aud` values.
	Audiences []string
	// Subjects are the accepted `sub` values or patterns.
	Subjects []string
	// Conditions retains every condition with its operator.
	Conditions []TrustCondition
	// Raw is the provider's original policy document, for evidence.
	Raw string
}

// SubjectConditions returns the conditions constraining the `sub` claim.
func (p *TrustPolicy) SubjectConditions() []TrustCondition {
	return p.conditionsFor("sub")
}

// AudienceConditions returns the conditions constraining `aud` or `oaud`.
func (p *TrustPolicy) AudienceConditions() []TrustCondition {
	return append(p.conditionsFor("aud"), p.conditionsFor("oaud")...)
}

func (p *TrustPolicy) conditionsFor(claim string) []TrustCondition {
	if p == nil {
		return nil
	}
	var out []TrustCondition
	for _, c := range p.Conditions {
		if c.Claim == claim {
			out = append(out, c)
		}
	}
	return out
}

// TrustPolicySource supplies the live trust policy for a mechanism.
type TrustPolicySource interface {
	TrustPolicy(ctx context.Context, ref MechanismRef) (*TrustPolicy, error)
}

// TrustPolicyMatchValidator checks the live trust policy against expectations.
type TrustPolicyMatchValidator struct {
	expectedIssuer   string
	expectedAudience string
	expectedSubject  string
	source           TrustPolicySource
}

func NewTrustPolicyMatchValidator(issuer, audience, subject string, source TrustPolicySource) *TrustPolicyMatchValidator {
	return &TrustPolicyMatchValidator{expectedIssuer: issuer, expectedAudience: audience, expectedSubject: subject, source: source}
}

// wildcardMatch reports whether s matches an IAM StringLike pattern, in which `*` matches any run of characters and `?` any single one.
func wildcardMatch(pattern, s string) bool {
	if pattern == s {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return false
	}

	var (
		p, v       int // current positions in pattern and value
		star       = -1
		vAfterStar int
	)
	for v < len(s) {
		switch {
		// The star case must come FIRST.
		case p < len(pattern) && pattern[p] == '*':
			// Remember this star and try matching zero characters first.
			star, vAfterStar = p, v
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[v]):
			p++
			v++
		case star >= 0:
			// The tail failed; let the remembered star consume one more character.
			p = star + 1
			vAfterStar++
			v = vAfterStar
		default:
			return false
		}
	}
	// Trailing stars may match the empty remainder.
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// caseOnlyHint returns a diagnostic fragment when two values differ ONLY in case.
func caseOnlyHint(actual, expected string) string {
	if actual != expected && strings.EqualFold(actual, expected) {
		return " (differs ONLY in case — Azure and OIDC subject matching are case-sensitive)"
	}
	return ""
}

// firstCaseOnlyHint is caseOnlyHint for the first of values that earns one.
func firstCaseOnlyHint(values []string, expected string) string {
	for _, v := range values {
		if h := caseOnlyHint(v, expected); h != "" {
			return h
		}
	}
	return ""
}

// isUnscoped reports whether a subject pattern admits essentially anything.
func isUnscoped(pattern string) bool {
	trimmed := strings.TrimSpace(pattern)
	switch trimmed {
	case "", "*", "**", "?*", "*:*":
		return true
	}
	// A pattern whose every segment is a wildcard pins nothing either: "*:*:*" and "repo:*" differ, and only the first is unscoped.
	segments := strings.Split(trimmed, ":")
	for _, seg := range segments {
		if strings.Trim(seg, "*?") != "" {
			return false
		}
	}
	return len(segments) > 0
}

// unexpectedGrants reports audiences and subjects the live policy admits that the recorded intent never asked for.
func (v *TrustPolicyMatchValidator) unexpectedGrants(live *TrustPolicy) []string {
	var problems []string

	if v.expectedAudience != "" {
		for _, a := range live.Audiences {
			if a != v.expectedAudience {
				problems = append(problems, fmt.Sprintf(
					"policy also accepts audience %q, which this mechanism never configured "+
						"(the trust has been widened since setup)", a))
			}
		}
	}

	if v.expectedSubject != "" {
		for _, s := range live.Subjects {
			// A live subject is expected if it is the configured one or the configured pattern covers it. Setup records the subject it wrote, so a live pattern that merely covers it was put there afterwards: "repo:org/repo:*" over a pinned ref admits every ref and event, pull_request from a fork included. A wildcard that is intended belongs in the recorded subject.
			if s == v.expectedSubject || wildcardMatch(v.expectedSubject, s) {
				continue
			}
			problems = append(problems, fmt.Sprintf(
				"policy also admits subject %q, which this mechanism never configured "+
					"(the trust has been widened since setup)", s))
		}
	}

	return problems
}

func (v *TrustPolicyMatchValidator) ID() string   { return "trust_policy_match" }
func (v *TrustPolicyMatchValidator) Name() string { return "Trust Policy Match" }
func (v *TrustPolicyMatchValidator) Description() string {
	return "Checks if the trust policy matches expected issuer, audience, and subject"
}

func (v *TrustPolicyMatchValidator) Validate(ctx context.Context, ref MechanismRef) ValidationCheck {
	start := time.Now()
	check := NewCheck(v, SeverityError)

	check.Evidence["expected_issuer"] = v.expectedIssuer
	check.Evidence["expected_audience"] = v.expectedAudience
	check.Evidence["expected_subject"] = v.expectedSubject

	// No source means no live policy to compare against. Skipped, never Passed.
	if v.source == nil {
		return check.done(start, CheckStatusSkipped, "trust policy was NOT verified",
			"This provider does not supply a TrustPolicySource. Manually confirm "+
				"the target trust policy pins issuer, audience and subject to the values in Evidence — "+
				"an unpinned trust is a confused-deputy risk.")
	}

	live, err := v.source.TrustPolicy(ctx, ref)
	if err != nil {
		return check.done(start, CheckStatusFailed, fmt.Sprintf("could not read the live trust policy: %v", err),
			"Ensure the caller can read the target identity's trust policy.")
	}
	if live == nil {
		return check.done(start, CheckStatusFailed, "no trust policy found on the target identity",
			"The mechanism may have been deleted or was never created.")
	}

	check.Evidence["actual_issuer"] = live.Issuer
	check.Evidence["actual_audiences"] = live.Audiences
	check.Evidence["actual_subjects"] = live.Subjects
	if live.Raw != "" {
		check.Evidence["raw_policy"] = live.Raw
	}

	var problems []string

	if v.expectedIssuer != "" && live.Issuer != v.expectedIssuer {
		problems = append(problems, fmt.Sprintf(
			"issuer mismatch%s: policy trusts %q, expected %q",
			caseOnlyHint(live.Issuer, v.expectedIssuer), live.Issuer, v.expectedIssuer))
	}

	if v.expectedAudience != "" && !slices.Contains(live.Audiences, v.expectedAudience) {
		problems = append(problems, fmt.Sprintf(
			"audience %q is not accepted%s (policy accepts %v)",
			v.expectedAudience, firstCaseOnlyHint(live.Audiences, v.expectedAudience), live.Audiences))
	}

	// Absence is the loudest finding, and the one a membership test cannot see.
	if len(live.Subjects) == 0 {
		problems = append(problems, "trust has NO subject condition: every workload this issuer "+
			"mints a token for can assume the target identity (confused-deputy risk)")
	}

	// An unscoped pattern is a finding in its own right, even though it would "match" — it admits every workload from the issuer.
	for _, s := range live.Subjects {
		if isUnscoped(s) {
			problems = append(problems, fmt.Sprintf(
				"trust is unscoped: subject pattern %q admits any workload from this issuer "+
					"(confused-deputy risk)", s))
		}
	}
	if v.expectedSubject != "" && len(problems) == 0 &&
		!slices.ContainsFunc(live.Subjects, func(s string) bool { return wildcardMatch(s, v.expectedSubject) }) {
		problems = append(problems, fmt.Sprintf(
			"subject %q is not admitted by the policy%s (policy allows %v)",
			v.expectedSubject, firstCaseOnlyHint(live.Subjects, v.expectedSubject), live.Subjects))
	}

	// Everything above asks "is what we expected still there?".
	problems = append(problems, v.unexpectedGrants(live)...)

	if len(problems) > 0 {
		return check.done(start, CheckStatusFailed, strings.Join(problems, "; "),
			"Update the target trust policy so it pins the expected issuer, "+
				"audience and subject, then re-run validate.")
	}
	return check.done(start, CheckStatusPassed, "trust policy pins the expected issuer, audience and subject", "")
}

// GrantedPolicySource lists the policies actually attached to a mechanism's target identity.
type GrantedPolicySource interface {
	GrantedPolicies(ctx context.Context, ref MechanismRef) ([]string, error)
}

// PermissionsValidator checks that the expected policies are actually attached.
type PermissionsValidator struct {
	requiredPermissions []string
	source              GrantedPolicySource
}

func NewPermissionsValidator(permissions []string, source GrantedPolicySource) *PermissionsValidator {
	return &PermissionsValidator{requiredPermissions: permissions, source: source}
}

func (v *PermissionsValidator) ID() string   { return "permissions_check" }
func (v *PermissionsValidator) Name() string { return "Permissions Check" }
func (v *PermissionsValidator) Description() string {
	return "Checks if required permissions are present on the identity"
}

func (v *PermissionsValidator) Validate(ctx context.Context, ref MechanismRef) ValidationCheck {
	start := time.Now()
	check := NewCheck(v, SeverityError)

	check.Evidence["required_permissions"] = v.requiredPermissions

	if v.source == nil {
		return check.done(start, CheckStatusSkipped, "permissions were NOT verified",
			"This provider does not supply a GrantedPolicySource. Manually confirm "+
				"the target identity grants the permissions listed in Evidence, and no more.")
	}

	granted, err := v.source.GrantedPolicies(ctx, ref)
	if err != nil {
		return check.done(start, CheckStatusFailed, fmt.Sprintf("could not list attached policies: %v", err),
			"Ensure the caller can list the target identity's policies.")
	}
	check.Evidence["granted_policies"] = granted

	var missing []string
	for _, want := range v.requiredPermissions {
		if !slices.Contains(granted, want) {
			missing = append(missing, want)
		}
	}

	if len(missing) > 0 {
		check.Evidence["missing_policies"] = missing
		return check.done(start, CheckStatusFailed, fmt.Sprintf("%d expected policy/policies not attached: %s",
			len(missing), strings.Join(missing, ", ")),
			"Attach the missing policies to the target identity, or update the "+
				"spec if they are no longer required.")
	}
	return check.done(start, CheckStatusPassed, fmt.Sprintf("all %d expected policy/policies are attached", len(v.requiredPermissions)), "")
}

// NewCheck starts a check carrying the validator's own identity, which every implementation was otherwise copying field by field.
func NewCheck(v Validator, sev Severity) ValidationCheck {
	return ValidationCheck{
		ID:          v.ID(),
		Name:        v.Name(),
		Description: v.Description(),
		Severity:    sev,
		Evidence:    map[string]any{},
	}
}

// outcome finishes a check without timing it.
func (c ValidationCheck) outcome(status CheckStatus, message, remediation string) ValidationCheck {
	c.Status, c.Message, c.Remediation = status, message, remediation
	return c
}

// done finishes a check with its outcome and how long it took.
func (c ValidationCheck) done(start time.Time, status CheckStatus, message, remediation string) ValidationCheck {
	c.Status, c.Message, c.Remediation, c.Duration = status, message, remediation, time.Since(start)
	return c
}

// RunValidation executes a set of validators and returns a report.
func RunValidation(ctx context.Context, ref MechanismRef, validators []Validator) *ValidationReport {
	report := &ValidationReport{
		Ref:         ref,
		Checks:      make([]ValidationCheck, 0, len(validators)),
		ValidatedAt: time.Now(),
	}

	for _, v := range validators {
		// Stop when the caller has given up.
		if err := ctx.Err(); err != nil {
			report.Checks = append(report.Checks, ValidationCheck{
				ID:          v.ID(),
				Name:        v.Name(),
				Description: v.Description(),
				Status:      CheckStatusSkipped,
				Severity:    SeverityError,
				Message:     fmt.Sprintf("not run: %v", err),
				Remediation: "Re-run validation with a longer timeout.",
			})
			continue
		}
		report.Checks = append(report.Checks, v.Validate(ctx, ref))
	}

	report.Summary = summarize(report.Checks)
	return report
}
