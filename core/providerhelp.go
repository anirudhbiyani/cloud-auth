package core

import (
	"context"
	"fmt"
	"strings"
)

// Helpers shared by the provider packages.

// MustRegister registers p with the default registry. Register fails only on a duplicate name, which is a programming error, so it panics rather than leave a provider that silently does not exist.
func MustRegister(p Provider) {
	if err := Register(p); err != nil {
		panic(fmt.Sprintf("cloud-auth: registering the %s provider: %v", p.Name(), err))
	}
}

// LifecycleCapabilities is what every control-plane provider supports.
func LifecycleCapabilities() []Capability {
	return []Capability{CapabilitySetup, CapabilityValidate, CapabilityDelete, CapabilityDryRun, CapabilityFederationOIDC}
}

// DryRunOutputs is what Setup returns for a dry run: the CLI prints Values["plan"].
func DryRunOutputs(ref MechanismRef, summary string) *Outputs {
	return &Outputs{Ref: ref, Values: map[string]string{"plan": summary}}
}

// GapRecord is an inventory row that records missing information rather than trust.
func GapRecord(cloud Cloud, resource, name, detail string) TrustRecord {
	return TrustRecord{
		Cloud: cloud, Resource: resource, Name: name,
		Liveness: LivenessResult{State: NamespaceUnknown, Detail: detail},
	}
}

type checkFunc struct {
	id, name, desc string
	sev            Severity
	run            func(context.Context, *ValidationCheck)
}

// NewCheckFunc builds a Validator from a closure that fills in the check.
func NewCheckFunc(id, name, desc string, sev Severity, run func(ctx context.Context, check *ValidationCheck)) Validator {
	return &checkFunc{id, name, desc, sev, run}
}

func (c *checkFunc) ID() string          { return c.id }
func (c *checkFunc) Name() string        { return c.name }
func (c *checkFunc) Description() string { return c.desc }
func (c *checkFunc) Validate(ctx context.Context, _ MechanismRef) ValidationCheck {
	check := NewCheck(c, c.sev)
	c.run(ctx, &check)
	return check
}

// Fail marks the check failed, with err as evidence.
func (c *ValidationCheck) Fail(err error, remediation string) {
	c.Status, c.Remediation = CheckStatusFailed, remediation
	c.Evidence["error"] = err.Error()
}

// NewExistsCheck builds a critical "the resource exists" Validator. Evidence[key] records value, a failed get fails the check with remediation, and describe adds evidence from what get returned (or overrides the pass).
func NewExistsCheck[T any](id, name, desc, remediation, key, value string, get func(context.Context) (*T, error), describe func(*T, *ValidationCheck)) Validator {
	return NewCheckFunc(id, name, desc, SeverityCritical, func(ctx context.Context, check *ValidationCheck) {
		check.Evidence[key] = value
		got, err := get(ctx)
		if err != nil {
			check.Fail(err, remediation)
			return
		}
		check.Status = CheckStatusPassed
		describe(got, check)
	})
}

// Slug lowercases in, replaces every character outside [a-z0-9-] with a hyphen and trims hyphens from both ends.
func Slug(in string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, strings.ToLower(in)), "-")
}

// K8sSubject is the sub claim a projected token of the spec's ServiceAccount carries.
func (s *K8sServiceAccountFederationSpec) K8sSubject() string {
	return fmt.Sprintf("system:serviceaccount:%s:%s", s.Namespace, s.ServiceAccountName)
}

// ClusterNameOr returns the cluster name, or fallback when none was given.
func (s *K8sServiceAccountFederationSpec) ClusterNameOr(fallback string) string {
	if s.ClusterName != "" {
		return s.ClusterName
	}
	return fallback
}

// CheckK8sTarget holds the checks every cloud applies before translating a K8s federation spec. label is the cloud's display name; wildcardMsg replaces the default refusal of a wildcard namespace or ServiceAccount name.
func (s *K8sServiceAccountFederationSpec) CheckK8sTarget(cloud Cloud, label string, hasConfig bool, wildcardMsg string) error {
	if s.TargetCloud != cloud {
		return ErrValidation(fmt.Sprintf("target_cloud is %q, not %s", s.TargetCloud, cloud)).WithProvider(cloud)
	}
	if !hasConfig {
		return ErrValidation(fmt.Sprintf("%s_config is required when target_cloud is '%s'", cloud, cloud)).WithProvider(cloud)
	}
	if s.CreateServiceAccount {
		// Refuse rather than ignore.
		return ErrValidation("create_service_account is not supported: cloud-auth configures the "+label+" side of the "+
			"trust and never talks to your cluster; create the ServiceAccount with kubectl or "+
			"your manifests, then re-run without it").
			WithProvider(cloud).
			WithDetail("service_account", fmt.Sprintf("%s/%s", s.Namespace, s.ServiceAccountName))
	}
	if strings.ContainsAny(s.Namespace+s.ServiceAccountName, "*?") {
		if wildcardMsg == "" {
			// A wildcard here would widen the trust to every ServiceAccount matching it.
			wildcardMsg = "namespace and service_account_name must be exact: a wildcard would admit every ServiceAccount that matches it"
		}
		return ErrValidation(wildcardMsg).WithProvider(cloud)
	}
	return nil
}
