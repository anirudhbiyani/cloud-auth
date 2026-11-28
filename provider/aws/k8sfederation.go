package aws

import (
	"fmt"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// A Kubernetes ServiceAccount federated to AWS *is* an OIDC role trust.

// k8sToRoleTrustSpec rewrites a K8s federation spec as the AWS role trust it is.
func k8sToRoleTrustSpec(spec *core.K8sServiceAccountFederationSpec) (*core.AWSRoleTrustOIDCSpec, error) {
	// The target check is unreachable through the manager, which routes on TargetProvider(), but this function should not silently build an AWS role for a spec that asked for another cloud.
	if err := spec.CheckK8sTarget(core.AWS, "AWS", spec.AWSConfig != nil, ""); err != nil {
		return nil, err
	}

	cfg := spec.AWSConfig
	return &core.AWSRoleTrustOIDCSpec{
		RoleName:        cfg.RoleName,
		AccountID:       cfg.AccountID,
		OIDCProviderURL: spec.OIDCIssuerURL,
		Audience:        core.DefaultAWSAudience,
		Subject:         spec.K8sSubject(),
		// Exact, not StringLike: the subject is fully known, so there is nothing for a pattern operator to do except accept more than was asked for.
		SubjectCondition: "StringEquals",
		PolicyARNs:       cfg.PolicyARNs,
		Tags:             cfg.Tags,
		Description:      k8sRoleDescription(spec),
		Source:           core.Kubernetes,
	}, nil
}

// k8sRoleDescription records where the trust came from, so the role is attributable in the console without consulting cloud-auth's state file.
func k8sRoleDescription(spec *core.K8sServiceAccountFederationSpec) string {
	return fmt.Sprintf("cloud-auth: %s/%s on %s", spec.Namespace, spec.ServiceAccountName, spec.ClusterNameOr("kubernetes"))
}
