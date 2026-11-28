package gcp

import (
	"fmt"
	"strings"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// A Kubernetes ServiceAccount federated to GCP is a workload identity pool with an OIDC provider: the cluster's projected SA token is an OIDC token, its issuer is the cluster's OIDC issuer, and its sub claim is the fixed string system:serviceaccount:<namespace>:<name>.

// k8sToWorkloadIdentitySpec rewrites a K8s federation spec as the workload identity pool it is.
func k8sToWorkloadIdentitySpec(spec *core.K8sServiceAccountFederationSpec) (*core.GCPWorkloadIdentityPoolSpec, error) {
	if err := spec.CheckK8sTarget(core.GCP, "GCP", spec.GCPConfig != nil, ""); err != nil {
		return nil, err
	}

	cfg := spec.GCPConfig
	subject := spec.K8sSubject()

	// The attribute condition is what stops the provider accepting every identity its issuer will mint a token for.
	condition := fmt.Sprintf("assertion.sub == %q", subject)

	return &core.GCPWorkloadIdentityPoolSpec{
		ProjectID:           cfg.ProjectID,
		ProjectNumber:       cfg.ProjectNumber,
		PoolID:              k8sPoolID(spec),
		PoolDisplayName:     "cloud-auth " + spec.ClusterNameOr("cluster"),
		ProviderID:          k8sProviderID(spec),
		ProviderDisplayName: fmt.Sprintf("%s/%s", spec.Namespace, spec.ServiceAccountName),
		ProviderType:        "oidc",
		OIDCIssuerURL:       spec.OIDCIssuerURL,
		// The projected token's aud, which the AKS/EKS/GKE webhooks default to the cluster's API server unless asked otherwise.
		AttributeMapping: map[string]string{
			"google.subject": "assertion.sub",
		},
		AttributeCondition:  condition,
		SubjectScope:        subject,
		ServiceAccountEmail: cfg.ServiceAccountEmail,
		ServiceAccountRoles: cfg.Roles,
		Source:              core.Kubernetes,
	}, nil
}

// k8sPoolID derives a stable pool id, so re-running setup for the same cluster reuses the pool instead of creating another.
func k8sPoolID(spec *core.K8sServiceAccountFederationSpec) string {
	return gcpSafeID("k8s-" + spec.ClusterNameOr("cluster"))
}

// k8sProviderID derives the provider id within the pool.
func k8sProviderID(spec *core.K8sServiceAccountFederationSpec) string {
	return gcpSafeID(fmt.Sprintf("%s-%s", spec.Namespace, spec.ServiceAccountName))
}

// gcpSafeID reduces a name to the 4-32 character lowercase form GCP requires for pool and provider ids.
func gcpSafeID(in string) string {
	id := core.Slug(in)
	if len(id) > 32 {
		id = strings.Trim(id[:32], "-")
	}
	// The floor is real: GCP rejects an id under 4 characters, and a namespace like "ci" would otherwise produce one.
	for len(id) < 4 {
		id += "-x"
	}
	return id
}
