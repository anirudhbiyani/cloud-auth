package azure

import (
	"fmt"
	"strings"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// A Kubernetes ServiceAccount federated to Azure is a federated identity credential: the cluster's projected SA token is an OIDC token, its issuer is the cluster's OIDC issuer, and its sub claim is the fixed string system:serviceaccount:<namespace>:<name>.

// k8sToFederatedCredentialSpec rewrites a K8s federation spec as the Azure federated identity credential it is.
func k8sToFederatedCredentialSpec(spec *core.K8sServiceAccountFederationSpec) (*core.AzureFederatedCredentialSpec, error) {
	// Azure matches subjects literally, so a wildcard would not widen the trust — it would produce a credential that matches nothing and fails without error.
	if err := spec.CheckK8sTarget(core.Azure, "Azure", spec.AzureConfig != nil,
		"namespace and service_account_name must be exact: Azure matches the subject "+
			"literally, so a wildcard would create a credential that never matches a token"); err != nil {
		return nil, err
	}

	cfg := spec.AzureConfig

	// K8sToAzureConfig carries TenantID, SubscriptionID, IdentityType, ApplicationID and RoleAssignments — and no ResourceGroup or ManagedIdentityName.
	identityType := normalizeIdentityType(cfg.IdentityType)
	switch identityType {
	case "", "app_registration":
		identityType = "app_registration"
	case "managed_identity":
		return nil, core.ErrValidation(
			"identity_type managed_identity cannot be expressed by a k8s-federation spec: it needs a " +
				"resource group and an identity name, which azure_config has no fields for; use " +
				"`setup --type azure-federated --identity-type managed-identity` instead").
			WithProvider(core.Azure)
	default:
		return nil, core.ErrValidation(fmt.Sprintf(
			"identity_type %q is not recognised; want app_registration", cfg.IdentityType)).
			WithProvider(core.Azure)
	}

	out := &core.AzureFederatedCredentialSpec{
		TenantID:                cfg.TenantID,
		SubscriptionID:          cfg.SubscriptionID,
		IdentityType:            identityType,
		ApplicationID:           cfg.ApplicationID,
		FederatedCredentialName: k8sCredentialName(spec),
		Issuer:                  spec.OIDCIssuerURL,
		Subject:                 spec.K8sSubject(),
		Audiences:               []string{core.DefaultAzureAudience},
		RoleAssignments:         cfg.RoleAssignments,
		Source:                  core.Kubernetes,
	}
	// core requires an id or a display name; with neither, name the app after the workload rather than failing an operator who gave a namespace and a ServiceAccount and reasonably expected that to be enough.
	if out.ApplicationID == "" {
		out.ApplicationDisplayName = fmt.Sprintf("cloud-auth %s %s/%s",
			spec.ClusterNameOr("cluster"), spec.Namespace, spec.ServiceAccountName)
	}
	return out, nil
}

// normalizeIdentityType accepts the CLI's hyphenated spelling and the spec's underscored one.
func normalizeIdentityType(in string) string {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "":
		return ""
	case "app", "app_registration", "app-registration":
		return "app_registration"
	case "mi", "managed_identity", "managed-identity":
		return "managed_identity"
	default:
		return in
	}
}

// k8sCredentialName derives a stable, Azure-legal credential name.
func k8sCredentialName(spec *core.K8sServiceAccountFederationSpec) string {
	return azureSafeName(fmt.Sprintf("k8s-%s-%s", spec.Namespace, spec.ServiceAccountName))
}

// azureSafeName reduces a name to the characters Azure resource names accept.
func azureSafeName(in string) string {
	// Azure caps most of these names at 128; well under it in practice, but a namespace and account name are operator-supplied and unbounded.
	name := core.Slug(in)
	if len(name) > 120 {
		name = strings.Trim(name[:120], "-")
	}
	return name
}
