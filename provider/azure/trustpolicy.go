package azure

import (
	"context"
	"fmt"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// Implements core's trust-policy source so the trust check runs against live Entra state.
var _ core.TrustPolicySource = (*Provider)(nil)

// TrustPolicy reads the live federated identity credential.
func (p *Provider) TrustPolicy(ctx context.Context, ref core.MechanismRef) (*core.TrustPolicy, error) {
	// The client needed depends on where the credential lives: an app registration's FICs come from Graph, a user-assigned managed identity's from ARM.
	var (
		cred *FederatedIdentityCredential
		err  error
	)

	switch {
	// App registration path.
	case ref.ResourceIDs["app_object_id"] != "":
		appID := ref.ResourceIDs["app_object_id"]
		credID := ref.ResourceIDs["federated_credential_id"]
		if credID == "" {
			credID = ref.ResourceIDs["federated_credential_name"]
		}
		if credID == "" {
			return nil, fmt.Errorf("azure: mechanism ref %q names an application but no federated credential", ref.ID)
		}
		if err := p.requireClients(ctx, true, false); err != nil {
			return nil, err
		}
		cred, err = p.graphClient.GetFederatedIdentityCredential(ctx, appID, credID)
		if err != nil {
			return nil, fmt.Errorf("azure: reading federated credential %s on app %s: %w", credID, appID, err)
		}

	// User-assigned managed identity path.
	case ref.ResourceIDs["identity_name"] != "":
		credName := ref.ResourceIDs["federated_credential_name"]
		if credName == "" {
			credName = ref.ResourceIDs["federated_credential_id"]
		}
		if credName == "" {
			return nil, fmt.Errorf("azure: mechanism ref %q names a managed identity but no federated credential", ref.ID)
		}
		if err := p.requireClients(ctx, false, true); err != nil {
			return nil, err
		}
		cred, err = p.armClient.GetManagedIdentityFederatedCredential(ctx,
			ref.ResourceIDs["subscription_id"],
			ref.ResourceIDs["resource_group"],
			ref.ResourceIDs["identity_name"],
			credName)
		if err != nil {
			return nil, fmt.Errorf("azure: reading federated credential %s on identity %s: %w",
				credName, ref.ResourceIDs["identity_name"], err)
		}

	default:
		return nil, fmt.Errorf("azure: mechanism ref %q identifies neither an app registration "+
			"(app_object_id) nor a user-assigned managed identity (identity_name)", ref.ID)
	}

	if cred == nil {
		return nil, fmt.Errorf("azure: federated credential not found for mechanism %q", ref.ID)
	}

	tp := &core.TrustPolicy{
		Issuer:    cred.Issuer,
		Audiences: append([]string(nil), cred.Audiences...),
	}
	// A FIC carries exactly one subject; the neutral shape holds a list.
	if cred.Subject != "" {
		tp.Subjects = []string{cred.Subject}
	} else {
		// An empty subject would admit anything the issuer mints; surface it as the wildcard so the core validator fails it as unscoped.
		tp.Subjects = []string{"*"}
	}
	return tp, nil
}

// recordExpectedTrust stores the intended issuer/subject/audience on the mechanism ref so a later Validate can compare the live federated credential against what was configured.
func recordExpectedTrust(resourceIDs map[string]string, spec *core.AzureFederatedCredentialSpec) {
	if spec == nil {
		return
	}
	if spec.Issuer != "" {
		resourceIDs["expected_issuer"] = spec.Issuer
	}
	if spec.Subject != "" {
		resourceIDs["expected_subject"] = spec.Subject
	}
	if len(spec.Audiences) > 0 {
		resourceIDs["expected_audience"] = spec.Audiences[0]
	}
}
