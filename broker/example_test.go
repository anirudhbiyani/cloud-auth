package broker_test

import (
	"context"
	"fmt"
	"log"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
)

// The whole SDK in one call: wherever this runs (a VM, a pod, a function, a CI job), exchange what the runtime proves about it for short-lived credentials somewhere else. These examples are compiled, not run: each needs a real workload identity and a trust on the target.
func Example() {
	ctx := context.Background()

	creds, runtime, err := broker.New().Exchange(ctx, core.AWSTarget{
		RoleARN: "arn:aws:iam::123456789012:role/from-gcp",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("as %s/%s -> %s, expires %s\n", runtime.Cloud, runtime.SubRuntime, creds.Cloud, creds.Expiry)

	// Printing creds shows a redaction; the plaintext is only behind Reveal.
	plain := creds.Reveal()
	_, _, _ = plain.AccessKeyID, plain.SecretAccessKey, plain.SessionToken
}

// Every target is a core.Target; the call is the same.
func ExampleBroker_Exchange() {
	ctx := context.Background()
	b := broker.New()

	gcp, _, err := b.Exchange(ctx, core.GCPTarget{
		WorkloadIdentityPool:      "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/aws",
		ImpersonateServiceAccount: "reader@my-project.iam.gserviceaccount.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = gcp.Reveal().AccessToken // an OAuth2 access token

	azure, _, err := b.Exchange(ctx, core.AzureTarget{
		Tenant:   "11111111-1111-1111-1111-111111111111",
		ClientID: "22222222-2222-2222-2222-222222222222",
		Scope:    "https://storage.azure.com/.default",
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = azure.Reveal().AccessToken // an Entra access token for the scope
}

// Anthropic and OpenAI return a bearer token to use where the API key would go. For a long-running program, adapters.NewBearer keeps one fresh.
func ExampleBroker_Exchange_anthropic() {
	creds, _, err := broker.New().Exchange(context.Background(), core.AnthropicTarget{
		FederationRuleID: "fdrl_01ABCDEFabcdef0123456789XY",
		OrganizationID:   "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_01ABCDEFabcdef0123456789XY",
		TokenAudience:    "https://api.anthropic.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = creds.Reveal().AccessToken
}

func ExampleBroker_Exchange_openAI() {
	creds, _, err := broker.New().Exchange(context.Background(), core.OpenAITarget{
		IdentityProviderID: "idp_abc123",
		ServiceAccountID:   "svc_abc123",
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = creds.Reveal().AccessToken
}

// An Azure VM, App Service, Functions or Container Apps workload presents its managed identity. The audience must be a dedicated application ID URI: an app registration that exposes no API. An audience naming a Microsoft resource is refused with core.ErrNonFederatableSource.
func ExampleBroker_Exchange_azureManagedIdentity() {
	creds, runtime, err := broker.New().Exchange(context.Background(), core.AWSTarget{
		RoleARN: "arn:aws:iam::123456789012:role/from-azure",
		// The role's OIDC provider trusts https://sts.windows.net/<tenant>/ with this as its client id.
		TokenAudience: "api://33333333-3333-3333-3333-333333333333",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(runtime.SubRuntime, creds.Expiry)
}
