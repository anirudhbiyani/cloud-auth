# Runtime exchange

The runtime half answers one question for a workload: *give me short-lived credentials
for that other cloud, using only what this runtime already proves about me.* No
long-lived secret is read or written at any point.

## One call

`broker.Exchange` detects where it is running, mints a proof pinned to the target's
audience, and exchanges it at the target's token service.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
)

func main() {
	ctx := context.Background()

	// A GCP workload (GCE, GKE, Cloud Run) obtaining AWS credentials.
	target := core.AWSTarget{
		RoleARN: "arn:aws:iam::123456789012:role/from-gcp",
		// TokenAudience is optional: AWS defaults to sts.amazonaws.com.
	}

	creds, runtime, err := broker.New().Exchange(ctx, target)
	if err != nil {
		log.Fatal(err)
	}

	// runtime says what was detected; creds is redacted when printed.
	fmt.Printf("as %s/%s (%s) -> %s, expires %s\n",
		runtime.Cloud, runtime.SubRuntime, runtime.Subject, creds.Cloud, creds.Expiry)

	// The plaintext is only reachable through Reveal.
	plain := creds.Reveal()
	_ = plain.AccessKeyID
	_ = plain.SecretAccessKey
	_ = plain.SessionToken
}
```

The target types mirror the CLI flags:

| Target | Type | Required fields |
|---|---|---|
| AWS | `core.AWSTarget` | `RoleARN`; optional `SessionName`, `DurationSeconds` (900 to 43200), `TokenAudience` |
| GCP | `core.GCPTarget` | `WorkloadIdentityPool` (provider resource name, with or without the `//iam.googleapis.com/` prefix); optional `ImpersonateServiceAccount`, `TokenAudience` |
| Azure | `core.AzureTarget` | `Tenant`, `ClientID`, `Scope` (no default, on purpose); optional `TokenAudience` |
| Anthropic | `core.AnthropicTarget` | `FederationRuleID`, `OrganizationID`, `ServiceAccountID`, `TokenAudience` (no default); optional `WorkspaceID` |
| OpenAI | `core.OpenAITarget` | `IdentityProviderID`, `ServiceAccountID`; `TokenAudience` defaults to `https://api.openai.com/v1` |

`Validate()` on any target rejects an incomplete binding before a network call is
made, and the broker calls it for you.

## Plug into the cloud SDKs

The `adapters` package wraps the same mint-then-exchange flow in each SDK's native
credential interface, with caching and pre-expiry refresh. You detect once, build the
adapter, and the SDK calls it whenever it needs a token.

```go
package main

import (
	"context"
	"log"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/anirudhbiyani/cloud-auth/adapters"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

func main() {
	ctx := context.Background()

	// 1. Detect the source runtime once.
	src, _, err := source.Default().Detect(ctx)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Pick the exchanger for the target cloud.
	ex, err := target.For(core.AWS)
	if err != nil {
		log.Fatal(err)
	}

	// 3. The adapter is an aws.CredentialsProvider.
	provider := adapters.NewAWS(src, ex, core.AWSTarget{
		RoleARN: "arn:aws:iam::123456789012:role/from-gke",
	})

	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(provider),
	)
	if err != nil {
		log.Fatal(err)
	}
	_ = s3.NewFromConfig(cfg) // every call exchanges lazily and refreshes before expiry
}
```

The other two adapters follow the same shape:

```go
package main

import (
	"context"
	"log"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"golang.org/x/oauth2"

	"github.com/anirudhbiyani/cloud-auth/adapters"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

func main() {
	ctx := context.Background()
	src, _, err := source.Default().Detect(ctx)
	if err != nil {
		log.Fatal(err)
	}

	// GCP: an oauth2.TokenSource, accepted by every Google client via option.WithTokenSource.
	gcpEx, _ := target.For(core.GCP)
	var ts oauth2.TokenSource = adapters.NewGCP(src, gcpEx, core.GCPTarget{
		WorkloadIdentityPool: "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/aws",
	})
	_ = ts

	// Azure: an azcore.TokenCredential, accepted by every armXxx / azblob client.
	azEx, _ := target.For(core.Azure)
	var cred azcore.TokenCredential = adapters.NewAzure(src, azEx, core.AzureTarget{
		Tenant:   "contoso.onmicrosoft.com",
		ClientID: "00000000-0000-0000-0000-000000000000",
		Scope:    "https://storage.azure.com/.default",
	})
	_ = cred
}
```

Adapter options: `adapters.WithBuffer(d)` sets how long before expiry a refresh happens;
`adapters.WithClock` injects a clock for tests. `Invalidate()` drops the cache so the
next call re-exchanges, for example after a 401.

## Anthropic and OpenAI

Both platforms return a bearer token. For one call, put `Reveal().AccessToken` where
the API key would go.

```go
package main

import (
	"context"
	"log"
	"os"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
)

func main() {
	ctx := context.Background()
	creds, _, err := broker.New().Exchange(ctx, core.AnthropicTarget{
		FederationRuleID: "fdrl_01ABCDEFabcdef0123456789XY",
		OrganizationID:   "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_01ABCDEFabcdef0123456789XY",
		WorkspaceID:      "wrkspc_01ABCDEFabcdef0123456789XY",
		TokenAudience:    "https://api.anthropic.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	// The Anthropic SDKs read this variable as a bearer token; unset ANTHROPIC_API_KEY, it wins otherwise.
	_ = os.Setenv("ANTHROPIC_AUTH_TOKEN", creds.Reveal().AccessToken)
}
```

Mint a fresh exchange per token lifetime rather than caching the source proof: GitHub
Actions and some Kubernetes issuers put a `jti` on their tokens, and Anthropic accepts
each one exactly once. The broker already mints a new proof on every `Exchange`.

### Keep the token fresh

A long-running program should not re-exchange by hand. `adapters.NewBearer` is the same
cache the cloud adapters use: it exchanges on first use, serves the cached token, and
re-exchanges before it expires, minting a fresh proof each time. Its `Middleware` method
is the middleware type of both SDKs, so the SDK asks for the token on every request.

```go
package main

import (
	"context"
	"log"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"

	"github.com/anirudhbiyani/cloud-auth/adapters"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

func main() {
	ctx := context.Background()
	src, _, err := source.Default().Detect(ctx)
	if err != nil {
		log.Fatal(err)
	}
	ex, err := target.For(core.Anthropic)
	if err != nil {
		log.Fatal(err)
	}

	bearer := adapters.NewBearer(src, ex, core.AnthropicTarget{
		FederationRuleID: "fdrl_01ABCDEFabcdef0123456789XY",
		OrganizationID:   "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_01ABCDEFabcdef0123456789XY",
		TokenAudience:    "https://api.anthropic.com",
	})

	// Every request carries the current token; an ANTHROPIC_API_KEY in the environment is not sent.
	client := anthropic.NewClient(option.WithMiddleware(bearer.Middleware))

	msg, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.ModelClaudeSonnet5_5,
		MaxTokens: 256,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("Hello"))},
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = msg
}
```

OpenAI is the same shape, and `Transport` and `Token` cover a client that is not one of
the SDKs:

```go
package main

import (
	"context"
	"log"
	"net/http"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"

	"github.com/anirudhbiyani/cloud-auth/adapters"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

func main() {
	ctx := context.Background()
	src, _, err := source.Default().Detect(ctx)
	if err != nil {
		log.Fatal(err)
	}
	ex, err := target.For(core.OpenAI)
	if err != nil {
		log.Fatal(err)
	}

	bearer := adapters.NewBearer(src, ex, core.OpenAITarget{
		IdentityProviderID: "idp_abc123",
		ServiceAccountID:   "svc_abc123",
	})

	// The OpenAI SDK.
	client := openai.NewClient(option.WithMiddleware(bearer.Middleware))
	_ = client

	// Any other HTTP client: a RoundTripper that sets the Authorization header.
	httpClient := &http.Client{Transport: bearer.Transport(nil)}
	_ = httpClient

	// Or the token itself.
	token, err := bearer.Token(ctx)
	if err != nil {
		log.Fatal(err)
	}
	_ = token
}
```

The token is attached only to requests for the platform's own API host
(`api.anthropic.com`, `api.openai.com`) over https; a request to any other host, a
redirect included, is sent without it. `bearer.ForHosts("llm-gateway.internal.example")`
replaces that host for a gateway in front of the API. The options and `Invalidate()`
are the cloud adapters': `adapters.WithBuffer(d)`, `adapters.WithClock`. A transient
failure of an Anthropic exchange is retried twice, each time with a newly minted proof.

Both SDKs can also exchange for themselves (`option.WithFederationTokenProvider` in
anthropic-sdk-go, `option.WithWorkloadIdentity` in openai-go) given a function that
returns the identity token. `NewBearer` keeps the exchange in cloud-auth instead, so
the audience binding, error categories and redaction are the ones described here.

## Azure managed identity as the caller

On an Azure VM, App Service, Functions or Container Apps, the proof is a managed-identity
token, and the target's audience must be a dedicated application ID URI: an app
registration that exposes no API. An audience that names a Microsoft resource is refused
with `core.ErrNonFederatableSource` before anything is requested. See
[Azure managed identity](../runtime/matrix.md#azure-managed-identity).

```go
package main

import (
	"context"
	"errors"
	"log"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
)

func main() {
	creds, runtime, err := broker.New().Exchange(context.Background(), core.AWSTarget{
		RoleARN: "arn:aws:iam::123456789012:role/from-azure",
		// The application ID URI of an app registration that exposes no API. The role's OIDC
		// provider trusts https://sts.windows.net/<tenant-id>/ with this as its client id, and
		// the role's trust policy pins sub to the managed identity's principal (object) id.
		TokenAudience: "api://33333333-3333-3333-3333-333333333333",
	})
	if errors.Is(err, core.ErrNonFederatableSource) {
		log.Fatalf("the audience is not one a managed identity may mint a proof for: %v", err)
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("as %s/%s -> %s", runtime.Cloud, runtime.SubRuntime, creds.Cloud)
}
```

## Restrict which runtime may be detected

Detection probes GitHub Actions, then AWS, then GCP, then Azure. A workload that must
only ever authenticate *as* one specific runtime pins it with a selector, so a
misconfigured pod cannot quietly pick up the node's identity instead of its own.

```go
package main

import (
	"log"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
)

func main() {
	sel, err := core.ParseSelector("aws/eks-irsa") // or "gcp", "azure/aks-workload-identity", "github"
	if err != nil {
		log.Fatal(err)
	}
	b := broker.New(broker.WithRegistry(source.DefaultRestricted(sel)))
	_ = b // Exchange returns core.ErrRuntimeMismatch if anything else is detected
}
```

## Reuse the CLI's config file

The YAML file `cloud-auth exec --config` reads is a library type too, so a service can
share one config with its operators. It resolves AWS, GCP and Azure targets; Anthropic
and OpenAI targets are built in code or passed by flags.

```go
package main

import (
	"context"
	"log"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/config"
	"github.com/anirudhbiyani/cloud-auth/source"
)

func main() {
	cfg, err := config.Load("cloud-auth.yaml")
	if err != nil {
		log.Fatal(err)
	}
	target, err := cfg.Target("prod-aws") // a named entry under `targets:`
	if err != nil {
		log.Fatal(err)
	}
	sel, err := cfg.SourceSelector() // `source.detect`, or auto when absent
	if err != nil {
		log.Fatal(err)
	}
	b := broker.New(broker.WithRegistry(source.DefaultRestricted(sel)))
	if _, _, err := b.Exchange(context.Background(), target); err != nil {
		log.Fatal(err)
	}
}
```

## Lower level: mint and exchange yourself

The broker is three calls. Use the pieces directly when you need to inspect the proof,
exchange one proof at several targets, or test an exchanger in isolation.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

func main() {
	ctx := context.Background()
	tgt := core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/aws"}

	src, rt, err := source.Default().Detect(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if !rt.Federatable {
		log.Fatalf("%s/%s cannot mint a portable proof", rt.Cloud, rt.SubRuntime)
	}

	proof, err := src.Mint(ctx, tgt.Audience()) // audience-pinned; redacted when printed
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("proof kind=%v iss=%s sub=%s\n", proof.Kind, proof.Issuer, proof.Subject)

	ex, err := target.For(tgt.Cloud())
	if err != nil {
		log.Fatal(err)
	}
	creds, err := ex.Exchange(ctx, proof, tgt)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(creds) // "[redacted gcp credentials, expires ...]"
}
```
