### Mechanism Types

#### AWS Role Trust OIDC (`aws-oidc`)

Creates an AWS IAM role that trusts an external OIDC identity provider.

```bash
cloud-auth setup --type aws-oidc \
  --role-name <name>           # IAM role name to create
  --account-id <id>            # AWS account ID (12 digits)
  --oidc-url <url>             # OIDC provider URL
  --audience <aud>             # Expected audience (default: sts.amazonaws.com)
  --subject <sub>              # Subject claim pattern
  --source <provider>          # Source: github (github-actions, github_oidc), gcp (google), azure, k8s (kubernetes), okta
  --policy-arns <arns>         # Comma-separated policy ARNs
```

Or using a spec file:
```json
{
  "type": "aws_role_trust_oidc",
  "role_name": "github-actions-deploy",
  "account_id": "123456789012",
  "oidc_provider_url": "https://token.actions.githubusercontent.com",
  "audience": "sts.amazonaws.com",
  "subject": "repo:myorg/myrepo:ref:refs/heads/main",
  "subject_condition": "StringEquals",
  "source": "github_oidc",
  "policy_arns": [
    "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
  ]
}
```

##### `sts:RoleAuthorizedByIdp`

AWS shipped this in July 2026. An identity provider embeds
`https://aws.amazon.com/roles` in the OIDC token naming which roles that token
may assume, and **STS enforces it as an allow-list before the role trust policy
is evaluated**. That inverts the usual direction: normally only the account
decides who may assume a role; this lets the issuer constrain it too, so a
stolen token is useless against roles its issuer never named.

```bash
cloud-auth setup --type aws-oidc --require-idp-authorized-role   --role-name deploy --account-id 123456789012   --oidc-url https://token.actions.githubusercontent.com   --subject "repo:myorg/myrepo:ref:refs/heads/main" --source github
```

> **Off by default, and it should stay that way.** Enabling it for an issuer that
> does not emit the claim locks every workload out of the role, and there is no
> partial credit: the condition either matches or the exchange is refused before
> the trust policy is read.
>
> **cloud-auth cannot emit the claim**, only require it.
> `sts:GetWebIdentityToken` takes four inputs — audience, algorithm, duration
> and tags — and tags become namespaced `request_tags` claims, not this one. So
> emitting is the identity provider's job.

#### GCP Workload Identity Pool (`gcp-wif`)

Creates a GCP Workload Identity Pool with a provider for external identities.

```bash
cloud-auth setup --type gcp-wif \
  --project-id <id>            # GCP project ID
  --project-number <num>       # GCP project number
  --pool-id <id>               # Workload Identity Pool ID
  --provider-id <id>           # Provider ID within the pool
  --provider-type <type>       # Provider type: aws, oidc
  --aws-account-id <id>        # AWS account ID (for aws type)
  --oidc-url <url>             # OIDC issuer URL (for oidc type)
  --service-account <sa>       # GCP service account email
  --source <provider>          # Source identity provider
```

#### Azure Federated Credential (`azure-federated`)

Creates an Azure federated identity credential for passwordless authentication.

```bash
cloud-auth setup --type azure-federated \
  --tenant-id <id>             # Azure AD tenant ID
  --identity-type <type>       # app or managed-identity
  --app-id <id>                # existing app registration (alternative to --app-name)
  --app-name <name>            # Application name (for app type)
  --identity-name <name>       # Managed identity name (for managed-identity)
  --resource-group <rg>        # Resource group (for managed-identity)
  --subscription-id <id>       # Subscription ID
  --credential-name <name>     # Federated credential name
  --issuer <url>               # OIDC issuer URL
  --subject <sub>              # Subject claim
  --source <provider>          # Source identity provider
```

#### Kubernetes Service Account Federation (`k8s-federation`)

Sets up federation between Kubernetes ServiceAccounts and cloud identities.

A ServiceAccount federated to a cloud **is** that cloud's ordinary OIDC trust:
the projected SA token is an OIDC token, its issuer is the cluster's OIDC
issuer, and its `sub` claim is the fixed string
`system:serviceaccount:<namespace>:<name>`. So this is a friendlier way to
describe a mechanism that already exists, and the resource it creates is that
mechanism — an `aws_role_trust_oidc`, a `gcp_workload_identity_pool`, or an
`azure_federated_credential`. `validate` and `delete` work on the result without
any special casing.

| `--target-cloud` | Creates | Notes |
|---|---|---|
| `aws` | IAM role with OIDC trust | `StringEquals`, never `StringLike` — the subject is fully known |
| `gcp` | Workload identity pool + OIDC provider | The attribute condition is derived and pins the subject, so the provider does not accept every identity the cluster's issuer serves |
| `azure` | App registration + federated credential | Managed identity is **not** available here: it needs a resource group and an identity name that `azure_config` has no fields for. Use `--type azure-federated --identity-type managed-identity`. |

Wildcards in the namespace or ServiceAccount name are rejected on all three, and
`create_service_account` is refused rather than ignored — cloud-auth configures
the cloud side of the trust and never talks to your cluster.

```bash
cloud-auth setup --type k8s-federation \
  --cluster-name <name>        # Kubernetes cluster name
  --k8s-namespace <ns>         # Kubernetes namespace
  --k8s-sa-name <name>         # ServiceAccount name
  --oidc-url <url>             # Cluster OIDC issuer URL
  --target-cloud <cloud>       # Target: aws, gcp, or azure
  # Plus target-cloud specific options
```

#### Anthropic federation rule (`anthropic_federation`, spec file only)

Registers an issuer, creates or reuses a service account, and creates the rule
binding them. Needs `ANTHROPIC_AUTH_TOKEN` with the `org:admin` scope.

```bash
cloud-auth setup -f examples/anthropic-federation.json
```
