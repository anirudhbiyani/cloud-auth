# cloud-auth

**Unified cross-cloud authentication lifecycle management.** A Go library and CLI that sets up, validates, and uses workload identity federation between AWS, GCP, Azure, Kubernetes, GitHub Actions, Anthropic, and OpenAI, with no long-lived credentials anywhere.

**cloud-auth** is a Go library and CLI tool that simplifies the setup, validation, and lifecycle management of cross-cloud authentication mechanisms. It enables workloads running in one cloud provider (or CI/CD platform) to securely access resources in another cloud without managing long-lived credentials.

A workload can be the caller from any of these, and the exchange is one call (`broker.New().Exchange(ctx, target)`) or one command (`cloud-auth exec`):

| Caller | Runtimes |
|---|---|
| AWS | EC2, ECS, Lambda, EKS (IRSA and Pod Identity) |
| GCP | Compute Engine, GKE, Cloud Run, Cloud Functions |
| Azure | VMs and scale sets, App Service, Functions, Container Apps (managed identity, with a [dedicated audience](runtime/matrix.md#azure-managed-identity)); AKS Workload Identity |
| GitHub Actions | Any job with `id-token: write` |

The targets are AWS, GCP, Azure, Anthropic and OpenAI. See the [federation matrix](runtime/matrix.md).

```bash
# Setup GitHub Actions → AWS authentication in one command
cloud-auth setup --type aws-oidc \
  --role-name github-deploy-role \
  --account-id 123456789012 \
  --oidc-url https://token.actions.githubusercontent.com \
  --subject "repo:myorg/myrepo:ref:refs/heads/main" \
  --source github
```

## 🎯 Why cloud-auth?

Setting up cross-cloud authentication typically requires:
- Deep knowledge of each cloud's IAM/identity systems
- Manual configuration of OIDC providers, trust policies, and role bindings
- No easy way to validate configurations before they fail in production
- Difficulty tracking and cleaning up resources

**cloud-auth solves these problems by providing:**

| Problem | Solution |
|---------|----------|
| Complex multi-step setup | Single command/API call with sensible defaults |
| Configuration drift | Validation framework with remediation hints |
| Orphaned resources | State tracking for safe cleanup |
| Vendor lock-in | Unified interface across AWS, GCP, Azure |
| Security blind spots | Built-in security checks and best practices |

## ✨ Features

### 🔄 Complete Lifecycle Management
- **Setup** - Create cross-cloud authentication mechanisms with a single command
- **Validate** - Verify configurations are correct and functional
- **Delete** - Safely remove mechanisms and associated resources
- **Dry-Run** - Preview changes before applying them

### 📍 Current status

**All four control-plane providers are wired.** AWS, GCP, Azure
and Anthropic each reach their service on a real run. The runtime data plane
(`doctor`, `exchange`, `exec`) is the more mature half of this project and
exchanges into AWS, GCP, Azure, Anthropic and OpenAI.

`--dry-run` needs no cloud credentials on any provider. That is deliberate:
planning is what you do *before* you have them.

### 🌐 Multi-Cloud Support

Control-plane lifecycle — establishing the trust relationship.

**Legend:** ✅ implemented and reaches the cloud · 🅿️ plan/validation only, no
client (`--dry-run` works, a real run does not) · — not applicable.

| Provider | Setup | Validate | Delete | Dry-run | Federation Types |
|----------|:-----:|:--------:|:------:|:-------:|------------------|
| **AWS** | ✅ | ✅ | ✅ | ✅ | OIDC Trust |
| **GCP** | ✅ | ✅ | ✅ | ✅ | Workload Identity |
| **Azure** | ✅ | ✅ | ✅ | ✅ | Federated Credentials |
| **GitHub OIDC** | — | — | — | — | Token source only |
| **Kubernetes** | — | — | — | — | Token source only (`--type k8s-federation`; AWS, GCP or Azure target) |

> **How far each ✅ has been verified.** AWS is exercised against live AWS in the
> integration harness. The GCP and Azure clients are covered by unit tests
> that speak the documented wire protocols against a fake server — GCP's
> long-running-operation envelope, error envelope and IAM policy etag; Azure's
> Graph and ARM envelopes, `@odata.nextLink` paging and the Entra `AADSTS` codes.
>
> Live `setup` → `validate` → `delete` cases now exist for AWS, GCP and Azure in
> [`test/integration`](https://github.com/anirudhbiyani/cloud-auth/blob/main/test/integration/README.md), behind `-tags integration`.
> They **skip** unless the environment names a real project, so they do not turn
> a contributor without a GCP account into a wall of red — which also means a
> green CI run is not evidence they passed. Run them deliberately.
>
> Credentials: GCP uses Application Default Credentials
> (`GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or
> the metadata server). Azure uses `DefaultAzureCredential` (`az login`, managed
> identity, workload identity, or the `AZURE_*` environment variables).

> **Cloudflare was removed.** Cloudflare Access has no workload identity
> federation — only service tokens and mTLS, which are shared secrets. Shipping
> that under this project's banner would have been the opposite of the point.

#### Azure constraints cloud-auth enforces for you

These are Azure's, not cloud-auth's, and each one is checked *before* the API
call rather than discovered from a refusal that names a limit without naming
what is using it:

| Constraint | What cloud-auth does |
|---|---|
| **20 federated identity credentials** per application or user-assigned managed identity | Refuses the 21st, naming the current count. The flexible-FIC preview raises this, but is readable only through Graph or the portal — Azure CLI, PowerShell and Terraform error on both read *and* write — so adopting it makes existing IaC state unreadable. cloud-auth does not use it, and says so in the error. |
| **No wildcards in any FIC property** | Rejected up front. Azure matches issuer, subject, audience and name literally, so a wildcard produces a credential that is created successfully and then never matches a token. |
| **Creation throttled to ~0.25 req/sec per resource; HTTP 409 on concurrent creation** | Credential creation is serialized and paced. Fanning out yields conflicts, not speed — and a conflict is indistinguishable from "already exists", so the two get conflated and a setup reports success having created nothing. |
| **Propagation delay after creation** | `AADSTS70021` is retried with bounded backoff, in both the control plane and the runtime exchanger. Nothing else is: `AADSTS700213`, a genuinely wrong subject, fails on the first attempt. |

> Azure matches issuer, subject and audience **case-sensitively**, and a wrong
> subject produces a credential that Microsoft's own documentation describes as
> failing without error. `cloud-auth doctor` reports a case-only audience
> mismatch explicitly for that reason.

### 🔐 Security-First Design
- **No secrets in output** - Secrets are routed to secure storage, never returned directly
- **Ownership tracking** - Only delete resources cloud-auth created
- **Least privilege** - Minimal permissions with policy attachment support
- **Audit trail** - State file tracks all managed resources

### 🛠️ Flexible Usage
- **CLI** - Perfect for scripts, CI/CD pipelines, and manual operations
- **Go Library** - Embed in your applications and infrastructure tools
- **Spec Files** - Declarative JSON/YAML configuration

## 📋 Use Cases

| Use Case | Source | Target | Mechanism |
|----------|--------|--------|-----------|
| CI/CD Deployment | GitHub Actions | AWS | `aws-oidc` |
| Multi-Cloud Data Pipeline | AWS Lambda | GCP BigQuery | `gcp-wif` |
| Kubernetes Workloads | EKS Pod | AWS S3 | `k8s-federation` |
| Cross-Cloud Backup | GCP Cloud Run | Azure Blob | `azure-federated` |
| GitOps with ArgoCD | Kubernetes | Multiple Clouds | `k8s-federation` |

