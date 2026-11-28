<p align="center">
  <h1 align="center">☁️ cloud-auth</h1>
  <p align="center">
    <strong>Unified Cross-Cloud Authentication Lifecycle Management</strong>
  </p>
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/anirudhbiyani/cloud-auth"><img src="https://pkg.go.dev/badge/github.com/anirudhbiyani/cloud-auth.svg" alt="Go Reference"></a>
  <a href="https://goreportcard.com/report/github.com/anirudhbiyani/cloud-auth"><img src="https://goreportcard.com/badge/github.com/anirudhbiyani/cloud-auth" alt="Go Report Card"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Go-1.27.4+-00ADD8?logo=go&logoColor=white" alt="Go Version">
</p>

<p align="center">
  <a href="https://anirudhbiyani.com/cloud-auth/"><strong>📚 Documentation site</strong></a> •
  <a href="#-features">Features</a> •
  <a href="#-why-cloud-auth">Why cloud-auth?</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-documentation">Documentation</a> •
  <a href="#-contributing">Contributing</a>
</p>

---

<!-- --8<-- [start:intro] -->
**cloud-auth** is a Go library and CLI tool that simplifies the setup, validation, and lifecycle management of cross-cloud authentication mechanisms. It enables workloads running in one cloud provider (or CI/CD platform) to securely access resources in another cloud without managing long-lived credentials.

```bash
# Setup GitHub Actions → AWS authentication in one command
cloud-auth setup --type aws-oidc \
  --role-name github-deploy-role \
  --account-id 123456789012 \
  --oidc-url https://token.actions.githubusercontent.com \
  --subject "repo:myorg/myrepo:ref:refs/heads/main" \
  --source github
```

<!-- --8<-- [end:intro] -->
<!-- --8<-- [start:why] -->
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

<!-- --8<-- [end:why] -->
<!-- --8<-- [start:features] -->
## ✨ Features

### 🔄 Complete Lifecycle Management
- **Setup** - Create cross-cloud authentication mechanisms with a single command
- **Validate** - Verify configurations are correct and functional
- **Delete** - Safely remove mechanisms and associated resources
- **Dry-Run** - Preview changes before applying them

### 📍 Current status

**All five control-plane providers are wired.** AWS, GCP, Azure, HashiCorp Vault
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
| **Vault** | ✅ | ✅ | ✅ | ✅ | JWT Auth |
| **GitHub OIDC** | — | — | — | — | Token source only |
| **Kubernetes** | — | — | — | — | Token source only (`--type k8s-federation`; AWS, GCP or Azure target) |

> **How far each ✅ has been verified.** AWS is exercised against live AWS in the
> integration harness. The GCP, Azure and Vault clients are covered by unit tests
> that speak the documented wire protocols against a fake server — GCP's
> long-running-operation envelope, error envelope and IAM policy etag; Azure's
> Graph and ARM envelopes, `@odata.nextLink` paging and the Entra `AADSTS` codes;
> Vault's `/v1` paths and error envelope.
>
> Live `setup` → `validate` → `delete` cases now exist for all three in
> [`test/integration`](test/integration/README.md), behind `-tags integration`.
> They **skip** unless the environment names a real project, so they do not turn
> a contributor without a GCP account into a wall of red — which also means a
> green CI run is not evidence they passed. Run them deliberately.
>
> Credentials: GCP uses Application Default Credentials
> (`GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or
> the metadata server). Azure uses `DefaultAzureCredential` (`az login`, managed
> identity, workload identity, or the `AZURE_*` environment variables). Vault
> uses `VAULT_ADDR` and `VAULT_TOKEN`, plus `VAULT_NAMESPACE` on Enterprise —
> there is deliberately no discovery chain, because guessing an address would
> mean sending a token somewhere you did not name.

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

<!-- --8<-- [end:features] -->
<!-- --8<-- [start:matrix] -->
### 🔀 Runtime Federation Matrix

Which source runtimes can obtain credentials at which targets, and the proof
each one presents. This is the `exchange`/`exec` path, not the control plane.

**GitHub Actions is probed first.** Its detection is two environment-variable
reads, while the cloud probes reach for a metadata endpoint — and a hosted
runner *is* a virtual machine in somebody's cloud, so probing IMDS first would
spend a timeout on every exchange before reaching the answer that was in the
environment all along.

**Legend:** ✅ works · ❌ the target STS will not accept this proof · 🚫 **refused
by design** — cloud-auth returns `ErrNonFederatableSource` rather than attempt it.

| Source runtime | Proof it mints | → AWS | → GCP | → Azure | → Anthropic | → OpenAI |
|---|---|:---:|:---:|:---:|:---:|:---:|
| **GitHub Actions** — `actions` | OIDC (runner token endpoint) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **AWS** — `eks-irsa` | OIDC (projected SA token) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **AWS** — `ec2`, `ecs`, `lambda` | OIDC via `sts:GetWebIdentityToken` | ✅ | ✅ | ✅ | ✅ | ✅ |
| **AWS** — `ec2`, `ecs`, `lambda` | SigV4 `GetCallerIdentity` *(legacy)* | ❌ | ✅ | ❌ | ❌ | ❌ |
| **AWS** — `eks-pod-identity` | *none* | 🚫 | 🚫 | 🚫 | 🚫 | 🚫 |
| **GCP** — `gce`, `gke`, `cloud-run`, `cloud-functions` | OIDC (metadata identity token) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Azure** — `aks-workload-identity` | OIDC (projected SA token) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Azure** — `vm`, `app-service`, `container-apps` | *none* | 🚫 | 🚫 | 🚫 | 🚫 | 🚫 |

**Why two runtimes are refused rather than attempted.**

*EKS Pod Identity* vends AWS-internal credentials. There is no
externally-verifiable token to present, so no other cloud's STS can check
anything. Use EKS IRSA, which projects a real OIDC token.

*Azure managed identity* — a bare VM, App Service, Container Apps — vends Entra
**access tokens**. An access token is a live bearer credential for whatever
Azure resource was named in the request, not an audience-pinned assertion about
the workload. Forwarding one to a third-party STS discloses a working Azure
credential **and still fails**, because its `aud` is an Azure resource rather
than the target's audience. Use AKS Workload Identity
(`AZURE_FEDERATED_TOKEN_FILE`), or bridge the identity through an OIDC issuer.

Azure Entra accepts **only** RS256 OIDC JWTs. Until AWS shipped outbound
identity federation, an EC2/ECS/Lambda workload had no OIDC token of its own and
that cell was a documented gap (`ErrNoFirstClassPath`); the `sts:GetWebIdentityToken`
path closes it. See [AWS proof selection](#aws-proof-selection).

<!-- --8<-- [end:matrix] -->
<!-- --8<-- [start:security] -->
### 🔐 Security-First Design
- **No secrets in output** - Secrets are routed to secure storage, never returned directly
- **Ownership tracking** - Only delete resources cloud-auth created
- **Least privilege** - Minimal permissions with policy attachment support
- **Audit trail** - State file tracks all managed resources

### 🛠️ Flexible Usage
- **CLI** - Perfect for scripts, CI/CD pipelines, and manual operations
- **Go Library** - Embed in your applications and infrastructure tools
- **Spec Files** - Declarative JSON/YAML configuration

<!-- --8<-- [end:security] -->
<!-- --8<-- [start:install] -->
## 📦 Installation

### CLI

**Using Go:**
```bash
go install github.com/anirudhbiyani/cloud-auth@latest
```

**Pre-built binaries** for linux, darwin and windows on amd64 and arm64, with
checksums, are attached to each [release](https://github.com/anirudhbiyani/cloud-auth/releases).

**From Source:**
```bash
git clone https://github.com/anirudhbiyani/cloud-auth.git
cd cloud-auth
go build -o cloud-auth .
```

### Library

```bash
go get github.com/anirudhbiyani/cloud-auth
```

<!-- --8<-- [end:install] -->
<!-- --8<-- [start:quickstart] -->
## 🚀 Quick Start

### Example 1: GitHub Actions → AWS

Enable GitHub Actions workflows to deploy to AWS without static credentials:

```bash
cloud-auth setup --type aws-oidc \
  --role-name github-deploy-role \
  --account-id 123456789012 \
  --oidc-url https://token.actions.githubusercontent.com \
  --subject "repo:myorg/myrepo:ref:refs/heads/main" \
  --source github \
  --policy-arns arn:aws:iam::aws:policy/AmazonS3FullAccess
```

Then in your GitHub Actions workflow:
```yaml
- uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::123456789012:role/github-deploy-role
    aws-region: us-east-1
```

### Example 2: AWS → GCP Cross-Cloud Access

Allow an AWS workload to access GCP resources:

```bash
cloud-auth setup --type gcp-wif \
  --project-id my-gcp-project \
  --project-number 123456789012 \
  --pool-id aws-federation-pool \
  --provider-id aws-provider \
  --provider-type aws \
  --aws-account-id 987654321098 \
  --service-account my-sa@my-gcp-project.iam.gserviceaccount.com \
  --attribute-condition 'attribute.aws_role == "arn:aws:sts::987654321098:assumed-role/my-role"' \
  --attribute-scope 'aws_role/arn:aws:sts::987654321098:assumed-role/my-role' \
  --source aws
```

Both scoping flags are required: without the condition the provider accepts every
identity the issuer mints for, and without the scope every identity in the pool may
impersonate the service account.

### Example 3: Kubernetes → AWS (IRSA)

Enable Kubernetes pods to access AWS services:

```bash
cloud-auth setup --type k8s-federation \
  --cluster-name my-eks-cluster \
  --k8s-namespace default \
  --k8s-sa-name my-app-sa \
  --oidc-url https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E \
  --target-cloud aws \
  --role-name k8s-workload-role \
  --account-id 123456789012 \
  --policy-arns arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
```

<!-- --8<-- [end:quickstart] -->
## 📖 Documentation

<!-- --8<-- [start:cli] -->
### CLI Commands

**Control-plane** — establish and manage the trust relationship:

| Command | Description |
|---------|-------------|
| `setup` | Create or update a cross-cloud authentication mechanism |
| `validate` | Validate an existing mechanism configuration |
| `delete` | Delete a mechanism and its resources |
| `list` | List all managed mechanisms |
| `describe` | Show details of a specific mechanism |
| `providers` | List available providers and their capabilities |
| `audit` | Inventory every federated trust, scored and liveness-checked |
| `version` | Show version information |

**Runtime** — obtain short-lived credentials at workload run time, with zero
static secrets. The workload detects its own identity, mints a native proof, and
exchanges it at the target cloud's STS:

| Command | Description |
|---------|-------------|
| `doctor` | Detect the runtime and preflight a target; explains exactly why an exchange would be refused. `--explain` adds a claim-by-claim diff against the target's live trust; `--format json` for CI |
| `exchange` | Obtain short-lived target credentials (`--format env\|json\|credential-process`) |
| `exec` | Mint + exchange, then run a command with the credentials injected (`... -- <cmd>`) |
| `init` | Print the target-side trust scaffold (Terraform + CLI). Print-only; never applies changes |
| `credential-process` | Emit the AWS `credential_process` JSON contract for zero-code SDK integration |
| `config-validate` | Lint a declarative federation config file |

`cloud-auth help` lists the commands; `cloud-auth <command> --help` prints that
command's flags, including the safety notes on the ones that widen a trust.

<!-- --8<-- [end:cli] -->
<!-- --8<-- [start:anthropic] -->
### Anthropic Claude Platform

The Claude Platform's [Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation)
exchanges an OIDC proof for a short-lived `sk-ant-oat01-...` token bound to a
service account, replacing a static `sk-ant-...` API key — so it is a federation
target in exactly the sense the three clouds are.

```bash
cloud-auth exec --to anthropic   --federation-rule fdrl_...   --organization 00000000-0000-0000-0000-000000000000   --service-account-id svac_...   --workspace wrkspc_...   --audience https://api.anthropic.com   -- your-program
```

Two things differ from the clouds, and both change how it behaves:

**The trust conditions live on a rule, not on the resource.** AWS and Azure carry
the issuer, subject and audience on the target-side resource, and the request
names only what to assume. Anthropic evaluates a *federation rule* identified by
id, and rules are **looked up by id and never searched** — a proof that would
satisfy a different rule is refused rather than quietly matched against it. The
refusal message says so, because the obvious assumption otherwise is that some
other rule would have matched.

**Identity tokens are single-use.** A JWT carrying a `jti` may be exchanged
once; re-presenting it fails as `jti_reused`. cloud-auth mints a fresh proof on
every exchange, so this is satisfied by construction — and a broker test pins
that, because an optimisation which cached the source proof would break Anthropic
while leaving AWS, GCP and Azure working, which is not a regression anyone would
attribute to a cache.

> `--audience` has **no default here**, unlike the clouds. A federation rule may
> match on an exact audience, and which value that is belongs to whoever wrote
> the rule — guessing would pin the proof to the wrong party, which is a
> disclosure whether or not the exchange then succeeds.
>
> Also worth knowing: `ANTHROPIC_API_KEY` sits *above* federation in the SDKs'
> credential precedence, so a leftover key silently shadows it.

`exec` hands the minted token to the child as `ANTHROPIC_AUTH_TOKEN`, which every
Anthropic SDK reads as a bearer token; `exchange --format env` prints the same
variable as an `export` line.

**The rule itself can be managed by cloud-auth.** `setup -f` with an
`anthropic_federation` spec registers the issuer, creates (or reuses) the
service account, and creates the rule through the
[Admin API](https://platform.claude.com/docs/en/manage-claude/wif-admin-api);
`validate` diffs the live rule against what was set up, and `delete` archives
all three in dependency order, keeping an issuer or service account that another
rule still uses. It needs an `org:admin` OAuth token in `ANTHROPIC_AUTH_TOKEN`
(`ant auth login --profile admin --scope org:admin`); Admin API keys are refused
on these endpoints. The API lets an OAuth caller create only
`workspace:developer` and `workspace:inference` rules, so an `org:admin` rule is
still a Console action. See [`examples/anthropic-federation.json`](examples/anthropic-federation.json).

<!-- --8<-- [end:anthropic] -->
<!-- --8<-- [start:openai] -->
### OpenAI

OpenAI's [workload identity federation](https://developers.openai.com/api/docs/guides/workload-identity-federation)
is an RFC 8693 token exchange at `https://auth.openai.com/oauth/token`: an OIDC
proof whose `aud` is `https://api.openai.com/v1` becomes a short-lived access
token acting as an OpenAI service account.

```bash
cloud-auth exec --to openai --identity-provider <workload-identity-provider-id> --service-account-id <service-account-id> -- your-program
```

The request names the Workload Identity Provider and the service account; the
provider's *service account mapping* decides whether this token's claims may act
as that account and which permissions it gets. A `scope` in the request grants
nothing. The audience defaults to `https://api.openai.com/v1` because every
OpenAI provider guide configures that value; pass `--audience` if your provider
was registered with another. The child process receives the token as
`OPENAI_API_KEY`, which the OpenAI SDKs send as a bearer token.

There is no control plane for OpenAI: providers and mappings are created in the
dashboard (Organization Settings → Security → Workload Identity Provider) and
OpenAI documents no API for them, so `setup`/`validate`/`delete` do not cover it.

<!-- --8<-- [end:openai] -->
<!-- --8<-- [start:doctor] -->
### `doctor --explain`: which claim actually diverged

One AWS `AccessDenied` covers roughly fifteen distinct root causes. GCP's most
common failure — *"The attribute condition was not met"* — is not on Google's own
troubleshooting page. Microsoft's documentation states outright that a wrong
Azure subject produces a credential that is created successfully and then fails
without error.

`--explain` reads the target's live trust and diffs it against the assertion this
workload actually presents:

```console
$ cloud-auth doctor --to aws --role arn:aws:iam::123456789012:role/deploy     --audience sts.amazonaws.com --explain

Live trust configuration:
  issuer:     https://token.actions.githubusercontent.com
  sub:        StringEquals "repo:myorg/myrepo:ref:refs/heads/main"

1 finding(s):

  ✗ the trust policy uses GitHub's legacy subject format, but this token
    presents the immutable format (the org and repo carry numeric ids)
      claim:      sub
      presented:  "repo:myorg@123456/myrepo@456789:ref:refs/heads/main"
      configured: "repo:myorg/myrepo:ref:refs/heads/main"
      fix:        update the policy's sub condition to
                  "repo:myorg@123456/myrepo@456789:ref:refs/heads/main" — GitHub
                  enforced immutable subject claims on 15 July 2026 …
```

It is **opt-in** because it needs target-side *read* credentials that plain
`doctor` deliberately does not: `doctor` works from the workload's own identity,
and requiring IAM read access would make the common case ask for permissions it
has no use for.

| Detector | What it catches |
|---|---|
| `github-immutable-subject` | Policy and token disagree on GitHub's legacy vs immutable `sub` format. Enforced since 15 July 2026 for new repos **and any repo renamed or transferred** — nothing in the workflow changes, the deploy just starts failing |
| `github-environment-overrides-ref` | `sub` is a positional concatenation: adding `environment:` **replaces** the `ref:` segment rather than joining it |
| `wildcard-under-exact-operator` | A `*` under `StringEquals` is matched literally, so the trust is not too wide — it is silently dead, and the `AccessDenied` looks identical to a wrong subject |
| `case-only-mismatch` | Entra matches issuer, subject and audience case-sensitively |
| `gcp-subject-too-long` | `google.subject` is capped at 127 bytes, and immutable subjects are longer by construction |
| `github-fork-pull-request` | A trailing `:*` also matches `repo:…:pull_request`, which a **fork's** pull request reaches |
| `issuer-not-registered` / `issuer-mismatch` | "No provider registered" and "registered, issuer differs" are the same `AccessDenied` and need opposite fixes |
| `idp-authorized-role-missing` / `-mismatch` | The policy requires `sts:RoleAuthorizedByIdp` and the token's issuer did not authorize this role. STS evaluates that **before** the trust policy, so every other claim can match perfectly and the exchange is still refused |

#### `sts:RoleAuthorizedByIdp`

AWS shipped this in July 2026. An identity provider embeds
`https://aws.amazon.com/roles` in the OIDC token naming which roles that token
may assume, and **STS enforces it as an allow-list before the role trust policy
is evaluated**. That inverts the usual direction: normally only the account
decides who may assume a role; this lets the issuer constrain it too, so a
stolen token is useless against roles its issuer never named.

```bash
cloud-auth setup --type aws-oidc --require-idp-authorized-role   --role-name deploy --account-id 123456789012   --oidc-url https://token.actions.githubusercontent.com   --subject "repo:myorg/myrepo:ref:refs/heads/main" --source github
```

`doctor --explain` validates the other half — that a presented token actually
carries a matching role claim — and names it specifically when it does not.

> **Off by default, and it should stay that way.** Enabling it for an issuer that
> does not emit the claim locks every workload out of the role, and there is no
> partial credit: the condition either matches or the exchange is refused before
> the trust policy is read.
>
> **cloud-auth cannot emit the claim**, only require and validate it.
> `sts:GetWebIdentityToken` takes four inputs — audience, algorithm, duration
> and tags — and tags become namespaced `request_tags` claims, not this one. So
> on the AWS→AWS outbound-federation path cloud-auth is the validator, not the
> emitter; emitting is the identity provider's job.

A critical finding exits non-zero. `--format json` emits one document with the
checks, the live conditions and the findings, and a `complete` field that is
`false` when the trust could not be read — a failed read is never rendered as a
clean bill of health.

**Support:** AWS and GCP. Azure trust is addressed by the application's *object*
id while a runtime target carries its *client* id, so `--explain` says so rather
than guessing; use `cloud-auth validate --ref <mechanism>` there.

<!-- --8<-- [end:doctor] -->
<!-- --8<-- [start:awsproof] -->
### AWS proof selection

On EC2, ECS and Lambda the AWS source can prove its identity two ways. Both
assert the *same* IAM principal — they differ in format, and therefore in which
target-side trust configuration applies:

| Proof | Minted by | Accepted by |
|---|---|---|
| **OIDC** *(standard)* | `sts:GetWebIdentityToken` (AWS IAM outbound identity federation) | AWS, GCP, Azure, Anthropic, OpenAI |
| **SigV4** *(legacy)* | Signed `GetCallerIdentity` request | GCP |

OIDC is the standard path: one proof format for every target, the same
audience-pinned JWT every other source mints, and no target has to call AWS STS
to verify it. SigV4 is the compatibility path for accounts that have not enabled
outbound identity federation and for existing GCP pools built on an `aws`-type
provider. The tool keeps it, but makes it visible: `auto` logs a warning the
first time it falls back, `doctor` names the legacy path even when GCP accepts
it, `setup --provider-type aws` prints a note, and `cloud-auth audit` counts
SigV4 trusts as legacy.

Outbound identity federation is **opt-in per AWS account**
(`iam:EnableOutboundWebIdentityFederation`), and the calling principal needs
`sts:GetWebIdentityToken`. The minted JWT is RS256, bound to exactly one
audience, valid 15 minutes, and verifiable against the account's OIDC discovery
document.

Select the proof with `CLOUD_AUTH_AWS_PROOF`, or `source.WithAWSProof(...)` in
the library:

| Value | Behaviour |
|---|---|
| `auto` *(default)* | Prefer OIDC; fall back to SigV4 when this principal cannot mint one: the account has not enabled outbound federation, **or** the role lacks `sts:GetWebIdentityToken` (IAM answers `AccessDenied` for that even when the feature is off, so the two are indistinguishable from the workload). The fallback logs a warning once per process. Any other STS error is surfaced. |
| `oidc` | Require the STS-vended JWT; fail if the account has not enabled it or this role may not call it. Pin this when a silent downgrade to SigV4 is worse than an outage. |
| `sigv4` | Require the SigV4 proof. GCP-only. |

> **Pin `sigv4` if your GCP workload identity pool has only an `aws` provider.**
> Under `auto`, the day someone enables outbound federation on the account the
> source starts presenting an OIDC JWT, and a pool with no `oidc` provider will
> begin refusing the exchange.

EKS IRSA is unaffected: it already carries a projected OIDC token and never asks
STS to vend one. EKS Pod Identity is unaffected too, but only because it is
refused outright (`ErrNonFederatableSource`): it vends AWS-internal credentials
with no externally verifiable token.

<!-- --8<-- [end:awsproof] -->
<!-- --8<-- [start:mechanisms] -->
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
  --source <provider>          # Source: github (github-actions, github_oidc), gcp (google), azure, k8s (kubernetes), okta, vault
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

<!-- --8<-- [end:mechanisms] -->
<!-- --8<-- [start:validation] -->
### Validation

Validate a mechanism to ensure it's correctly configured:

```bash
# Basic validation
cloud-auth validate --ref aws_role_trust_oidc-aws-abc123

# Include token acquisition test
cloud-auth validate --ref aws_role_trust_oidc-aws-abc123 --include-token-test

# With custom timeout
cloud-auth validate --ref aws_role_trust_oidc-aws-abc123 --timeout 60s
```

Validation checks, and their **current** implementation status:

| Check | Status |
|---|---|
| Resource existence | ✅ implemented |
| OIDC provider configuration | ✅ implemented — fetches the issuer's `.well-known/openid-configuration`, requires its `issuer` field to equal the trust's issuer byte for byte, and fetches the JWKS it names (non-empty; keys without `kid` are flagged). Skipped for trusts with no OIDC issuer (SigV4) |
| Token acquisition | ✅ implemented, opt-in via `--include-token-test` — detects the local source runtime, mints a proof for the recorded audience, and exchanges it at the target; credentials are discarded. **Skipped** when run from a machine that is not a workload; a refusal is a real finding. Run it from the workload or CI job the trust names |
| Clock skew | ✅ implemented — compares the local clock with the `Date` header of the issuer's discovery endpoint and fails beyond what the target tolerates (30 s for Anthropic, 5 min for the clouds). Reports **skipped** when the remote is unreachable or sends no `Date` |
| Trust policy configuration | ✅ implemented for **AWS, GCP and Azure** — reads the live trust object and checks the issuer, audience and subject still match what was configured, and flags a *totally* unscoped trust outright |
| Permission policies | ✅ implemented for **AWS and GCP** — confirms the expected policies/roles are still attached. Azure role assignments are not yet verified |

> **What "unscoped" means per cloud.** The trust check fails outright when a
> trust admits any identity from its issuer: an AWS `sub: "*"` condition, a GCP
> workload identity pool provider with **no attribute condition**, or an Azure
> federated credential with an empty subject. Each is a confused-deputy hole,
> and each would otherwise "match" whatever you compared it to.

> **"Unscoped" is a narrow test, not a breadth score.** It answers *does this
> pin nothing at all*, and it stays that way — the two questions are different
> and both answers are useful. How much a subject admits is scored separately,
> below.

> **Trust-policy and permission checks compare against the intent recorded at
> setup.** Mechanisms created before cloud-auth persisted that intent have
> nothing to compare against, so those checks report *skipped* rather than
> failing — re-run `setup` to record it.

> **Read the result carefully.** `Valid: true` means *nothing failed*, not
> *everything was checked*. Checks that cannot run are reported as **skipped**
> and never silently pass, and `validate` prints a prominent `⚠ INCOMPLETE`
> banner listing what went unverified. In the library, pair `report.IsValid()`
> with `report.IsComplete()` — and use `report.SkippedChecks()` to see the gaps.
> Every skipped check carries `Remediation` text telling you what to confirm by
> hand.

<!-- --8<-- [end:validation] -->
<!-- --8<-- [start:audit] -->
### `cloud-auth audit`: which external identities can assume anything

Nobody can answer that today. AWS IAM Access Analyzer surfaces federated
principals but does not distinguish `repo:org/specific-repo:ref:refs/heads/main`
from `repo:org/*`. Prowler and ScoutSuite do partial single-cloud trust checks.
Cloudsplaining covers permissions policies, not trust policies. Every one of them
is single-cloud.

```console
$ cloud-auth audit --github-owner myorg
SEV    RESOURCE                       SUBJECT                          BREADTH   NAMESPACE
------------------------------------------------------------------------------------------
✗      role/legacy-deploy             repo:deletedorg/app:ref:refs/…   exact     unregistered
✗      role/org-wide                  repo:myorg/*                     high      unknown
⚠      role/branch-deploy             repo:myorg/api:*                 medium    live-and-ours

3 trust relationship(s): 2 critical, 1 warning

✗ role/legacy-deploy
    subject:   repo:deletedorg/app:ref:refs/heads/main
    namespace: unregistered — this namespace does not exist on GitHub: anyone
               can register it and mint a token whose sub matches this trust
               exactly
```

**The namespace check is the part nothing else does.** GitHub, GitLab and
Terraform Cloud each run **one** OIDC issuer across every tenant, and each
permits namespace reuse. Delete an org, someone re-registers the name, mints a
token whose `sub` is character-for-character identical, and assumes a role still
sitting in your account trusting it. Published 2026 telemetry found **14% of
GitHub namespaces referenced in AWS trust policies were unregistered and
claimable**, and 24% for Azure — each dead namespace trusted by roughly twelve
distinct identities. It is one API call.

| State | Meaning |
|---|---|
| `live-and-ours` | The namespace exists and is one of yours |
| `live-but-not-ours` | **Critical.** It exists and belongs to somebody else, who can mint a token this trust accepts |
| `unregistered` | **Critical.** It does not exist — anyone can claim it, right now |
| `unknown` | Could not be determined. Never reported as fine |

It enumerates the **account**, not cloud-auth's state file. The population this
serves is roles that predate this tool — AWS's shared-IdP guardrail explicitly
does not apply to roles created before June 2025 — and a state file lists what
cloud-auth created, which is the one set already known to be fine.

`--github-owner` names the organisations you control; without it, "the namespace
exists" says nothing about *who* controls it, so ownership is reported as
`unknown` rather than guessed. `GITHUB_TOKEN` is used when set — unauthenticated
GitHub API requests are capped at 60 per hour.

`--format json` for CI, and `--fail-on critical|warning` to gate a pipeline. A
gate over an inventory that could not read a cloud **fails**: the unread cloud is
exactly where an unseen finding would be.

**Scope: every wired provider.** One that cannot be reached fails on its own and
the others still report — the table leads with what was missed, because an
inventory short one provider is not an inventory of your estate.

| Provider | Unit inventoried | Notes |
|---|---|---|
| AWS | IAM role × subject condition | One row per condition: each is separately scoreable and separately claimable |
| GCP | Workload identity pool provider | The provider holds the attribute condition; the pool is a boundary with none. Operator is recorded as `CEL`, not a made-up `StringEquals` |
| Azure | Application × federated credential | Operator is `StringEquals` by construction — Azure matches subjects literally, always |
| Azure | Managed identity × federated credential | The half an AKS workload uses. Needs `AZURE_SUBSCRIPTION_ID` |
| Vault | JWT/OIDC auth mount × role | Mounts are **discovered**, not assumed at `jwt` — the conventional path is a convention. Operator is `bound_subject`; Vault has no pattern matching |

Two variables are needed because neither API has a tenant-wide listing:
`GOOGLE_CLOUD_PROJECT` (a pool is project-scoped) and `AZURE_SUBSCRIPTION_ID`
(user-assigned identities are subscription-scoped). **Neither is silent when
unset:** a missing `AZURE_SUBSCRIPTION_ID` produces a gap row, and a missing
`GOOGLE_CLOUD_PROJECT` fails the GCP source outright, so the inventory is marked
INCOMPLETE and any `--fail-on` gate fails. Otherwise a reader could not tell
"nothing federates there" from "that was never looked at", and only one of those
is reassuring.

> **Not covered:** Vault's `aws`, `gcp` and `azure` auth methods. Those federate
> by verifying a cloud's own signed metadata rather than a JWT against a JWKS — a
> different mechanism with different conditions, which this record shape does not
> describe. Claiming to inventory them and then reporting an empty subject would
> be worse than saying so here.
>
> Records are read live from the credentials you run it with, so this is one
> operator's view. For a team-wide picture, run it with credentials that can read
> every account.

<!-- --8<-- [end:audit] -->
<!-- --8<-- [start:breadth] -->
### Subject breadth

`repo:myorg/myrepo:*` pins real characters, so it is *scoped*. It also admits
every branch, every tag, and `pull_request` — which a pull request from a **fork**
reaches. Both statements are true, and conflating them is why that subject
passed every gate without a word.

Subjects are now graded on how much they admit:

| Breadth | Example | Admits |
|---|---|---|
| `critical` | *(no `sub` condition)*, `*`, `repo:*` | Any tenant of the issuer — and GitHub, GitLab and Terraform Cloud each run **one** issuer across every tenant on the platform |
| `high` | `repo:myorg/*`, `system:serviceaccount:*:*` | Every repository in the org, or every ServiceAccount in the cluster — **including ones created later** |
| `medium` | `repo:myorg/myrepo:*` | Every branch, tag and event of one workload, including `pull_request` from a fork |
| `info` | `repo:myorg/myrepo:ref:refs/heads/*` | More than one workload, through an interior wildcard |
| `exact` | `repo:myorg/myrepo:ref:refs/heads/main` | One workload |

**`setup`** scores the subject *before* the API call and prints the score to
stderr. `critical` is refused outright and needs `--allow-unscoped-subject` with
`--unscoped-justification`, so the decision is recorded in the spec for the next
reader rather than made silently.

**`validate`** reports breadth as its own check at the scored severity. Only
`high` and above invalidate the report — a `medium` subject is worth telling you
about, and failing every deployment that uses one would train people to ignore
the check.

A wildcard in the subject also switches the IAM condition operator to
`StringLike`, which is correct — `StringEquals` would compare the `*` literally
and the trust would match nothing — but it used to happen silently, so one flag
both widened the trust and quietly enabled the widening. `setup` now says so.

> **Context worth knowing.** AWS's June 2025 shared-IdP guardrail blocks
> *creation* of roles that do not evaluate the tenancy claim across 17 shared
> identity providers. It requires only that `sub` be **evaluated**, not that it be
> **narrow** — `repo:org/*` satisfies it — and it explicitly does not apply to
> roles that already existed. The pre-guardrail backlog is the population this
> scoring exists to serve.

<!-- --8<-- [end:breadth] -->
<!-- --8<-- [start:runtimeconfig] -->
### Runtime Configuration File

`exchange`, `exec` and `doctor` accept a declarative config via `--config`;
`config-validate` lints it. Precedence is **code > env > file**, and validation
fails closed — an invalid or ambiguous config is a hard error, never a degraded
fallback.

```yaml
version: 1
source:
  # "auto" (default), a cloud ("aws"), or cloud and sub-runtime ("aws-ec2").
  # A mismatch is a hard error: a host can satisfy more than one probe, so
  # pinning lets an operator refuse any identity but the expected one.
  detect: aws-ec2
refresh:
  buffer: 5m
targets:
  - name: prod-gcp
    cloud: gcp
    audience: //iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/aws-pool/providers/aws-provider
    workload_identity_pool: projects/123/locations/global/workloadIdentityPools/aws-pool
    impersonate_service_account: deployer@my-project.iam.gserviceaccount.com
  - name: prod-azure
    cloud: azure
    tenant: 00000000-0000-0000-0000-000000000000
    client_id: 11111111-1111-1111-1111-111111111111
    scope: https://management.azure.com/.default
  - name: prod-aws
    cloud: aws
    role: arn:aws:iam::123456789012:role/deploy
    session_name: cloud-auth
  - name: claude
    cloud: anthropic
    audience: https://api.anthropic.com
    federation_rule: fdrl_...
    organization: 00000000-0000-0000-0000-000000000000
    service_account_id: svac_...
    workspace: wrkspc_...
  - name: openai
    cloud: openai
    identity_provider: <workload identity provider id>
    service_account_id: <service account id>
```

The optional `scope` (Azure) and `session_name` (AWS) keys shown above are
accepted by the loader. A JSON Schema for editor completion and CI linting lives at
[`config/cloud-auth.schema.json`](config/cloud-auth.schema.json).

<!-- --8<-- [end:runtimeconfig] -->
<!-- --8<-- [start:state] -->
### State Management

cloud-auth tracks created resources in a state store — a local file by default
(`~/.cloud-auth/state.json`), or a shared S3 object:

```bash
# List all managed mechanisms
cloud-auth list

# Show details of a specific mechanism
cloud-auth describe aws_role_trust_oidc-aws-abc123

# Use a custom state file
cloud-auth list --state /path/to/state.json

# Or a shared object, so a team sees one inventory
cloud-auth list --state s3://my-bucket/cloud-auth/state.json
```

#### Shared state

`FileStateStore` is careful — flock, reload-before-write, fsync of the file
*and* its directory, atomic rename — and every one of those protections stops at
the machine boundary. Two laptops cannot flock each other, and `list`,
`describe`, `validate` and `delete` only see one inventory if the state is shared.

The S3 backend uses **conditional writes** rather than a lock: `If-None-Match`
to create, `If-Match` to update, and a re-read-and-retry when the tag no longer
matches. That is a compare-and-swap, which is stronger than a lock in the way
that matters — a lock has to be released, and a process that dies holding one
leaves the state unusable until somebody decides the lock is stale, which is a
decision nobody can make correctly from outside. A failed compare-and-swap just
retries.

Retries use exponential backoff with full jitter. Without it, concurrent writers
collide in lockstep and keep colliding, so contention never decays — the
conformance suite reproduced exactly that with four writers before the backoff
existed.

> Both stores run the **same** conformance suite (`internal/statetest`), rather
> than parallel suites that would drift. The file store's own tests additionally
> cover file-specific properties — temp files, permission bits, fsync — that have
> no remote equivalent.

<!-- --8<-- [end:state] -->
<!-- --8<-- [start:library] -->
### Library Usage

Use cloud-auth as a Go library for programmatic access. The full SDK guide, with
compilable examples for the runtime exchange, the SDK adapters, the control plane,
audit, errors, and extension points, is at
[anirudhbiyani.com/cloud-auth/sdk](https://anirudhbiyani.com/cloud-auth/sdk/).

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/anirudhbiyani/cloud-auth/core"
    _ "github.com/anirudhbiyani/cloud-auth/provider/aws"
    _ "github.com/anirudhbiyani/cloud-auth/provider/gcp"
)

func main() {
    ctx := context.Background()

    // Define the mechanism specification
    spec := &core.AWSRoleTrustOIDCSpec{
        RoleName:         "github-actions-role",
        AccountID:        "123456789012",
        OIDCProviderURL:  "https://token.actions.githubusercontent.com",
        Audience:         "sts.amazonaws.com",
        Subject:          "repo:myorg/myrepo:ref:refs/heads/main",
        SubjectCondition: "StringEquals",
        Source:           core.GitHubOIDC,
        PolicyARNs: []string{
            "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
    }

    // Create a state store
    stateStore, err := core.NewFileStateStore("")
    if err != nil {
        log.Fatal(err)
    }

    // Create a manager
    manager := core.NewManager(
        core.WithStateStore(stateStore),
    )

    // Setup the mechanism
    outputs, err := manager.Setup(ctx, spec, core.SetupOptions{})
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("Created mechanism: %s\n", outputs.Ref.ID)
    fmt.Printf("Role ARN: %s\n", outputs.Values["role_arn"])

    // Validate the mechanism
    report, err := manager.Validate(ctx, outputs.Ref, core.ValidateOptions{})
    if err != nil {
        log.Fatal(err)
    }

    if !report.IsValid() {
        for _, check := range report.FailedChecks() {
            fmt.Printf("Failed: %s - %s\n", check.Name, check.Remediation)
        }
    }
}
```

The control-plane providers only manage trust. To obtain credentials at run
time, use `broker.New().Exchange(ctx, target)`, which detects the runtime, mints
the proof and exchanges it.

<!-- --8<-- [end:library] -->
## ⚙️ Configuration

<!-- --8<-- [start:env] -->
### Environment Variables

Configure cloud provider credentials using standard environment variables:

#### AWS
```bash
AWS_ACCESS_KEY_ID          # Static access key
AWS_SECRET_ACCESS_KEY      # Static secret key
AWS_SESSION_TOKEN          # Session token (optional)
AWS_REGION                 # Default region
AWS_PROFILE                # Named profile
```

#### GCP
```bash
GOOGLE_APPLICATION_CREDENTIALS  # Path to service account JSON
GOOGLE_CLOUD_PROJECT            # Default project ID
```

#### Azure
```bash
AZURE_CLIENT_ID            # Application client ID
AZURE_TENANT_ID            # Azure AD tenant ID
AZURE_CLIENT_SECRET        # Client secret
AZURE_SUBSCRIPTION_ID      # Subscription ID
```

#### Vault
```bash
VAULT_ADDR                 # Vault server address
VAULT_TOKEN                # Vault token
VAULT_NAMESPACE            # Vault Enterprise namespace (optional)
```

#### cloud-auth runtime

```bash
CLOUD_AUTH_AWS_PROOF       # auto | oidc | sigv4 (see AWS proof selection); read by the
                           # AWS source directly, no config-file equivalent
```

These override the config file (env > file):

```bash
CLOUD_AUTH_SOURCE_DETECT   # auto, a cloud, or a cloud and sub-runtime
CLOUD_AUTH_REFRESH_BUFFER  # credential refresh lead time, e.g. 5m; parsed and validated,
                           # consumed by library users via adapters (the CLI commands
                           # do not cache credentials)
```

`source.detect` accepts `auto`, one of `github` / `aws` / `gcp` / `azure`, or a
source plus a known sub-runtime. Note that the **source** set is not the
**target** set: a workload can be a GitHub Actions job and obtain AWS
credentials, but nothing obtains "GitHub credentials".

| Cloud | Sub-runtimes |
|---|---|
| `github` | `actions` |
| `aws` | `ec2`, `ecs`, `lambda`, `eks-irsa`, `eks-pod-identity` |
| `gcp` | `gce`, `gke`, `cloud-run`, `cloud-functions` |
| `azure` | `vm`, `aks-workload-identity`, `app-service`, `container-apps` |

An unrecognised value is rejected rather than silently defaulted — including a
malformed `aws-`, which is an error and not a synonym for `aws`.

<!-- --8<-- [end:env] -->
<!-- --8<-- [start:options] -->
### Common control-plane options

These apply to `setup`, `validate`, `delete` and `list`. `audit` accepts `--verbose`
only; the runtime commands (`doctor`, `exchange`, `exec`, `credential-process`) have
none of them.

| Option | Description |
|--------|-------------|
| `--dry-run` | Preview changes without applying them (`setup`, `delete`) |
| `--force` | `setup`: proceed despite subject-breadth warnings. `delete`: delete even resources cloud-auth does not own |
| `--state <path>` | Custom state file path |
| `-v, --verbose` | Diagnostic output on **stderr** |

<!-- --8<-- [end:options] -->
<!-- --8<-- [start:output] -->
## 📝 Output and audit

**stdout carries results; stderr carries everything else.** A result is the thing
you asked for — a validation report, a credential document, a table of
mechanisms — and something downstream may be parsing it. Diagnostics, warnings,
the delete confirmation prompt and audit records all go to stderr, so
`cloud-auth list --output json | jq .` and `cloud-auth exchange --format json`
stay clean whatever else the run has to say.

`--verbose` raises the diagnostic level; without it a normal run is quiet unless
something is worth saying.

### Audit records

Every operation that **issues a credential** or **changes a trust relationship**
emits exactly one JSON record to stderr, whether it succeeds or fails:

| Operation | Emitted by |
|---|---|
| `exchange` | `cloud-auth exchange` |
| `credential-process` | `cloud-auth credential-process` |
| `exec` | `cloud-auth exec` — written *before* the child runs, since the child may run for hours and replaces this process's exit path |
| `setup` | `cloud-auth setup`, including `--dry-run`, which still reads live state |
| `delete` | `cloud-auth delete` |

```console
$ cloud-auth setup --type aws-oidc ... --dry-run 2> audit.jsonl
$ jq -c '{operation, outcome, mechanism_type, latency_ms}' audit.jsonl
{"operation":"setup","outcome":"success","mechanism_type":"aws_role_trust_oidc","latency_ms":4011}
```

Records carry the source identity, target, role, STS request id, mechanism and
latency — whichever apply to that operation. **Exactly one record per operation,
including on the failure paths**, which are the ones worth reviewing. The `error`
field is redacted before it is written: upstream token endpoints echo request
material into their error descriptions, and the audit log is the one file built
for long-term retention.

Reads — `validate`, `list`, `describe`, `doctor` — do not emit records.

<!-- --8<-- [end:output] -->
<!-- --8<-- [start:architecture] -->
## 🏗️ Architecture

```
cloud-auth/
├── main.go                    # The cloud-auth command lives at the module root,
├── controlplane.go            #   so `go install github.com/anirudhbiyani/cloud-auth@latest`
├── runtime.go                 #   installs a binary named cloud-auth.
├── diagnose.go                #   main.go: entry point and exit codes
├── scaffold.go                #   controlplane.go: setup/validate/delete/list + argv dispatch
├── exec.go                    #   runtime.go: doctor/exchange/exec/config-validate
├── format.go                  #   diagnose.go: doctor's preflight logic (pure, no I/O)
│                              #   scaffold.go, exec.go, format.go: init, exec, output shapes
├── audit.go                   #   audit.go: one record per credential-issuing
├── logging.go                 #     or trust-changing operation
│                              #   logging.go: diagnostics to stderr
├── core/                      # Core domain package (one shared vocabulary)
│   ├── federation.go          # Runtime types (Cloud, Target, SourceToken, Credentials)
│   ├── federation_interfaces.go # SourceProvider, Exchanger, Runtime, sentinel errors
│   ├── interfaces.go          # Provider and Manager interfaces (control-plane)
│   ├── types.go               # Control-plane types (MechanismRef, Outputs, etc.)
│   ├── specs.go               # Mechanism specifications
│   ├── manager.go             # Default manager implementation
│   ├── registry.go            # Provider registry
│   ├── state.go               # File state store
│   ├── validation.go          # Validation framework
│   └── errors.go              # Structured errors
├── provider/                  # Control-plane provider implementations
│   ├── aws/                   # AWS IAM, STS, OIDC
│   ├── gcp/                   # GCP Workload Identity
│   ├── azure/                 # Azure AD Federated Credentials
│   └── vault/                 # HashiCorp Vault
├── state/                     # S3 state store (conditional writes) + object-store abstraction
├── source/                    # Runtime: source-identity detection + minting
│   └── aws_outbound.go        #   sts:GetWebIdentityToken OIDC proof (AWS → Azure)
├── target/                    # Runtime: target STS exchangers
├── adapters/                  # Runtime: SDK-native credential adapters
├── broker/                    # Runtime: detect→mint→exchange orchestrator
├── config/                    # Runtime: declarative federation config + JSON Schema
├── internal/                  # imds, jwt, k8stoken, cache, audit, httpx, redact, statetest, apidoc
├── test/                      # Cloud integration harness (OpenTofu) + build-tagged tests
├── docs/                      # MkDocs site; design/ holds baseline + decisions; internal/ is planning history
└── examples/                  # Example spec files
```

### Core Concepts

| Concept | Description |
|---------|-------------|
| **Provider** | A cloud service or identity provider (AWS, GCP, GitHub) |
| **Mechanism** | A configured cross-cloud authentication relationship |
| **Spec** | Declarative configuration for a mechanism |
| **Ref** | Stable reference to a created mechanism instance |
| **StateStore** | Tracks created resources for lifecycle management |

### Extensibility

Add a runtime by implementing `SourceProvider` or `Exchanger`, and a control
plane by implementing `LifecycleProvider` (all in `core`):

```go
// Runtime extension points: a source that proves who the workload is,
// and an exchanger that turns that proof into a target's credentials.
type SourceProvider interface {
    Detect(ctx context.Context) (*Runtime, error)
    Mint(ctx context.Context, audience string) (*SourceToken, error)
}
type Exchanger interface {
    Exchange(ctx context.Context, tok *SourceToken, target Target) (*Credentials, error)
}

// Provider identifies a control plane and what it supports.
type Provider interface {
    Name() Cloud
    Capabilities() []Capability
}

// LifecycleProvider for full lifecycle management
type LifecycleProvider interface {
    Provider
    Setup(ctx context.Context, spec MechanismSpec, opts SetupOptions) (*Outputs, error)
    Validate(ctx context.Context, ref MechanismRef, opts ValidateOptions) (*ValidationReport, error)
    Delete(ctx context.Context, ref MechanismRef, opts DeleteOptions) error
}
```

Register providers using `init()`:
```go
func init() {
    core.Register(&MyProvider{})
}
```

<!-- --8<-- [end:architecture] -->
<!-- --8<-- [start:contributing] -->
## 🤝 Contributing

Contributions are welcome! Here's how to get started:

1. **Fork** the repository
2. **Clone** your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/cloud-auth.git
   ```
3. **Create** a feature branch:
   ```bash
   git checkout -b feature/my-feature
   ```
4. **Make** your changes
5. **Test** your changes:
   ```bash
   go test -race ./...
   ```
6. **Lint** your code:
   ```bash
   golangci-lint run
   ```
7. **Sign off** your commits (`git commit -s`) — see [CONTRIBUTING.md](CONTRIBUTING.md)
8. **Submit** a pull request

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it covers the DCO sign-off, what a
change needs before it can merge, and the handful of things that will fail
review — weakening an architecture test to make a change compile, turning a
skipped validation check into a passing one, or retrying a 4xx.

Found a security issue? Do not open a public issue — see [SECURITY.md](SECURITY.md).

### Development Setup

```bash
# Install dependencies
go mod download

# Run tests
go test -v ./...

# Build
go build -o cloud-auth .

# Run linter
golangci-lint run
```

<!-- --8<-- [end:contributing] -->
<!-- --8<-- [start:usecases] -->
## 📋 Use Cases

| Use Case | Source | Target | Mechanism |
|----------|--------|--------|-----------|
| CI/CD Deployment | GitHub Actions | AWS | `aws-oidc` |
| Multi-Cloud Data Pipeline | AWS Lambda | GCP BigQuery | `gcp-wif` |
| Kubernetes Workloads | EKS Pod | AWS S3 | `k8s-federation` |
| Cross-Cloud Backup | GCP Cloud Run | Azure Blob | `azure-federated` |
| GitOps with ArgoCD | Kubernetes | Multiple Clouds | `k8s-federation` |

<!-- --8<-- [end:usecases] -->
## Stability and upgrading

cloud-auth is pre-1.0. Until a `v1.0.0` tag, the Go API may change in a minor release; every breaking change is marked **Breaking** in [CHANGELOG.md](CHANGELOG.md). The packages intended to be stable first are `core`, `broker`, `source`, `target` and `adapters` (the runtime exchange path). The control-plane providers under `provider/` and the `state` stores are still moving.

Upgrading from a build before the first tagged release:

- **State records carry no ownership markers.** `delete` on an AWS mechanism falls back to the `managed-by=cloud-auth` role tag and refuses an untagged role; re-run `setup` to record ownership, or delete the role by hand.
- **Azure applications created earlier are untagged.** Setup adopts an application by display name only if it carries the `managed-by:cloud-auth` tag, so pass `--app-id` (or `--force`) once.
- **Config and spec files are parsed strictly.** A misspelled or unknown key is now an error; run `cloud-auth config-validate` before deploying.
- **`validate` is strict about drift.** A live trust wider than the recorded subject fails; re-run `setup` with the wider subject if it is intended.
- **The providers under `provider/` no longer mint tokens.** Their `Generate*` methods and STS/token clients are removed; call `broker.Exchange` (or `source` + `target` directly) instead. `Provider.HasCapability` is gone too: use `slices.Contains(p.Capabilities(), c)`.
- **GCP `service_account_roles` are not granted by setup.** It prints the `gcloud` command for each role; the provider has no project-IAM client and does not rewrite project policy.

## 📄 License

This project is licensed under the **Apache License, Version 2.0** - see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/anirudhbiyani">Anirudh Biyani</a>
</p>
