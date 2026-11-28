# Runtime federation matrix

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
path closes it. See [AWS proof selection](aws-proof.md#aws-proof-selection).

