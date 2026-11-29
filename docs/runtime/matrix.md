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
| **AWS** — `ec2`, `ecs`, `lambda`, `eks-pod-identity` | OIDC via `sts:GetWebIdentityToken` | ✅ | ✅ | ✅ | ✅ | ✅ |
| **AWS** — `ec2`, `ecs`, `lambda`, `eks-pod-identity` | SigV4 `GetCallerIdentity` *(legacy)* | ❌ | ✅ | ❌ | ❌ | ❌ |
| **GCP** — `gce`, `gke`, `cloud-run`, `cloud-functions` | OIDC (metadata identity token) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Azure** — `aks-workload-identity` | OIDC (projected SA token) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Azure** — `vm`, `app-service`, `functions`, `container-apps` | OIDC (managed-identity token for a **dedicated audience**) | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Azure** — managed identity, audience naming a Microsoft resource | *none* | 🚫 | 🚫 | 🚫 | 🚫 | 🚫 |

A ✅ is what the source and the target's token service support. Whether a given
exchange succeeds still depends on the trust configured at the target.

### Azure managed identity

A VM or scale-set instance, App Service, Azure Functions and Container Apps
authenticate with a managed identity. A managed identity issues Entra **access
tokens**, and an access token is a live bearer credential for whatever resource
was named in the request. It is a proof of identity and nothing more only when
that resource is an application that accepts no tokens. So the audience decides
everything here.

**The audience requirement.** Set the target's audience to a dedicated
application ID URI:

- `api://<application-id>` (or the bare application id) of an app registration
  created to be an audience. It exposes no API and is assigned to nothing. It
  needs a service principal in the managed identity's tenant, or Entra answers
  `AADSTS500011`.
- `api://AzureADTokenExchange` for an Azure target, the audience Entra's own
  federated credentials expect.

The token that comes back is an RS256 JWT signed by the tenant. For the default
(v1) token format `iss` is `https://sts.windows.net/<tenant-id>/`, `sub` and
`oid` are the managed identity's **principal (object) id**, and `aud` is the
audience requested. The target trusts that issuer, that subject and that
audience like any other OIDC identity token. `cloud-auth doctor --to … --audience
api://<application-id>` prints the issuer and subject the token carries; read
them from there, because an application configured for v2 tokens
(`accessTokenAcceptedVersion: 2`) gets `iss`
`https://login.microsoftonline.com/<tenant-id>/v2.0` and `aud` equal to its
client id, and cloud-auth then refuses the token and says to use that GUID as
the audience.

`AZURE_CLIENT_ID` selects a user-assigned identity, as the Azure SDKs read it.

**The safety rule.** cloud-auth never mints-and-forwards a token that a
Microsoft service would accept. Before anything is requested it refuses, with
`ErrNonFederatableSource`, an audience that is:

- on a Microsoft resource host: `management.azure.com`,
  `management.core.windows.net`, `graph.microsoft.com`, `vault.azure.net`,
  `storage.azure.com`, `database.windows.net`, and anything under `azure.com`,
  `azure.net`, `windows.net`, `microsoft.com`, `microsoftonline.com`, the
  sovereign-cloud equivalents, and the services with domains of their own
  (`azurewebsites.net`, `azure-api.net`, `azuresynapse.net`,
  `azuredatabricks.net`, `azurecr.io`, `visualstudio.com`, `office.com`,
  `sharepoint.com`, `dynamics.com`, `powerbi.com` and the like);
- a Microsoft first-party application id, bare or as `api://<id>`: the reserved
  families `…-0000-0000-c000-000000000000` (Microsoft Graph is `00000003-…`) and
  `…-0000-0ff1-ce00-000000000000`, and the ids of Resource Manager, Key Vault,
  Storage, SQL Database and the other common resources;
- not an Entra application identifier at all (`sts.amazonaws.com`, a `urn:`, a
  plain-`http` URI, a `…/.default` scope), since the managed identity has no
  token to issue for it.

After minting, the token is parsed and must be a JWT whose only `aud` is the
audience requested; anything else is discarded, never returned.

What the rule cannot see is whether one of **your own** applications accepts
tokens. An audience naming an app registration that fronts a real API yields a
token that API will honour, and the target could replay it there. Use an
application that exists only to be an audience.

Azure caches managed-identity tokens (up to 24 hours on a VM), so two exchanges
can present the same JWT. Entra tokens carry `uti` rather than `jti`.

### EKS Pod Identity

Pod Identity gives the pod its role's credentials through the container
credentials endpoint; it does not project an OIDC token. The role is an IAM
principal like any other, so the proof comes from the same place as on EC2, ECS
and Lambda: `sts:GetWebIdentityToken`, with the account's outbound identity
federation enabled and that permission on the pod's role. Without them, `auto`
falls back to the legacy SigV4 proof, which only GCP accepts. See
[AWS proof selection](aws-proof.md#aws-proof-selection).

Azure Entra accepts **only** RS256 OIDC JWTs. Until AWS shipped outbound
identity federation, an EC2/ECS/Lambda workload had no OIDC token of its own and
that cell was a documented gap (`ErrNoFirstClassPath`); the `sts:GetWebIdentityToken`
path closes it. See [AWS proof selection](aws-proof.md#aws-proof-selection).

