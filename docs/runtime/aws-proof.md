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
