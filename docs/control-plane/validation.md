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

### Subject breadth

`repo:myorg/myrepo:*` pins real characters, so it is *scoped*. It also admits
every branch, every tag, and `pull_request` — which a pull request from a **fork**
reaches. Both statements are true, and conflating them is why that subject
passed every gate without a word.

Subjects are graded on how much they admit:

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
> roles that already existed.
