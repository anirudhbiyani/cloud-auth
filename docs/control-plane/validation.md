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
