# Audit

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

