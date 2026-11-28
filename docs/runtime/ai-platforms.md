# Anthropic and OpenAI

Both AI platforms accept an OIDC proof in exchange for a short-lived access token bound to a service account, replacing a static API key. They are federation targets in exactly the sense the three clouds are.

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
still a Console action. See [`examples/anthropic-federation.json`](https://github.com/anirudhbiyani/cloud-auth/blob/main/examples/anthropic-federation.json).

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

