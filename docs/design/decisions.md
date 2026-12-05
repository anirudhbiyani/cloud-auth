# Decisions

Things deliberately not built, and why. Recorded so they are not re-litigated
from the same starting assumptions.

## Snowflake is not a source provider

**Decided 2026-09-04. Reversal of an earlier recommendation in this repository's
own planning.**

Snowflake shipped outbound workload identity federation
([GA 1 July 2026](https://docs.snowflake.com/en/release-notes/2026/other/2026-07-01-wif-snowflake-workloads-external-services)):
a Snowflake workload can obtain an OIDC token asserting its own identity, which
an external service verifies against Snowflake's issuer.

That was recommended here as a `source/snowflake.go`, on the reasoning that it
is structurally the same as `source/aws_outbound.go` — a platform vending an
OIDC proof of the caller's own identity, exactly like `sts:GetWebIdentityToken`.

**The analogy does not hold, and reading the protocol is what showed it.** The
token is minted by a SQL function:

```sql
CREATE SECRET my_db.auth.my_workload TYPE = WORKLOAD_IDENTITY_FEDERATION;

SELECT SYSTEM$ISSUE_WORKLOAD_IDENTITY_FEDERATION_TOKEN(
    'my_db.auth.my_workload',
    '{"aud": "example-cloud-service.com"}');
```

Three things follow, and each on its own is disqualifying:

**It is not ambient.** Every source in this package mints from something the
workload already has by virtue of where it runs — an IMDS response, a projected
token file, two environment variables the runner injected. Minting here needs an
authenticated Snowflake *session*, which means cloud-auth would have to be
configured with a Snowflake credential in order to obtain a credential. That is
the shape this project exists to remove, not a path through it.

**`Detect()` could not work.** Detection is defined as resolving the runtime
*with no credential input* (`core.SourceProvider`). There is no environment
signal that says "you are a Snowflake workload" and also yields a session, so
this provider would have to be selected by configuration rather than detected —
a different contract from every other source, in the one package whose
correctness rests on not silently picking the wrong identity.

**The cost is a SQL driver.** `gosnowflake` is a large dependency to add to a
tree whose entire runtime half currently needs `net/http`.

And the plausible user is thin. A workload running *inside* Snowflake — a stored
procedure, a Snowpark container — is writing SQL or Python in Snowflake, not
invoking a Go CLI's `exec`; and outside Snowflake there is no Snowflake identity
to assert.

**What would change this:** a Snowflake runtime that exposes its identity token
through a file or an endpoint the way every other platform does, or a concrete
user running cloud-auth inside Snowflake. Demand beats symmetry; absent either,
this is speculative breadth.

## Snowflake and Databricks are not exchange targets

Both accept cloud OIDC directly
([Databricks](https://docs.databricks.com/aws/en/dev-tools/auth/oauth-federation),
[Snowflake inbound WIF, GA 14 Aug 2025](https://docs.snowflake.com/en/release-notes/2025/other/2025-08-14-wif)),
so a workload presents its own AWS or GCP token and receives a platform
credential. There is no exchange for cloud-auth to broker, and building one
would be building the layer that is commoditizing.

Where they would earn a place is as `InventorySource` implementations and
`--explain` detectors: each has a trust configuration — issuer, subject, claims
— misconfigurable in exactly the ways `doctor --explain` and `audit` already
diagnose. That is small work, since normalization, scoring and liveness are
cloud-neutral. It is not the next work: `audit` should cover Vault, and Azure
user-assigned managed identities, before it covers a fifth platform.

## Cloudflare was removed

Cloudflare Access has no workload identity federation — only service tokens and
mTLS, which are shared secrets. Its 2026 change was prefixing those secrets with
checksums so scanners can spot them: a mitigation, not an elimination. A client
for it would have meant this project vending the thing it exists to remove.

## Microsoft Graph is called without the Graph SDK

Everything else that talks to a cloud goes through the vendor's SDK. Graph does
not, and the reason is measured rather than a matter of taste: with
`msgraph-sdk-go` the CLI binary was 182 MB.

Two things combined. The SDK models every Graph resource, and gRPC (reached
through `google.golang.org/api`) imports `golang.org/x/net/trace`, which makes
the linker keep every exported method of every reachable type. The provider
uses three resources; the binary carried all of them.

Generating a client with Kiota from Microsoft's Graph description, limited to
the five paths in use, still produced 3,689 files and an 87 MB binary, because
`application` and `servicePrincipal` reference most of the model. Generating
from a hand-trimmed description gave 60 MB, but the wire shapes were then
hand-declared anyway, with a .NET generator added to the toolchain.

So `provider/azure/client_graph.go` sends its requests through the `azcore`
pipeline. Token acquisition, retries and the pinned transport are still the
Azure SDK's; only the request and response shapes for applications, service
principals and federated identity credentials are written here. That is 60 MB,
or 41 MB with the tag below, and eight fewer modules.

The `grpcnotrace` build tag is gRPC's own switch for dropping the `x/net/trace`
import. The install instructions use it, and CI tests with it and fails if the
stripped binary passes 40 MB, so a dependency that undoes this is noticed.

The Kubernetes TokenRequest call in `source/k8stoken.go` follows the same
reasoning. It is one POST to the API server, and making it through client-go
linked every Kubernetes API type: about 24 MB of an unstripped 62 MB binary and
39 modules. It is made with `net/http` instead, with the cluster CA as the only
trust root, TLS 1.2 or later, no proxy, no redirects and a capped response
body, each covered by a test in `source/tokenrequest_test.go`.
