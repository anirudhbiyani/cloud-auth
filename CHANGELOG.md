# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the major version is 0, the public Go API may change in a minor release.
Breaking changes are called out explicitly.

## [Unreleased]

### Added
- **Azure managed identity as a caller.** A VM or scale-set instance, App Service, Azure Functions and Container Apps now mint a proof: a managed-identity token (through `azidentity`) whose resource is the target's audience. The audience must be a dedicated application ID URI, `api://<application-id>` of an app registration that exposes no API, or `api://AzureADTokenExchange` for an Azure target. `AZURE_CLIENT_ID` selects a user-assigned identity. Azure Functions is reported as its own sub-runtime, `azure-functions`, when `FUNCTIONS_WORKER_RUNTIME` is set alongside the identity endpoint. `source.WithAzureManagedIdentityCredential` injects the credential. See the federation matrix (`docs/runtime/matrix.md`).
- **EKS Pod Identity as a caller.** `eks-pod-identity` mints through `sts:GetWebIdentityToken` with the pod's role credentials, with the same account prerequisite (outbound identity federation), `CLOUD_AUTH_AWS_PROOF` selection and SigV4 fallback as EC2, ECS and Lambda.
- **`adapters.NewBearer`: auto-refreshing tokens for Anthropic and OpenAI.** The cache behind the AWS, GCP and Azure adapters, exposed as `Token(ctx)`, a `Middleware` that both `anthropic-sdk-go` and `openai-go` accept through `option.WithMiddleware`, and an `http.RoundTripper` (`Transport`). Every refresh mints a fresh proof, and a transient Anthropic failure is retried with a new one. The token is attached only to requests for the platform's API host over https; `ForHosts` names a gateway instead.
- Runnable `Example` functions for `broker.Exchange` (each target, an Azure managed-identity caller) and `adapters.NewBearer`, shown on pkg.go.dev and in the API reference.
- Release archives carry a signed build-provenance attestation (`gh attestation verify`). CI now also runs on pushes to `dev`. Added Dependabot (Go modules and Actions), issue and pull-request templates, `CODE_OF_CONDUCT.md` and `NOTICE`.
- `source.WithAWSLogger` routes the AWS source's fallback warnings to a caller's `slog.Logger` instead of the process default.
- README: "Stability and upgrading", with the notes for state and config written by earlier builds.
- Federation config: `anthropic` and `openai` targets (`federation_rule`, `organization`, `workspace`, `identity_provider`, `service_account_id`), previously reachable only through flags.
- API reference in the documentation site: every exported identifier of the public packages, generated from the source by `go run ./internal/apidoc` (stdlib `go/doc`, no dependency) on each docs build, with each package linked to the curated page that shows it in use and the packages' `Example_*` tests rendered inline.
- SDK section of the documentation site: runtime exchange and the AWS/GCP/Azure SDK adapters, control plane, audit inventory, error taxonomy and redaction, and the three extension interfaces. Every Go snippet is a complete program and is compile-checked.
- Documentation site at https://anirudhbiyani.com/cloud-auth/ (MkDocs Material, deployed by `.github/workflows/docs.yml`). Pages pull their text from README.md by section markers, so the README stays the single source. Includes the integration harness guide and a test plan for the remaining unproven items.
- OpenAI as a federation target: `--to openai --identity-provider <id> --service-account-id <id>` performs the RFC 8693 token exchange at auth.openai.com and hands the token to the child as `OPENAI_API_KEY`. Audience defaults to `https://api.openai.com/v1`.
- Anthropic control plane: `setup -f` with an `anthropic_federation` spec registers the issuer, creates or reuses the service account, and creates the federation rule through the Admin API; `validate` diffs the live rule, `delete` archives in dependency order and keeps shared parents. Requires an `org:admin` OAuth token in `ANTHROPIC_AUTH_TOKEN`.
- `exec`/`env` now emit `ANTHROPIC_AUTH_TOKEN` for Anthropic credentials instead of the generic `CLOUD_AUTH_ACCESS_TOKEN`.
- Integration harness: run on clusters you already operate. `scripts/existing.sh` captures an EKS or AKS cluster's facts, `up.sh --existing <clouds>` skips provisioning for them, `GKE_CLUSTER`/`GKE_LOCATION`/`GKE_PROJECT` put the GCP source on an existing GKE cluster via Workload Identity instead of a GCE VM, and `EKS_CONTEXT`/`AKS_CONTEXT`/`GKE_CONTEXT` pin each runtime to its own kube context. `aws/stage2` can reuse an IAM OIDC provider that already registers the AKS issuer (`azure_oidc_provider_arn`).
- Integration harness: `LAMBDA=1` deploys the verifier as a Lambda function (`tofu/aws/lambda`), giving the AWS SigV4 source path and the AWS → Azure negative test without an EC2 instance. The verifier speaks the Lambda runtime API itself (stdlib, no new dependency).
- First live proof of all six first-class cross-cloud pairs (GKE/EKS/AKS → AWS/GCP/Azure) through the harness.

### Changed

- **Three source runtimes that were refused now mint a proof.** `eks-pod-identity`, and Azure `vm`, `app-service` and `container-apps`, report `Federatable: true` and no longer return `ErrNonFederatableSource` unconditionally. A caller that relied on that refusal to keep a workload from federating should pin `source.detect` instead.
- **The Azure managed-identity refusal is now about the audience.** `ErrNonFederatableSource` is returned, before any token is requested, for an audience that names a Microsoft resource (`management.azure.com`, `graph.microsoft.com`, `vault.azure.net`, `storage.azure.com`, `database.windows.net`, anything under `azure.com`, `azure.net`, `windows.net`, `microsoft.com`, `microsoftonline.com` and the other Microsoft domains, or a Microsoft first-party application id) or that is not an Entra application identifier. A token whose `aud` is not exactly the audience requested is discarded.
- `cloud-auth doctor` prints the source's own explanation when a mint is refused, and a note on what an Azure managed-identity or EKS Pod Identity runtime needs. `cloud-auth init` says what a managed-identity source needs.
- A Kubernetes TokenRequest refused with 403 (EKS IRSA, AKS Workload Identity) now names the RBAC permission to grant. A projected token file's trailing whitespace is no longer part of the proof.
- **Pre-built binaries are no longer published.** Install with `go install github.com/anirudhbiyani/cloud-auth@<version>`. The release workflow now tests the tag and publishes release notes only, and `cloud-auth version` reads its version, commit and build time from the Go build information.
- **Azure control plane on Microsoft's SDKs.** The provider's Graph and Resource Manager clients use `msgraph-sdk-go`, `armmsi` and `armauthorization` in place of hand-written REST calls. Throttled and transiently failing requests are now retried (up to 3 times, honouring `Retry-After`; a Graph create is never repeated after a 504). Managed-identity federated-credential and role-assignment listings now follow paging, and paging links are still refused if they leave the API host. Managed identity calls move to api-version 2024-11-30. The access token is no longer sent to a non-loopback plain-HTTP endpoint.
- **GCP control plane on Google's SDK.** `provider/gcp` calls IAM through `google.golang.org/api/iam/v1`. Interfaces, domain types, write pacing, operation polling, quota annotation and not-found / rate-limit classification are unchanged. `getIamPolicy` sends `options.requestedPolicyVersion=3` as a query parameter; transport errors no longer include the request query; a failed long-running operation reports `Internal Server Error` in place of a status name; an empty 2xx body is now an error.
- **Kubernetes TokenRequest on `k8s.io/client-go`.** TLS is still verified against the cluster CA at TLS 1.2 or later, redirects are refused, responses are capped at 1 MiB and no proxy is used. The client is rebuilt per mint, so a rotated CA or token is picked up; non-2xx errors carry client-go's status message.
- **State file locking on `github.com/gofrs/flock`** (Unix and Windows), replacing the hand-written `flock` / `LockFileEx` code; `golang.org/x/sys` is no longer a direct dependency. **OIDC discovery in `validate` on `github.com/coreos/go-oidc/v3`**; the JWKS key and `kid` count stays in-house because go-oidc does not expose the key set.
- **Dependencies:** the swaps above and below roughly triple the module graph and the binary size; see the release notes for numbers.
- The runtime path now calls the cloud SDKs and standard libraries instead of hand-written HTTP. No module is new to the dependency graph; `cloud.google.com/go/compute/metadata`, `github.com/aws/aws-sdk-go-v2/feature/ec2/imds` and `github.com/golang-jwt/jwt/v5` move from indirect to direct requirements. Audience binding, error categories, redaction, the 1 MiB response cap and redirect refusal are unchanged. Per swap:
  - AWS target: `sts:AssumeRoleWithWebIdentity` goes through `aws-sdk-go-v2/service/sts` (anonymous credentials, the SDK's standard retryer bounded by `WithAWSMaxRetries`, this package's backoff and `Retry-After` handling). The SDK decides what is retried: 500/502/503/504, 429, throttling codes and connection errors; other 5xx statuses (501, 507 and the like) are no longer retried. The STS request id is read from the `x-amzn-RequestId` response header, not the response body. A 2xx without a complete result is reported as `STS returned 200 but no credentials could be parsed from the body`.
  - AWS source: instance metadata goes through `aws-sdk-go-v2/feature/ec2/imds`, configured IMDSv2-only (`EnableFallback` off), one attempt, no proxy. The session token lives for the TTL IMDS grants (the SDK requests 5 minutes; it was 60 seconds). `source.WithAWSIMDS` now takes the SDK's `*imds.Client`; the `internal/imds` package is removed.
  - GCP source: the metadata server is read through `cloud.google.com/go/compute/metadata`. `source.DefaultGCPMetadataURL` is now `http://169.254.169.254`, the address that library uses, instead of `http://metadata.google.internal`. The library retries 5xx, 429 and transient network errors; each read is capped at 2 seconds in total. The response must still echo `Metadata-Flavor: Google`. `GCE_METADATA_HOST` is not honoured; use `WithGCPMetadataURL`.
  - JWT claims are decoded by `github.com/golang-jwt/jwt/v5` (`ParseUnverified`; signatures are still never checked here). A token whose header is not base64url JSON, or whose signature segment is not base64url, is now rejected; a non-string `iss` or `sub` and a non-numeric `exp` are rejected as before.
  - GCP target: the STS exchange and service-account impersonation go through `golang.org/x/oauth2/google/externalaccount`. Requests carry that library's `x-goog-api-client` header and impersonation sends an explicit `lifetime` of `3600s`. A 2xx the library refuses is reported as `gcp: token exchange answered 2xx with an unusable body`.
  - Azure target: the client-assertion grant goes through `azidentity.ClientAssertionCredential`. Each exchange first fetches `<authority>/<tenant>/v2.0/.well-known/openid-configuration` and posts the assertion to the token endpoint that document names; the scope gains `openid offline_access profile` and the request `client_info=1`. `target.WithAzureEndpoint` must be `https` (azidentity refuses anything else), and `AZURE_REGIONAL_AUTHORITY_NAME` is honoured as in every azidentity credential. The Azure SDK's own retries are disabled so the `AADSTS70021` propagation retry and the retry bound stay as they were.
  - The integration harness module (`test/harness`) builds against these packages, so its `go.mod` gains the same libraries as indirect requirements.
- Retries in the exchangers go through `github.com/hashicorp/go-retryablehttp` instead of a hand-written loop (new direct dependency). The GCP, Azure and OpenAI exchangers sit on its client; the AWS exchanger keeps the AWS SDK's retryer and takes its wait from the same schedule. The retry bound, the `AADSTS70021` and throttle-code rules for a 4xx, the 5-second cap, body re-sending, context cancellation, redirect refusal and the response cap are unchanged. What differs: a 501 and a failed TLS certificate check are no longer retried; `Retry-After` is honoured on a 429 or 503 only (it was any retried status), and a value padded with spaces is ignored; the wait before retry *n* is a random time in [0, 100 ms) × *n* instead of in [0, 100 ms × 2ⁿ⁻¹], identical for the default two retries; a transport failure that outlasts its retries is reported without the request URL.
- Anthropic target: the jwt-bearer exchange goes through the Anthropic SDK's `config.ExchangeFederationAssertion` (`github.com/anthropics/anthropic-sdk-go`, new direct dependency). Still one request per proof, never a resend. The request now carries `anthropic-beta: oauth-2025-04-20,oidc-federation-2026-04-01` and `User-Agent: cloud-auth`. `target.WithAnthropicEndpoint` accepts the token URL or the API base and always posts to `/v1/oauth/token` under it; a plain-`http` endpoint is refused unless the host is loopback. A token response with a `token_type` other than `Bearer` is refused.
- Anthropic control plane: `provider/anthropic.Client` calls the Admin API through the same SDK (`OrganizationFederationIssuerService`, `OrganizationFederationRuleService` and `OrganizationServiceAccountService`), one attempt per call, pages capped at 1000 as before, and without reading `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL` or the SDK's profile files. **Breaking (Go API):** the package's `ServiceAccount`, `Issuer`, `Rule`, `RuleMatch` and `RuleTarget` types are removed; the client returns the SDK's `ServiceAccount`, `FederationIssuer` and `FederationRule`, `CreateRule` takes `OrganizationFederationRuleNewParams`, and `CreateIssuer` takes a JWKS URL (empty for discovery) instead of a map. A 2xx response that is not declared `application/json` is now an error. A rule's workspaces are read from `workspace_ids`, the field the SDK's `FederationRule` carries, where the hand-written client read a `workspace_id` the SDK's response type does not have; a reused rule must be enabled in exactly the spec's workspace.
- OpenAI target: the token exchange goes through the OpenAI SDK's `auth.WorkloadIdentityAuth` (`github.com/openai/openai-go/v3`, new direct dependency), one exchange per call with this package's retries underneath. The SDK posts to a fixed URL and returns the token without its lifetime, so `target.WithOpenAIEndpoint` re-addresses its request and the expiry (`expires_at`, else `expires_in`) is still read from the response here; a token with neither is still refused. A 2xx the SDK refuses is reported as `openai: the token endpoint returned no usable token`.
- `doctor --format json` no longer emits the constant `findings` and `complete` fields. **Breaking (Go API):** removed `core.IdPAuthorizedRoleClaim`, `TrustCondition.IsPattern` and `HonoursWildcards`, `TrustPolicy.SubjectConditions` and `AudienceConditions` (used only by the removed `--explain`).
- The CLI now prints an error's details (the remediation `hint`, `note` and the like) under the `Error:` line, one `  key: value` per line in key order; exit codes and the error line itself are unchanged. Added `core.DetailsOf` to collect them from an error chain. **Breaking (Go API):** removed `CloudAuthError.WithResource` and `CloudAuthError.WithOperation` and the `Operation`, `ResourceType` and `ResourceID` fields, which nothing read.
- The integration harness verifier and the runtime matrix test are now a separate Go module at `test/harness` (with a `replace` to this repository), so they no longer count as part of the SDK module. Build it with `go build -C test/harness ./verifier`.
- **Breaking:** removed the HashiCorp Vault provider: the `provider/vault` package, the `vault_broker` spec type, the `vault` value of `setup --source`, `examples/vault-jwt-auth.json`, and the `core.Vault` cloud constant (so `core.ParseCloud("vault")` is now an error). `cloud-auth version` and `providers` list four providers: aws, gcp, azure, anthropic.
- **Breaking:** removed the `audit` command and `doctor --explain`. `doctor` keeps runtime detection and the preflight checks; its `--format json` document no longer carries `trust` or `trust_error`, and `findings` is always `[]` and `complete` always `true`. Subject-breadth scoring in `setup` and `validate`, and `validate`'s trust-policy drift check, are unchanged. The remediation on a refused `validate --include-token-test` now points at `cloud-auth doctor`.
- **Breaking (Go API):** removed with them, from `core`: `TrustRecord`, `InventorySource`, `BuildInventory`, `GapRecord`, `NamespaceState` and its `NamespaceLive`/`NamespaceNotOurs`/`NamespaceUnregistered`/`NamespaceUnknown` values, `LivenessResult`, `NamespaceResolver`, `ResolveLiveness`, `IsSharedIssuer`, `NamespaceFromSubject`, `IsRenameFragile`, `Finding`, `ExplainInput` and `Explain`; from `source`: `GitHubNamespaceResolver`, `NewGitHubNamespaceResolver`, `GitHubNamespaceOption`, `WithGitHubAPI`, `WithGitHubNamespaceHTTPClient`, `WithGitHubToken` and `WithOurGitHubOwners`; from the AWS, GCP and Azure providers: `Provider.InventoryCloud` and `Provider.ListTrustRecords`, plus the client methods only they called, `gcp.WorkloadIdentityClient.ListWorkloadIdentityPools` and `azure.ARMClient.ListManagedIdentities`. Also removed, unused: `source.WithAWSLogger` (the fallback warnings go to `slog.Default()`), `gcp.WithHTTPClient`, `azure.WithHTTPClient`, `core.DeleteOptions.Confirm`, `core.Plan` and `core.PlannedAction`.
- **Breaking (Go API):** removed Vault mount tuning (`vault.AuthMethodConfig`, `AuthMethod.Config`; `VaultClient.EnableAuthMethod` loses its config parameter); `anthropic.Client.ListRules` loses its issuer filter; removed write-only fields `azure.Application.FederatedCredentials` and `IdentifierUris`, `azure.ServicePrincipal.ObjectID` and `DisplayName`, `azure.ManagedIdentity.TenantID` and `Location`, `aws.Role.Description` and `MaxSessionDuration`, `aws.OIDCProvider.ThumbprintList` and `Tags`. Added `core.NewExistsCheck`.
- The integration harness now validates plan targets with the SDK's own rules when the plan loads, and no longer accepts the `pool` / `provider` aliases for `workload_identity_pool`.
- **Breaking (Go API):** in `core`, `FindingSeverity` and `FindingInfo`/`FindingWarning`/`FindingCritical` are merged into `Severity` (`SeverityInfo`/`SeverityWarning`/`SeverityCritical`): `Finding.Severity` is now a `Severity` that marshals as the same `"severity"` string, `Finding.SeverityText` is removed, `TrustRecord.Severity()` returns `Severity`, and ordering goes through `Severity.Rank()`. Removed the never-read `ExplainInput.SourceCloud` and `ValidateOptions.CheckIDs`, `GetLifecycleProviderFromRegistry` (use `DefaultRegistry.GetLifecycleProvider`), `K8sSubjectFormat` (use `K8sSubject()`), `ErrAuth` (use `Categorize(err, ErrCategoryAuth, false)`) and `CloudAuthError.WithRetryable` (set `Retryable`).
- **Breaking (Go API):** removed `aws.IAMClient.TagRole`, `source.CredentialSource`, and `GrantedPolicies` on the GCP and Azure providers (all unused; only AWS wires a granted-policy source into `validate`). `gcp.IAMPolicy` fields are reordered, which only affects unkeyed struct literals. The GCP and Azure resource structs now carry JSON tags and marshal with the API's camelCase keys.
- Added `config.Target.Build`, and in `core`: `MustRegister`, `LifecycleCapabilities`, `DryRunOutputs`, `GapRecord`, `NewCheckFunc`, `Slug` and the Kubernetes spec helpers `K8sSubject`, `ClusterNameOr`, `CheckK8sTarget`. `Plan.Add` is removed again; providers report only a planned-resource count.
- Two error messages are reworded: the AWS projected-token parse error and the Anthropic empty-token error. Anthropic admin-API encode, build, decode and read errors now carry an `anthropic admin api:` prefix, and a failed response read is reported instead of ignored.
- Internal packages `statetest`, `k8stoken` and `cache` are folded into `state` (as a test), `source` and `adapters`.
- The CLI source moved from the module root to `internal/cli`; `main.go` stays at the root, so the install path and binary are unchanged. Fragmentary test files were merged by subject.
- **Breaking (Go API):** removed the runtime token-generation methods from the control-plane providers (`GenerateAWSRoleAssumptionToken`, `GenerateGCPWorkloadIdentityToken`, `GenerateAzureFederatedToken`, Vault `Generate*Credentials`) with their input/output types, `WithSTSClient`/`WithTokenClient`, and the Vault secrets-engine and token client methods. Use `broker.Exchange` with a `core.Target`; it is the path the CLI uses.
- **Breaking (Go API):** removed `Provider.HasCapability` (use `slices.Contains(p.Capabilities(), c)`), the unimplemented `core.Mechanism` and `core.MechanismManager` interfaces with `DefaultManager.Get`, `core.ErrConflict`/`ErrRateLimit`/`ErrTimeout`, `ListFilter.Tags`, `CapabilityFederationSAML`, `cache.WithFetchTimeout`, `state.WithBackoff`/`WithSleep`, and unused client methods (`gcp` `DeleteServiceAccount`; `azure` `UpdateApplication`, `GetServicePrincipal`, `DeleteServicePrincipal`). `gcp.WithEndpoints` takes one URL.
- **Breaking (Go API):** removed from `core`: `ValidatorRegistry`, `NewValidatorRegistry` and `DefaultValidators` (nothing registered into them; `RunValidation` stays), `StateStore.Exists` and `StateStore.UpdateOwnership` with their implementations on `MemoryStateStore`, `FileStateStore` and `state.Store`, `SecretSink`, `NullSecretSink`, `SecretRef`, `Outputs.SecretRefs` and `SetupOptions.SecretSink`, `Registry.List`, `Registry.Capabilities`, `ErrCategoryConflict`, and the option types `TrustPolicyOption`/`WithTrustPolicySource` and `PermissionsOption`/`WithGrantedPolicySource`: `NewTrustPolicyMatchValidator(issuer, audience, subject, source)` and `NewPermissionsValidator(permissions, source)` take the source as their last argument (nil for none).
- `cloud-auth help` no longer lists every flag; `cloud-auth <command> --help` prints them, and the warnings the tables carried now sit on the flags. Added `core.Plan.Add` and `core.ListFilter.Apply`.
- **Behaviour:** a transient Anthropic exchange failure is retried up to twice by the broker, each time with a freshly minted proof (the exchanger itself still never resends one).
- **Behaviour:** Vault and Azure `Validate` return an error for a record with no identifiers to check, instead of an empty report.
- **Licence:** relicensed from AGPL-3.0 to Apache-2.0.
- **Behaviour:** `delete` with no answer on stdin (closed or empty) exits non-zero instead of printing "Cancelled" and exiting 0. `<command> --help` exits 0. A bad flag exits 1 on every command (it was 2 on `doctor`, `exchange`, `exec` and `init`). `audit` and `doctor` reject an unknown `--format`.
- **Behaviour:** `Manager.Validate` returns an error when no check ran at all (no provider, or a record missing the identifiers its provider validates) instead of an empty report that reads as valid. `Selector.Match(nil)` fails a restrictive selector.
- **Behaviour:** `audit` resolves the organisation of an org-wide GitHub subject (`repo:org/*`), so a deleted organisation behind one is now reported. Owners are looked up through `/users/<name>`, which covers personal accounts. A renamed or transferred repository is reported as such rather than as a lookup error.
- **Behaviour:** the OIDC discovery check fails an `http://` issuer and reports a redirect instead of following it. The Anthropic and OpenAI exchangers refuse a token with no lifetime and return categorized errors.
- New mechanism IDs carry 16 hex characters instead of 8. Existing IDs are unaffected.
- `golang.org/x/sys` is now a direct dependency (previously indirect), for the Windows state-file lock.
- Dependencies upgraded again: AWS SDK v2 1.48.1 (IAM 1.68.1, S3 1.116.1, STS 1.53.1, config 1.33.22), smithy-go 1.28.11, x/oauth2 0.38.0, x/sys 0.50.0, x/crypto 0.59.0, x/net 0.63.0 and transitive.
- Removed the unused Azure managed-identity token minters from `source` (`mintFromIdentityEndpoint`, `mintFromIMDS`); neither was reachable.
- Dependencies upgraded (AWS SDK v2 1.47.8, azcore 1.24.0, x/net 0.62.0 and transitive). GitHub Actions bumped: checkout v7, setup-go v7, setup-python v7, upload-pages-artifact v5, deploy-pages v5, goreleaser-action v7.3.0, govulncheck v1.9.0, mkdocs-material 9.8.1. Go 1.27.3, golangci-lint v2.15.0 and gosec v2.30.0 were already the latest.
- **Breaking:** unknown keys in a federation config or a mechanism spec file are now errors. A misspelled `source:` or `impersonate_service_account:` was previously dropped silently.
- **Breaking:** `validate` fails when the live trust is wider than what setup recorded, including a wildcard that merely covers the recorded subject (`repo:org/repo:*` over a pinned ref). Re-run setup with the wildcard as the subject if it is intended.
- **Breaking:** a subject with a wildcard in the owner segment (`repo:*`, `repo:*/*:*`, `repo:myorg*/…`, `project_path:*:…`) is critical breadth and needs `allow_unscoped_subject` with `unscoped_justification`, whether it comes from flags, a spec file or the SDK. The opt-in is now also read from the spec file.
- **Breaking:** `exchange --format json` for GCP, Azure, Anthropic and OpenAI targets prints `{"cloud","access_token","expiry"}` instead of an empty AWS `credential_process` document. `--format credential-process` is refused for non-AWS targets, and an unknown `--format` is an error.
- **Breaking (SDK):** `Manager.Setup` returns a `*core.StateSaveError` together with the outputs when the resources were created but the state record could not be written. `setup` prints the outputs and exits non-zero.
- Setup refuses to reuse an existing resource that differs from the spec, instead of reporting success: a GCP pool provider (issuer, audiences, condition), an Azure federated credential of the same name, an Anthropic rule of the same name, an AWS OIDC provider that lacks the audience. `--force` reuses it unchanged where that applied before.
- Azure: an application is adopted by display name only if cloud-auth created it (tag `managed-by:cloud-auth`); otherwise pass `--app-id` or `--force`. Applications created by earlier versions are untagged.
- GCP: `service_account_roles` are reported as instructions to grant, not recorded as expected; cloud-auth never granted them, so `validate` could only fail.
- Vault: setup and delete refuse to run when `VAULT_ADDR` differs from the mechanism's `vault_address`.
- The Anthropic exchanger makes one attempt and no transport retry: the assertion is single-use.

### Fixed
- Rollback reports what it could not undo: Azure returns a `RollbackError` naming the application or identity a failed cleanup left behind, and a failed Vault setup on a pre-existing mount now removes the role it added (or restores the one it replaced) and names the auth config it overwrote.
- File state store: a removed state file is an empty store (stale in-memory records are no longer written back), a symlinked state path is written through rather than replaced, waiting for the lock honours the context, and Windows now takes a real cross-process lock. The S3 store no longer reads a missing bucket as an empty store.
- A cancelled first call no longer poisons later ones: provider credential resolution and the AWS source's SDK config do not cache a failure caused by the caller's own context, and the GCP token source is no longer bound to the first caller's context.
- Azure paging refuses a `nextLink` on another host before sending the bearer token; Azure and Anthropic listings are capped at 1000 pages. Responses from STS, metadata and Kubernetes endpoints are read with a 1 MiB bound.
- JWTs with a fractional `exp` parse. The EC2 runtime subject is the instance profile ARN, not the raw `iam/info` body. Exhausted retries report the last HTTP status instead of "status 0". Categorized errors no longer print their message twice; `WithDetail` on a literal `CloudAuthError` no longer panics.
- `describe` accepts `--state` before or after the ID. `setup` and `describe` print outputs and resources in key order. `version` lists the anthropic provider.
- `delete` no longer removes resources it did not create. AWS: a pre-existing role gets its previous trust policy back and is kept, and an OIDC provider is deleted only if this mechanism created it and no other role trusts it. GCP: only this mechanism's member is removed, and the pool only when this mechanism created it and it is empty. Vault: the auth mount is disabled only when no other role is on it. State records from earlier versions carry no ownership markers; AWS falls back to the `managed-by` tag and refuses an untagged role.
- `delete` no longer reports success while the trust stays live: Azure managed-identity credentials are now deleted, Vault role and policy deletion errors are returned, and a GCP 403 whose message contained "404" is no longer read as "already gone".
- Azure: a failed managed-identity lookup is an error, not "absent"; role assignments setup created are recorded and removed on delete; the managed-identity path no longer needs Graph or panics without ARM.
- Rollback after a failed setup runs on its own context, detaches before deleting an AWS role, restores a pre-existing role, and covers the GCP service-account step and a Vault mount enabled by the run.
- `validate` reads AWS trust policies per statement (an audience-only statement or a `StringNotEquals` subject is reported as open) and compares the whole GCP attribute condition.
- Vault spec files: nested `jwt_config`, `jwt_role`, `aws_config` and `aws_role` fields were dropped when loaded through the CLI (missing YAML tags).
- `Retry-After` is capped at the documented 5s; the credential cache honours its error back-off inside the refresh window; the file state store refuses a newer schema instead of downgrading it; the clock-skew check accounts for a cached response's `Age`; Anthropic Admin API error bodies are redacted and capped; request paths are escaped or validated (GCP, Vault); `Manager.Delete` deletes the stored record, not the caller's copy; a re-run of an Anthropic setup keeps the first run's ownership.
- `CLOUD_AUTH_AWS_PROOF=auto` never fell back to SigV4 in the common case. IAM authorizes `sts:GetWebIdentityToken` before the outbound-federation feature check, so a role without that permission receives `AccessDenied` even in an account where the feature is disabled, and `auto` treated `AccessDenied` as "do not fall back". Found by the first live Lambda harness run. `auto` now falls back on `AccessDenied` as well, with a once-per-process warning naming both possible causes; other STS errors are still surfaced; `oidc` still refuses.
- Harness: SigV4 matrix rows pin `aws_proof: sigv4` so they test the SigV4 trust they name regardless of account state; the verifier rebuilds its exchanger per case to honour the pin.

### Changed
- SigV4 `GetCallerIdentity` is now explicitly the legacy AWS proof; `sts:GetWebIdentityToken` (outbound identity federation) is the standard. Nothing is removed: `auto` still falls back when the account has outbound federation disabled, but it logs a warning once per process; `doctor` names the legacy path even when GCP accepts it; `setup --type gcp-wif --provider-type aws` prints a note recommending `oidc`; `cloud-auth audit` marks aws-type pool providers `legacy_proof` and counts them. Pin `CLOUD_AUTH_AWS_PROOF=sigv4` to keep the legacy path deliberately and silence the warning.

### Added (validation)
- Three `validate` checks that the README had advertised but did not exist. **OIDC provider configuration** fetches the issuer's discovery document, requires its `issuer` to match the trust exactly, and fetches a non-empty JWKS (keys without `kid` are flagged). **Clock skew** compares the local clock with the `Date` header of the discovery endpoint and fails beyond the target's tolerance (30 s Anthropic, 5 min clouds); skipped without a remote time source. **Token acquisition** (`--include-token-test`, previously accepted and ignored) detects the local runtime, mints a proof, and exchanges it at the target built from the mechanism's recorded ids; skipped off-workload, failed on refusal. All four OIDC-capable providers (AWS, GCP, Azure, Anthropic) run the first two always and the third on request. `core.DefaultValidationHTTPClient` lets tests and embedders redirect the probes.

### Fixed (documentation)
- Audited every documentation claim against the source. Corrected: the SigV4 proof is accepted by GCP only (the matrix and proof table said AWS too); EKS Pod Identity is refused, not "unaffected"; `k8s-federation` targets AWS, GCP or Azure; Quick Start Example 2 lacked the required `--attribute-condition` and `--attribute-scope`; `CLOUD_AUTH_AWS_PROOF` does not override a config-file key and `CLOUD_AUTH_REFRESH_BUFFER` is consumed by library adapters only; the "common options" apply to control-plane commands only and `--force` means different things on `setup` and `delete`; `init` prints Terraform; there is no `env` command; `VAULT_NAMESPACE` was missing. SDK pages: detection order is GitHub Actions first; `NewFileStateStore` takes an explicit path (`DefaultStateStorePath()`); `StateStore` has six methods; nine error categories, not six; `MarshalJSON` yields a redacted string; liveness states are `live-and-ours` / `live-but-not-ours`; Anthropic has no inventory source; the extension rules are in code, not in Decisions; `AWSTarget.DurationSeconds` and the bare WIF pool form were undocumented. `broker.New`'s doc comment named the wrong detection order. Validation table: OIDC-discovery, token-acquisition and clock-skew checks were listed as implemented but do not exist (`--include-token-test` is accepted and ignored), and Azure permission checks are not implemented; a missing `GOOGLE_CLOUD_PROJECT` fails the audit source rather than producing a gap row; `audit` has no `--state`; the extensibility section showed a `TokenProvider` interface that does not exist; the repository tree omitted `state/`; `--source` and `--app-id` help were incomplete. Harness docs: `LAMBDA=1` adds a Lambda alongside the EC2 rather than replacing it, there is no CI teardown job, GCP targets have no probe yet, and the smoke workflow reads a repository variable, not a secret.
- JSON Schema for the runtime config now covers `scope` and `session_name`, so the README example validates against it. (The config file resolves AWS, GCP and Azure targets only; Anthropic and OpenAI targets are passed by flags.)
- `setup --type azure-federated --identity-type managed_identity` (the spelling the help text advertises) is now accepted alongside `managed-identity` and `mi`.

### Fixed (harness)
- Stage2 preflight demanded `run_id` in tfvars although the driver passes it as `-var`, so stage2 could never start.
- Service-account annotations were applied before the account existed, so no runtime got its federation wiring.
- Pods lacked RBAC to re-mint their projected token via TokenRequest, which AKS → GCP needs.
- Azure targets carried no `scope`; the verifier now uses the ARM scope the harness grants Reader on.
- `verify.sh` read a `.passed` key that never existed: every case printed FAIL and no failure was counted.
- Teardown deleted hand-written facts files and the stage2 tfvars a destroy retry needs.

### Fixed

- **`audit` reported 65 false criticals in one tenant.** ARM returns managed
  identity ids with `/resourcegroups/` in lower case; the resource-group parser
  was case-sensitive, so every identity became a gap record — and gap records
  were then scored as "critical, no subject condition", overwriting the
  explanation of what could not be read. Gaps are no longer scored.
- **`audit` called a private GitHub repository "unregistered — anyone can
  register it".** GitHub answers 404 for a private repository the caller cannot
  see, so an unauthenticated 404 is now reported as not visible; the land-grab
  verdict requires `GITHUB_TOKEN`.
- **AWS on a laptop with no region configured.** The SDK probes IMDS for a
  region before applying a default and an unreachable IMDS aborted every AWS
  call. IAM is global, so the client now defaults to `us-east-1`. Credentials
  are resolved at client construction, so `setup --dry-run` without credentials
  degrades to "plan a create" by design rather than by the accident of the
  earlier failure.
- **Live `setup` → `validate` → `delete` on all three clouds, found by running
  it.** AWS: a re-run tried to re-create the OIDC provider (IAM returns the URL
  without its scheme, the comparison was scheme-sensitive) and got
  `EntityAlreadyExists`. GCP: the Compute default service account
  (`<number>-compute@developer.gserviceaccount.com`) was rejected as an invalid
  email; a single-subject impersonation binding was built as `principalSet://`,
  which IAM refuses — it is `principal://`; a refused binding left the pool
  and provider this run had just created; and `delete` left the
  `workloadIdentityUser` member on the service account after the pool was gone. Azure: every run created another app
  registration of the same display name, and the first run's cleanup left the
  second behind; the federated credential and service principal are now found
  on a re-run rather than created. The lifecycle test now asserts a re-run
  lands on the same resources.
- **`doctor` exited 0 after a failed preflight.** `doctor && deploy` proceeded
  off-cloud. A failed check now exits as a validation failure, in both text and
  `--format json`.

### Changed

- Dependencies upgraded (AWS SDK v2 1.47, azidentity 1.15, x/oauth2 0.37 and
  the rest); CI's golangci-lint pinned to v2.15.0, which reads Go 1.27.3 export
  data.

## [0.1.0] - 2026-08-29

First tagged release. Before this, `go install …@latest` resolved to a
pseudo-version of an unreleased `main`.

### Added

- **AWS IAM outbound identity federation.** `sts:GetWebIdentityToken` mints an
  RS256 JWT asserting the calling principal, which closes the EC2/ECS/Lambda →
  Azure gap: those runtimes previously had only a SigV4 proof, which GCP's STS
  accepts and Entra does not. Selected with `CLOUD_AUTH_AWS_PROOF`
  (`auto` | `oidc` | `sigv4`) or `source.WithAWSProof`.
- **Control-plane clients for GCP, Azure and Vault.** All four providers now
  reach their service on a real run. Each enforces its cloud's documented
  constraints before the call rather than discovering them from a refusal:
  GCP's attribute-mapping limits, Azure's 20-credential cap, no-wildcards rule
  and creation throttle, Vault's address and token requirements.
- **`k8s-federation` for `--target-cloud aws`.** A Kubernetes ServiceAccount
  federated to AWS is an OIDC role trust with subject
  `system:serviceaccount:<ns>:<name>`, so it translates and delegates rather
  than reimplementing.
- **Audit records** for every operation that issues a credential or changes a
  trust relationship — `exchange`, `credential-process`, `exec`, `setup`,
  `delete` — one JSON line per operation on stderr, on both the success and
  failure paths.
- **Structured diagnostics** via `log/slog`, on stderr, raised by `--verbose`.
- Build matrix covering Windows, so the non-Unix state-lock path is compiled.
- `CONTRIBUTING.md`, `SECURITY.md` and this changelog.

### Changed

- **stdout now carries only results.** Diagnostics, warnings, the delete
  confirmation prompt and audit records moved to stderr, so `--output json` and
  `--format json` stay machine-readable whatever else a run has to say.
- Go 1.27.0, and every dependency updated.
- `validate` and `delete` accept `-v` / `--verbose`, which the README had
  documented but neither parsed.
- `cloud-auth version` reports the real build, set at release time. It
  previously printed a hardcoded `0.2.0` from every binary ever built.
- CI lint is pinned and no longer advisory; `gofmt`, `go mod tidy` and a plain
  `go vet` are enforced; the gosec action is pinned.

### Fixed

- **`cloud-auth doctor` with no arguments segfaulted** — the tool's most common
  invocation. `core.Target` is an interface and an untyped nil has no method
  table. Fixed with a typed zero rather than nil checks at the call sites.
- **`list --output json` emitted prose** when there were no mechanisms, so the
  case a script is most likely to hit was the one that did not produce JSON. The
  table separator was 100 NUL bytes rather than a rule.
- **`internal/redact` had a data race.** `Scrub` released its lock and then
  ranged over the array `AddSecret` sorts in place — which could move a
  registered secret past the cursor, so it reached the output unredacted.
- **Pagination was nondeterministic in both state stores**, since both ranged a
  map before slicing, and an offset past the end returned the full list instead
  of nothing.
- `AADSTS70021` (Entra propagation) is now retried, and only it: the codes are
  prefixes of one another, so a substring match also caught `AADSTS700213` — a
  genuinely wrong subject, which must fail immediately.
- `CreateRole` rejects an out-of-range `MaxSessionDuration` instead of
  truncating `int` to `int32`, which turned `2^32+3600` into a silent 3600.
- Azure `isNotFoundError` checks the typed error, so a 403 no longer reads as
  absence.

### Removed

- **Cloudflare provider.** Cloudflare Access has no workload identity
  federation — only service tokens and mTLS, which are shared secrets. Shipping
  that under this project's banner would have been the opposite of the point.
- `source/azure.go`'s `mintManagedIdentityToken`, which had no caller and a doc
  comment claiming two.

### Security

- Documentation corrected where it claimed federation paths the code refuses on
  purpose. The runtime matrix marked `eks-pod-identity` and Azure managed
  identity as working; both return `ErrNonFederatableSource`, and a ✅ against a
  refusal tells the reader a security control is a bug. A test now pins both
  README matrices to the code.
- Headline examples pin the subject instead of using `repo:org/repo:*`.

[Unreleased]: https://github.com/anirudhbiyani/cloud-auth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anirudhbiyani/cloud-auth/releases/tag/v0.1.0
