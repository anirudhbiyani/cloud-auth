# Changelog

While the major version is 0, the Go API may change in a minor release. Full detail is in the git history.

## [Unreleased]

- **Added:** Azure VMs, App Service, Functions and Container Apps, and EKS Pod Identity, as callers; Anthropic and OpenAI as targets, with auto-refreshing tokens (`adapters.NewBearer`); CLI errors print remediation hints.
- **Changed:** cloud and platform calls go through the vendors' SDKs and established libraries in place of hand-written clients (Microsoft Graph excepted: it is called over the Azure SDK's pipeline, because the Graph SDK alone added over 100 MB); licence is Apache-2.0; the integration harness is its own Go module; no pre-built binaries are published (install with `go install`).
- **Changed:** the Kubernetes TokenRequest call is made with `net/http` instead of client-go, which removes the three `k8s.io` dependencies and about 24 MB from the binary (38 MB with `-tags grpcnotrace`, 56 MB without). A throttled TokenRequest (429) is retried once, after the `Retry-After` the API server sends.
- **Changed:** the documented install adds `-tags grpcnotrace`, which stops gRPC's tracing from blocking the linker's pruning; `providers` rejects stray arguments with exit 1, like every other command.
- **Fixed:** GCP `setup` no longer orphans a pool it created when the caller cancels mid-run; `doctor` prints an exchange advisory for Anthropic and OpenAI targets; AWS `validate` no longer misreads a trust policy whose condition values contain `%` or `+`.
- **Security:** `exchange --format env` single-quotes every value, so a token cannot inject shell when the output is `eval`'d; a refused redirect from a token endpoint is no longer retried, which re-sent the proof; the GCP source refuses a metadata token minted for another audience; GCP control-plane errors are redacted and bounded.
- **Fixed:** exchangers return an error for a nil proof instead of panicking; `Invalidate` discards a refresh already in flight; a cancelled first mint no longer disables the AWS OIDC proof for the life of the process; state stores no longer share `ResourceIDs` maps with callers, and the file store locks beside a symlinked state file's target; service-account names with dots are accepted; AWS `validate` reports every federated principal and GCP `validate` reads single-quoted CEL; deleting a mechanism already absent from S3 state succeeds; `doctor --format json` emits its document on a source-restriction violation; `adapters.AzureProvider` refuses a scope other than its own; a negative `refresh.buffer` is rejected; `providers` lists in name order.
- **Breaking:** removed the Vault provider, the `audit` command and `doctor --explain`, and a large part of the unused exported Go API in `core` and the providers.
- **Breaking:** removed `source.GitHub.Name`, which nothing called and no interface required.

## [0.1.0] - 2026-08-29

First tagged release: control-plane `setup`, `validate` and `delete` for AWS, GCP, Azure and Vault, and the runtime `doctor`, `exchange` and `exec` commands.

[Unreleased]: https://github.com/anirudhbiyani/cloud-auth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anirudhbiyani/cloud-auth/releases/tag/v0.1.0
