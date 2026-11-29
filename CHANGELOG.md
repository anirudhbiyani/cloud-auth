# Changelog

While the major version is 0, the Go API may change in a minor release. Full detail is in the git history.

## [Unreleased]

- **Added:** Azure VMs, App Service, Functions and Container Apps, and EKS Pod Identity, as callers; Anthropic and OpenAI as targets, with auto-refreshing tokens (`adapters.NewBearer`); CLI errors print remediation hints.
- **Changed:** cloud and platform calls go through the vendors' SDKs and established libraries in place of hand-written clients; licence is Apache-2.0; the integration harness is its own Go module; no pre-built binaries are published (install with `go install`).
- **Breaking:** removed the Vault provider, the `audit` command and `doctor --explain`, and a large part of the unused exported Go API in `core` and the providers.

## [0.1.0] - 2026-08-29

First tagged release: control-plane `setup`, `validate` and `delete` for AWS, GCP, Azure and Vault, and the runtime `doctor`, `exchange` and `exec` commands.

[Unreleased]: https://github.com/anirudhbiyani/cloud-auth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anirudhbiyani/cloud-auth/releases/tag/v0.1.0
