<p align="center">
  <h1 align="center">☁️ cloud-auth</h1>
  <p align="center">
    <strong>Unified Cross-Cloud Authentication Lifecycle Management</strong>
  </p>
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/anirudhbiyani/cloud-auth"><img src="https://pkg.go.dev/badge/github.com/anirudhbiyani/cloud-auth.svg" alt="Go Reference"></a>
  <a href="https://goreportcard.com/report/github.com/anirudhbiyani/cloud-auth"><img src="https://goreportcard.com/badge/github.com/anirudhbiyani/cloud-auth" alt="Go Report Card"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Go-1.27.4+-00ADD8?logo=go&logoColor=white" alt="Go Version">
</p>

<p align="center">
  <a href="https://anirudhbiyani.com/cloud-auth/"><strong>📚 Documentation</strong></a> •
  <a href="#install">Install</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#commands">Commands</a> •
  <a href="#go-library">Go library</a>
</p>

---

**cloud-auth** is a Go library and CLI for workload identity federation. It sets up, validates and uses the trust that lets a workload in one place (AWS, GCP, Azure, Kubernetes, GitHub Actions) reach another (AWS, GCP, Azure, Anthropic, OpenAI) with no long-lived credentials.

- **Control plane**: `setup`, `validate` and `delete` create and manage the trust on AWS, GCP, Azure and Anthropic, with `--dry-run`, ownership tracking and rollback on failure.
- **Runtime**: `exchange` and `exec` detect where the workload runs, mint its native proof and swap it for short-lived credentials at AWS, GCP, Azure, Anthropic or OpenAI. `doctor` explains why an exchange would be refused.
- **Callers**: a VM, a pod or a function on any of the three clouds, or a CI job.
  - AWS: EC2, ECS, Lambda, EKS (IRSA and Pod Identity)
  - GCP: Compute Engine, GKE, Cloud Run, Cloud Functions
  - Azure: VMs and scale sets, App Service, Functions, Container Apps (managed identity, with a [dedicated audience](https://anirudhbiyani.com/cloud-auth/runtime/matrix/#azure-managed-identity)), AKS Workload Identity
  - GitHub Actions
- **Go SDK**: the same exchange is one call, `broker.New().Exchange(ctx, target)`, and `adapters` keeps the result fresh inside the AWS, GCP, Azure, Anthropic and OpenAI SDKs.

## Install

```bash
go install -tags grpcnotrace github.com/anirudhbiyani/cloud-auth@latest   # CLI
go get github.com/anirudhbiyani/cloud-auth              # library
```

cloud-auth is installed from source; no pre-built binaries are published. You need Go 1.27.4 or newer, and the first build takes a minute or so because it compiles the cloud vendors' SDKs. Pin a release with `@v<version>` in place of `@latest`. The `grpcnotrace` tag is optional but cuts the binary from about 56 MB to about 38 MB: it drops gRPC's debug tracing, which cloud-auth does not use and which otherwise stops the linker pruning unused SDK code.

## Quick start

Let GitHub Actions deploy to AWS without static credentials:

```bash
cloud-auth setup --type aws-oidc \
  --role-name github-deploy-role \
  --account-id 123456789012 \
  --oidc-url https://token.actions.githubusercontent.com \
  --subject "repo:myorg/myrepo:ref:refs/heads/main" \
  --source github \
  --policy-arns arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
```

Add `--dry-run` to preview the plan. It changes nothing and needs no cloud credentials; if credentials are available it reads live state (existing roles and OIDC providers) to make the plan accurate. Then, from the workload:

```bash
# Check the exchange would work, and see why if not
cloud-auth doctor --to aws --role arn:aws:iam::123456789012:role/github-deploy-role

# Run a command with short-lived credentials injected
cloud-auth exec --to aws --role arn:aws:iam::123456789012:role/github-deploy-role -- aws s3 ls
```

More examples (AWS → GCP, Kubernetes → AWS) are in the [quick start](https://anirudhbiyani.com/cloud-auth/getting-started/quickstart/).

## Commands

| Command | What it does |
|---------|--------------|
| `setup` / `validate` / `delete` | Create, check and remove a federation mechanism |
| `list` / `describe` | Show what cloud-auth manages, from local or S3 state |
| `doctor` | Detect the runtime and preflight a target |
| `exchange` / `exec` | Obtain short-lived credentials, or run a command with them |
| `credential-process` | Emit AWS `credential_process` JSON for zero-code SDK use |
| `init` | Print the target-side trust as Terraform and CLI; applies nothing |
| `config-validate` | Lint a federation config file |
| `providers` / `version` | List the control-plane providers and build information |

Run `cloud-auth <command> --help` for flags. Errors print a remediation hint underneath when one is known. Full reference: [CLI](https://anirudhbiyani.com/cloud-auth/getting-started/cli/).

## Go library

```go
import (
    "github.com/anirudhbiyani/cloud-auth/broker"
    "github.com/anirudhbiyani/cloud-auth/core"
)

// Detect the runtime, mint its proof, exchange it for AWS credentials.
creds, runtime, err := broker.New().Exchange(ctx, core.AWSTarget{
    RoleARN: "arn:aws:iam::123456789012:role/github-deploy-role",
})
```

The target can be `core.AWSTarget`, `core.GCPTarget`, `core.AzureTarget`, `core.AnthropicTarget` or `core.OpenAITarget`. A long-running program wraps the exchange in an adapter instead, which caches the credentials and refreshes them before they expire: `adapters.NewAWS`, `NewGCP` and `NewAzure` for the cloud SDKs, `adapters.NewBearer` for the Anthropic and OpenAI SDKs.

The [SDK guide](https://anirudhbiyani.com/cloud-auth/sdk/) covers the runtime exchange, SDK adapters, the control plane (`core.Manager`), errors and extension points. API reference is on [pkg.go.dev](https://pkg.go.dev/github.com/anirudhbiyani/cloud-auth).

## Documentation

| Topic | Page |
|-------|------|
| Which runtimes can reach which targets | [Federation matrix](https://anirudhbiyani.com/cloud-auth/runtime/matrix/) |
| Anthropic and OpenAI targets | [AI platforms](https://anirudhbiyani.com/cloud-auth/runtime/ai-platforms/) |
| Mechanism types and their flags | [Mechanisms](https://anirudhbiyani.com/cloud-auth/control-plane/mechanisms/) |
| Validation checks, drift and subject breadth | [Validation](https://anirudhbiyani.com/cloud-auth/control-plane/validation/) |
| Local and shared (S3) state | [State](https://anirudhbiyani.com/cloud-auth/control-plane/state/) |
| Config file and environment variables | [Configuration](https://anirudhbiyani.com/cloud-auth/getting-started/configuration/) |
| Design and extension points | [Architecture](https://anirudhbiyani.com/cloud-auth/design/architecture/) |

## Stability

cloud-auth is pre-1.0: the Go API may change in a minor release, and every breaking change is marked **Breaking** in [CHANGELOG.md](CHANGELOG.md). The runtime packages (`core`, `broker`, `source`, `target`, `adapters`) are intended to stabilise first. Upgrade notes are on the [installation page](https://anirudhbiyani.com/cloud-auth/getting-started/installation/#upgrading).

## Contributing

Contributions are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first (DCO sign-off; tests and lint must pass). The integration harness under `test/harness` is a separate Go module, so run its tests with `go test -C test/harness ./...`. Report security issues privately, per [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
