## 🏗️ Architecture

```
cloud-auth/
├── main.go                    # Entry point only, at the module root so
│                              #   `go install github.com/anirudhbiyani/cloud-auth@latest` works
├── internal/cli/              # The cloud-auth command
│   ├── cli.go                 #   Main, exit codes, diagnostics to stderr
│   ├── controlplane.go        #   setup/validate/delete/list + argv dispatch
│   ├── runtime.go             #   doctor/exchange/exec/config-validate
│   ├── diagnose.go            #   doctor's preflight logic (pure, no I/O)
│   ├── scaffold.go, exec.go, format.go  # init, exec, output shapes
│   └── audit.go               #   one record per credential-issuing or trust-changing operation
├── core/                      # Core domain package (one shared vocabulary)
│   ├── federation.go          # Runtime types (Cloud, Target, SourceToken, Credentials)
│   ├── interfaces.go          # Provider, LifecycleProvider, SourceProvider, Exchanger, sentinel errors
│   ├── types.go               # Control-plane types (MechanismRef, Outputs, etc.)
│   ├── specs.go               # Mechanism specifications
│   ├── manager.go             # Default manager implementation
│   ├── registry.go            # Provider registry
│   ├── state.go               # File state store
│   ├── validation.go          # Validation framework
│   └── errors.go              # Structured errors
├── provider/                  # Control-plane provider implementations
│   ├── aws/                   # AWS IAM, STS, OIDC
│   ├── gcp/                   # GCP Workload Identity
│   ├── azure/                 # Azure AD Federated Credentials
│   └── vault/                 # HashiCorp Vault
├── state/                     # S3 state store (conditional writes) + object-store abstraction
├── source/                    # Runtime: source-identity detection + minting
│   └── aws_outbound.go        #   sts:GetWebIdentityToken OIDC proof (AWS → Azure)
├── target/                    # Runtime: target STS exchangers
├── adapters/                  # Runtime: SDK-native credential adapters
├── broker/                    # Runtime: detect→mint→exchange orchestrator
├── config/                    # Runtime: declarative federation config + JSON Schema
├── internal/                  # cli, imds, jwt, k8stoken, cache, audit, httpx, redact, statetest, apidoc
├── test/                      # Cloud integration harness (OpenTofu) + build-tagged tests
├── docs/                      # MkDocs site; design/ holds baseline + decisions; internal/ is planning history
└── examples/                  # Example spec files
```

### Core Concepts

| Concept | Description |
|---------|-------------|
| **Provider** | A cloud service or identity provider (AWS, GCP, GitHub) |
| **Mechanism** | A configured cross-cloud authentication relationship |
| **Spec** | Declarative configuration for a mechanism |
| **Ref** | Stable reference to a created mechanism instance |
| **StateStore** | Tracks created resources for lifecycle management |

### Extensibility

Add a runtime by implementing `SourceProvider` or `Exchanger`, and a control
plane by implementing `LifecycleProvider` (all in `core`):

```go
// Runtime extension points: a source that proves who the workload is,
// and an exchanger that turns that proof into a target's credentials.
type SourceProvider interface {
    Detect(ctx context.Context) (*Runtime, error)
    Mint(ctx context.Context, audience string) (*SourceToken, error)
}
type Exchanger interface {
    Exchange(ctx context.Context, tok *SourceToken, target Target) (*Credentials, error)
}

// Provider identifies a control plane and what it supports.
type Provider interface {
    Name() Cloud
    Capabilities() []Capability
}

// LifecycleProvider for full lifecycle management
type LifecycleProvider interface {
    Provider
    Setup(ctx context.Context, spec MechanismSpec, opts SetupOptions) (*Outputs, error)
    Validate(ctx context.Context, ref MechanismRef, opts ValidateOptions) (*ValidationReport, error)
    Delete(ctx context.Context, ref MechanismRef, opts DeleteOptions) error
}
```

Register providers using `init()`:
```go
func init() {
    core.Register(&MyProvider{})
}
```
