# CLI reference

### CLI Commands

**Control-plane** — establish and manage the trust relationship:

| Command | Description |
|---------|-------------|
| `setup` | Create or update a cross-cloud authentication mechanism |
| `validate` | Validate an existing mechanism configuration |
| `delete` | Delete a mechanism and its resources |
| `list` | List all managed mechanisms |
| `describe` | Show details of a specific mechanism |
| `providers` | List available providers and their capabilities |
| `audit` | Inventory every federated trust, scored and liveness-checked |
| `version` | Show version information |

**Runtime** — obtain short-lived credentials at workload run time, with zero
static secrets. The workload detects its own identity, mints a native proof, and
exchanges it at the target cloud's STS:

| Command | Description |
|---------|-------------|
| `doctor` | Detect the runtime and preflight a target; explains exactly why an exchange would be refused. `--explain` adds a claim-by-claim diff against the target's live trust; `--format json` for CI |
| `exchange` | Obtain short-lived target credentials (`--format env\|json\|credential-process`) |
| `exec` | Mint + exchange, then run a command with the credentials injected (`... -- <cmd>`) |
| `init` | Print the target-side trust scaffold (Terraform + CLI). Print-only; never applies changes |
| `credential-process` | Emit the AWS `credential_process` JSON contract for zero-code SDK integration |
| `config-validate` | Lint a declarative federation config file |

`cloud-auth help` lists the commands; `cloud-auth <command> --help` prints that
command's flags, including the safety notes on the ones that widen a trust.

### Common control-plane options

These apply to `setup`, `validate`, `delete` and `list`. `audit` accepts `--verbose`
only; the runtime commands (`doctor`, `exchange`, `exec`, `credential-process`) have
none of them.

| Option | Description |
|--------|-------------|
| `--dry-run` | Preview changes without applying them (`setup`, `delete`) |
| `--force` | `setup`: proceed despite subject-breadth warnings. `delete`: delete even resources cloud-auth does not own |
| `--state <path>` | Custom state file path |
| `-v, --verbose` | Diagnostic output on **stderr** |

## 📝 Output and audit

**stdout carries results; stderr carries everything else.** A result is the thing
you asked for — a validation report, a credential document, a table of
mechanisms — and something downstream may be parsing it. Diagnostics, warnings,
the delete confirmation prompt and audit records all go to stderr, so
`cloud-auth list --output json | jq .` and `cloud-auth exchange --format json`
stay clean whatever else the run has to say.

`--verbose` raises the diagnostic level; without it a normal run is quiet unless
something is worth saying.

### Audit records

Every operation that **issues a credential** or **changes a trust relationship**
emits exactly one JSON record to stderr, whether it succeeds or fails:

| Operation | Emitted by |
|---|---|
| `exchange` | `cloud-auth exchange` |
| `credential-process` | `cloud-auth credential-process` |
| `exec` | `cloud-auth exec` — written *before* the child runs, since the child may run for hours and replaces this process's exit path |
| `setup` | `cloud-auth setup`, including `--dry-run`, which still reads live state |
| `delete` | `cloud-auth delete` |

```console
$ cloud-auth setup --type aws-oidc ... --dry-run 2> audit.jsonl
$ jq -c '{operation, outcome, mechanism_type, latency_ms}' audit.jsonl
{"operation":"setup","outcome":"success","mechanism_type":"aws_role_trust_oidc","latency_ms":4011}
```

Records carry the source identity, target, role, STS request id, mechanism and
latency — whichever apply to that operation. **Exactly one record per operation,
including on the failure paths**, which are the ones worth reviewing. The `error`
field is redacted before it is written: upstream token endpoints echo request
material into their error descriptions, and the audit log is the one file built
for long-term retention.

Reads — `validate`, `list`, `describe`, `doctor` — do not emit records.

