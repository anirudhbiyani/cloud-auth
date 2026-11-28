# Configuration

### Runtime Configuration File

`exchange`, `exec` and `doctor` accept a declarative config via `--config`;
`config-validate` lints it. Precedence is **code > env > file**, and validation
fails closed — an invalid or ambiguous config is a hard error, never a degraded
fallback.

```yaml
version: 1
source:
  # "auto" (default), a cloud ("aws"), or cloud and sub-runtime ("aws-ec2").
  # A mismatch is a hard error: a host can satisfy more than one probe, so
  # pinning lets an operator refuse any identity but the expected one.
  detect: aws-ec2
refresh:
  buffer: 5m
targets:
  - name: prod-gcp
    cloud: gcp
    audience: //iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/aws-pool/providers/aws-provider
    workload_identity_pool: projects/123/locations/global/workloadIdentityPools/aws-pool
    impersonate_service_account: deployer@my-project.iam.gserviceaccount.com
  - name: prod-azure
    cloud: azure
    tenant: 00000000-0000-0000-0000-000000000000
    client_id: 11111111-1111-1111-1111-111111111111
    scope: https://management.azure.com/.default
  - name: prod-aws
    cloud: aws
    role: arn:aws:iam::123456789012:role/deploy
    session_name: cloud-auth
  - name: claude
    cloud: anthropic
    audience: https://api.anthropic.com
    federation_rule: fdrl_...
    organization: 00000000-0000-0000-0000-000000000000
    service_account_id: svac_...
    workspace: wrkspc_...
  - name: openai
    cloud: openai
    identity_provider: <workload identity provider id>
    service_account_id: <service account id>
```

The optional `scope` (Azure) and `session_name` (AWS) keys shown above are
accepted by the loader. A JSON Schema for editor completion and CI linting lives at
[`config/cloud-auth.schema.json`](https://github.com/anirudhbiyani/cloud-auth/blob/main/config/cloud-auth.schema.json).

### Environment Variables

Configure cloud provider credentials using standard environment variables:

#### AWS
```bash
AWS_ACCESS_KEY_ID          # Static access key
AWS_SECRET_ACCESS_KEY      # Static secret key
AWS_SESSION_TOKEN          # Session token (optional)
AWS_REGION                 # Default region
AWS_PROFILE                # Named profile
```

#### GCP
```bash
GOOGLE_APPLICATION_CREDENTIALS  # Path to service account JSON
GOOGLE_CLOUD_PROJECT            # Default project ID
```

#### Azure
```bash
AZURE_CLIENT_ID            # Application client ID
AZURE_TENANT_ID            # Azure AD tenant ID
AZURE_CLIENT_SECRET        # Client secret
AZURE_SUBSCRIPTION_ID      # Subscription ID
```

#### Vault
```bash
VAULT_ADDR                 # Vault server address
VAULT_TOKEN                # Vault token
VAULT_NAMESPACE            # Vault Enterprise namespace (optional)
```

#### cloud-auth runtime

```bash
CLOUD_AUTH_AWS_PROOF       # auto | oidc | sigv4 (see AWS proof selection); read by the
                           # AWS source directly, no config-file equivalent
```

These override the config file (env > file):

```bash
CLOUD_AUTH_SOURCE_DETECT   # auto, a cloud, or a cloud and sub-runtime
CLOUD_AUTH_REFRESH_BUFFER  # credential refresh lead time, e.g. 5m; parsed and validated,
                           # consumed by library users via adapters (the CLI commands
                           # do not cache credentials)
```

`source.detect` accepts `auto`, one of `github` / `aws` / `gcp` / `azure`, or a
source plus a known sub-runtime. Note that the **source** set is not the
**target** set: a workload can be a GitHub Actions job and obtain AWS
credentials, but nothing obtains "GitHub credentials".

| Cloud | Sub-runtimes |
|---|---|
| `github` | `actions` |
| `aws` | `ec2`, `ecs`, `lambda`, `eks-irsa`, `eks-pod-identity` |
| `gcp` | `gce`, `gke`, `cloud-run`, `cloud-functions` |
| `azure` | `vm`, `aks-workload-identity`, `app-service`, `container-apps` |

An unrecognised value is rejected rather than silently defaulted — including a
malformed `aws-`, which is an error and not a synonym for `aws`.

