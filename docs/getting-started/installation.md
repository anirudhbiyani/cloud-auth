## 📦 Installation

### CLI

**Using Go:**
```bash
go install -tags grpcnotrace github.com/anirudhbiyani/cloud-auth@latest
```

This needs Go 1.27.4 or newer. No pre-built binaries are published: the CLI links
the cloud vendors' SDKs, so it is built on your machine, and the Go checksum
database verifies the module it is built from. Pin a release with `@v<version>`
in place of `@latest`. The first build takes a minute or so.

The `grpcnotrace` tag is optional but cuts the binary from about 56 MB to about
38 MB. It drops gRPC's debug tracing, which cloud-auth does not use and which
otherwise stops the linker pruning unused SDK code. If you import the library
into your own program, build that program with the same tag.

**From Source:**
```bash
git clone https://github.com/anirudhbiyani/cloud-auth.git
cd cloud-auth
go build -tags grpcnotrace -o cloud-auth .
```

### Library

```bash
go get github.com/anirudhbiyani/cloud-auth
```

### Upgrading

Upgrading from a build before the first tagged release:

- **State records carry no ownership markers.** `delete` on an AWS mechanism falls back to the `managed-by=cloud-auth` role tag and refuses an untagged role; re-run `setup` to record ownership, or delete the role by hand.
- **Azure applications created earlier are untagged.** Setup adopts an application by display name only if it carries the `managed-by:cloud-auth` tag, so pass `--app-id` (or `--force`) once.
- **Config and spec files are parsed strictly.** A misspelled or unknown key is now an error; run `cloud-auth config-validate` before deploying.
- **`validate` is strict about drift.** A live trust wider than the recorded subject fails; re-run `setup` with the wider subject if it is intended.
- **The providers under `provider/` no longer mint tokens.** Their `Generate*` methods and STS/token clients are removed; call `broker.Exchange` (or `source` + `target` directly) instead. `Provider.HasCapability` is gone too: use `slices.Contains(p.Capabilities(), c)`.
- **GCP `service_account_roles` are not granted by setup.** It prints the `gcloud` command for each role; the provider has no project-IAM client and does not rewrite project policy.
