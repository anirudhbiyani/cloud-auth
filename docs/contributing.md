## 🤝 Contributing

Contributions are welcome! Here's how to get started:

1. **Fork** the repository
2. **Clone** your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/cloud-auth.git
   ```
3. **Create** a feature branch:
   ```bash
   git checkout -b feature/my-feature
   ```
4. **Make** your changes
5. **Test** your changes:
   ```bash
   go test -race ./...
   ```
6. **Lint** your code:
   ```bash
   golangci-lint run
   ```
7. **Sign off** your commits (`git commit -s`) — see [CONTRIBUTING.md](https://github.com/anirudhbiyani/cloud-auth/blob/main/CONTRIBUTING.md)
8. **Submit** a pull request

Read [CONTRIBUTING.md](https://github.com/anirudhbiyani/cloud-auth/blob/main/CONTRIBUTING.md) first: it covers the DCO sign-off, what a
change needs before it can merge, and the handful of things that will fail
review — weakening an architecture test to make a change compile, turning a
skipped validation check into a passing one, or retrying a 4xx.

Found a security issue? Do not open a public issue — see [SECURITY.md](https://github.com/anirudhbiyani/cloud-auth/blob/main/SECURITY.md).

### Development Setup

```bash
# Install dependencies
go mod download

# Run tests
go test -v ./...

# Build
go build -o cloud-auth .

# Run linter
golangci-lint run
```
