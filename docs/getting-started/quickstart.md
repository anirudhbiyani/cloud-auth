## 🚀 Quick Start

### Example 1: GitHub Actions → AWS

Enable GitHub Actions workflows to deploy to AWS without static credentials:

```bash
cloud-auth setup --type aws-oidc \
  --role-name github-deploy-role \
  --account-id 123456789012 \
  --oidc-url https://token.actions.githubusercontent.com \
  --subject "repo:myorg/myrepo:ref:refs/heads/main" \
  --source github \
  --policy-arns arn:aws:iam::aws:policy/AmazonS3FullAccess
```

Then in your GitHub Actions workflow:
```yaml
- uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::123456789012:role/github-deploy-role
    aws-region: us-east-1
```

### Example 2: AWS → GCP Cross-Cloud Access

Allow an AWS workload to access GCP resources:

```bash
cloud-auth setup --type gcp-wif \
  --project-id my-gcp-project \
  --project-number 123456789012 \
  --pool-id aws-federation-pool \
  --provider-id aws-provider \
  --provider-type aws \
  --aws-account-id 987654321098 \
  --service-account my-sa@my-gcp-project.iam.gserviceaccount.com \
  --attribute-condition 'attribute.aws_role == "arn:aws:sts::987654321098:assumed-role/my-role"' \
  --attribute-scope 'aws_role/arn:aws:sts::987654321098:assumed-role/my-role' \
  --source aws
```

Both scoping flags are required: without the condition the provider accepts every
identity the issuer mints for, and without the scope every identity in the pool may
impersonate the service account.

### Example 3: Kubernetes → AWS (IRSA)

Enable Kubernetes pods to access AWS services:

```bash
cloud-auth setup --type k8s-federation \
  --cluster-name my-eks-cluster \
  --k8s-namespace default \
  --k8s-sa-name my-app-sa \
  --oidc-url https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E \
  --target-cloud aws \
  --role-name k8s-workload-role \
  --account-id 123456789012 \
  --policy-arns arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
```
