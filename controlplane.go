// This file holds the control-plane subcommands — setup, validate, delete, list, describe, providers — and run(), the single argv dispatcher for every subcommand.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/audit"

	// Import providers to register them
	_ "github.com/anirudhbiyani/cloud-auth/provider/anthropic"
	_ "github.com/anirudhbiyani/cloud-auth/provider/aws"
	_ "github.com/anirudhbiyani/cloud-auth/provider/azure"
	_ "github.com/anirudhbiyani/cloud-auth/provider/gcp"
	"github.com/anirudhbiyani/cloud-auth/provider/vault"
)

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}

	// Setup context with signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		cancel()
	}()

	// `<command> --help` printed that command's flags; asking for help is not a failure.
	if err := dispatch(ctx, args[0], args[1:]); !errors.Is(err, flag.ErrHelp) {
		return err
	}
	return nil
}

func dispatch(ctx context.Context, cmd string, cmdArgs []string) error {
	switch cmd {
	case "setup":
		return cmdSetup(ctx, cmdArgs)
	case "validate":
		return cmdValidate(ctx, cmdArgs)
	case "delete":
		return cmdDelete(ctx, cmdArgs)
	case "list":
		return cmdList(ctx, cmdArgs)
	case "describe":
		return cmdDescribe(ctx, cmdArgs)
	case "providers":
		return cmdProviders(ctx, cmdArgs)
	case "audit":
		return cmdAudit(ctx, cmdArgs)
	case "version":
		return cmdVersion()
	// Runtime (data-plane) commands — handlers live in runtime.go.
	case "doctor":
		return cmdDoctor(ctx, cmdArgs)
	case "exec":
		return cmdExec(ctx, cmdArgs)
	case "init":
		return cmdInitStdout(ctx, cmdArgs)
	case "exchange":
		return cmdExchange(ctx, cmdArgs, "env")
	case "credential-process":
		return cmdExchange(ctx, cmdArgs, "credential-process")
	case "config-validate":
		return cmdConfigValidate(cmdArgs)
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command: %s\nRun 'cloud-auth help' for usage", cmd)
	}
}

func printUsage() {
	fmt.Println(`cloud-auth - Cross-cloud authentication lifecycle management

Usage:
  cloud-auth <command> [options]

Control-plane commands (establish trust):
  setup       Create or update a cross-cloud authentication mechanism
  validate    Validate an existing mechanism configuration
  delete      Delete a mechanism and its resources
  list        List all managed mechanisms
  describe    Show details of a specific mechanism
  providers   List available providers and their capabilities
  audit       Inventory every federated trust, scored and liveness-checked

Runtime commands (obtain credentials, zero static secrets):
  doctor              Detect the runtime and preflight a target (--to/--role/... or --config/--target)
                      All runtime commands accept --config/--target; a config's
                      source.detect then restricts which runtime may be used
  exec                Mint+exchange, then run a command with credentials injected (... -- <cmd>)
  init                Print the target-side trust scaffold (Terraform + CLI); never applies changes
  exchange            Obtain short-lived target credentials (--format env|json)
  credential-process  Emit the AWS credential_process JSON contract
  config-validate     Lint a declarative federation config (--config file)

  version     Show version information
  help        Show this help message

Run 'cloud-auth <command> --help' for that command's flags.

Examples:
  # AWS role trusting GitHub Actions
  cloud-auth setup --type aws-oidc \
    --role-name github-deploy-role \
    --account-id 123456789012 \
    --oidc-url https://token.actions.githubusercontent.com \
    --audience sts.amazonaws.com \
    --subject "repo:myorg/myrepo:*" \
    --source github

  # The same from a spec file, previewed first
  cloud-auth setup -f aws-github-oidc.json --dry-run

  # Validate, then delete, a mechanism
  cloud-auth validate --ref <id>
  cloud-auth delete --ref <id> --yes

For more information, visit: https://github.com/anirudhbiyani/cloud-auth`)
}

// CLI options for setup
type setupOpts struct {
	// Input mode
	specFile string

	// Common options
	dryRun    bool
	force     bool
	statePath string
	verbose   bool

	// Mechanism type
	mechType string

	// Common identity options
	source   string
	audience string
	subject  string
	issuer   string

	// Deliberate opt-out of subject scoping, plus the reason it is acceptable.
	allowUnscopedSubject bool
	// requireIdPAuthorizedRole adds the sts:RoleAuthorizedByIdp condition.
	requireIdPAuthorizedRole bool
	unscopedJustification    string

	// GCP pool scoping: who may federate, and who may then impersonate.
	attributeCondition          string
	subjectScope                string
	attributeScope              string
	allowWholePoolImpersonation bool

	// AWS OIDC options
	roleName   string
	accountID  string
	oidcURL    string
	policyARNs string

	// GCP WIF options
	projectID      string
	projectNumber  string
	poolID         string
	providerID     string
	providerType   string
	awsAccountID   string
	serviceAccount string

	// Azure options
	tenantID       string
	identityType   string
	appName        string
	appID          string
	identityName   string
	resourceGroup  string
	subscriptionID string
	credentialName string

	// K8s federation options
	clusterName  string
	k8sNamespace string
	k8sSAName    string
	createK8sSA  bool
	targetCloud  string
}

// newFlagSet returns a FlagSet that reports errors instead of exiting and stays quiet, because this CLI prints its own usage.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parseFlags applies args and rejects leftovers.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := parseOnly(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}
	return nil
}

// parseOnly applies args, printing the command's flags when help is asked for. Every command parses through here, so a bad flag is exit 1 everywhere.
func parseOnly(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Printf("Usage: cloud-auth %s [flags]\n", fs.Name())
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	}
	return err
}

func parseSetupOpts(args []string) (*setupOpts, error) {
	opts := &setupOpts{}
	fs := newFlagSet("setup")

	// No audience default here: this parser is shared by every mechanism type, and "sts.amazonaws.com" is only ever right for AWS.
	fs.StringVar(&opts.specFile, "f", "", "mechanism spec file")
	fs.StringVar(&opts.specFile, "file", "", "mechanism spec file")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "report the plan without changing anything")
	fs.BoolVar(&opts.force, "force", false, "proceed despite warnings")
	fs.StringVar(&opts.statePath, "state", core.DefaultStateStorePath(), "state store path")
	fs.BoolVar(&opts.verbose, "v", false, "verbose logging")
	fs.BoolVar(&opts.verbose, "verbose", false, "verbose logging")
	fs.BoolVar(&opts.requireIdPAuthorizedRole, "require-idp-authorized-role", false, "add the sts:RoleAuthorizedByIdp condition. STS enforces it before the trust policy, so an issuer that does not emit the roles claim locks everyone out")
	fs.StringVar(&opts.mechType, "type", "", "mechanism type: aws-oidc, gcp-wif, azure-federated or k8s-federation (anthropic_federation is spec-file only)")
	fs.StringVar(&opts.source, "source", "", "source cloud or platform")
	fs.StringVar(&opts.audience, "audience", "", "token audience")
	fs.StringVar(&opts.subject, "subject", "", "subject the trust admits, e.g. repo:org/repo:*. Required: a trust pinning only the audience is assumable by every workload the issuer serves")
	fs.BoolVar(&opts.allowUnscopedSubject, "allow-unscoped-subject", false, "create the trust with no subject condition, so every workload the issuer serves can use it (needs --unscoped-justification)")
	fs.StringVar(&opts.attributeCondition, "attribute-condition", "", "GCP provider attribute condition (CEL). Required: without it the provider accepts every identity the issuer mints a token for")
	fs.StringVar(&opts.subjectScope, "subject-scope", "", "which GCP pool identity may impersonate the service account (or use --attribute-scope). Without one, every identity in the pool can")
	fs.StringVar(&opts.attributeScope, "attribute-scope", "", "GCP attribute scope")
	fs.BoolVar(&opts.allowWholePoolImpersonation, "allow-whole-pool-impersonation", false, "allow whole-pool impersonation")
	fs.StringVar(&opts.unscopedJustification, "unscoped-justification", "", "why an unscoped subject is acceptable")
	fs.StringVar(&opts.issuer, "issuer", "", "OIDC issuer URL")
	fs.StringVar(&opts.roleName, "role-name", "", "AWS role name")
	fs.StringVar(&opts.accountID, "account-id", "", "AWS account id")
	fs.StringVar(&opts.oidcURL, "oidc-url", "", "AWS OIDC provider URL")
	fs.StringVar(&opts.policyARNs, "policy-arns", "", "comma-separated managed policy ARNs")
	fs.StringVar(&opts.projectID, "project-id", "", "GCP project id")
	fs.StringVar(&opts.projectNumber, "project-number", "", "GCP project number")
	fs.StringVar(&opts.poolID, "pool-id", "", "GCP workload identity pool id")
	fs.StringVar(&opts.providerID, "provider-id", "", "GCP pool provider id")
	fs.StringVar(&opts.providerType, "provider-type", "", "GCP pool provider type: oidc (recommended) or aws (legacy SigV4 trust)")
	fs.StringVar(&opts.awsAccountID, "aws-account-id", "", "AWS account id for a GCP aws-type provider")
	fs.StringVar(&opts.serviceAccount, "service-account", "", "GCP service account to impersonate")
	fs.StringVar(&opts.tenantID, "tenant-id", "", "Azure tenant id")
	fs.StringVar(&opts.identityType, "identity-type", "", "Azure identity type: app_registration|managed_identity")
	fs.StringVar(&opts.appName, "app-name", "", "Azure application display name")
	fs.StringVar(&opts.appID, "app-id", "", "Azure application (client) id")
	fs.StringVar(&opts.identityName, "identity-name", "", "Azure managed identity name")
	fs.StringVar(&opts.resourceGroup, "resource-group", "", "Azure resource group")
	fs.StringVar(&opts.subscriptionID, "subscription-id", "", "Azure subscription id")
	fs.StringVar(&opts.credentialName, "credential-name", "", "Azure federated credential name")
	fs.StringVar(&opts.clusterName, "cluster-name", "", "Kubernetes cluster name")
	fs.StringVar(&opts.k8sNamespace, "k8s-namespace", "", "Kubernetes namespace")
	fs.StringVar(&opts.k8sSAName, "k8s-sa-name", "", "Kubernetes service account name")
	fs.BoolVar(&opts.createK8sSA, "create-k8s-sa", false, "create the Kubernetes service account")
	fs.StringVar(&opts.targetCloud, "target-cloud", "", "target cloud for k8s federation")

	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}

	if opts.specFile == "" && opts.mechType == "" {
		return nil, fmt.Errorf("either --file or --type is required")
	}
	if opts.specFile != "" && opts.mechType != "" {
		return nil, fmt.Errorf("--file and --type are mutually exclusive")
	}
	return opts, nil
}

// buildSpecFromFlags creates a MechanismSpec from command-line flags
func buildSpecFromFlags(opts *setupOpts) (core.MechanismSpec, error) {
	sourceProvider := parseSourceProvider(opts.source)

	switch opts.mechType {
	case "aws-oidc", "aws_role_trust_oidc":
		return buildAWSSpec(opts, sourceProvider)
	case "gcp-wif", "gcp_workload_identity_pool":
		return buildGCPSpec(opts, sourceProvider)
	case "azure-federated", "azure_federated_credential":
		return buildAzureSpec(opts, sourceProvider)
	case "k8s-federation", "k8s_service_account_federation":
		return buildK8sSpec(opts)
	default:
		return nil, fmt.Errorf("unknown mechanism type: %s\nValid types: aws-oidc, gcp-wif, azure-federated, k8s-federation", opts.mechType)
	}
}

func parseSourceProvider(source string) core.Cloud {
	switch strings.ToLower(source) {
	case "github", "github-actions", "github_oidc":
		return core.GitHubOIDC
	case "aws":
		return core.AWS
	case "gcp", "google":
		return core.GCP
	case "azure":
		return core.Azure
	case "k8s", "kubernetes":
		return core.Kubernetes
	case "okta":
		return core.Okta
	case "vault":
		return core.Vault
	default:
		return core.Cloud(source)
	}
}

func buildAWSSpec(opts *setupOpts, source core.Cloud) (*core.AWSRoleTrustOIDCSpec, error) {
	if opts.roleName == "" {
		return nil, fmt.Errorf("--role-name is required for aws-oidc")
	}
	if opts.accountID == "" {
		return nil, fmt.Errorf("--account-id is required for aws-oidc")
	}
	if opts.oidcURL == "" {
		return nil, fmt.Errorf("--oidc-url is required for aws-oidc")
	}
	if opts.source == "" {
		return nil, fmt.Errorf("--source is required for aws-oidc")
	}

	audience := opts.audience
	if audience == "" {
		audience = "sts.amazonaws.com" // the only audience AWS STS accepts
	}

	spec := &core.AWSRoleTrustOIDCSpec{
		RoleName:              opts.roleName,
		AccountID:             opts.accountID,
		OIDCProviderURL:       opts.oidcURL,
		Audience:              audience,
		Subject:               opts.subject,
		Source:                source,
		AllowUnscopedSubject:  opts.allowUnscopedSubject,
		UnscopedJustification: opts.unscopedJustification,

		RequireIdPAuthorizedRole: opts.requireIdPAuthorizedRole,
	}

	// A wildcard in the subject switches the IAM operator to one that HONOURS it.
	if strings.Contains(opts.subject, "*") {
		spec.SubjectCondition = "StringLike"
		fmt.Fprintf(os.Stderr,
			"note: subject %q contains a wildcard, so the IAM condition operator is StringLike "+
				"rather than StringEquals — the wildcard will be expanded, not matched literally\n",
			opts.subject)
	} else if opts.subject != "" {
		spec.SubjectCondition = "StringEquals"
	}

	if opts.policyARNs != "" {
		spec.PolicyARNs = strings.Split(opts.policyARNs, ",")
		for i, arn := range spec.PolicyARNs {
			spec.PolicyARNs[i] = strings.TrimSpace(arn)
		}
	}

	return spec, nil
}

func buildGCPSpec(opts *setupOpts, source core.Cloud) (*core.GCPWorkloadIdentityPoolSpec, error) {
	if opts.projectID == "" {
		return nil, fmt.Errorf("--project-id is required for gcp-wif")
	}
	if opts.projectNumber == "" {
		return nil, fmt.Errorf("--project-number is required for gcp-wif")
	}
	if opts.poolID == "" {
		return nil, fmt.Errorf("--pool-id is required for gcp-wif")
	}
	if opts.providerID == "" {
		return nil, fmt.Errorf("--provider-id is required for gcp-wif")
	}
	if opts.serviceAccount == "" {
		return nil, fmt.Errorf("--service-account is required for gcp-wif")
	}
	if opts.providerType == "" {
		return nil, fmt.Errorf("--provider-type is required for gcp-wif (oidc, or aws for the legacy SigV4 trust)")
	}
	if opts.providerType == "aws" {
		fmt.Fprintln(os.Stderr, "note: --provider-type aws creates a legacy SigV4 trust that only AWS workloads without outbound "+
			"identity federation need. Prefer --provider-type oidc with the account's STS issuer once "+
			"iam:EnableOutboundWebIdentityFederation is on; `cloud-auth audit` flags SigV4 trusts as legacy.")
	}

	spec := &core.GCPWorkloadIdentityPoolSpec{
		ProjectID:                   opts.projectID,
		ProjectNumber:               opts.projectNumber,
		PoolID:                      opts.poolID,
		ProviderID:                  opts.providerID,
		ProviderType:                opts.providerType,
		ServiceAccountEmail:         opts.serviceAccount,
		Source:                      source,
		AttributeCondition:          opts.attributeCondition,
		SubjectScope:                opts.subjectScope,
		AttributeScope:              opts.attributeScope,
		AllowWholePoolImpersonation: opts.allowWholePoolImpersonation,
		UnscopedJustification:       opts.unscopedJustification,
	}

	switch opts.providerType {
	case "aws":
		if opts.awsAccountID == "" {
			return nil, fmt.Errorf("--aws-account-id is required for gcp-wif with provider-type=aws")
		}
		spec.AWSAccountID = opts.awsAccountID
	case "oidc":
		if opts.oidcURL == "" {
			return nil, fmt.Errorf("--oidc-url is required for gcp-wif with provider-type=oidc")
		}
		spec.OIDCIssuerURL = opts.oidcURL
		if opts.audience != "" {
			spec.AllowedAudiences = []string{opts.audience}
		}
	}

	return spec, nil
}

func buildAzureSpec(opts *setupOpts, source core.Cloud) (*core.AzureFederatedCredentialSpec, error) {
	if opts.tenantID == "" {
		return nil, fmt.Errorf("--tenant-id is required for azure-federated")
	}
	if opts.issuer == "" && opts.oidcURL == "" {
		return nil, fmt.Errorf("--issuer is required for azure-federated")
	}
	if opts.subject == "" {
		return nil, fmt.Errorf("--subject is required for azure-federated")
	}
	if opts.credentialName == "" {
		return nil, fmt.Errorf("--credential-name is required for azure-federated")
	}

	issuer := opts.issuer
	if issuer == "" {
		issuer = opts.oidcURL
	}

	spec := &core.AzureFederatedCredentialSpec{
		TenantID:                opts.tenantID,
		Issuer:                  issuer,
		Subject:                 opts.subject,
		FederatedCredentialName: opts.credentialName,
		Source:                  source,
	}

	identityType := opts.identityType
	if identityType == "" {
		if opts.appName != "" || opts.appID != "" {
			identityType = "app"
		} else if opts.identityName != "" {
			identityType = "managed-identity"
		}
	}

	switch identityType {
	case "app", "app_registration":
		spec.IdentityType = "app_registration"
		if opts.appID != "" {
			spec.ApplicationID = opts.appID
		} else if opts.appName != "" {
			spec.ApplicationDisplayName = opts.appName
		} else {
			return nil, fmt.Errorf("--app-id or --app-name is required for azure-federated with identity-type=app")
		}
	case "managed-identity", "managed_identity", "mi":
		spec.IdentityType = "managed_identity"
		if opts.identityName == "" {
			return nil, fmt.Errorf("--identity-name is required for azure-federated with identity-type=managed-identity")
		}
		if opts.resourceGroup == "" {
			return nil, fmt.Errorf("--resource-group is required for azure-federated with identity-type=managed-identity")
		}
		if opts.subscriptionID == "" {
			return nil, fmt.Errorf("--subscription-id is required for azure-federated with identity-type=managed-identity")
		}
		spec.ManagedIdentityName = opts.identityName
		spec.ResourceGroup = opts.resourceGroup
		spec.SubscriptionID = opts.subscriptionID
	default:
		return nil, fmt.Errorf("--identity-type must be 'app' (app_registration) or 'managed-identity' (managed_identity, mi)")
	}

	return spec, nil
}

func buildK8sSpec(opts *setupOpts) (*core.K8sServiceAccountFederationSpec, error) {
	if opts.oidcURL == "" {
		return nil, fmt.Errorf("--oidc-url is required for k8s-federation")
	}
	if opts.targetCloud == "" {
		return nil, fmt.Errorf("--target-cloud is required for k8s-federation (aws, gcp, or azure)")
	}

	namespace := opts.k8sNamespace
	if namespace == "" {
		namespace = "default"
	}
	saName := opts.k8sSAName
	if saName == "" {
		return nil, fmt.Errorf("--k8s-sa-name is required for k8s-federation")
	}

	spec := &core.K8sServiceAccountFederationSpec{
		ClusterName:          opts.clusterName,
		Namespace:            namespace,
		ServiceAccountName:   saName,
		CreateServiceAccount: opts.createK8sSA,
		OIDCIssuerURL:        opts.oidcURL,
	}

	// Parse target cloud and build cloud-specific config
	switch strings.ToLower(opts.targetCloud) {
	case "aws":
		spec.TargetCloud = core.AWS
		if opts.roleName == "" {
			return nil, fmt.Errorf("--role-name is required for k8s-federation with target-cloud=aws")
		}
		if opts.accountID == "" {
			return nil, fmt.Errorf("--account-id is required for k8s-federation with target-cloud=aws")
		}
		spec.AWSConfig = &core.K8sToAWSConfig{
			RoleName:  opts.roleName,
			AccountID: opts.accountID,
		}
		if opts.policyARNs != "" {
			arns := strings.Split(opts.policyARNs, ",")
			for i, arn := range arns {
				arns[i] = strings.TrimSpace(arn)
			}
			spec.AWSConfig.PolicyARNs = arns
		}

	case "gcp", "google":
		spec.TargetCloud = core.GCP
		if opts.projectID == "" {
			return nil, fmt.Errorf("--project-id is required for k8s-federation with target-cloud=gcp")
		}
		if opts.projectNumber == "" {
			return nil, fmt.Errorf("--project-number is required for k8s-federation with target-cloud=gcp")
		}
		if opts.serviceAccount == "" {
			return nil, fmt.Errorf("--service-account is required for k8s-federation with target-cloud=gcp")
		}
		spec.GCPConfig = &core.K8sToGCPConfig{
			ProjectID:           opts.projectID,
			ProjectNumber:       opts.projectNumber,
			ServiceAccountEmail: opts.serviceAccount,
		}

	case "azure":
		spec.TargetCloud = core.Azure
		if opts.tenantID == "" {
			return nil, fmt.Errorf("--tenant-id is required for k8s-federation with target-cloud=azure")
		}
		if opts.subscriptionID == "" {
			return nil, fmt.Errorf("--subscription-id is required for k8s-federation with target-cloud=azure")
		}
		identityType := opts.identityType
		if identityType == "" {
			identityType = "app"
		}
		spec.AzureConfig = &core.K8sToAzureConfig{
			TenantID:       opts.tenantID,
			SubscriptionID: opts.subscriptionID,
			IdentityType:   identityType,
			ApplicationID:  opts.appID,
		}

	default:
		return nil, fmt.Errorf("--target-cloud must be 'aws', 'gcp', or 'azure', got: %s", opts.targetCloud)
	}

	return spec, nil
}

func cmdSetup(ctx context.Context, args []string) error {
	opts, err := parseSetupOpts(args)
	if err != nil {
		return err
	}

	var spec core.MechanismSpec

	if opts.specFile != "" {
		spec, err = loadSpec(opts.specFile)
		if err != nil {
			return fmt.Errorf("failed to load spec: %w", err)
		}
	} else {
		spec, err = buildSpecFromFlags(opts)
		if err != nil {
			return err
		}
	}

	// Score the subject BEFORE validation and the API call, so a broad trust is something an operator declines rather than something they discover afterwards, and the refusal names the flags that accept it.
	if err := warnSubjectBreadth(spec, opts); err != nil {
		return err
	}

	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid spec: %w", err)
	}

	stateStore, err := openStateStore(ctx, opts.statePath)
	if err != nil {
		return fmt.Errorf("failed to initialize state store: %w", err)
	}

	manager := core.NewManager(
		core.WithStateStore(stateStore),
	)

	// Setup options
	setupOpts := core.SetupOptions{
		DryRun: opts.dryRun,
		Force:  opts.force,
	}

	log := newLogger(opts.verbose)
	log.Info("setting up mechanism",
		"type", spec.Type(),
		"source", spec.SourceProvider(),
		"target", spec.TargetProvider(),
		"dry_run", opts.dryRun)

	// Setup creates or updates a trust relationship, so it is audited whatever the outcome.
	aud := newAuditor(audit.OpSetup).with(func(e *audit.Event) {
		e.MechanismType = string(spec.Type())
		e.TargetCloud = string(spec.TargetProvider())
		e.Provider = string(spec.TargetProvider())
		e.DryRun = opts.dryRun
	})

	outputs, err := manager.Setup(ctx, spec, setupOpts)
	// Created but not recorded: the outputs are real and still printed, and the command then fails.
	var saveErr *core.StateSaveError
	if err != nil && (!errors.As(err, &saveErr) || outputs == nil) {
		return aud.finish(fmt.Errorf("setup failed: %w", err))
	}
	aud.with(func(e *audit.Event) {
		e.MechanismID = outputs.Ref.ID
		e.Provider = string(outputs.Ref.Provider)
	})
	_ = aud.finish(err)

	if opts.dryRun {
		fmt.Println("\n=== Dry-run Results ===")
		if plan, ok := outputs.Values["plan"]; ok {
			fmt.Println(plan)
		}
	} else {
		fmt.Println("\n=== Setup Complete ===")
		fmt.Printf("Mechanism ID: %s\n", outputs.Ref.ID)
		fmt.Printf("Type: %s\n", outputs.Ref.Type)
		fmt.Printf("Provider: %s\n", outputs.Ref.Provider)

		if len(outputs.Values) > 0 {
			fmt.Println("\nOutputs:")
			for _, k := range slices.Sorted(maps.Keys(outputs.Values)) {
				fmt.Printf("  %s: %v\n", k, outputs.Values[k])
			}
		}

		if len(outputs.Instructions) > 0 {
			fmt.Println("\nInstructions:")
			for _, inst := range outputs.Instructions {
				// Warnings go to stderr.
				if strings.HasPrefix(inst, "WARNING") {
					fmt.Fprintf(os.Stderr, "  - %s\n", inst)
					continue
				}
				fmt.Printf("  - %s\n", inst)
			}
		}
	}

	return err
}

type validateOpts struct {
	refID            string
	includeTokenTest bool
	timeout          time.Duration
	statePath        string
	verbose          bool
}

func parseValidateOpts(args []string) (*validateOpts, error) {
	opts := &validateOpts{}
	fs := newFlagSet("validate")
	fs.StringVar(&opts.refID, "ref", "", "mechanism reference id")
	fs.BoolVar(&opts.includeTokenTest, "include-token-test", false,
		"mint a real token against the mechanism")
	// Parsed by hand rather than with DurationVar: flag replaces time.ParseDuration's message with a bare "parse error", which does not tell an operator that "soon" needed to be "90s".
	timeout := fs.String("timeout", "30s", "per-run timeout")
	fs.StringVar(&opts.statePath, "state", core.DefaultStateStorePath(), "state store path")
	fs.BoolVar(&opts.verbose, "verbose", false, "verbose logging")
	fs.BoolVar(&opts.verbose, "v", false, "verbose logging")

	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	d, err := time.ParseDuration(*timeout)
	if err != nil {
		return nil, fmt.Errorf("invalid timeout duration: %w", err)
	}
	opts.timeout = d
	if opts.refID == "" {
		return nil, fmt.Errorf("--ref is required")
	}
	return opts, nil
}

func cmdValidate(ctx context.Context, args []string) error {
	opts, err := parseValidateOpts(args)
	if err != nil {
		return err
	}

	stateStore, err := openStateStore(ctx, opts.statePath)
	if err != nil {
		return fmt.Errorf("failed to initialize state store: %w", err)
	}

	ref, err := stateStore.Get(ctx, opts.refID)
	if err != nil {
		return fmt.Errorf("mechanism not found: %w", err)
	}

	manager := core.NewManager(
		core.WithStateStore(stateStore),
	)

	validateOpts := core.ValidateOptions{
		IncludeTokenTest: opts.includeTokenTest,
		Timeout:          opts.timeout,
	}

	newLogger(opts.verbose).Info("validating mechanism", "id", ref.ID)

	report, err := manager.Validate(ctx, *ref, validateOpts)
	if err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}

	fmt.Println("\n=== Validation Report ===")
	fmt.Printf("Mechanism: %s\n", report.Ref.ID)
	fmt.Printf("Valid: %t\n", report.IsValid())
	fmt.Printf("Checks: %d passed, %d failed, %d skipped\n",
		report.Summary.PassedChecks,
		report.Summary.FailedChecks,
		report.Summary.SkippedChecks)

	// An empty report is vacuously "valid": nothing failed because nothing ran.
	if !report.HasChecks() {
		fmt.Printf("\n⚠ NO CHECKS RAN — this mechanism was NOT verified. \"Valid: true\"\n" +
			"  above only means nothing failed, and nothing was tested. Treat this as\n" +
			"  unverified and report it: the provider registered no validators.\n")
		return errValidationFailed(fmt.Errorf("mechanism %s was not verified: no checks ran", ref.ID))
	}

	// "Valid" only means nothing failed.
	if !report.IsComplete() {
		fmt.Printf("\n⚠ INCOMPLETE: %d security-relevant check(s) did not run — this mechanism\n"+
			"  is NOT fully verified. \"Valid: true\" here means \"nothing failed\", not\n"+
			"  \"everything was checked\". See the ○ entries below.\n",
			len(report.SkippedChecks()))
	}

	for _, check := range report.Checks {
		status := "✓"
		switch check.Status {
		case core.CheckStatusFailed:
			status = "✗"
		case core.CheckStatusSkipped:
			status = "○"
		}

		fmt.Printf("\n%s %s [%s]\n", status, check.Name, check.Severity)
		if check.Message != "" {
			fmt.Printf("  %s\n", check.Message)
		}
		// Show remediation for skipped checks too: an unrun check is precisely where the operator needs to know what to do manually.
		if check.Remediation != "" &&
			(check.Status == core.CheckStatusFailed || check.Status == core.CheckStatusSkipped) {
			fmt.Printf("  Remediation: %s\n", check.Remediation)
		}
	}

	if !report.IsValid() {
		return errValidationFailed(fmt.Errorf("mechanism %s failed validation: %d of %d checks failed",
			ref.ID, report.Summary.FailedChecks, report.Summary.TotalChecks))
	}

	return nil
}

type deleteOpts struct {
	refID     string
	dryRun    bool
	force     bool
	yes       bool
	statePath string
	verbose   bool
}

func parseDeleteOpts(args []string) (*deleteOpts, error) {
	opts := &deleteOpts{}
	fs := newFlagSet("delete")
	fs.StringVar(&opts.refID, "ref", "", "mechanism reference id")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "report what would be deleted")
	fs.BoolVar(&opts.force, "force", false, "delete even when validation fails")
	fs.BoolVar(&opts.yes, "yes", false, "skip the confirmation prompt")
	fs.BoolVar(&opts.yes, "y", false, "skip the confirmation prompt")
	fs.StringVar(&opts.statePath, "state", core.DefaultStateStorePath(), "state store path")
	fs.BoolVar(&opts.verbose, "verbose", false, "verbose logging")
	fs.BoolVar(&opts.verbose, "v", false, "verbose logging")

	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	if opts.refID == "" {
		return nil, fmt.Errorf("--ref is required")
	}
	return opts, nil
}

func cmdDelete(ctx context.Context, args []string) error {
	opts, err := parseDeleteOpts(args)
	if err != nil {
		return err
	}

	stateStore, err := openStateStore(ctx, opts.statePath)
	if err != nil {
		return fmt.Errorf("failed to initialize state store: %w", err)
	}

	ref, err := stateStore.Get(ctx, opts.refID)
	if err != nil {
		return fmt.Errorf("mechanism not found: %w", err)
	}

	if !opts.yes && !opts.dryRun {
		fmt.Fprintf(os.Stderr, "About to delete mechanism: %s\n", ref.ID)
		fmt.Fprintf(os.Stderr, "Type: %s, Provider: %s\n", ref.Type, ref.Provider)
		fmt.Fprintf(os.Stderr, "Resources: %v\n", ref.ResourceIDs)
		// The prompt goes to stderr, or `delete > log.txt` hides the question while the process sits waiting for an answer nobody can see.
		fmt.Fprint(os.Stderr, "\nAre you sure? [y/N]: ")

		var response string
		if _, err := fmt.Scanln(&response); err != nil && response == "" {
			// Closed or empty stdin is not an answer: a script must not read "nothing was deleted" as success.
			return fmt.Errorf("no confirmation received; pass --yes to delete without a prompt")
		}
		if response != "y" && response != "Y" && response != "yes" {
			fmt.Println("Cancelled")
			return nil
		}
	}

	manager := core.NewManager(
		core.WithStateStore(stateStore),
	)

	deleteOpts := core.DeleteOptions{
		DryRun:    opts.dryRun,
		Force:     opts.force,
		OwnedOnly: !opts.force,
	}

	log := newLogger(opts.verbose)
	log.Info("deleting mechanism",
		"id", ref.ID, "type", ref.Type, "provider", ref.Provider, "dry_run", opts.dryRun)

	// Delete destroys a trust relationship.
	aud := newAuditor(audit.OpDelete).with(func(e *audit.Event) {
		e.MechanismID = ref.ID
		e.MechanismType = string(ref.Type)
		e.Provider = string(ref.Provider)
		e.TargetCloud = string(ref.Provider)
		e.DryRun = opts.dryRun
	})

	if err := manager.Delete(ctx, *ref, deleteOpts); err != nil {
		return aud.finish(fmt.Errorf("delete failed: %w", err))
	}
	_ = aud.finish(nil)

	if opts.dryRun {
		fmt.Println("Would delete mechanism and associated resources")
	} else {
		fmt.Printf("Successfully deleted mechanism: %s\n", ref.ID)
	}

	return nil
}

type listOpts struct {
	mechType  string
	provider  string
	output    string
	statePath string
}

func parseListOpts(args []string) (*listOpts, error) {
	opts := &listOpts{}
	fs := newFlagSet("list")
	fs.StringVar(&opts.mechType, "type", "", "filter by mechanism type")
	fs.StringVar(&opts.provider, "provider", "", "filter by provider")
	fs.StringVar(&opts.output, "output", "table", "output format: table|json")
	fs.StringVar(&opts.output, "o", "table", "output format: table|json")
	fs.StringVar(&opts.statePath, "state", core.DefaultStateStorePath(), "state store path")

	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	return opts, nil
}

func cmdList(ctx context.Context, args []string) error {
	opts, err := parseListOpts(args)
	if err != nil {
		return err
	}

	stateStore, err := openStateStore(ctx, opts.statePath)
	if err != nil {
		return fmt.Errorf("failed to initialize state store: %w", err)
	}

	filter := core.ListFilter{}
	if opts.mechType != "" {
		filter.Type = core.MechanismType(opts.mechType)
	}
	if opts.provider != "" {
		filter.Provider = core.Cloud(opts.provider)
	}

	refs, err := stateStore.List(ctx, filter)
	if err != nil {
		return fmt.Errorf("failed to list mechanisms: %w", err)
	}

	// The empty case is handled INSIDE the switch, not before it.
	switch opts.output {
	case "json":
		if refs == nil {
			refs = []core.MechanismRef{} // marshals as [], not null
		}
		data, err := json.MarshalIndent(refs, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode mechanisms as JSON: %w", err)
		}
		fmt.Println(string(data))
	case "table":
		if len(refs) == 0 {
			fmt.Println("No mechanisms found")
			return nil
		}
		fmt.Printf("%-40s %-30s %-12s %-6s %s\n", "ID", "TYPE", "PROVIDER", "OWNED", "CREATED")
		fmt.Println(strings.Repeat("-", 100))
		for _, ref := range refs {
			owned := "no"
			if ref.Owned {
				owned = "yes"
			}
			fmt.Printf("%-40s %-30s %-12s %-6s %s\n",
				truncate(ref.ID, 40),
				truncate(string(ref.Type), 30),
				ref.Provider,
				owned,
				ref.CreatedAt.Format("2006-01-02"),
			)
		}
	default:
		return fmt.Errorf("unknown output format: %s", opts.output)
	}

	return nil
}

func cmdDescribe(ctx context.Context, args []string) error {
	refID, statePath := "", core.DefaultStateStorePath()
	// The ID may come before or after --state, so the flag package (which stops at the first positional) does not fit.
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		switch {
		case strings.HasPrefix(args[i], "-") && name == "state":
			if !hasValue {
				if i++; i >= len(args) {
					return fmt.Errorf("--state needs a path")
				}
				value = args[i]
			}
			statePath = value
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("unknown flag: %s", args[i])
		case refID == "":
			refID = args[i]
		default:
			return fmt.Errorf("unexpected argument: %s", args[i])
		}
	}
	if refID == "" {
		return fmt.Errorf("mechanism ID required")
	}

	stateStore, err := openStateStore(ctx, statePath)
	if err != nil {
		return fmt.Errorf("failed to initialize state store: %w", err)
	}

	ref, err := stateStore.Get(ctx, refID)
	if err != nil {
		return fmt.Errorf("mechanism not found: %w", err)
	}

	fmt.Println("=== Mechanism Details ===")
	fmt.Printf("ID: %s\n", ref.ID)
	fmt.Printf("Type: %s\n", ref.Type)
	fmt.Printf("Provider: %s\n", ref.Provider)
	fmt.Printf("Owned: %t\n", ref.Owned)
	fmt.Printf("Created: %s\n", ref.CreatedAt.Format(time.RFC3339))
	fmt.Printf("Version: %d\n", ref.Version)

	if len(ref.ResourceIDs) > 0 {
		fmt.Println("\nResources:")
		for _, k := range slices.Sorted(maps.Keys(ref.ResourceIDs)) {
			fmt.Printf("  %s: %s\n", k, ref.ResourceIDs[k])
		}
	}

	return nil
}

func cmdProviders(_ context.Context, _ []string) error {
	providers := core.DescribeProviders()

	fmt.Println("=== Available Providers ===")
	fmt.Printf("%-15s %-12s %s\n", "NAME", "LIFECYCLE", "CAPABILITIES")
	fmt.Println(strings.Repeat("-", 72))

	for _, p := range providers {
		lifecycle := "no"
		if p.IsLifecycle {
			lifecycle = "yes"
		}

		caps := ""
		for i, c := range p.Capabilities {
			if i > 0 {
				caps += ", "
			}
			caps += string(c)
		}

		fmt.Printf("%-15s %-12s %s\n", p.Name, lifecycle, caps)
	}

	return nil
}

// Build metadata, set by goreleaser's ldflags at release time.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func cmdVersion() error {
	fmt.Printf("cloud-auth version %s\n", version)
	fmt.Printf("  Commit: %s\n", commit)
	fmt.Printf("  Built:  %s\n", buildDate)
	fmt.Println("  Core: lifecycle management support")
	fmt.Println("  Providers: aws, gcp, azure, vault, anthropic")
	return nil
}

// loadSpec reads a mechanism spec from a JSON or YAML file.
func loadSpec(path string) (core.MechanismSpec, error) {
	// #nosec G304 -- spec path comes from the operator's own --file flag.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse %s as JSON or YAML: %w", path, err)
	}

	mechType, ok := raw["type"].(string)
	if !ok {
		// The other file this CLI reads is a federation config, which has `version` and `targets` and no `type`.
		if _, isConfig := raw["targets"]; isConfig {
			return nil, fmt.Errorf("%s looks like a federation config, not a mechanism spec: "+
				"it has `targets` but no `type`. Use --config with doctor/exchange/exec, or "+
				"config-validate to lint it", path)
		}
		return nil, fmt.Errorf("%s must include a `type` field naming the mechanism "+
			"(aws_role_trust_oidc, gcp_workload_identity_pool, azure_federated_credential, "+
			"k8s_service_account_federation, anthropic_federation)", path)
	}

	var spec core.MechanismSpec

	switch core.MechanismType(mechType) {
	case core.MechanismAWSRoleTrustOIDC:
		var s core.AWSRoleTrustOIDCSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse AWSRoleTrustOIDCSpec from %s: %w", path, err)
		}
		spec = &s
	case core.MechanismGCPWorkloadIdentityPool:
		var s core.GCPWorkloadIdentityPoolSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse GCPWorkloadIdentityPoolSpec from %s: %w", path, err)
		}
		spec = &s
	case core.MechanismAzureFederatedCredential:
		var s core.AzureFederatedCredentialSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse AzureFederatedCredentialSpec from %s: %w", path, err)
		}
		spec = &s
	case core.MechanismK8sServiceAccountFederation:
		var s core.K8sServiceAccountFederationSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse K8sServiceAccountFederationSpec from %s: %w", path, err)
		}
		spec = &s
	case core.MechanismAnthropicFederation:
		var s core.AnthropicFederationSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse AnthropicFederationSpec from %s: %w", path, err)
		}
		spec = &s
	// vault.VaultBrokerSpec has existed all along; loadSpec simply never knew about it, so examples/vault-jwt-auth.json — shipped documentation — could not be loaded by the tool it documents.
	case vault.MechanismVaultBroker:
		var s vault.VaultBrokerSpec
		if err := decodeSpecStrict(data, &s); err != nil {
			return nil, fmt.Errorf("failed to parse VaultBrokerSpec from %s: %w", path, err)
		}
		spec = &s
	default:
		return nil, fmt.Errorf("unknown mechanism type: %s", mechType)
	}

	return spec, nil
}

// typedSpec is a spec file as written: the `type` discriminator next to the spec's own fields.
type typedSpec[T any] struct {
	Type string `yaml:"type"`
	Spec *T     `yaml:",inline"`
}

// decodeSpecStrict decodes a spec file into out and rejects keys the spec does not have: a misspelled field is otherwise dropped silently, and the mechanism is created without it.
func decodeSpecStrict[T any](data []byte, out *T) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(&typedSpec[T]{Spec: out})
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// subjectOf returns the subject a spec pins, where it has one.
func subjectOf(spec core.MechanismSpec) (string, bool) {
	switch s := spec.(type) {
	case *core.AWSRoleTrustOIDCSpec:
		return s.Subject, true
	case *core.AzureFederatedCredentialSpec:
		return s.Subject, true
	default:
		return "", false
	}
}

// warnSubjectBreadth reports how much the spec's subject admits, and refuses the widest without a recorded reason.
func warnSubjectBreadth(spec core.MechanismSpec, opts *setupOpts) error {
	subject, scorable := subjectOf(spec)
	if !scorable {
		return nil
	}

	a := core.ScoreSubject(subject)
	if a.Breadth == core.BreadthExact {
		return nil
	}

	// A subject that pins nothing at all is already refused by the spec's own validation, with the --allow-unscoped-subject escape hatch and its required justification.
	// The opt-in may come from the flag or from the spec file; the spec's own validation requires the justification with it.
	allowed := opts.allowUnscopedSubject
	if s, ok := spec.(*core.AWSRoleTrustOIDCSpec); ok && s.AllowUnscopedSubject {
		allowed = true
	}
	if a.NeedsJustification() && !allowed {
		return fmt.Errorf("subject %q is %s breadth: it admits %s\n"+
			"  %s\n"+
			"  Pass --allow-unscoped-subject with --unscoped-justification (or set "+
			"allow_unscoped_subject and unscoped_justification in the spec file) to accept this "+
			"deliberately, so the decision is recorded for the next reader.\n"+
			"  Note: %s",
			subject, a.Breadth, a.Admits, a.Advice, core.SharedIssuerNote)
	}

	fmt.Fprintf(os.Stderr, "warning: subject %q is %s breadth — it admits %s\n  %s\n",
		subject, a.Breadth, a.Admits, a.Advice)
	return nil
}
