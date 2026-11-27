// This file holds the runtime (data-plane) subcommands: obtaining short-lived credentials for one cloud from a workload running in another, with zero static secrets.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/anirudhbiyani/cloud-auth/broker"
	"github.com/anirudhbiyani/cloud-auth/config"
	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/audit"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
	"github.com/anirudhbiyani/cloud-auth/source"
)

// targetFlags builds a core.Target from a flag set.
func targetFlags(fs *flag.FlagSet) func() (core.Target, error) {
	to := fs.String("to", "", "target: aws|gcp|azure|anthropic|openai")
	role := fs.String("role", "", "AWS role ARN")
	sessionName := fs.String("session-name", "", "AWS sts:RoleSessionName (default: the proof's subject)")
	pool := fs.String("pool", "", "GCP workload identity pool provider resource name")
	impersonate := fs.String("impersonate", "", "GCP service account to impersonate (optional)")
	tenant := fs.String("tenant", "", "Azure tenant id (GUID or verified domain)")
	clientID := fs.String("client-id", "", "Azure app/UAMI client id")
	scope := fs.String("scope", "", "Azure resource scope (required for azure)")
	audience := fs.String("audience", "", "token audience (defaults per cloud)")
	// Anthropic: the federation rule holds the match conditions, so the request names the rule and the identity rather than what the token must contain.
	federationRule := fs.String("federation-rule", "", "Anthropic federation rule id (fdrl_...)")
	organizationID := fs.String("organization", "", "Anthropic organization id")
	serviceAccount := fs.String("service-account-id", "", "Anthropic (svac_...) or OpenAI service account id")
	workspaceID := fs.String("workspace", "", "Anthropic workspace id (wrkspc_...)")
	identityProvider := fs.String("identity-provider", "", "OpenAI workload identity provider id")

	return func() (core.Target, error) {
		if strings.TrimSpace(*to) == "" {
			// A typed zero, not nil: core.Target is an interface, and every consumer calls a method on this before it can decide anything.
			return core.NoTarget{}, nil // the caller may resolve a target from --config
		}
		cloud, err := core.ParseCloud(*to)
		if err != nil {
			return nil, err
		}
		if cloud == core.OpenAI {
			return core.OpenAITarget{
				IdentityProviderID: *identityProvider,
				ServiceAccountID:   *serviceAccount,
				TokenAudience:      *audience,
			}, nil
		}
		if cloud == core.Anthropic {
			return core.AnthropicTarget{
				FederationRuleID: *federationRule,
				OrganizationID:   *organizationID,
				ServiceAccountID: *serviceAccount,
				WorkspaceID:      *workspaceID,
				TokenAudience:    *audience,
			}, nil
		}
		switch cloud {
		case core.AWS:
			return core.AWSTarget{
				RoleARN: *role, TokenAudience: *audience, SessionName: *sessionName,
			}, nil
		case core.GCP:
			return core.GCPTarget{
				WorkloadIdentityPool:      *pool,
				ImpersonateServiceAccount: *impersonate,
				TokenAudience:             *audience,
			}, nil
		case core.Azure:
			return core.AzureTarget{
				Tenant: *tenant, ClientID: *clientID, TokenAudience: *audience, Scope: *scope,
			}, nil
		default:
			return nil, fmt.Errorf("unsupported target cloud %q", cloud)
		}
	}
}

// defaultClockSkew is the tolerance applied to token expiry checks in doctor.
const defaultClockSkew = 60 * time.Second

// configFlags adds --config/--target to a command.
func configFlags(fs *flag.FlagSet) (path, target *string) {
	return fs.String("config", "", "config file supplying the target and source restriction"),
		fs.String("target", "", "named target from --config")
}

// resolveRuntimeConfig merges flags with an optional config file and returns the target plus the source restriction to enforce.
func resolveRuntimeConfig(flagTarget core.Target, configPath, targetName string) (core.Target, core.Selector, error) {
	if configPath == "" {
		return flagTarget, core.Selector{}, nil
	}

	c, err := config.Load(configPath)
	if err != nil {
		return flagTarget, core.Selector{}, err
	}
	sel, err := c.SourceSelector()
	if err != nil {
		return flagTarget, core.Selector{}, err
	}

	target := flagTarget
	if target.Cloud() == "" {
		if targetName == "" {
			return target, sel, fmt.Errorf("--target is required with --config (or pass --to)")
		}
		if target, err = c.Target(targetName); err != nil {
			return target, sel, err
		}
	}
	return target, sel, nil
}

// auditRole records which identity was requested, for the audit line.
func auditRole(t core.Target) string {
	switch v := t.(type) {
	case core.AWSTarget:
		return v.RoleARN
	case core.GCPTarget:
		if v.ImpersonateServiceAccount != "" {
			return v.ImpersonateServiceAccount
		}
		return v.WorkloadIdentityPool
	case core.AzureTarget:
		return v.ClientID
	case core.AnthropicTarget:
		// The service account is the identity the minted token acts as, which is what an audit record needs — the rule id says how it was reached.
		return v.ServiceAccountID
	case core.OpenAITarget:
		return v.ServiceAccountID
	default:
		return ""
	}
}

// brokerFor builds a broker whose detection is restricted to sel.
func brokerFor(sel core.Selector) *broker.Broker {
	if sel.IsAuto() {
		return broker.New()
	}
	return broker.New(broker.WithRegistry(source.DefaultRestricted(sel)))
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := newFlagSet("doctor")
	getTarget := targetFlags(fs)
	configPath := fs.String("config", "", "config file to resolve a named target (optional)")
	targetName := fs.String("target", "", "named target from --config to preflight")
	explain := fs.Bool("explain", false,
		"read the target's live trust and diff it against the presented assertion "+
			"(needs target-side read credentials)")
	format := fs.String("format", "text", "output format: text|json")
	if err := parseOnly(fs, args); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("unknown --format %q: use text or json", *format)
	}

	prov, rt, detectErr := source.Default().Detect(ctx)

	// Print what was detected, degrading gracefully off-cloud — but NOT in json mode, where stdout carries one document and a human preamble in front of it is exactly the bug `list --output json` had.
	if *format != "json" {
		printRuntime(os.Stdout, rt, detectErr)
	}

	flagTarget, err := getTarget()
	if err != nil {
		return err
	}
	target, sel, err := resolveRuntimeConfig(flagTarget, *configPath, *targetName)
	if err != nil {
		return err
	}
	// Report a restriction violation as the finding it is: detection may have succeeded while producing an identity the config forbids.
	if detectErr == nil {
		if mErr := sel.Match(rt); mErr != nil {
			if *format != "json" {
				fmt.Fprintf(os.Stdout, "\n✗ %v\n", mErr)
			}
			return mErr
		}
	}
	if target.Cloud() == "" {
		// Detection-only.
		if *format == "json" {
			return writeDoctorJSON(os.Stdout,
				preflight{runtime: rt, detectErr: detectErr}, nil, nil, nil, nil)
		}
		return nil
	}
	if target.Audience() == "" {
		return fmt.Errorf("doctor: --audience is required to preflight a target")
	}

	p := preflight{
		runtime:   rt,
		detectErr: detectErr,
		target:    target,
		now:       time.Now(),
		skew:      defaultClockSkew,
	}
	// Only attempt a mint if detection succeeded and the runtime can federate.
	if detectErr == nil && rt != nil && rt.Federatable && prov != nil {
		p.token, p.mintErr = prov.Mint(ctx, target.Audience())
	}

	diagnoses := diagnose(p)

	// --explain performs the one piece of I/O diagnose() must never do, and does it HERE so diagnose() stays pure: the trust policy is fetched by the caller and compared as data.
	var (
		trust    *core.TrustPolicy
		findings []core.Finding
		trustErr error
	)
	if *explain {
		trust, trustErr = trustForTarget(ctx, target)
		if trustErr == nil {
			input := core.ExplainInput{
				Trust: trust, Token: p.token, Target: target,
				SourceCloud: runtimeCloud(rt),
				TargetRole:  targetRoleARN(target),
			}
			// Extracted here rather than in core, which is a leaf package and cannot import internal/jwt to read a token itself.
			if p.token != nil {
				input.IdPAuthorizedRoles, _ = jwt.StringOrSliceClaim(
					p.token.Reveal(), core.IdPAuthorizedRoleClaim)
			}
			findings = core.Explain(input)
		}
	}

	if *format == "json" {
		if err := writeDoctorJSON(os.Stdout, p, diagnoses, trust, findings, trustErr); err != nil {
			return err
		}
		return doctorVerdict(diagnoses, findings)
	}

	writeDiagnoses(os.Stdout, p, diagnoses)
	if *explain {
		writeExplanation(os.Stdout, trust, findings, trustErr)
	}
	return doctorVerdict(diagnoses, findings)
}

// doctorVerdict turns the preflight into an exit status: a failed check or a critical finding means the exchange will not work, and `doctor && deploy` must stop here.
func doctorVerdict(diagnoses []diagnosis, findings []core.Finding) error {
	failed := 0
	for _, d := range diagnoses {
		if !d.ok {
			failed++
		}
	}
	if failed > 0 {
		return errValidationFailed(fmt.Errorf("%d of %d preflight check(s) failed", failed, len(diagnoses)))
	}
	for _, f := range findings {
		if f.Severity == core.FindingCritical {
			return errValidationFailed(fmt.Errorf(
				"%d trust finding(s), the most severe critical: %s", len(findings), f.Summary))
		}
	}
	return nil
}

// targetRoleARN returns the role an AWS exchange will assume, or empty.
func targetRoleARN(target core.Target) string {
	if t, ok := target.(core.AWSTarget); ok {
		return t.RoleARN
	}
	return ""
}

// runtimeCloud returns the detected cloud, or empty.
func runtimeCloud(rt *core.Runtime) core.Cloud {
	if rt == nil {
		return ""
	}
	return rt.Cloud
}

// printRuntime writes the detected-runtime summary, degrading gracefully when detection failed (e.g. not running on a real cloud).
func printRuntime(w io.Writer, rt *core.Runtime, detectErr error) {
	if detectErr != nil || rt == nil {
		fmt.Fprintf(w, "Detected runtime:\n  (none) — %v\n", detectErr)
		return
	}
	fmt.Fprintf(w, "Detected runtime:\n  cloud:       %s\n  sub-runtime: %s\n  federatable: %t\n",
		rt.Cloud, rt.SubRuntime, rt.Federatable)
	if rt.Subject != "" {
		fmt.Fprintf(w, "  subject:     %s\n", rt.Subject)
	}
	if rt.Issuer != "" {
		fmt.Fprintf(w, "  issuer:      %s\n", rt.Issuer)
	}
	if !rt.Federatable {
		fmt.Fprintln(w, "\n⚠  This runtime cannot produce a federatable token. Use an OIDC-native source (e.g. EKS IRSA).")
	}
}

func cmdExchange(ctx context.Context, args []string, defaultFormat string) error {
	fs := newFlagSet("exchange")
	getTarget := targetFlags(fs)
	configPath, targetName := configFlags(fs)
	format := fs.String("format", defaultFormat, "output format: env|json|credential-process")
	if err := parseOnly(fs, args); err != nil {
		return err
	}

	flagTarget, err := getTarget()
	if err != nil {
		return err
	}
	target, sel, err := resolveRuntimeConfig(flagTarget, *configPath, *targetName)
	if err != nil {
		return err
	}
	if target.Cloud() == "" {
		return fmt.Errorf("--to or --config/--target is required")
	}
	if target.Audience() == "" {
		return fmt.Errorf("--audience is required (pinned per target)")
	}

	// Checked before anything is minted: a format that cannot carry the credential would otherwise print an empty one.
	switch *format {
	case "env", "json":
	case "credential-process":
		if target.Cloud() != core.AWS {
			return fmt.Errorf("--format credential-process is the AWS SDK contract and cannot carry a %s token; use --format json or env", target.Cloud())
		}
	default:
		return fmt.Errorf("unknown --format %q: want env, json or credential-process", *format)
	}

	// credential-process is the same operation as exchange wearing a different output contract, but a SIEM should be able to tell them apart: one is a person or a script, the other is an SDK refreshing on its own schedule.
	op := audit.OpExchange
	if *format == "credential-process" {
		op = audit.OpCredentialProcess
	}
	aud := newAuditor(op).with(func(e *audit.Event) {
		e.TargetCloud = string(target.Cloud())
		e.Role = auditRole(target)
	})

	creds, rt, err := brokerFor(sel).Exchange(ctx, target)
	if rt != nil {
		aud.with(func(e *audit.Event) { e.SourceIdentity = rt.Subject })
	}
	if err != nil {
		return aud.finish(err)
	}
	aud.with(func(e *audit.Event) { e.STSRequestID = creds.STSRequestID })
	_ = aud.finish(nil)

	switch {
	case *format == "env":
		fmt.Print(formatEnv(creds))
	case creds.Cloud == core.AWS:
		out, err := credentialProcessJSON(creds)
		if err != nil {
			return err
		}
		fmt.Println(string(out))
	default:
		out, err := bearerTokenJSON(creds)
		if err != nil {
			return err
		}
		fmt.Println(string(out))
	}
	return nil
}

func cmdConfigValidate(args []string) error {
	fs := newFlagSet("config-validate")
	path := fs.String("config", "cloud-auth.yaml", "path to the federation config")
	if err := parseOnly(fs, args); err != nil {
		return err
	}

	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	fmt.Printf("✓ config %s is valid (%d targets)\n", *path, len(c.Targets))
	for _, t := range c.Targets {
		fmt.Printf("  - %s → %s\n", t.Name, t.Cloud)
	}
	return nil
}
