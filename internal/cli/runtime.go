// This file holds the runtime (data-plane) subcommands: obtaining short-lived credentials for one cloud from a workload running in another, with zero static secrets.

package cli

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
	"github.com/anirudhbiyani/cloud-auth/source"
)

// targetFlags builds a core.Target from a flag set.
func targetFlags(fs *flag.FlagSet) func() (core.Target, error) {
	var t config.Target
	fs.StringVar(&t.Cloud, "to", "", "target: aws|gcp|azure|anthropic|openai")
	fs.StringVar(&t.Role, "role", "", "AWS role ARN")
	fs.StringVar(&t.SessionName, "session-name", "", "AWS sts:RoleSessionName (default: the proof's subject)")
	fs.StringVar(&t.WorkloadIdentityPool, "pool", "", "GCP workload identity pool provider resource name")
	fs.StringVar(&t.ImpersonateServiceAccount, "impersonate", "", "GCP service account to impersonate (optional)")
	fs.StringVar(&t.Tenant, "tenant", "", "Azure tenant id (GUID or verified domain)")
	fs.StringVar(&t.ClientID, "client-id", "", "Azure app/UAMI client id")
	fs.StringVar(&t.Scope, "scope", "", "Azure resource scope (required for azure)")
	fs.StringVar(&t.Audience, "audience", "", "token audience (defaults per cloud)")
	// Anthropic: the federation rule holds the match conditions, so the request names the rule and the identity rather than what the token must contain.
	fs.StringVar(&t.FederationRule, "federation-rule", "", "Anthropic federation rule id (fdrl_...)")
	fs.StringVar(&t.Organization, "organization", "", "Anthropic organization id")
	fs.StringVar(&t.ServiceAccountID, "service-account-id", "", "Anthropic (svac_...) or OpenAI service account id")
	fs.StringVar(&t.Workspace, "workspace", "", "Anthropic workspace id (wrkspc_...)")
	fs.StringVar(&t.IdentityProvider, "identity-provider", "", "OpenAI workload identity provider id")

	return func() (core.Target, error) {
		if strings.TrimSpace(t.Cloud) == "" {
			// A typed zero, not nil: core.Target is an interface, and every consumer calls a method on this before it can decide anything.
			return core.NoTarget{}, nil // the caller may resolve a target from --config
		}
		cloud, err := core.ParseCloud(t.Cloud)
		if err != nil {
			return nil, err
		}
		// Build, not the config path's resolve: flags are not validated here.
		return t.Build(cloud)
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
	configPath, targetName := configFlags(fs)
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
			} else if err := writeDoctorJSON(os.Stdout, preflight{runtime: rt, detectErr: mErr}, nil); err != nil {
				// json mode owes stdout one document on every path; the refusal goes in runtime.error.
				return err
			}
			return mErr
		}
	}
	if target.Cloud() == "" {
		// Detection-only.
		if *format == "json" {
			return writeDoctorJSON(os.Stdout,
				preflight{runtime: rt, detectErr: detectErr}, nil)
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

	if *format == "json" {
		if err := writeDoctorJSON(os.Stdout, p, diagnoses); err != nil {
			return err
		}
		return doctorVerdict(diagnoses)
	}

	writeDiagnoses(os.Stdout, p, diagnoses)
	return doctorVerdict(diagnoses)
}

// doctorVerdict turns the preflight into an exit status: a failed check means the exchange will not work, and `doctor && deploy` must stop here.
func doctorVerdict(diagnoses []diagnosis) error {
	failed := 0
	for _, d := range diagnoses {
		if !d.OK {
			failed++
		}
	}
	if failed > 0 {
		return errValidationFailed(fmt.Errorf("%d of %d preflight check(s) failed", failed, len(diagnoses)))
	}
	return nil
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
	if note := runtimeNote(rt); note != "" {
		fmt.Fprintf(w, "\n  note: %s\n", note)
	}
}

// runtimeNote says what a detected runtime needs before its proof is accepted, where that is not obvious from the runtime's name.
func runtimeNote(rt *core.Runtime) string {
	switch {
	case rt.Cloud == core.Azure && rt.SubRuntime != "aks-workload-identity":
		return "Azure managed identity mints a proof only for a dedicated audience: the application ID URI of an app\n" +
			"        registration that exposes no API (api://<application-id>), or api://AzureADTokenExchange for an Azure\n" +
			"        target. An audience naming a Microsoft resource is refused. The issuer and the subject (the identity's\n" +
			"        principal id) are in the token: preflight a target to see them."
	case rt.Cloud == core.AWS && rt.SubRuntime == "eks-pod-identity":
		return "EKS Pod Identity mints an OIDC proof through sts:GetWebIdentityToken, which needs outbound identity\n" +
			"        federation enabled on the account and that permission on the pod's role."
	default:
		return ""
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

	target, sel, err := requiredTarget(getTarget, *configPath, *targetName)
	if err != nil {
		return err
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
	creds, err := exchangeAudited(ctx, op, sel, target)
	if err != nil {
		return err
	}

	if *format == "env" {
		out, err := formatEnv(creds)
		if err != nil {
			return err
		}
		fmt.Print(out)
		return nil
	}
	render := bearerTokenJSON
	if creds.Cloud == core.AWS {
		render = credentialProcessJSON
	}
	out, err := render(creds)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// requiredTarget resolves the target from flags and config for the commands that cannot run without one.
func requiredTarget(getTarget func() (core.Target, error), configPath, targetName string) (core.Target, core.Selector, error) {
	flagTarget, err := getTarget()
	if err != nil {
		return nil, core.Selector{}, err
	}
	target, sel, err := resolveRuntimeConfig(flagTarget, configPath, targetName)
	if err != nil {
		return nil, sel, err
	}
	if target.Cloud() == "" {
		return nil, sel, fmt.Errorf("--to or --config/--target is required")
	}
	if target.Audience() == "" {
		return nil, sel, fmt.Errorf("--audience is required (pinned per target)")
	}
	return target, sel, nil
}

// exchangeAudited performs the exchange and emits its audit record before returning, whatever the outcome.
func exchangeAudited(ctx context.Context, op audit.Operation, sel core.Selector, target core.Target) (*core.Credentials, error) {
	aud := newAuditor(op)
	aud.event.TargetCloud, aud.event.Role = string(target.Cloud()), auditRole(target)
	creds, rt, err := brokerFor(sel).Exchange(ctx, target)
	if rt != nil {
		aud.event.SourceIdentity = rt.Subject
	}
	if err != nil {
		return nil, aud.finish(err)
	}
	aud.event.STSRequestID = creds.STSRequestID
	return creds, aud.finish(nil)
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
