package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/audit"
)

// splitExecArgs splits an argv into the flags before "--" and the command (plus its args) after it.
func splitExecArgs(args []string) (flags []string, command []string, err error) {
	for i, a := range args {
		if a == "--" {
			flags = args[:i]
			command = args[i+1:]
			if len(command) == 0 {
				return nil, nil, errors.New("exec: no command after '--'")
			}
			return flags, command, nil
		}
	}
	return nil, nil, errors.New("exec: missing '--' separator before the command")
}

// credentialEnv returns the environment-variable assignments (KEY=VALUE) that inject the given credentials; formatEnv renders the same list.
func credentialEnv(c *core.Credentials) []string {
	// Injecting plaintext into a child process is this function's whole job.
	plain := c.Reveal()
	switch c.Cloud {
	case core.AWS:
		return []string{
			"AWS_ACCESS_KEY_ID=" + plain.AccessKeyID,
			"AWS_SECRET_ACCESS_KEY=" + plain.SecretAccessKey,
			"AWS_SESSION_TOKEN=" + plain.SessionToken,
		}
	case core.Anthropic:
		// The variable every Anthropic SDK reads as a bearer token.
		return []string{"ANTHROPIC_AUTH_TOKEN=" + plain.AccessToken}
	case core.OpenAI:
		// OpenAI SDKs send OPENAI_API_KEY as a bearer token, and a federated access token is exactly that.
		return []string{"OPENAI_API_KEY=" + plain.AccessToken}
	default:
		// GCP/Azure bearer token: no universal env var, expose a generic one.
		return []string{"CLOUD_AUTH_ACCESS_TOKEN=" + plain.AccessToken}
	}
}

// execEnviron composes the child process environment: the inherited base env with the credential variables appended (later entries win in os/exec).
func execEnviron(base []string, c *core.Credentials) []string {
	out := make([]string, 0, len(base)+3)
	out = append(out, base...)
	out = append(out, credentialEnv(c)...)
	return out
}

func cmdExec(ctx context.Context, args []string) error {
	flags, command, err := splitExecArgs(args)
	if err != nil {
		return err
	}

	fs := newFlagSet("exec")
	getTarget := targetFlags(fs)
	configPath, targetName := configFlags(fs)
	if err := parseOnly(fs, flags); err != nil {
		return err
	}

	target, sel, err := requiredTarget(getTarget, *configPath, *targetName)
	if err != nil {
		return err
	}

	// exec injects live credentials into a child process. The audit record is emitted BEFORE the child runs, not after.
	creds, err := exchangeAudited(ctx, audit.OpExec, sel, target)
	if err != nil {
		return err
	}

	// Running an operator-supplied command IS this subcommand's purpose — the
	// same contract as `env`, `aws-vault exec`, or `kubectl exec`. The argv comes
	// from this process's own command line after `--`, not from any remote or
	// untrusted source, and it is passed straight to execve: no shell is
	// interposed, so there is no metacharacter interpretation to inject through.
	// #nosec G204,G702 -- operator-supplied argv, executed without a shell
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Env = execEnviron(os.Environ(), creds)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		// Propagate the child's exit code.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		return fmt.Errorf("exec %s: %w", command[0], err)
	}
	return nil
}
