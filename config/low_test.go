package config

import (
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestConfigExpressesAnthropicAndOpenAITargets(t *testing.T) {
	c, err := Load(writeConfig(t, `
version: 1
targets:
  - name: claude
    cloud: anthropic
    federation_rule: fdrl_1
    organization: 00000000-0000-0000-0000-000000000000
    service_account_id: svac_1
    workspace: wrkspc_1
    audience: https://api.anthropic.com
  - name: gpt
    cloud: openai
    identity_provider: wip_1
    service_account_id: sa_1
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if tgt, err := c.Target("claude"); err != nil || tgt.Cloud() != core.Anthropic {
		t.Errorf("claude: %v %v", tgt, err)
	}
	if tgt, err := c.Target("gpt"); err != nil || tgt.Cloud() != core.OpenAI {
		t.Errorf("gpt: %v %v", tgt, err)
	}
}

func TestServiceAccountIDIsForeignToAWS(t *testing.T) {
	_, err := Load(writeConfig(t, `
version: 1
targets:
  - name: a
    cloud: aws
    role: arn:aws:iam::123456789012:role/r
    service_account_id: svac_1
`))
	if err == nil {
		t.Error("service_account_id on an AWS target was accepted")
	}
}
