package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// This file implements the validation source interfaces from core, so the core's trust-policy and permission checks actually run against live IAM state instead of reporting "skipped".
var (
	_ core.TrustPolicySource   = (*Provider)(nil)
	_ core.GrantedPolicySource = (*Provider)(nil)
)

// iamPolicyDoc mirrors an IAM policy document.
type iamPolicyDoc struct {
	Statement []struct {
		Effect    string `json:"Effect"`
		Principal struct {
			Federated json.RawMessage `json:"Federated"`
		} `json:"Principal"`
		Condition map[string]map[string]json.RawMessage `json:"Condition"`
	} `json:"Statement"`
}

// stringOrSlice normalizes a JSON value that IAM allows to be either a string or an array of strings.
func stringOrSlice(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return nil
		}
		return []string{s}
	}
	var xs []string
	if err := json.Unmarshal(raw, &xs); err == nil {
		return xs
	}
	return nil
}

// issuerFromFederatedPrincipal turns a trust-policy principal into the issuer URL a token actually carries.
func issuerFromFederatedPrincipal(principal string) string {
	if principal == "" {
		return ""
	}
	if strings.HasPrefix(principal, "arn:") {
		if i := strings.Index(principal, ":oidc-provider/"); i >= 0 {
			return "https://" + principal[i+len(":oidc-provider/"):]
		}
		// A non-OIDC federated principal (e.g. SAML); return it unchanged so the mismatch is reported honestly rather than mangled into a URL.
		return principal
	}
	if strings.HasPrefix(principal, "https://") || strings.HasPrefix(principal, "http://") {
		return principal
	}
	return "https://" + principal
}

// TrustPolicy reads the role's live assume-role policy and normalizes it into the provider-neutral shape the core validator compares against.
func (p *Provider) TrustPolicy(ctx context.Context, ref core.MechanismRef) (*core.TrustPolicy, error) {
	roleName := ref.ResourceIDs["role_name"]
	if roleName == "" {
		return nil, fmt.Errorf("aws: mechanism ref %q has no role_name; cannot read its trust policy", ref.ID)
	}

	client, err := p.iam(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws: resolving IAM client: %w", err)
	}

	role, err := client.GetRole(ctx, roleName)
	if err != nil {
		return nil, fmt.Errorf("aws: reading role %s: %w", roleName, err)
	}
	if role == nil {
		return nil, fmt.Errorf("aws: role %s not found", roleName)
	}

	doc := role.AssumeRolePolicyDocument
	// IAM may hand back the document URL-encoded depending on the API path.
	if decoded, derr := urlDecodeIfNeeded(doc); derr == nil {
		doc = decoded
	}

	var parsed iamPolicyDoc
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		return nil, fmt.Errorf("aws: parsing trust policy for role %s: %w", roleName, err)
	}

	tp := &core.TrustPolicy{Raw: doc}
	seenAud := map[string]bool{}
	seenSub := map[string]bool{}
	var issuers []string

	for _, st := range parsed.Statement {
		// Only Allow statements grant trust; a Deny doesn't widen it.
		if st.Effect != "" && !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		// Every federated principal of every Allow statement is trusted, not just the first.
		fed := stringOrSlice(st.Principal.Federated)
		for _, principal := range fed {
			if issuer := issuerFromFederatedPrincipal(principal); !slices.Contains(issuers, issuer) {
				issuers = append(issuers, issuer)
			}
		}
		// Each statement grants on its own. One that pins no subject admits every subject, whatever a sibling statement pins.
		pinsSubject := false
		// Condition keys are "<provider>:aud" / ":sub" / ":oaud", across any operator (StringEquals, StringLike, ForAllValues:StringEquals, ...).
		for operator, kv := range st.Condition {
			for key, raw := range kv {
				claim := key
				if i := strings.LastIndex(key, ":"); i >= 0 {
					claim = key[i+1:]
				}
				values := stringOrSlice(raw)
				switch claim {
				// ":oaud" carries the real audience for Google, where ":aud" is mapped to the azp claim — collect both.
				case "aud", "oaud", "sub":
					seen, granted := seenAud, &tp.Audiences
					if claim == "sub" {
						seen, granted = seenSub, &tp.Subjects
					}
					for _, v := range values {
						tp.Conditions = append(tp.Conditions,
							core.TrustCondition{Operator: operator, Claim: claim, Value: v})
						// StringNotEquals/StringNotLike name who is kept OUT; the value is not a grant.
						if negatedOperator(operator) {
							continue
						}
						pinsSubject = pinsSubject || claim == "sub"
						if !seen[v] {
							seen[v] = true
							*granted = append(*granted, v)
						}
					}
				default:
					// sts:RoleAuthorizedByIdp is not a claim on the token — it is a question STS answers about one — but it has to be retained, or a reader of the parsed policy cannot see that it demands something the token may not carry.
					if key == core.IdPAuthorizedRoleConditionKey {
						for _, v := range values {
							tp.Conditions = append(tp.Conditions, core.TrustCondition{
								Operator: operator, Claim: core.IdPAuthorizedRoleConditionKey, Value: v,
							})
						}
					}
				}
			}
		}
		if len(fed) > 0 && !pinsSubject && !seenSub["*"] {
			seenSub["*"] = true
			tp.Subjects = append(tp.Subjects, "*")
		}
	}
	// Deterministic order: the operator map above iterates randomly, and a diff that reorders itself between runs is unreadable.
	slices.SortFunc(tp.Conditions, func(a, b core.TrustCondition) int {
		if n := strings.Compare(a.Claim, b.Claim); n != 0 {
			return n
		}
		if n := strings.Compare(a.Operator, b.Operator); n != 0 {
			return n
		}
		return strings.Compare(a.Value, b.Value)
	})
	// A role that trusts a second identity provider is wider than one issuer, and reporting only the first would let the issuer check pass on it. Naming them all makes that check fail, with every issuer in its evidence.
	tp.Issuer = strings.Join(issuers, ", ")
	return tp, nil
}

// GrantedPolicies lists what is actually attached to the role: managed policy ARNs plus inline policy names.
func (p *Provider) GrantedPolicies(ctx context.Context, ref core.MechanismRef) ([]string, error) {
	roleName := ref.ResourceIDs["role_name"]
	if roleName == "" {
		return nil, fmt.Errorf("aws: mechanism ref %q has no role_name; cannot list its policies", ref.ID)
	}

	client, err := p.iam(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws: resolving IAM client: %w", err)
	}

	attached, err := client.ListAttachedRolePolicies(ctx, roleName)
	if err != nil {
		return nil, fmt.Errorf("aws: listing attached policies for role %s: %w", roleName, err)
	}
	inline, err := client.ListRolePolicies(ctx, roleName)
	if err != nil {
		return nil, fmt.Errorf("aws: listing inline policies for role %s: %w", roleName, err)
	}

	out := make([]string, 0, len(attached)+len(inline))
	out = append(out, attached...)
	out = append(out, inline...)
	return out, nil
}

// urlDecodeIfNeeded percent-decodes an IAM policy document when it arrives URL-encoded, as the raw IAM API returns it. This package's own IAM client has already decoded it, and a document that is already JSON is left alone: decoding it again would rewrite any literal "%xx" or "+" inside a condition value.
func urlDecodeIfNeeded(doc string) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(doc), "{") {
		return doc, nil
	}
	return url.QueryUnescape(doc)
}

// negatedOperator reports whether an IAM condition operator excludes its values rather than admitting them (StringNotEquals, ForAnyValue:StringNotLike, …).
func negatedOperator(operator string) bool {
	if i := strings.LastIndex(operator, ":"); i >= 0 {
		operator = operator[i+1:]
	}
	return strings.Contains(operator, "Not")
}
