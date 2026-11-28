package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The VaultClient surface.

// --- Auth methods ---

// EnableAuthMethod mounts an auth method at path.
func (c *restClient) EnableAuthMethod(ctx context.Context, path, methodType string, config *AuthMethodConfig) error {
	body := map[string]any{"type": methodType}
	if config != nil {
		if config.Description != "" {
			body["description"] = config.Description
		}
		if cfg := tuneConfig(config); len(cfg) > 0 {
			body["config"] = cfg
		}
	}
	return c.do(ctx, http.MethodPost, "sys/auth/"+mountPath(path), body, nil)
}

// DisableAuthMethod unmounts the auth method at path.
func (c *restClient) DisableAuthMethod(ctx context.Context, path string) error {
	return c.do(ctx, http.MethodDelete, "sys/auth/"+mountPath(path), nil, nil)
}

// ReadAuthMethod reads the auth method mounted at path.
func (c *restClient) ReadAuthMethod(ctx context.Context, path string) (*AuthMethod, error) {
	var resp secret
	if err := c.do(ctx, http.MethodGet, "sys/mounts/auth/"+mountPath(path), nil, &resp); err != nil {
		return nil, err
	}
	var data struct {
		Type        string `json:"type"`
		Description string `json:"description"`
		Config      struct {
			DefaultLeaseTTL int `json:"default_lease_ttl"`
			MaxLeaseTTL     int `json:"max_lease_ttl"`
		} `json:"config"`
	}
	if err := resp.decodeData(&data); err != nil {
		return nil, err
	}
	return &AuthMethod{
		Type:        data.Type,
		Path:        trimPath(path),
		Description: data.Description,
		Config: &AuthMethodConfig{
			DefaultLeaseTTL: secondsToTTL(data.Config.DefaultLeaseTTL),
			MaxLeaseTTL:     secondsToTTL(data.Config.MaxLeaseTTL),
			Description:     data.Description,
		},
	}, nil
}

// --- JWT/OIDC auth ---

// WriteJWTRole creates or updates a JWT auth role.
func (c *restClient) WriteJWTRole(ctx context.Context, path, roleName string, role *JWTRole) error {
	if role == nil {
		return fmt.Errorf("vault: role is required")
	}
	return c.do(ctx, http.MethodPost, authRolePath(path, roleName), role, nil)
}

// ReadJWTRole reads a JWT auth role.
func (c *restClient) ReadJWTRole(ctx context.Context, path, roleName string) (*JWTRole, error) {
	var resp secret
	if err := c.do(ctx, http.MethodGet, authRolePath(path, roleName), nil, &resp); err != nil {
		return nil, err
	}
	var role JWTRole
	if err := resp.decodeData(&role); err != nil {
		return nil, err
	}
	return &role, nil
}

// DeleteJWTRole deletes a JWT auth role.
func (c *restClient) DeleteJWTRole(ctx context.Context, path, roleName string) error {
	return c.do(ctx, http.MethodDelete, authRolePath(path, roleName), nil, nil)
}

// WriteJWTConfig configures the JWT auth method's issuer trust.
func (c *restClient) WriteJWTConfig(ctx context.Context, path string, config *JWTAuthConfig) error {
	if config == nil {
		return fmt.Errorf("vault: config is required")
	}
	return c.do(ctx, http.MethodPost, "auth/"+mountPath(path)+"/config", config, nil)
}

// ReadJWTConfig reads the JWT auth method's configuration.
func (c *restClient) ReadJWTConfig(ctx context.Context, path string) (*JWTAuthConfig, error) {
	var resp secret
	if err := c.do(ctx, http.MethodGet, "auth/"+mountPath(path)+"/config", nil, &resp); err != nil {
		return nil, err
	}
	var config JWTAuthConfig
	if err := resp.decodeData(&config); err != nil {
		return nil, err
	}
	return &config, nil
}

// --- AWS auth ---

// WriteAWSRole creates or updates an AWS auth role.
func (c *restClient) WriteAWSRole(ctx context.Context, path, roleName string, role *AWSRole) error {
	if role == nil {
		return fmt.Errorf("vault: role is required")
	}
	return c.do(ctx, http.MethodPost, authRolePath(path, roleName), role, nil)
}

// ReadAWSRole reads an AWS auth role.
func (c *restClient) ReadAWSRole(ctx context.Context, path, roleName string) (*AWSRole, error) {
	var resp secret
	if err := c.do(ctx, http.MethodGet, authRolePath(path, roleName), nil, &resp); err != nil {
		return nil, err
	}
	var role AWSRole
	if err := resp.decodeData(&role); err != nil {
		return nil, err
	}
	return &role, nil
}

// DeleteAWSRole deletes an AWS auth role.
func (c *restClient) DeleteAWSRole(ctx context.Context, path, roleName string) error {
	return c.do(ctx, http.MethodDelete, authRolePath(path, roleName), nil, nil)
}

// WriteAWSConfig configures the AWS auth method's client credentials.
func (c *restClient) WriteAWSConfig(ctx context.Context, path string, config *AWSAuthConfig) error {
	if config == nil {
		return fmt.Errorf("vault: config is required")
	}
	return c.do(ctx, http.MethodPost, "auth/"+mountPath(path)+"/config/client", config, nil)
}

// --- Policies ---

// WritePolicy creates or updates an ACL policy.
func (c *restClient) WritePolicy(ctx context.Context, name, policy string) error {
	body := map[string]string{"policy": policy}
	return c.do(ctx, http.MethodPut, "sys/policies/acl/"+url.PathEscape(name), body, nil)
}

// DeletePolicy deletes an ACL policy.
func (c *restClient) DeletePolicy(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "sys/policies/acl/"+url.PathEscape(name), nil, nil)
}

// --- Path helpers ---

// trimPath normalizes a mount path: no leading or trailing slash.
func trimPath(path string) string {
	return strings.Trim(path, "/")
}

// mountPath is trimPath for use in a request URL: each segment escaped, so a "#", "?" or ".." in a mount cannot end the path early or climb out of it. Mounts may legitimately contain "/".
func mountPath(path string) string {
	segs := strings.Split(trimPath(path), "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return strings.Join(segs, "/")
}

// authRolePath builds auth/<mount>/role/<name>.
func authRolePath(mount, role string) string {
	return fmt.Sprintf("auth/%s/role/%s", mountPath(mount), url.PathEscape(role))
}

// tuneConfig renders the mount-tuning fields Vault accepts.
func tuneConfig(config *AuthMethodConfig) map[string]any {
	out := map[string]any{}
	if config == nil {
		return out
	}
	if config.DefaultLeaseTTL != "" {
		out["default_lease_ttl"] = config.DefaultLeaseTTL
	}
	if config.MaxLeaseTTL != "" {
		out["max_lease_ttl"] = config.MaxLeaseTTL
	}
	if config.Description != "" {
		out["description"] = config.Description
	}
	return out
}

// secondsToTTL renders a Vault duration as the string form the write side takes, so a value read back can be written back unchanged.
func secondsToTTL(seconds int) string {
	if seconds == 0 {
		return ""
	}
	return strconv.Itoa(seconds) + "s"
}

// --- Enumeration ---

// ListAuthMethods returns the mounted auth methods keyed by path.
func (c *restClient) ListAuthMethods(ctx context.Context) (map[string]*AuthMethod, error) {
	var resp secret
	if err := c.do(ctx, http.MethodGet, "sys/auth", nil, &resp); err != nil {
		return nil, err
	}

	// sys/auth answers with the mount table at the TOP level on older Vault and under "data" on newer.
	raw := resp.Data
	if len(raw) == 0 {
		return map[string]*AuthMethod{}, nil
	}

	var table map[string]struct {
		Type        string `json:"type"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		return nil, fmt.Errorf("vault: decoding the auth mount table: %w", err)
	}

	out := make(map[string]*AuthMethod, len(table))
	for path, mount := range table {
		trimmed := trimPath(path)
		out[trimmed] = &AuthMethod{
			Type: mount.Type, Path: trimmed, Description: mount.Description,
		}
	}
	return out, nil
}

// ListRoleNames lists the role names on one auth mount.
func (c *restClient) ListRoleNames(ctx context.Context, path string) ([]string, error) {
	var resp secret
	endpoint := fmt.Sprintf("auth/%s/role?list=true", mountPath(path))
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.NotFound() {
			return nil, nil
		}
		return nil, err
	}

	var data struct {
		Keys []string `json:"keys"`
	}
	if err := resp.decodeData(&data); err != nil {
		return nil, nil
	}
	return data.Keys, nil
}
