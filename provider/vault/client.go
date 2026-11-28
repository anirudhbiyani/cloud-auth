package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
)

// This file is the concrete client behind VaultClient.

const (
	// requestTimeout bounds a single API call.
	requestTimeout = 30 * time.Second
	// errorBodyLimit caps a retained upstream error body.
	errorBodyLimit = 512

	// tokenHeader carries the caller's Vault token.
	tokenHeader = "X-Vault-Token"
	// namespaceHeader selects a Vault Enterprise namespace.
	namespaceHeader = "X-Vault-Namespace"
)

// apiError is a Vault API failure with its status and messages preserved.
type apiError struct {
	StatusCode int
	Errors     []string
	Path       string
}

func (e *apiError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.Path != "" {
		return fmt.Sprintf("vault: %d on %s: %s", e.StatusCode, e.Path, msg)
	}
	return fmt.Sprintf("vault: %d: %s", e.StatusCode, msg)
}

// NotFound reports absence.
func (e *apiError) NotFound() bool { return e.StatusCode == http.StatusNotFound }

// Forbidden reports a permission failure — explicitly NOT absence.
func (e *apiError) Forbidden() bool { return e.StatusCode == http.StatusForbidden }

// Sealed reports that Vault is sealed or standby.
func (e *apiError) Sealed() bool {
	return e.StatusCode == http.StatusServiceUnavailable
}

// restClient implements VaultClient over Vault's HTTP API.
type restClient struct {
	http      *http.Client
	address   string
	token     string
	namespace string
}

// ClientOption configures the Vault client.
type ClientOption func(*restClient)

// WithHTTPClient overrides the HTTP client.
func WithHTTPClient(c *http.Client) ClientOption {
	return func(r *restClient) {
		// nil keeps the default client rather than arming a panic for the first request.
		if c != nil {
			r.http = c
		}
	}
}

// Address returns the Vault address this client talks to.
func (c *restClient) Address() string { return c.address }

// WithAddress sets the Vault address, overriding VAULT_ADDR.
func WithAddress(addr string) ClientOption {
	return func(r *restClient) { r.address = strings.TrimRight(addr, "/") }
}

// WithToken sets the Vault token, overriding VAULT_TOKEN.
func WithToken(token string) ClientOption {
	return func(r *restClient) { r.token = token }
}

// WithNamespace sets a Vault Enterprise namespace, overriding VAULT_NAMESPACE.
func WithNamespace(ns string) ClientOption {
	return func(r *restClient) { r.namespace = ns }
}

// NewClient builds a Vault client from the environment.
func NewClient(opts ...ClientOption) (VaultClient, error) {
	c := &restClient{
		http:      httpx.NewSTSClient(requestTimeout),
		address:   strings.TrimRight(os.Getenv("VAULT_ADDR"), "/"),
		token:     os.Getenv("VAULT_TOKEN"),
		namespace: os.Getenv("VAULT_NAMESPACE"),
	}
	for _, o := range opts {
		o(c)
	}

	if c.address == "" {
		return nil, errors.New("vault: VAULT_ADDR is not set")
	}
	u, err := url.Parse(c.address)
	if err != nil {
		return nil, fmt.Errorf("vault: VAULT_ADDR %q is not a URL: %w", c.address, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("vault: VAULT_ADDR %q must be http or https", c.address)
	}
	if c.token == "" {
		return nil, errors.New("vault: VAULT_TOKEN is not set")
	}
	return c, nil
}

// secret is Vault's response envelope.
type secret struct {
	RequestID     string          `json:"request_id"`
	LeaseID       string          `json:"lease_id"`
	LeaseDuration int             `json:"lease_duration"`
	Renewable     bool            `json:"renewable"`
	Data          json.RawMessage `json:"data"`
	Auth          *struct {
		ClientToken   string   `json:"client_token"`
		Accessor      string   `json:"accessor"`
		Policies      []string `json:"policies"`
		LeaseDuration int      `json:"lease_duration"`
		Renewable     bool     `json:"renewable"`
	} `json:"auth"`
}

// decodeData unmarshals the envelope's data field into out.
func (s *secret) decodeData(out any) error {
	if len(s.Data) == 0 {
		return errors.New("vault: response carried no data")
	}
	if err := json.Unmarshal(s.Data, out); err != nil {
		return fmt.Errorf("vault: decoding response data: %w", err)
	}
	return nil
}

// do performs one authenticated call against /v1/<path>.
func (c *restClient) do(ctx context.Context, method, path string, body any, out *secret) error {
	endpoint := c.address + "/v1/" + strings.TrimLeft(path, "/")

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("vault: encoding request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("vault: building request: %w", err)
	}
	req.Header.Set(tokenHeader, c.token)
	if c.namespace != "" {
		req.Header.Set(namespaceHeader, c.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("vault: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("vault: reading response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return parseAPIError(resp.StatusCode, raw, path)
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("vault: decoding response: %w", err)
	}
	return nil
}

// parseAPIError decodes Vault's {"errors": [...]} envelope.
func parseAPIError(status int, raw []byte, path string) error {
	e := &apiError{StatusCode: status, Path: path}

	var envelope struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil {
		for _, msg := range envelope.Errors {
			// Vault echoes request material into some errors, and a token present in one is a live credential.
			e.Errors = append(e.Errors, redact.Body(msg, errorBodyLimit))
		}
		return e
	}
	if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
		e.Errors = []string{redact.Body(trimmed, errorBodyLimit)}
	}
	return e
}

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
