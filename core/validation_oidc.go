package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Two checks that need nothing but the issuer URL: is the OIDC provider the trust names actually serving keys, and does this machine's clock agree with the internet.

// DefaultValidationHTTPClient is used by the discovery and clock-skew validators when no client is given. Tests point it at a fake or an offline transport. A plain *http.Client, so core imports nothing else from this module and stays a leaf package.
var DefaultValidationHTTPClient = &http.Client{Timeout: 10 * time.Second}

// DiscoveryURL is the OIDC discovery document for an issuer.
func DiscoveryURL(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
}

// OIDCDiscoveryValidator fetches the issuer's discovery document and its JWKS: a trust that names an issuer nobody can fetch keys from fails every exchange, and nothing else in `validate` would notice.
type OIDCDiscoveryValidator struct {
	issuer string
	client *http.Client
}

// NewOIDCDiscoveryValidator checks the issuer recorded for a mechanism; an empty issuer (a SigV4-style trust) is reported as skipped, not failed.
func NewOIDCDiscoveryValidator(issuer string, client *http.Client) *OIDCDiscoveryValidator {
	if client == nil {
		client = DefaultValidationHTTPClient
	}
	return &OIDCDiscoveryValidator{issuer: issuer, client: client}
}

func (v *OIDCDiscoveryValidator) ID() string   { return "oidc_discovery" }
func (v *OIDCDiscoveryValidator) Name() string { return "OIDC provider configuration" }
func (v *OIDCDiscoveryValidator) Description() string {
	return "Fetches the issuer's .well-known/openid-configuration, confirms its issuer field matches the trust, and fetches the JWKS it points at."
}

func (v *OIDCDiscoveryValidator) Validate(ctx context.Context, _ MechanismRef) ValidationCheck {
	check := NewCheck(v, SeverityError)

	if v.issuer == "" {
		return check.outcome(CheckStatusSkipped, "this mechanism records no OIDC issuer (a SigV4 or non-OIDC trust), so there is no discovery document to check", "")
	}
	url := DiscoveryURL(v.issuer)
	check.Evidence["discovery_url"] = url
	if !strings.HasPrefix(v.issuer, "https://") {
		return check.outcome(CheckStatusFailed, fmt.Sprintf("issuer %q is not https; no target cloud fetches signing keys over plain http", v.issuer),
			"Re-create the trust with the provider's https issuer URL.")
	}

	// go-oidc fetches the document and compares its issuer with the trust's byte for byte, as the targets do; a trailing slash is the classic mismatch, so it is called out rather than tolerated.
	client, probe := v.probeClient()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), v.issuer)
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err == nil {
		err = provider.Claims(&disc)
	}
	var mismatch *oidc.IssuerMismatchError
	if errors.As(err, &mismatch) {
		check.Evidence["issuer_field"] = mismatch.Discovered
		return check.outcome(CheckStatusFailed, fmt.Sprintf("discovery document says issuer %q but the trust names %q", mismatch.Discovered, v.issuer),
			"Re-create the trust with the issuer exactly as the discovery document states it; tokens carry that value in `iss`, and the target compares it character for character.")
	}
	if err != nil {
		// A redirect is reported, not followed, and go-oidc's error for any non-200 answer quotes the whole body: name the status instead.
		if probe.status != 0 && probe.status != http.StatusOK {
			err = fmt.Errorf("HTTP %d from %s", probe.status, url)
		}
		return check.outcome(CheckStatusFailed, fmt.Sprintf("discovery document unreachable: %v", err),
			"Every target cloud fetches this URL to verify tokens. Confirm the issuer URL in the trust is exactly what the provider publishes (scheme, host, path, trailing slash) and that it is publicly reachable on port 443.")
	}
	check.Evidence["issuer_field"] = disc.Issuer
	check.Evidence["jwks_uri"] = disc.JWKSURI

	if !strings.HasPrefix(disc.JWKSURI, "https://") {
		return check.outcome(CheckStatusFailed, fmt.Sprintf("jwks_uri %q is missing or not https", disc.JWKSURI),
			"The identity provider must publish its signing keys over HTTPS; this is a provider-side problem.")
	}

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := v.getJSON(ctx, disc.JWKSURI, &jwks); err != nil {
		return check.outcome(CheckStatusFailed, fmt.Sprintf("JWKS unreachable: %v", err),
			"The discovery document is fine but the key set is not; check the provider's status page, and that nothing on your network rewrites the jwks_uri host.")
	}
	check.Evidence["key_count"] = len(jwks.Keys)
	if len(jwks.Keys) == 0 {
		return check.outcome(CheckStatusFailed, "the JWKS contains no keys; no token from this issuer can be verified",
			"Wait for the provider to publish keys, or fix the jwks_uri if it points at the wrong document.")
	}
	withoutKid := 0
	for _, k := range jwks.Keys {
		if k.Kid == "" {
			withoutKid++
		}
	}
	check.Status = CheckStatusPassed
	check.Message = fmt.Sprintf("issuer matches; %d signing key(s) published", len(jwks.Keys))
	if withoutKid > 0 {
		check.Evidence["keys_without_kid"] = withoutKid
		check.Message += fmt.Sprintf("; %d lack a kid, which some targets (Anthropic) require", withoutKid)
	}
	return check
}

// probeResponseLimit caps what is read of a discovery document or a JWKS.
const probeResponseLimit = 1 << 20

// probeClient is the validator's client for go-oidc, which follows redirects and reads a body to its end unless the client it is handed does otherwise: a redirect is returned as the answer, the body is capped, and the transport records the status so a refusal can be named.
func (v *OIDCDiscoveryValidator) probeClient() (*http.Client, *probeTransport) {
	client := *v.client
	probe := &probeTransport{next: client.Transport}
	if probe.next == nil {
		probe.next = http.DefaultTransport
	}
	client.Transport = probe
	// The targets fetch exactly this URL, and "it works via another host" is not the same answer.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client, probe
}

// probeTransport serves one Validate call, so status needs no lock.
type probeTransport struct {
	next   http.RoundTripper
	status int
}

func (p *probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := p.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	p.status = resp.StatusCode
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, probeResponseLimit), resp.Body}
	return resp, nil
}

// getJSON fetches the JWKS: go-oidc keeps the key set it fetches to itself, and the check reports how many keys there are and which lack a kid.
func (v *OIDCDiscoveryValidator) getJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	// A redirect is reported, not followed: the targets fetch exactly this URL, and "it works via another host" is not the same answer.
	client := *v.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, probeResponseLimit))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return nil
}

// ClockSkewValidator compares the local clock with the Date header of a remote HTTPS response: tokens are time-bounded, and a skewed workload clock fails exchanges with errors that say nothing about time.
type ClockSkewValidator struct {
	url       string
	tolerance time.Duration
	client    *http.Client
	now       func() time.Time
}

// NewClockSkewValidator uses url as the remote time source (the issuer's discovery URL is the natural choice) and fails when the skew exceeds tolerance, which should be what the target accepts: 30s for Anthropic, about 5 minutes for the clouds.
func NewClockSkewValidator(url string, tolerance time.Duration, client *http.Client) *ClockSkewValidator {
	if client == nil {
		client = DefaultValidationHTTPClient
	}
	return &ClockSkewValidator{url: url, tolerance: tolerance, client: client, now: time.Now}
}

func (v *ClockSkewValidator) ID() string   { return "clock_skew" }
func (v *ClockSkewValidator) Name() string { return "Clock skew" }
func (v *ClockSkewValidator) Description() string {
	return "Compares the local clock with the Date header of a remote HTTPS response and fails when the difference exceeds what the target tolerates."
}

func (v *ClockSkewValidator) Validate(ctx context.Context, _ MechanismRef) ValidationCheck {
	check := NewCheck(v, SeverityError)

	if v.url == "" {
		return check.outcome(CheckStatusSkipped, "no remote time source: the mechanism records no issuer URL to ask", "")
	}
	check.Evidence["time_source"] = v.url
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, v.url, nil)
	if err != nil {
		return check.outcome(CheckStatusSkipped, err.Error(), "")
	}
	// A cached response carries the Date it was generated, not now.
	req.Header.Set("Cache-Control", "no-cache")
	sent := v.now()
	resp, err := v.client.Do(req)
	if err != nil {
		return check.outcome(CheckStatusSkipped, fmt.Sprintf("remote time source unreachable, skew not measured: %v", err), "")
	}
	_ = resp.Body.Close()
	received := v.now()
	remote, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return check.outcome(CheckStatusSkipped, "the remote answered without a usable Date header, so skew was not measured", "")
	}
	// If a cache answered anyway, Age says how old its Date is.
	if age, aerr := strconv.Atoi(resp.Header.Get("Age")); aerr == nil && age > 0 {
		remote = remote.Add(time.Duration(age) * time.Second)
	}
	// The Date header has one-second resolution and was stamped mid-request; the midpoint of the request is the fairest local comparison.
	local := sent.Add(received.Sub(sent) / 2)
	skew := local.Sub(remote)
	if skew < 0 {
		skew = -skew
	}
	check.Evidence["skew_seconds"] = int(skew / time.Second)
	check.Evidence["tolerance_seconds"] = int(v.tolerance / time.Second)
	if skew > v.tolerance {
		return check.outcome(CheckStatusFailed, fmt.Sprintf("local clock is %s off the remote; the target tolerates %s", skew.Round(time.Second), v.tolerance),
			"Sync the clock (chrony or systemd-timesyncd on Linux, the metadata time server on cloud VMs). Token exp/iat checks at the target will reject a skewed workload with an opaque authentication error.")
	}
	return check.outcome(CheckStatusPassed, fmt.Sprintf("local clock within %s of the remote (tolerance %s)", skew.Round(time.Second), v.tolerance), "")
}
