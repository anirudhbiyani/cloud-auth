package source

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
)

// defaultIMDSEndpoint is the link-local EC2 instance metadata endpoint.
const defaultIMDSEndpoint = "http://169.254.169.254"

// imdsTimeout bounds one metadata request: off EC2 nothing answers at the link-local address.
const imdsTimeout = 2 * time.Second

// newIMDSClient builds the SDK's instance-metadata client the way this source uses it: IMDSv2 only (a failed session-token request is an error, never a token-less IMDSv1 read), one attempt, the endpoint given rather than one from the environment, and responses capped at 1 MiB. A nil hc is a client with no proxy that refuses redirects.
func newIMDSClient(endpoint string, hc *http.Client) *imds.Client {
	if hc == nil {
		hc = httpx.NewMetadataClient(imdsTimeout)
	}
	return imds.New(imds.Options{
		Endpoint:          endpoint,
		HTTPClient:        httpx.LimitResponses(hc, 1<<20),
		EnableFallback:    aws.FalseTernary,
		ClientEnableState: imds.ClientEnabled,
		Retryer:           aws.NopRetryer{},
	})
}

// imdsGet reads one path under /latest/meta-data.
func (a *AWS) imdsGet(ctx context.Context, path string) ([]byte, error) {
	out, err := a.imds.GetMetadata(ctx, &imds.GetMetadataInput{Path: path})
	if err != nil {
		return nil, err
	}
	defer func() { _ = out.Content.Close() }()
	return io.ReadAll(out.Content)
}

// DefaultSTSEndpoint is the global AWS STS endpoint used to build the GetCallerIdentity proof.
const DefaultSTSEndpoint = "https://sts.amazonaws.com"

// defaultSigningRegion is used when no region is configured or discoverable.
const defaultSigningRegion = "us-east-1"

// credentialResolveTimeout bounds the ambient credential lookup.
const credentialResolveTimeout = 10 * time.Second

// emptyPayloadHash is SHA-256 of the empty string (GetCallerIdentity has no body).
const emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// AWS is the Source Identity Provider for EC2, ECS, Lambda, and EKS (IRSA and Pod Identity).
type AWS struct {
	getenv      func(string) string
	readFile    func(string) ([]byte, error)
	imds        *imds.Client
	region      string
	creds       aws.CredentialsProvider
	stsEndpoint string
	k8sClient   k8sTokenMinter // injected for tests; nil => derive in-cluster

	// proof selects the EC2/ECS/Lambda proof kind; see AWSProof.
	proof AWSProof
	// proofErr holds an unparseable AWSProofEnv value, surfaced by Mint.
	proofErr error
	// stsAPI, when non-nil, is the injected outbound-federation STS client.
	stsAPI   webIdentityTokenAPI
	outbound outboundState

	// The ambient config is resolved once and reused.
	// loadConfig loads the SDK's default configuration; a field so a test can make it fail.
	loadConfig func(context.Context) (aws.Config, error)
	cfgMu      sync.Mutex
	cfgDone    bool
	cfg        aws.Config
	cfgErr     error
}

type AWSOption func(*AWS)

func WithAWSEnv(f func(string) string) AWSOption { return func(a *AWS) { a.getenv = f } }

// WithAWSIMDS replaces the instance-metadata client. The default is IMDSv2 only; a replacement keeps that only if it sets EnableFallback to aws.FalseTernary.
func WithAWSIMDS(c *imds.Client) AWSOption                   { return func(a *AWS) { a.imds = c } }
func WithAWSRegion(r string) AWSOption                       { return func(a *AWS) { a.region = r } }
func WithAWSCredentials(p aws.CredentialsProvider) AWSOption { return func(a *AWS) { a.creds = p } }

// WithAWSK8sTokenClient injects a Kubernetes TokenRequest client used by the EKS-IRSA mint path to dynamically re-mint a projected token for a requested audience.
func WithAWSK8sTokenClient(c k8sTokenMinter) AWSOption { return func(a *AWS) { a.k8sClient = c } }

func NewAWS(opts ...AWSOption) *AWS {
	a := &AWS{
		getenv:      os.Getenv,
		readFile:    os.ReadFile,
		imds:        newIMDSClient(defaultIMDSEndpoint, nil),
		stsEndpoint: DefaultSTSEndpoint,
		loadConfig: func(ctx context.Context) (aws.Config, error) {
			return awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRetryMaxAttempts(2))
		},
	}
	for _, o := range opts {
		o(a)
	}
	a.resolveProof()
	return a
}

// subRuntime resolves the AWS sub-runtime from environment hints.
func (a *AWS) subRuntime() string {
	switch {
	case a.getenv("AWS_WEB_IDENTITY_TOKEN_FILE") != "":
		return "eks-irsa"
	case a.getenv("AWS_LAMBDA_FUNCTION_NAME") != "":
		// Lambda vends task-role credentials in-process; it mints the SigV4 GetCallerIdentity proof, same as EC2/ECS.
		return "lambda"
	case a.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") != "":
		// The EKS Pod Identity agent vends the pod's role credentials over the full URI. There is no OIDC token on disk, so the proof comes from STS, as on EC2.
		return "eks-pod-identity"
	case a.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "",
		a.getenv("ECS_CONTAINER_METADATA_URI_V4") != "",
		a.getenv("ECS_CONTAINER_METADATA_URI") != "":
		return "ecs"
	default:
		return "ec2"
	}
}

// Detect resolves the AWS sub-runtime, confirming EC2 via IMDS.
func (a *AWS) Detect(ctx context.Context) (*core.Runtime, error) {
	sub := a.subRuntime()
	rt := &core.Runtime{Cloud: core.AWS, SubRuntime: sub, Federatable: true}
	switch sub {
	case "eks-irsa":
		rt.Subject = a.getenv("AWS_ROLE_ARN")
	case "ec2":
		arn, err := a.imdsGet(ctx, "iam/info")
		if err != nil {
			// Try a lighter probe; if IMDS is unreachable, we're not on EC2.
			if _, err2 := a.imdsGet(ctx, "instance-id"); err2 != nil {
				return nil, fmt.Errorf("%w: %v", core.ErrNotThisRuntime, err2)
			}
		} else {
			// iam/info is a JSON document; the subject is the instance profile inside it, not the whole body.
			var info struct{ InstanceProfileArn string }
			if json.Unmarshal(arn, &info) == nil {
				rt.Subject = info.InstanceProfileArn
			}
		}
	}
	return rt, nil
}

// Mint produces the proof appropriate to the sub-runtime.
func (a *AWS) Mint(ctx context.Context, audience string) (*core.SourceToken, error) {
	if audience == "" {
		return nil, fmt.Errorf("aws: audience is required")
	}
	switch a.subRuntime() {
	case "eks-irsa":
		return a.mintIRSA(ctx, audience)
	default: // ec2, ecs, lambda, eks-pod-identity
		return a.mintPrincipalProof(ctx, audience)
	}
}

func (a *AWS) mintIRSA(ctx context.Context, audience string) (*core.SourceToken, error) {
	return mintProjected(ctx, "aws", "web identity token", a.getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), a.k8sClient, a.getenv, a.readFile, audience,
		"aws: projected web identity token audience %v does not include the requested audience %q; "+
			"set the projected service-account token's audience to match the target")
}

// mintSigV4 builds and SigV4-signs a GetCallerIdentity request, then serializes it into the GCP-expected token shape ({url, method, headers}).
func (a *AWS) mintSigV4(ctx context.Context, audience string) (*core.SourceToken, error) {
	creds, region, err := a.resolveCreds(ctx)
	if err != nil {
		return nil, err
	}
	// The credential scope's region must match the endpoint: the global endpoint only accepts us-east-1, so sign against the regional one.
	// ponytail: commercial partition only; aws-cn/aws-us-gov need their own DNS suffix when someone asks.
	endpoint := a.stsEndpoint
	if endpoint == DefaultSTSEndpoint && region != defaultSigningRegion {
		endpoint = "https://sts." + region + ".amazonaws.com"
	}
	reqURL := endpoint + "/?Action=GetCallerIdentity&Version=2011-06-15"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-goog-cloud-target-resource", audience)

	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, creds, req, emptyPayloadHash, "sts", region, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("aws: signing GetCallerIdentity: %w", err)
	}

	type kv struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	proof := struct {
		URL     string `json:"url"`
		Method  string `json:"method"`
		Headers []kv   `json:"headers"`
	}{URL: reqURL, Method: http.MethodPost}
	for k := range req.Header {
		proof.Headers = append(proof.Headers, kv{Key: k, Value: req.Header.Get(k)})
	}
	proof.Headers = append(proof.Headers, kv{Key: "host", Value: req.URL.Host})
	value, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	return &core.SourceToken{
		Kind:  core.AWSSigV4,
		Value: string(value),
		// Best-effort: the real principal is resolved by STS from the signature.
		Subject:  creds.AccessKeyID,
		Audience: audience,
	}, nil
}

// ambientConfig loads the SDK's default configuration once.
func (a *AWS) ambientConfig(ctx context.Context) (aws.Config, error) {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	if a.cfgDone {
		return a.cfg, a.cfgErr
	}
	// Bound the lookup: the chain ends at link-local IMDS, and off-EC2 nothing answers there.
	loadCtx, cancel := context.WithTimeout(ctx, credentialResolveTimeout)
	defer cancel()
	cfg, err := a.loadConfig(loadCtx)
	// The caller's own cancellation is not an answer worth remembering for the life of the process.
	if ctx.Err() != nil {
		return cfg, err
	}
	a.cfg, a.cfgErr, a.cfgDone = cfg, err, true
	return a.cfg, a.cfgErr
}

// resolveCreds returns the credentials and region for SigV4 signing, from the injected provider or else the ambient chain.
func (a *AWS) resolveCreds(ctx context.Context) (aws.Credentials, string, error) {
	provider, cfgRegion := a.creds, ""
	if provider == nil {
		cfg, err := a.ambientConfig(ctx)
		if err != nil {
			return aws.Credentials{}, "", fmt.Errorf("aws: loading config: %w", err)
		}
		provider, cfgRegion = cfg.Credentials, cfg.Region
	}
	c, err := provider.Retrieve(ctx)
	if err != nil {
		return aws.Credentials{}, "", fmt.Errorf("aws: retrieving credentials: %w", err)
	}
	return c, cmp.Or(a.region, cfgRegion, defaultSigningRegion), nil
}
