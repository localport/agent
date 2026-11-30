package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// OIDC workload identity. The agent obtains a token from the CI platform and
// exchanges it for a short-lived certificate, so no credential is stored in the
// repository, in the CI secret store, or on disk.
//
// The certificate is held in memory for the life of the process. A runner is
// ephemeral, so anything written to `~/.localport/identity` outlives the job
// that needed it.

const (
	// AudienceEnv holds the required OIDC audience shown in the dashboard when
	// the setup token is created. It is not a secret.
	AudienceEnv = "LOCALPORT_OIDC_AUDIENCE"

	// TokenEnv supplies the platform token directly, for example GitLab
	// id_tokens, Buildkite or a projected Kubernetes service account token.
	// It overrides platform detection.
	TokenEnv = "LOCALPORT_OIDC_TOKEN"

	// GitHub Actions sets both in jobs with the id-token write permission.
	githubTokenURLEnv     = "ACTIONS_ID_TOKEN_REQUEST_URL"
	githubRequestTokenEnv = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

// FetchWorkloadToken obtains an OIDC token for audience from the CI platform.
func FetchWorkloadToken(ctx context.Context, audience string) (string, error) {
	if strings.TrimSpace(audience) == "" {
		return "", fmt.Errorf("an OIDC audience is required (set --audience or %s)", AudienceEnv)
	}

	if token := strings.TrimSpace(os.Getenv(TokenEnv)); token != "" {
		return token, nil
	}
	if os.Getenv(githubTokenURLEnv) != "" {
		return fetchGitHubActionsToken(ctx, audience)
	}

	return "", errCIToken.With(nil, fmt.Sprintf(
		"no CI workload identity found: set %s, or on GitHub Actions add `permissions: { id-token: write }` to the job",
		TokenEnv))
}

// errCIToken is a failure to obtain the CI platform's OIDC token.
var errCIToken = errcode.New(errcode.CITokenUnavailable)

// fetchGitHubActionsToken calls the runner token service. The per-job request
// token is not stored or logged.
func fetchGitHubActionsToken(ctx context.Context, audience string) (string, error) {
	rawURL := os.Getenv(githubTokenURLEnv)
	requestToken := os.Getenv(githubRequestTokenEnv)
	if requestToken == "" {
		return "", errCIToken.With(nil, fmt.Sprintf("%s is set but %s is not; check `permissions: { id-token: write }` on the job",
			githubTokenURLEnv, githubRequestTokenEnv))
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", errCIToken.With(err, githubTokenURLEnv+" is not a URL")
	}
	// The URL comes from the environment and receives the request token, so
	// require https. The URL is not echoed in the error.
	if u.Scheme != "https" {
		return "", errCIToken.With(nil, githubTokenURLEnv+" must be an https URL")
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errCIToken.With(err, "")
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	req.Header.Set("Accept", "application/json; api-version=2.0")

	const service = "the GitHub Actions token service"
	resp, err := newHTTPClient().Do(req)
	if err != nil {
		return "", errCIToken.With(err, service+" could not be reached")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return "", errCIToken.With(&responseReadError{what: "the GitHub Actions OIDC token response", err: err}, service+" could not be reached")
	}
	// The status stays in the cause (--verbose); the body can echo the
	// request token and is never included.
	if isRedirect(resp.StatusCode) {
		return "", errCIToken.With(fmt.Errorf("HTTP %d", resp.StatusCode), service+" answered with a redirect; refusing to follow it")
	}
	if resp.StatusCode != http.StatusOK {
		return "", errCIToken.With(fmt.Errorf("HTTP %d", resp.StatusCode), service+" refused the request; check `permissions: { id-token: write }` on the job")
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Value == "" {
		return "", errCIToken.With(nil, service+" returned no token")
	}
	return payload.Value, nil
}

// ExchangeWorkloadToken exchanges a platform token for a short-lived
// certificate, written nowhere. The returned Meta pins the answer's signing
// root: with fingerprint set the root must be that one or chain from it;
// without, it is trusted on first use.
func (c *Client) ExchangeWorkloadToken(ctx context.Context, token, fingerprint string) (*Material, error) {
	kp, err := newKeyPair("")
	if err != nil {
		return nil, err
	}

	var resp issueResponse
	key := newIdempotencyKey()
	if err := retry(ctx, DefaultRetryBudget, nil, func() error {
		resp = issueResponse{}
		return c.postWithHeader(ctx, "/v1/mtls/certs", workloadTokenHeader, token, key, map[string]string{
			"csr_pem": string(kp.csrPEM),
		}, &resp)
	}); err != nil {
		return nil, err
	}
	if resp.CertPEM == "" {
		return nil, errAnswer.With(nil, "no certificate for the CSR")
	}
	m, err := c.assemble(kp.key, issuedMaterial{
		CertPEM:    resp.CertPEM,
		ChainPEM:   resp.CAChainPEM,
		Source:     SourceOIDC,
		RenewAfter: resp.RenewAfter,
		TeamName:   resp.TeamName,
	})
	if err != nil {
		return nil, err
	}
	if err := (RootPins{Fingerprint: fingerprint}).pin(m, resp.RootAnswer); err != nil {
		return nil, err
	}
	return m, nil
}

// workloadTokenHeader must match the server's constant. A workload token is a
// different credential class from a setup token, so it travels in its own
// header rather than in Authorization.
const workloadTokenHeader = "X-Workload-Token"
