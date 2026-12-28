package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/qf-studio/auth-service/internal/api"
	"github.com/qf-studio/auth-service/internal/config"
	"github.com/qf-studio/auth-service/internal/domain"
	"github.com/qf-studio/auth-service/internal/dpop"
	"github.com/qf-studio/auth-service/internal/health"
	"github.com/qf-studio/auth-service/internal/middleware"
)

// --- DPoP test helpers ---

func generateECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func ecPublicJWK(pub *ecdsa.PublicKey) map[string]interface{} {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()
	xPadded := make([]byte, byteLen)
	yPadded := make([]byte, byteLen)
	copy(xPadded[byteLen-len(xBytes):], xBytes)
	copy(yPadded[byteLen-len(yBytes):], yBytes)
	return map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xPadded),
		"y":   base64.RawURLEncoding.EncodeToString(yPadded),
	}
}

func computeThumbprint(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	jwk := ecPublicJWK(pub)
	canonical := map[string]interface{}{
		"crv": jwk["crv"],
		"kty": jwk["kty"],
		"x":   jwk["x"],
		"y":   jwk["y"],
	}
	b, err := json.Marshal(canonical)
	require.NoError(t, err)
	hash := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func buildDPoPProof(t *testing.T, key *ecdsa.PrivateKey, method, uri, jti string) string {
	t.Helper()
	return buildDPoPProofWith(t, key, method, uri, jti, nil)
}

// buildDPoPProofWith is buildDPoPProof with extra claims (ath, nonce).
func buildDPoPProofWith(t *testing.T, key *ecdsa.PrivateKey, method, uri, jti string, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"jti": jti,
		"htm": method,
		"htu": uri,
		"iat": float64(time.Now().Unix()),
	}
	for k, v := range extra {
		claims[k] = v
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "dpop+jwt"
	token.Header["jwk"] = ecPublicJWK(&key.PublicKey)
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

// --- Mock DPoP service ---

// mockDPoPService implements api.DPoPService for testing. When expectedHTU is
// set, ValidateProof fails unless the httpURI it receives matches exactly —
// this stands in for the real service's htu matching (RFC 9449 §4.3)
// without pulling in internal/dpop. gotHTU records the last httpURI seen so
// tests can assert on the reconstructed request URI directly.
type mockDPoPService struct {
	enabled     bool
	thumbprint  string
	err         error
	expectedHTU string
	gotHTU      string
}

func (m *mockDPoPService) Enabled() bool { return m.enabled }
func (m *mockDPoPService) ValidateProof(_ context.Context, _, _, httpURI string) (*api.DPoPProofClaims, error) {
	m.gotHTU = httpURI
	if m.expectedHTU != "" && httpURI != m.expectedHTU {
		return nil, fmt.Errorf("htu %q does not match %q", m.expectedHTU, httpURI)
	}
	if m.err != nil {
		return nil, m.err
	}
	return &api.DPoPProofClaims{JKTThumbprint: m.thumbprint}, nil
}
func (m *mockDPoPService) IssueNonce(_ context.Context) (string, error) {
	return "test-nonce", nil
}

// mockDPoPMWValidator implements middleware.DPoPProofValidator for testing,
// with the same expectedHTU/gotHTU behavior as mockDPoPService above.
type mockDPoPMWValidator struct {
	enabled     bool
	thumbprint  string
	err         error
	expectedHTU string
	gotHTU      string
}

func (m *mockDPoPMWValidator) Enabled() bool { return m.enabled }
func (m *mockDPoPMWValidator) IssueNonce(_ context.Context) (string, error) {
	return "test-nonce", nil
}
func (m *mockDPoPMWValidator) ValidateProof(_ context.Context, _, _, httpURI, _ string) (string, error) {
	m.gotHTU = httpURI
	if m.expectedHTU != "" && httpURI != m.expectedHTU {
		return "", fmt.Errorf("htu %q does not match %q", m.expectedHTU, httpURI)
	}
	if m.err != nil {
		return "", m.err
	}
	return m.thumbprint, nil
}

// newDPoPIntegrationRouter builds a full public router with DPoP support.
// trustedProxyCIDRs controls when X-Forwarded-Proto is honored while
// reconstructing the request URI for htu matching.
func newDPoPIntegrationRouter(
	authSvc api.AuthService,
	tokenSvc api.TokenService,
	dpopSvc api.DPoPService,
	validator middleware.TokenValidator,
	dpopValidator middleware.DPoPProofValidator,
	trustedProxyCIDRs []*net.IPNet,
) *gin.Engine {
	svc := &api.Services{Auth: authSvc, Token: tokenSvc, DPoP: dpopSvc, TrustedProxyCIDRs: trustedProxyCIDRs}
	mw := &api.MiddlewareStack{
		Auth: middleware.AuthMiddleware(validator),
	}
	if dpopValidator != nil {
		mw.DPoP = middleware.DPoPMiddleware(dpopValidator, trustedProxyCIDRs)
	}
	return mustRouter(api.NewPublicRouter(svc, mw, health.NewService()))
}

// --- Integration Tests ---

func TestDPoP_TokenEndpoint_WithDPoPProof(t *testing.T) {
	key := generateECKey(t)
	thumbprint := computeThumbprint(t, &key.PublicKey)

	dpopSvc := &mockDPoPService{
		enabled:    true,
		thumbprint: thumbprint,
	}

	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{
				AccessToken:  "qf_at_dpop_bound",
				RefreshToken: "qf_rt_new",
				TokenType:    "DPoP",
				ExpiresIn:    900,
			}, nil
		},
	}

	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, dpopSvc, validator, nil, nil)

	proof := buildDPoPProof(t, key, "POST", "http://localhost/auth/token", "jti-integ-1")

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var resp api.AuthResult
	err := json.Unmarshal(w.Body.Bytes(), &resp)
	require.NoError(t, err)
	assert.Equal(t, "DPoP", resp.TokenType)
}

func TestDPoP_TokenEndpoint_WithoutDPoP_ReturnsBearer(t *testing.T) {
	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{
				AccessToken:  "qf_at_bearer",
				RefreshToken: "qf_rt_new",
				TokenType:    "Bearer",
				ExpiresIn:    900,
			}, nil
		},
	}

	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, nil, validator, nil, nil)

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var resp api.AuthResult
	err := json.Unmarshal(w.Body.Bytes(), &resp)
	require.NoError(t, err)
	assert.Equal(t, "Bearer", resp.TokenType)
}

// --- TRUSTED_PROXY_CIDRS / X-Forwarded-Proto behind a TLS-terminating ALB (GH-508) ---
// Exercises internal/api/token_handlers.go's requestURI reconstruction, the
// second of the two htu-scheme sites fixed for GH-508 (the first being
// internal/middleware/dpop.go, covered by internal/middleware/dpop_test.go).

func TestDPoP_TokenEndpoint_TrustedProxy_HonorsForwardedProto(t *testing.T) {
	dpopSvc := &mockDPoPService{
		enabled:     true,
		thumbprint:  "jkt-trusted",
		expectedHTU: "https://auth.quantflow.studio/auth/token",
	}
	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{
				AccessToken: "qf_at_x",
				TokenType:   "DPoP",
				ExpiresIn:   900,
			}, nil
		},
	}
	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	_, trustedCIDR, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, dpopSvc, validator, nil, []*net.IPNet{trustedCIDR})

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Host = "auth.quantflow.studio"
	req.RemoteAddr = "10.5.5.5:9999" // inside the trusted (ALB/VPC) CIDR
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", "proof")
	req.Header.Set("X-Forwarded-Proto", "https")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "https://auth.quantflow.studio/auth/token", dpopSvc.gotHTU)
}

func TestDPoP_TokenEndpoint_UntrustedProxy_ForwardedProtoIgnored(t *testing.T) {
	// Spoofing test: X-Forwarded-Proto from an untrusted source must not flip
	// the reconstructed scheme. The proof below claims an https htu, but since
	// the peer is not in the trusted CIDRs the header is ignored, the
	// connection is treated as plain http, and validation fails.
	dpopSvc := &mockDPoPService{
		enabled:     true,
		expectedHTU: "https://auth.quantflow.studio/auth/token",
	}
	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	_, trustedCIDR, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	router := newDPoPIntegrationRouter(&mockAuthService{}, &mockTokenService{}, dpopSvc, validator, nil, []*net.IPNet{trustedCIDR})

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Host = "auth.quantflow.studio"
	req.RemoteAddr = "203.0.113.9:1111" // outside the trusted CIDR
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", "spoofed-proof")
	req.Header.Set("X-Forwarded-Proto", "https") // spoofed; must be ignored
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "invalid DPoP proof")
	assert.Equal(t, "http://auth.quantflow.studio/auth/token", dpopSvc.gotHTU)
}

func TestDPoP_TokenEndpoint_UntrustedProxy_HTTPHTUStillAccepted(t *testing.T) {
	dpopSvc := &mockDPoPService{
		enabled:     true,
		thumbprint:  "jkt-untrusted",
		expectedHTU: "http://auth.quantflow.studio/auth/token",
	}
	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{
				AccessToken: "qf_at_y",
				TokenType:   "DPoP",
				ExpiresIn:   900,
			}, nil
		},
	}
	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	_, trustedCIDR, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, dpopSvc, validator, nil, []*net.IPNet{trustedCIDR})

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Host = "auth.quantflow.studio"
	req.RemoteAddr = "203.0.113.9:1111" // outside the trusted CIDR
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", "proof")
	req.Header.Set("X-Forwarded-Proto", "https") // spoofed; must be ignored
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "http://auth.quantflow.studio/auth/token", dpopSvc.gotHTU)
}

func TestDPoP_TokenEndpoint_NoTrustedProxiesConfigured_ForwardedHeaderIgnored(t *testing.T) {
	// Default (TRUSTED_PROXY_CIDRS empty): X-Forwarded-Proto is ignored no
	// matter the peer address, preserving pre-existing behavior.
	dpopSvc := &mockDPoPService{
		enabled:     true,
		thumbprint:  "jkt-default",
		expectedHTU: "http://auth.quantflow.studio/auth/token",
	}
	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{
				AccessToken: "qf_at_z",
				TokenType:   "DPoP",
				ExpiresIn:   900,
			}, nil
		},
	}
	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, dpopSvc, validator, nil, nil)

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Host = "auth.quantflow.studio"
	req.RemoteAddr = "10.5.5.5:9999" // would be trusted if any CIDR were configured
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", "proof")
	req.Header.Set("X-Forwarded-Proto", "https")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "http://auth.quantflow.studio/auth/token", dpopSvc.gotHTU)
}

func TestDPoP_TokenEndpoint_HostFromRequestHost(t *testing.T) {
	// The htu host always comes from Request.Host: the ALB preserves the
	// original Host header but forwards a client-supplied X-Forwarded-Host
	// unchanged, so that header is never read, even from a trusted peer.
	_, albCIDR, err := net.ParseCIDR("10.40.0.0/24")
	require.NoError(t, err)

	tests := []struct {
		name       string
		cidrs      []*net.IPNet
		remoteAddr string
		headers    map[string]string
		wantHTU    string
	}{
		{
			name:       "trusted peer: X-Forwarded-Host ignored, X-Forwarded-Proto honored",
			cidrs:      []*net.IPNet{albCIDR},
			remoteAddr: "10.40.0.5:9999",
			headers: map[string]string{
				"X-Forwarded-Host":  "evil.example",
				"X-Forwarded-Proto": "https",
			},
			wantHTU: "https://auth.quantflow.studio/auth/token",
		},
		{
			name:       "untrusted peer: both forwarded headers ignored",
			cidrs:      []*net.IPNet{albCIDR},
			remoteAddr: "203.0.113.9:4444",
			headers: map[string]string{
				"X-Forwarded-Host":  "evil.example",
				"X-Forwarded-Proto": "https",
			},
			wantHTU: "http://auth.quantflow.studio/auth/token",
		},
		{
			name:       "no CIDRs configured: both forwarded headers ignored",
			cidrs:      nil,
			remoteAddr: "10.40.0.5:9999",
			headers: map[string]string{
				"X-Forwarded-Host":  "evil.example",
				"X-Forwarded-Proto": "https",
			},
			wantHTU: "http://auth.quantflow.studio/auth/token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dpopSvc := &mockDPoPService{enabled: true, thumbprint: "jkt-host"}
			tokenSvc := &mockTokenService{
				refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
					return &api.AuthResult{AccessToken: "qf_at_h", TokenType: "DPoP", ExpiresIn: 900}, nil
				},
			}
			validator := &mockTokenValidator{
				claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
			}

			router := newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc, dpopSvc, validator, nil, tt.cidrs)

			body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
			req.Host = "auth.quantflow.studio"
			req.RemoteAddr = tt.remoteAddr
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("DPoP", "proof")
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, tt.wantHTU, dpopSvc.gotHTU)
		})
	}
}

func TestDPoP_TokenEndpoint_InvalidProof(t *testing.T) {
	dpopSvc := &mockDPoPService{
		enabled: true,
		err:     fmt.Errorf("invalid signature"),
	}

	validator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-1", TokenID: "tok-1"},
	}

	router := newDPoPIntegrationRouter(&mockAuthService{}, &mockTokenService{}, dpopSvc, validator, nil, nil)

	body := `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", "invalid-proof")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "invalid DPoP proof")
}

func TestDPoP_ProtectedEndpoint_BoundToken_ValidProof(t *testing.T) {
	key := generateECKey(t)
	thumbprint := computeThumbprint(t, &key.PublicKey)

	tokenValidator := &mockTokenValidator{
		claims: &domain.TokenClaims{
			Subject:       "user-dpop",
			TokenID:       "tok-dpop",
			JKTThumbprint: thumbprint,
		},
	}

	dpopMWValidator := &mockDPoPMWValidator{
		enabled:    true,
		thumbprint: thumbprint,
	}

	router := newDPoPIntegrationRouter(
		&mockAuthService{},
		&mockTokenService{},
		nil,
		tokenValidator,
		dpopMWValidator,
		nil,
	)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
	req.Header.Set("Authorization", "Bearer qf_at_dpop_bound_token")
	req.Header.Set("DPoP", "valid-dpop-proof")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestDPoP_ProtectedEndpoint_BoundToken_MissingProof(t *testing.T) {
	tokenValidator := &mockTokenValidator{
		claims: &domain.TokenClaims{
			Subject:       "user-dpop",
			TokenID:       "tok-dpop",
			JKTThumbprint: "some-jkt",
		},
	}

	dpopMWValidator := &mockDPoPMWValidator{
		enabled:    true,
		thumbprint: "some-jkt",
	}

	router := newDPoPIntegrationRouter(
		&mockAuthService{},
		&mockTokenService{},
		nil,
		tokenValidator,
		dpopMWValidator,
		nil,
	)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
	req.Header.Set("Authorization", "Bearer qf_at_dpop_bound_token")
	// No DPoP header
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "DPoP proof required")
}

func TestDPoP_ProtectedEndpoint_BoundToken_WrongKey(t *testing.T) {
	tokenValidator := &mockTokenValidator{
		claims: &domain.TokenClaims{
			Subject:       "user-dpop",
			TokenID:       "tok-dpop",
			JKTThumbprint: "expected-jkt",
		},
	}

	dpopMWValidator := &mockDPoPMWValidator{
		enabled:    true,
		thumbprint: "wrong-jkt",
	}

	router := newDPoPIntegrationRouter(
		&mockAuthService{},
		&mockTokenService{},
		nil,
		tokenValidator,
		dpopMWValidator,
		nil,
	)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
	req.Header.Set("Authorization", "Bearer qf_at_dpop_bound_token")
	req.Header.Set("DPoP", "proof-with-different-key")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "does not match")
}

func TestDPoP_ProtectedEndpoint_UnboundToken_NoProofNeeded(t *testing.T) {
	tokenValidator := &mockTokenValidator{
		claims: &domain.TokenClaims{
			Subject: "user-bearer",
			TokenID: "tok-bearer",
			// No JKTThumbprint — unbound token
		},
	}

	dpopMWValidator := &mockDPoPMWValidator{
		enabled:    true,
		thumbprint: "irrelevant",
	}

	router := newDPoPIntegrationRouter(
		&mockAuthService{},
		&mockTokenService{},
		nil,
		tokenValidator,
		dpopMWValidator,
		nil,
	)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
	req.Header.Set("Authorization", "Bearer qf_at_bearer_token")
	// No DPoP header — should work fine for unbound tokens
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

// --- Real dpop.Validator behind the router (GH-540) ---

const dpopBoundTestToken = "qf_at_dpop_bound_token" //nolint:gosec // test value

// newRealDPoPRouter wires the router with the production adapters around one
// dpop.Validator, as cmd/server does. The access token is bound to thumbprint.
func newRealDPoPRouter(t *testing.T, cfg config.DPoPConfig, thumbprint string) *gin.Engine {
	t.Helper()
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	validator := dpop.NewValidator(dpop.NewConfig(cfg), rc, zap.NewNop())

	tokenSvc := &mockTokenService{
		refreshFn: func(_ context.Context, _ string) (*api.AuthResult, error) {
			return &api.AuthResult{AccessToken: "qf_at_new", TokenType: "DPoP", ExpiresIn: 900}, nil
		},
	}
	tokenValidator := &mockTokenValidator{
		claims: &domain.TokenClaims{Subject: "user-dpop", TokenID: "tok-dpop", JKTThumbprint: thumbprint},
	}
	return newDPoPIntegrationRouter(&mockAuthService{}, tokenSvc,
		dpop.NewAPIAdapter(validator), tokenValidator, dpop.NewMiddlewareValidator(validator), nil)
}

func TestDPoP_RealValidator_NonceRequired(t *testing.T) {
	const host = "auth.example.test"
	endpoints := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "token endpoint", method: http.MethodPost, path: "/auth/token", body: `{"grant_type":"refresh_token","refresh_token":"qf_rt_valid"}`},
		{name: "protected endpoint", method: http.MethodGet, path: "/auth/me"},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			key := generateECKey(t)
			router := newRealDPoPRouter(t, config.DPoPConfig{
				Enabled: true, NonceRequired: true, ATHMode: config.DPoPATHEnforce,
			}, computeThumbprint(t, &key.PublicKey))

			send := func(jti, nonce string) *httptest.ResponseRecorder {
				extra := jwt.MapClaims{"ath": dpop.ComputeATH(dpopBoundTestToken)}
				if nonce != "" {
					extra["nonce"] = nonce
				}
				w := httptest.NewRecorder()
				req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
				req.Host = host
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+dpopBoundTestToken)
				req.Header.Set("DPoP", buildDPoPProofWith(t, key, ep.method, "http://"+host+ep.path, jti, extra))
				router.ServeHTTP(w, req)
				return w
			}
			assertChallenge := func(w *httptest.ResponseRecorder) string {
				t.Helper()
				assert.Equal(t, http.StatusUnauthorized, w.Code)
				var body domain.ErrorResponse
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
				assert.Equal(t, "use_dpop_nonce", body.Error)
				assert.Equal(t, "use_dpop_nonce", body.Code)
				nonce := w.Header().Get("DPoP-Nonce")
				require.NotEmpty(t, nonce)
				return nonce
			}

			nonce := assertChallenge(send("jti-1", ""))
			assert.Equal(t, http.StatusOK, send("jti-2", nonce).Code, "retry with the issued nonce succeeds")

			next := assertChallenge(send("jti-3", nonce))
			assert.NotEqual(t, nonce, next, "a reused nonce is answered with a new one")
		})
	}
}

func TestDPoP_RealValidator_ProtectedEndpoint_ATH(t *testing.T) {
	const uri = "http://auth.example.test/auth/me"
	tests := []struct {
		name       string
		mode       string
		extra      jwt.MapClaims
		wantStatus int
	}{
		{name: "warn, missing ath", mode: config.DPoPATHWarn, wantStatus: http.StatusOK},
		{name: "enforce, missing ath", mode: config.DPoPATHEnforce, wantStatus: http.StatusUnauthorized},
		{name: "enforce, ath of the presented token", mode: config.DPoPATHEnforce,
			extra: jwt.MapClaims{"ath": dpop.ComputeATH(dpopBoundTestToken)}, wantStatus: http.StatusOK},
		{name: "enforce, ath of another token", mode: config.DPoPATHEnforce,
			extra: jwt.MapClaims{"ath": dpop.ComputeATH("qf_at_other")}, wantStatus: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := generateECKey(t)
			router := newRealDPoPRouter(t, config.DPoPConfig{Enabled: true, ATHMode: tt.mode},
				computeThumbprint(t, &key.PublicKey))

			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, uri, http.NoBody)
			req.Header.Set("Authorization", "Bearer "+dpopBoundTestToken)
			req.Header.Set("DPoP", buildDPoPProofWith(t, key, http.MethodGet, uri, "jti-ath", tt.extra))
			router.ServeHTTP(w, req)

			assert.Equal(t, tt.wantStatus, w.Code)
		})
	}
}
