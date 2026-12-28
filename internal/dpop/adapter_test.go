package dpop_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/qf-studio/auth-service/internal/config"
	"github.com/qf-studio/auth-service/internal/domain"
	"github.com/qf-studio/auth-service/internal/dpop"
)

const testAccessToken = "qf_at_test-access-token" //nolint:gosec // test value

// adapterValidate runs a proof through one of the adapters and returns the thumbprint.
type adapterValidate func(v *dpop.Validator, proofJWT string) (string, error)

// adapters lists both production adapters behind a common signature. The
// middleware adapter gets testAccessToken; the API adapter never sees one.
func adapters() map[string]adapterValidate {
	return map[string]adapterValidate{
		"middleware": func(v *dpop.Validator, proofJWT string) (string, error) {
			return dpop.NewMiddlewareValidator(v).
				ValidateProof(context.Background(), proofJWT, testMethod, testURL, testAccessToken)
		},
		"api": func(v *dpop.Validator, proofJWT string) (string, error) {
			claims, err := dpop.NewAPIAdapter(v).
				ValidateProof(context.Background(), proofJWT, testMethod, testURL)
			if err != nil {
				return "", err
			}
			return claims.JKTThumbprint, nil
		},
	}
}

// jwkThumbprint computes the RFC 7638 thumbprint of a proof's jwk header
// independently of dpop.JWKThumbprint (encoding/json sorts the members).
func jwkThumbprint(t *testing.T, b *proofBuilder) string {
	t.Helper()
	canonical, err := json.Marshal(b.header["jwk"])
	require.NoError(t, err)
	hash := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func newRS256ProofBuilder(t *testing.T) *proofBuilder {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	b := newES256ProofBuilder(t, generateES256Key(t)).
		withHeader("alg", "RS256").
		withHeader("jwk", map[string]interface{}{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   "AQAB",
		})
	b.signKey, b.method = key, jwt.SigningMethodRS256
	return b
}

func newUnsignedProofBuilder(t *testing.T) *proofBuilder {
	t.Helper()
	b := newES256ProofBuilder(t, generateES256Key(t)).withHeader("alg", "none")
	b.signKey, b.method = jwt.UnsafeAllowNoneSignatureType, jwt.SigningMethodNone
	return b
}

func TestAdapters_Algorithms(t *testing.T) {
	tests := []struct {
		name    string
		builder func(t *testing.T) *proofBuilder
		wantErr string
	}{
		{name: "ES256 accepted", builder: func(t *testing.T) *proofBuilder {
			return newES256ProofBuilder(t, generateES256Key(t))
		}},
		{name: "EdDSA accepted", builder: func(t *testing.T) *proofBuilder {
			return newEdDSAProofBuilder(t, generateEdDSAKey(t))
		}},
		{name: "RS256 rejected", builder: newRS256ProofBuilder, wantErr: `algorithm "RS256" not allowed`},
		{name: "none rejected", builder: newUnsignedProofBuilder, wantErr: `algorithm "none" not allowed`},
	}

	for adapter, validate := range adapters() {
		for _, tt := range tests {
			t.Run(adapter+"/"+tt.name, func(t *testing.T) {
				v, _ := newValidator(t, dpop.NewConfig(config.DPoPConfig{ATHMode: config.DPoPATHEnforce}))
				b := tt.builder(t).withATH(dpop.ComputeATH(testAccessToken))

				thumbprint, err := validate(v, b.build())
				if tt.wantErr != "" {
					require.ErrorIs(t, err, dpop.ErrInvalidProof)
					assert.ErrorContains(t, err, tt.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, jwkThumbprint(t, b), thumbprint)
			})
		}
	}
}

func TestMiddlewareValidator_ATHMode(t *testing.T) {
	tests := []struct {
		name       string
		mode       string
		ath        string
		wantErr    string
		wantReason string // reason field of the warning; empty means no warning
	}{
		{name: "warn, valid", mode: config.DPoPATHWarn, ath: dpop.ComputeATH(testAccessToken)},
		{name: "warn, missing", mode: config.DPoPATHWarn, wantReason: "missing"},
		{name: "warn, wrong", mode: config.DPoPATHWarn, ath: "wrong-ath", wantReason: "mismatch"},
		{name: "enforce, valid", mode: config.DPoPATHEnforce, ath: dpop.ComputeATH(testAccessToken)},
		{name: "enforce, missing", mode: config.DPoPATHEnforce, wantErr: "ath missing"},
		{name: "enforce, wrong", mode: config.DPoPATHEnforce, ath: "wrong-ath", wantErr: "ath mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, rc := newTestRedis(t)
			core, logs := observer.New(zapcore.WarnLevel)
			v := dpop.NewValidator(dpop.NewConfig(config.DPoPConfig{ATHMode: tt.mode}), rc, zap.New(core))

			b := newES256ProofBuilder(t, generateES256Key(t))
			if tt.ath != "" {
				b.withATH(tt.ath)
			}
			_, err := adapters()["middleware"](v, b.build())

			if tt.wantErr != "" {
				require.ErrorIs(t, err, dpop.ErrInvalidProof)
				assert.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			if tt.wantReason == "" {
				assert.Zero(t, logs.Len())
				return
			}
			require.Equal(t, 1, logs.Len())
			assert.Equal(t, tt.wantReason, logs.All()[0].ContextMap()["reason"])
		})
	}
}

func TestAPIAdapter_ATHNotRequired(t *testing.T) {
	v, _ := newValidator(t, dpop.NewConfig(config.DPoPConfig{ATHMode: config.DPoPATHEnforce}))
	_, err := adapters()["api"](v, newES256ProofBuilder(t, generateES256Key(t)).build())
	require.NoError(t, err)
}

func TestAdapters_JTIReplayAcrossFullIATWindow(t *testing.T) {
	for adapter, validate := range adapters() {
		t.Run(adapter, func(t *testing.T) {
			// DPOP_JTI_WINDOW default (1m) is shorter than the accepted iat window.
			v, mr := newValidator(t, dpop.NewConfig(config.DPoPConfig{
				JTIWindow: time.Minute, ATHMode: config.DPoPATHWarn,
			}))
			proofJWT := newES256ProofBuilder(t, generateES256Key(t)).
				withIAT(time.Now().Add(50 * time.Second)). // ahead, within the allowed skew
				build()

			_, err := validate(v, proofJWT)
			require.NoError(t, err)

			// Max age (5m) + skew (60s): still remembered just before the end.
			mr.FastForward(6*time.Minute - time.Second)
			_, err = validate(v, proofJWT)
			require.ErrorIs(t, err, dpop.ErrInvalidProof)
			assert.ErrorContains(t, err, "jti already used")
		})
	}
}

func TestConfig_JTIRetention(t *testing.T) {
	tests := []struct {
		name string
		cfg  dpop.Config
		want time.Duration
	}{
		{name: "defaults", cfg: dpop.Config{}, want: 6 * time.Minute},
		{name: "short window raised", cfg: dpop.Config{JTIWindow: time.Minute}, want: 6 * time.Minute},
		{name: "long window kept", cfg: dpop.Config{JTIWindow: 10 * time.Minute}, want: 10 * time.Minute},
		{name: "follows max age and skew", cfg: dpop.Config{MaxProofAge: time.Minute, MaxClockSkew: 5 * time.Second}, want: 65 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cfg.JTIRetention())
		})
	}
}

func TestAdapters_NonceRequired(t *testing.T) {
	for adapter, validate := range adapters() {
		t.Run(adapter, func(t *testing.T) {
			v, _ := newValidator(t, dpop.NewConfig(config.DPoPConfig{
				NonceRequired: true, ATHMode: config.DPoPATHWarn,
			}))
			key := generateES256Key(t)

			_, err := validate(v, newES256ProofBuilder(t, key).withJTI("jti-1").build())
			require.ErrorIs(t, err, domain.ErrUseDPoPNonce)

			nonce, err := dpop.NewAPIAdapter(v).IssueNonce(context.Background())
			require.NoError(t, err)
			_, err = validate(v, newES256ProofBuilder(t, key).withJTI("jti-2").withNonce(nonce).build())
			require.NoError(t, err)

			_, err = validate(v, newES256ProofBuilder(t, key).withJTI("jti-3").withNonce(nonce).build())
			require.ErrorIs(t, err, domain.ErrUseDPoPNonce, "a nonce is accepted once")
		})
	}
}

func TestValidateProof_NonceConcurrentUse(t *testing.T) {
	cfg := defaultConfig()
	cfg.NonceRequired = true
	v, _ := newValidator(t, cfg)
	key := generateES256Key(t)
	nonce, err := v.GenerateNonce(context.Background())
	require.NoError(t, err)

	const callers = 20
	proofs := make([]string, callers)
	for i := range proofs {
		proofs[i] = newES256ProofBuilder(t, key).withJTI(rand.Text()).withNonce(nonce).build()
	}

	var accepted atomic.Int32
	var wg sync.WaitGroup
	for _, proofJWT := range proofs {
		wg.Go(func() {
			_, err := v.ValidateProof(context.Background(), proofJWT, testMethod, testURL, "")
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, dpop.ErrUseNonce) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), accepted.Load())
}

func TestIssueNonce_ExpiresAfterNonceTTL(t *testing.T) {
	v, mr := newValidator(t, dpop.NewConfig(config.DPoPConfig{
		NonceRequired: true, NonceTTL: 2 * time.Minute, ATHMode: config.DPoPATHWarn,
	}))
	nonce, err := dpop.NewMiddlewareValidator(v).IssueNonce(context.Background())
	require.NoError(t, err)

	mr.FastForward(2*time.Minute + time.Second)
	_, err = v.ValidateProof(context.Background(),
		newES256ProofBuilder(t, generateES256Key(t)).withNonce(nonce).build(), testMethod, testURL, "")
	require.ErrorIs(t, err, dpop.ErrUseNonce)
}

func TestAdapters_Enabled(t *testing.T) {
	v, _ := newValidator(t, defaultConfig())
	assert.True(t, dpop.NewAPIAdapter(v).Enabled())
	assert.True(t, dpop.NewMiddlewareValidator(v).Enabled())
	assert.False(t, dpop.NewAPIAdapter(nil).Enabled())
	assert.False(t, dpop.NewMiddlewareValidator(nil).Enabled())
}
