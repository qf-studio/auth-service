package dpop

import (
	"context"

	"github.com/qf-studio/auth-service/internal/api"
)

// APIAdapter adapts a DPoP Validator to the api.DPoPService interface
// used by the token handlers.
type APIAdapter struct {
	validator *Validator
}

// NewAPIAdapter creates a new APIAdapter wrapping the given Validator.
// A nil Validator means DPoP is disabled.
func NewAPIAdapter(validator *Validator) *APIAdapter {
	return &APIAdapter{validator: validator}
}

// Enabled reports whether DPoP is active.
func (a *APIAdapter) Enabled() bool {
	return a.validator != nil
}

// ValidateProof validates a token-request proof and returns api.DPoPProofClaims.
// No access token exists yet at the token endpoint, so ath is not checked.
func (a *APIAdapter) ValidateProof(ctx context.Context, proofJWT, httpMethod, httpURI string) (*api.DPoPProofClaims, error) {
	proof, err := a.validator.ValidateProof(ctx, proofJWT, httpMethod, httpURI, "")
	if err != nil {
		return nil, err
	}
	return &api.DPoPProofClaims{
		JKTThumbprint: proof.JWKThumbprint,
		HTTPMethod:    proof.HTM,
		HTTPURI:       proof.HTU,
	}, nil
}

// IssueNonce generates a server nonce.
func (a *APIAdapter) IssueNonce(ctx context.Context) (string, error) {
	return a.validator.GenerateNonce(ctx)
}

// Ensure APIAdapter implements api.DPoPService at compile time.
var _ api.DPoPService = (*APIAdapter)(nil)
