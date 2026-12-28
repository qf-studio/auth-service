package dpop

import (
	"context"

	"github.com/qf-studio/auth-service/internal/middleware"
)

// MiddlewareValidator adapts a DPoP Validator to the DPoPProofValidator interface
// used by the DPoP middleware, which needs only the JKT thumbprint string.
type MiddlewareValidator struct {
	validator *Validator
}

// NewMiddlewareValidator creates a new MiddlewareValidator wrapping the given
// Validator. A nil Validator means DPoP is disabled.
func NewMiddlewareValidator(validator *Validator) *MiddlewareValidator {
	return &MiddlewareValidator{validator: validator}
}

// Enabled reports whether DPoP is active.
func (v *MiddlewareValidator) Enabled() bool {
	return v.validator != nil
}

// ValidateProof validates the proof, including its ath claim against
// accessToken, and returns the JWK thumbprint.
func (v *MiddlewareValidator) ValidateProof(ctx context.Context, proofJWT, httpMethod, httpURI, accessToken string) (string, error) {
	proof, err := v.validator.ValidateProof(ctx, proofJWT, httpMethod, httpURI, accessToken)
	if err != nil {
		return "", err
	}
	return proof.JWKThumbprint, nil
}

// IssueNonce generates a server nonce.
func (v *MiddlewareValidator) IssueNonce(ctx context.Context) (string, error) {
	return v.validator.GenerateNonce(ctx)
}

// Ensure MiddlewareValidator implements middleware.DPoPProofValidator at compile time.
var _ middleware.DPoPProofValidator = (*MiddlewareValidator)(nil)
