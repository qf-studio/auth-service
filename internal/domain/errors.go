package domain

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Error code constants for structured API error responses.
const (
	CodeValidationError  = "VALIDATION_ERROR"
	CodeUnauthorized     = "UNAUTHORIZED"
	CodeForbidden        = "FORBIDDEN"
	CodeNotFound         = "NOT_FOUND"
	CodeRateLimitExceded = "RATE_LIMIT_EXCEEDED"
	CodeInternalError    = "INTERNAL_ERROR"
	CodeBadRequest       = "BAD_REQUEST"
	CodeGone             = "GONE"

	// CodeInsufficientScope is returned when the access token lacks a scope
	// the endpoint requires (RFC 6750 §3.1; e.g. userinfo without openid).
	CodeInsufficientScope = "insufficient_scope"

	// CodeUseDPoPNonce is returned when a DPoP proof must be repeated with the
	// server nonce from the DPoP-Nonce response header (RFC 9449 §8).
	CodeUseDPoPNonce = "use_dpop_nonce"

	// CodeAdminAPIDisabled is returned (503) by every /admin/* route when no
	// ADMIN_API_TOKENS are configured (GH-524).
	CodeAdminAPIDisabled = "admin_api_disabled"

	// CodeInvalidPassword is returned when a password-verification step (e.g.
	// confirming an email change) fails. Lowercase per the email-change API
	// contract (GH-518), unlike the other, longer-standing UPPER_SNAKE_CASE codes.
	CodeInvalidPassword = "invalid_password"

	// CodeEmailChangeUnconfigured is returned by POST /auth/me/email when
	// EMAIL_ENABLED=true but the confirm/revert URL bases haven't been
	// configured (GH-518).
	CodeEmailChangeUnconfigured = "email_change_unconfigured"

	// CodeEmailChangeRevertWindowOpen is returned by POST /auth/me/email
	// while a previously confirmed email change can still be reverted from
	// the old address.
	CodeEmailChangeRevertWindowOpen = "email_change_revert_window_open"
)

// ErrorResponse is the standard JSON error envelope returned by all API endpoints.
type ErrorResponse struct {
	Error   string      `json:"error"`
	Code    string      `json:"code"`
	Details interface{} `json:"details,omitempty"`
}

// ValidationErrorDetail represents a single field-level validation failure.
type ValidationErrorDetail struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// RespondWithError writes a structured JSON error response and aborts the Gin context.
func RespondWithError(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, ErrorResponse{
		Error: message,
		Code:  code,
	})
}

// RespondWithValidationErrors writes a 422 response with per-field validation details.
func RespondWithValidationErrors(c *gin.Context, details []ValidationErrorDetail) {
	c.AbortWithStatusJSON(http.StatusUnprocessableEntity, ErrorResponse{
		Error:   "Validation failed",
		Code:    CodeValidationError,
		Details: details,
	})
}
