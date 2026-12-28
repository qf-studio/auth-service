package domain

import "errors"

// Sentinel errors for domain-level error handling via errors.Is().
var (
	// User errors.
	ErrUserNotFound       = errors.New("user not found")
	ErrUserAlreadyExists  = errors.New("user already exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountLocked      = errors.New("account locked")
	ErrAccountSuspended   = errors.New("account suspended")

	// Password policy errors.
	ErrPasswordExpired  = errors.New("password expired")
	ErrPasswordReused   = errors.New("password was previously used")
	ErrPasswordTooShort = errors.New("password too short")
	ErrPasswordTooLong  = errors.New("password too long")

	// ErrPasswordBreached indicates the password appears in a known data
	// breach (NIST SP 800-63-4 blocklist check). Its message is returned to
	// the client verbatim.
	ErrPasswordBreached = errors.New("password appears in a known data breach; choose another")

	// Token errors.
	ErrTokenExpired = errors.New("token expired")
	ErrTokenRevoked = errors.New("token revoked")
	ErrTokenInvalid = errors.New("token invalid")

	// ErrNotAccessToken indicates a token was cryptographically valid but is
	// not an access token (e.g. an OIDC ID token), identified by the absence
	// of the client_type claim that every access token carries (GH-473).
	ErrNotAccessToken = errors.New("token is not an access token")

	// ErrInvalidAudience indicates a token's aud claim does not contain any
	// of the validator's configured audience values. Only returned when
	// JWT_AUDIENCE_ENFORCE is enabled (GH-506); with it disabled, ValidateToken
	// never checks aud, matching the pre-GH-506 permissive behavior.
	ErrInvalidAudience = errors.New("token audience does not match expected audience")

	// ErrUseDPoPNonce indicates a DPoP proof without a valid server nonce while
	// nonces are required; the client must retry with a fresh one.
	ErrUseDPoPNonce = errors.New(CodeUseDPoPNonce)

	// Client errors.
	ErrClientNotFound  = errors.New("client not found")
	ErrClientSuspended = errors.New("client suspended")

	// Session errors.
	ErrSessionInactive = errors.New("session inactive due to inactivity")

	// Authorization errors.
	ErrInsufficientScope = errors.New("insufficient scope")
	ErrInsufficientRole  = errors.New("insufficient role")

	// RAR (RFC 9396) errors.
	ErrRARTypeMissing      = errors.New("authorization type is required")
	ErrRARTypeInvalid      = errors.New("authorization type format is invalid")
	ErrRARTypeNotAllowed   = errors.New("authorization type not allowed for client")
	ErrRARTooManyLocations = errors.New("too many locations in authorization detail")
	ErrRARTooManyActions   = errors.New("too many actions in authorization detail")
	ErrRARTooManyDataTypes = errors.New("too many datatypes in authorization detail")

	// Tenant errors.
	ErrTenantNotFound  = errors.New("tenant not found")
	ErrTenantSuspended = errors.New("tenant suspended")
	ErrTenantDeleted   = errors.New("tenant deleted")

	// OAuth errors.
	ErrOAuthProviderNotSupported = errors.New("oauth provider not supported")
	ErrOAuthAccountAlreadyLinked = errors.New("oauth account already linked")
	ErrOAuthAccountNotFound      = errors.New("oauth account not found")
	ErrOAuthStateMismatch        = errors.New("oauth state mismatch")
	ErrOAuthCodeExchangeFailed   = errors.New("oauth code exchange failed")
)
