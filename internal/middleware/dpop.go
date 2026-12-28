package middleware

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/qf-studio/auth-service/internal/domain"
)

// DPoPNonceIssuer issues server nonces for DPoP proofs.
type DPoPNonceIssuer interface {
	IssueNonce(ctx context.Context) (string, error)
}

// DPoPProofValidator defines the proof validation operations required by DPoPMiddleware.
type DPoPProofValidator interface {
	DPoPNonceIssuer
	Enabled() bool
	// ValidateProof validates the proof for the current request. accessToken is
	// the token exactly as presented (with its qf_at_ prefix), for the ath check.
	// It returns domain.ErrUseDPoPNonce when the proof needs a server nonce.
	ValidateProof(ctx context.Context, proofJWT, httpMethod, httpURI, accessToken string) (jktThumbprint string, err error)
}

// DPoPMiddleware returns a Gin middleware that enforces DPoP proof-of-possession
// for DPoP-bound tokens. It runs after AuthMiddleware and:
//
//  1. Reads the claims set by AuthMiddleware
//  2. If the token has a cnf.jkt claim (DPoP-bound), requires a valid DPoP proof
//  3. Answers with a DPoP-Nonce challenge when the proof needs a server nonce
//  4. Validates the proof's JWK thumbprint matches the token's cnf.jkt
//  5. Non-bound tokens (no cnf.jkt) pass through without DPoP check
//
// trustedProxyCIDRs controls when X-Forwarded-Proto is honored while
// reconstructing the request URI for htu matching (see RequestURI); pass nil
// to trust nothing (default, pre-existing behavior).
func DPoPMiddleware(validator DPoPProofValidator, trustedProxyCIDRs []*net.IPNet) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := GetClaims(c)
		if err != nil {
			// No claims means AuthMiddleware didn't run or failed — skip DPoP check.
			c.Next()
			return
		}

		// If the token is not DPoP-bound, no proof is required.
		if claims.JKTThumbprint == "" {
			c.Next()
			return
		}

		// Token is DPoP-bound — require a valid DPoP proof.
		proofJWT := c.GetHeader("DPoP")
		if proofJWT == "" {
			domain.RespondWithError(c, http.StatusUnauthorized, domain.CodeUnauthorized,
				"DPoP proof required for DPoP-bound token")
			return
		}

		if validator == nil || !validator.Enabled() {
			domain.RespondWithError(c, http.StatusUnauthorized, domain.CodeUnauthorized,
				"DPoP is not enabled on this server")
			return
		}

		httpURI := RequestURI(c, trustedProxyCIDRs)
		thumbprint, validateErr := validator.ValidateProof(c.Request.Context(), proofJWT, c.Request.Method, httpURI, extractBearer(c))
		if errors.Is(validateErr, domain.ErrUseDPoPNonce) {
			RespondUseDPoPNonce(c, validator)
			return
		}
		if validateErr != nil {
			domain.RespondWithError(c, http.StatusUnauthorized, domain.CodeUnauthorized,
				fmt.Sprintf("invalid DPoP proof: %s", validateErr))
			return
		}

		// Verify the proof's JWK thumbprint matches the token's cnf.jkt.
		if thumbprint != claims.JKTThumbprint {
			domain.RespondWithError(c, http.StatusUnauthorized, domain.CodeUnauthorized,
				"DPoP proof key does not match token binding")
			return
		}

		c.Next()
	}
}

// RespondUseDPoPNonce rejects a request whose DPoP proof lacks a valid server
// nonce: 401 use_dpop_nonce with a fresh nonce in the DPoP-Nonce header, which
// the client puts into its next proof (RFC 9449 §8 and §9).
func RespondUseDPoPNonce(c *gin.Context, issuer DPoPNonceIssuer) {
	nonce, err := issuer.IssueNonce(c.Request.Context())
	if err != nil {
		domain.RespondWithError(c, http.StatusInternalServerError, domain.CodeInternalError,
			"failed to issue DPoP nonce")
		return
	}

	c.Header("DPoP-Nonce", nonce)
	c.Header("WWW-Authenticate",
		`DPoP error="use_dpop_nonce", error_description="DPoP proof requires a server nonce"`)
	// RFC 9449 clients read the error code from the "error" field, so it carries
	// the code instead of a message.
	domain.RespondWithError(c, http.StatusUnauthorized, domain.CodeUseDPoPNonce, domain.CodeUseDPoPNonce)
}

// RequestURI reconstructs the externally-visible scheme, host, and path for
// a request — used for DPoP htu matching (RFC 9449) and any other same-origin
// check that needs the URL the client actually addressed.
//
// c.Request.TLS is per-connection state: behind a TLS-terminating reverse
// proxy (e.g. an AWS ALB in front of auth.quantflow.studio) the container
// only ever sees a plaintext connection, so TLS is always nil and the naive
// reconstruction always yields "http://...". That mismatches any correctly
// signed DPoP proof, which the client builds against the public "https://"
// URL, and every DPoP-bound request is rejected.
//
// To fix this without trusting arbitrary clients to set their own scheme,
// X-Forwarded-Proto is only honored when the immediate peer address
// (Request.RemoteAddr) falls within trustedProxyCIDRs — i.e. only for
// connections from proxies this deployment explicitly configured via
// TRUSTED_PROXY_CIDRS. With no trusted CIDRs configured (the default), the
// scheme comes from Request.TLS.
//
// The host always comes from Request.Host. X-Forwarded-Host is not read, even
// from trusted proxies: the AWS ALB passes a client-supplied X-Forwarded-Host
// through unchanged, while it preserves the original Host header, so
// Request.Host is the value the client actually addressed.
func RequestURI(c *gin.Context, trustedProxyCIDRs []*net.IPNet) string {
	scheme := "https"
	if c.Request.TLS == nil {
		scheme = "http"
	}

	if isTrustedProxy(c.Request.RemoteAddr, trustedProxyCIDRs) {
		if fwdProto := c.GetHeader("X-Forwarded-Proto"); fwdProto != "" {
			scheme = fwdProto
		}
	}

	return fmt.Sprintf("%s://%s%s", scheme, c.Request.Host, c.Request.URL.Path)
}

// isTrustedProxy reports whether remoteAddr (host:port, or a bare host as
// used by some test harnesses) falls within one of trustedProxyCIDRs.
func isTrustedProxy(remoteAddr string, trustedProxyCIDRs []*net.IPNet) bool {
	if len(trustedProxyCIDRs) == 0 {
		return false
	}

	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	for _, cidr := range trustedProxyCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
