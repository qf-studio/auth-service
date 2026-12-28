// Package auth implements the authentication service including
// password reset, registration, login, and session management.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/qf-studio/auth-service/internal/api"
	"github.com/qf-studio/auth-service/internal/audit"
	"github.com/qf-studio/auth-service/internal/domain"
	"github.com/qf-studio/auth-service/internal/email"
	"github.com/qf-studio/auth-service/internal/hibp"
	"github.com/qf-studio/auth-service/internal/password"
	"github.com/qf-studio/auth-service/internal/secretbox"
	"github.com/qf-studio/auth-service/internal/storage"
)

const (
	// resetTokenTTL is how long a password reset token remains valid.
	resetTokenTTL = 30 * time.Minute

	// resetTokenPrefix is the Redis key prefix for password reset tokens.
	resetTokenPrefix = "pw_reset:"

	// resetTokenBytes is the number of random bytes in a reset token (32 bytes = 64 hex chars).
	resetTokenBytes = 32

	// verifyTokenTTL is how long an email verification token remains valid.
	verifyTokenTTL = 24 * time.Hour

	// emailChangeTokenTTL is how long an email-change confirmation token
	// (mailed to the new address) remains valid.
	emailChangeTokenTTL = 24 * time.Hour

	// emailRevertTokenTTL is how long an email-change revert token (mailed to
	// the original address) remains valid. Longer than the change token so a
	// user who doesn't check their old inbox promptly still has a window to
	// undo an unauthorized change after it's been confirmed.
	emailRevertTokenTTL = 7 * 24 * time.Hour

	// emailChangeRatePrefix is the Redis key prefix for the email-change
	// request rate limiter.
	emailChangeRatePrefix = "email_change_rl:"

	// emailChangeRateLimit is the maximum number of email-change requests
	// allowed per user per emailChangeRateWindow.
	emailChangeRateLimit = 3

	// emailChangeRateWindow is the window emailChangeRateLimit applies over.
	emailChangeRateWindow = time.Hour

	// backgroundEmailTimeout bounds a detached email send started by
	// sendEmailAsync, so a hung SMTP server cannot leak goroutines.
	backgroundEmailTimeout = 15 * time.Second

	// dummyPasswordHash is a fixed Argon2id hash (m=19456,t=2,p=1 — the
	// production parameters) of a throwaway password. Login verifies against
	// it when the email is unknown so the unknown-email path costs the same
	// Argon2id work as a known email (GH-528). It never matches a real
	// password and protects nothing.
	dummyPasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$4e1JA0u+gjjeSeMIfDdTRw$KFc3mG/V8T7Yjn5uLQqtwYAoMR/SVHAvYviCBgv99CU" //nolint:gosec // G101: fixed throwaway Argon2id hash, not a credential
)

// TokenIssuer abstracts token pair creation for the auth service.
// This is a narrow interface satisfied by token.Service.
type TokenIssuer interface {
	IssueTokenPair(ctx context.Context, subject string, roles, scopes []string, clientType domain.ClientType, audience ...string) (*api.AuthResult, error)
	Revoke(ctx context.Context, token string) error
}

// LoginThrottle tracks consecutive failed logins per account. This is a
// narrow interface satisfied by middleware.AccountRateLimiter.
type LoginThrottle interface {
	CheckAccount(ctx context.Context, account string) (blocked bool, retryAfter time.Duration, err error)
	RecordFailure(ctx context.Context, account string) (attempts int64, locked bool, err error)
	ResetAttempts(ctx context.Context, account string) error
}

// MFAChecker abstracts MFA status checking and token generation.
// This is a narrow interface satisfied by mfa.Service.
type MFAChecker interface {
	IsMFAEnabled(ctx context.Context, userID string) (bool, error)
	GenerateMFAToken(ctx context.Context, userID string) (string, error)
}

// Service implements api.AuthService with Redis-backed password reset tokens
// and PostgreSQL-backed user authentication.
type Service struct {
	redis         *redis.Client
	logger        *zap.Logger
	audit         audit.EventLogger
	users         storage.UserRepository
	tokens        storage.RefreshTokenRepository
	issuer        TokenIssuer
	hasher        password.Hasher
	breaches      hibp.BreachChecker
	mfa           MFAChecker
	policy        *password.PolicyValidator
	email         email.EmailSender
	resetURLBase  string
	verifyURLBase string

	// emailEnabled mirrors cfg.Email.Enabled: gates the startup warning and
	// the POST /auth/me/email 503 check below, since s.email is always
	// non-nil (a ConsoleSender is wired up in dev even when email delivery
	// is disabled — see cmd/server/main.go).
	emailEnabled              bool
	emailChangeConfirmURLBase string
	emailChangeRevertURLBase  string

	// refreshTokenTTL is the configured lifetime for newly stored refresh
	// token DB rows. Falls back to defaultRefreshTokenTTL when unset (e.g.
	// tests that don't configure it), matching the previous hardcoded value.
	refreshTokenTTL time.Duration

	// loginThrottle enforces per-account login lockout. Nil disables it
	// (unit tests); cmd/server/main.go always wires one.
	loginThrottle LoginThrottle

	// background tracks detached email sends (see sendEmailAsync) so tests can
	// wait for them.
	background sync.WaitGroup
}

// defaultRefreshTokenTTL is used when ServiceDeps.RefreshTokenTTL is unset.
const defaultRefreshTokenTTL = 24 * time.Hour

// ServiceDeps groups the dependencies needed to construct a Service. Using a
// struct here keeps NewService's call sites readable now that email delivery
// has been added on top of the existing 8 constructor parameters.
type ServiceDeps struct {
	Redis         *redis.Client
	Logger        *zap.Logger
	Auditor       audit.EventLogger
	Users         storage.UserRepository
	Tokens        storage.RefreshTokenRepository
	Issuer        TokenIssuer
	Hasher        password.Hasher
	Breaches      hibp.BreachChecker
	Email         email.EmailSender
	ResetURLBase  string // base URL password-reset links are built from: "<ResetURLBase>?token=<token>"
	VerifyURLBase string // base URL email-verification links are built from: "<VerifyURLBase>?token=<token>"

	// EmailEnabled mirrors cfg.Email.Enabled. Needed because Email itself is
	// always non-nil (main.go wires a ConsoleSender when delivery is
	// disabled), so it can't be used to detect whether delivery is "really"
	// enabled for the EmailChangeConfirmURLBase/EmailChangeRevertURLBase
	// startup-warning and 503 checks below.
	EmailEnabled bool

	// EmailChangeConfirmURLBase and EmailChangeRevertURLBase back the
	// email-change confirm/revert links. Optional even when EmailEnabled is
	// true: if either is empty, NewService logs a startup warning and
	// RequestEmailChange returns ErrEmailChangeUnconfigured (503) until both
	// are set, but nothing else about startup or the rest of the API is
	// affected.
	EmailChangeConfirmURLBase string
	EmailChangeRevertURLBase  string

	// RefreshTokenTTL is the lifetime used for refresh token DB rows stored
	// at login. Should match the token service's configured refresh TTL
	// (cfg.JWT.RefreshTokenTTL) so the DB row doesn't outlive or expire
	// before the Redis-backed token it introspects for.
	RefreshTokenTTL time.Duration

	// LoginThrottle locks an account (tenant + lower-cased email) out of
	// password login after too many consecutive failures. Optional: nil
	// disables per-account throttling.
	LoginThrottle LoginThrottle
}

// NewService creates a new auth Service.
func NewService(deps ServiceDeps) *Service {
	if deps.EmailEnabled && (deps.EmailChangeConfirmURLBase == "" || deps.EmailChangeRevertURLBase == "") && deps.Logger != nil {
		deps.Logger.Warn("email change confirm/revert URL bases are not configured; POST /auth/me/email will respond 503 until EMAIL_CHANGE_CONFIRM_URL_BASE and EMAIL_CHANGE_REVERT_URL_BASE are set")
	}

	return &Service{
		redis:                     deps.Redis,
		logger:                    deps.Logger,
		audit:                     deps.Auditor,
		users:                     deps.Users,
		tokens:                    deps.Tokens,
		issuer:                    deps.Issuer,
		hasher:                    deps.Hasher,
		breaches:                  deps.Breaches,
		email:                     deps.Email,
		resetURLBase:              deps.ResetURLBase,
		verifyURLBase:             deps.VerifyURLBase,
		emailEnabled:              deps.EmailEnabled,
		emailChangeConfirmURLBase: deps.EmailChangeConfirmURLBase,
		emailChangeRevertURLBase:  deps.EmailChangeRevertURLBase,
		refreshTokenTTL:           deps.RefreshTokenTTL,
		loginThrottle:             deps.LoginThrottle,
		policy:                    password.NewPolicyValidator(password.DefaultPolicy(), deps.Hasher),
	}
}

// SetPasswordPolicy replaces the default password policy validator.
func (s *Service) SetPasswordPolicy(pv *password.PolicyValidator) {
	s.policy = pv
}

// SetMFAChecker injects the MFA checker after construction to break the
// circular dependency between auth.Service and mfa.Service.
func (s *Service) SetMFAChecker(mfa MFAChecker) {
	s.mfa = mfa
}

// Register creates a new user account with policy-aware password validation.
func (s *Service) Register(ctx context.Context, email, pwd, name string) (*api.UserInfo, error) {
	email = domain.NormalizeEmail(email)
	tenantID := domain.TenantIDFromContext(ctx)

	if err := s.policy.ValidatePassword(pwd); err != nil {
		return nil, fmt.Errorf("password policy: %w", err)
	}

	if err := password.CheckNotBreached(ctx, s.breaches, s.logger, s.audit, "", "register", pwd); err != nil {
		return nil, err
	}

	hash, err := s.hasher.Hash(pwd)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	now := time.Now().UTC()
	user := &domain.User{
		ID:                fmt.Sprintf("usr_%s", generateID()),
		TenantID:          tenantID,
		Email:             email,
		PasswordHash:      hash,
		Name:              name,
		Roles:             []string{"user"},
		PasswordChangedAt: &now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	created, err := s.users.Create(ctx, user)
	if err != nil {
		if errors.Is(err, storage.ErrDuplicateEmail) {
			return s.registerDuplicate(ctx, email, name, user.ID), nil
		}
		return nil, fmt.Errorf("create user: %w", err)
	}

	// Seed password history with initial hash.
	if s.policy.HistoryCount() > 0 {
		if histErr := s.users.AddPasswordHistory(ctx, tenantID, created.ID, hash); histErr != nil {
			s.logger.Error("failed to seed password history", zap.String("user_id", created.ID), zap.Error(histErr))
		}
	}

	// Issue an email-verification token and send the link. This is best-effort:
	// a failure to generate, persist, or send the token must not fail
	// registration — the account is fully usable unverified (see Login).
	s.issueEmailVerification(ctx, tenantID, created)

	info := &api.UserInfo{
		ID:    created.ID,
		Email: created.Email,
		Name:  created.Name,
	}
	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventRegister,
		ActorID:  info.ID,
		TargetID: info.ID,
		Metadata: map[string]string{"email": email},
	})
	return info, nil
}

// registerDuplicate answers a registration for an address that already has an
// account. Decision (GH-528): the response is indistinguishable from a
// successful registration (same status and shape, with a placeholder ID that
// matches no account), so the endpoint is not an account-existence oracle. The
// real owner is told by email instead. The password was already hashed by the
// caller, so the work done matches a new registration.
func (s *Service) registerDuplicate(ctx context.Context, emailAddr, name, placeholderID string) *api.UserInfo {
	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventRegisterDuplicate,
		Metadata: map[string]string{"email": emailAddr},
	})

	if s.emailEnabled && s.email != nil {
		s.sendEmailAsync(ctx, email.Message{
			To:      emailAddr,
			Subject: "Sign-up attempt on your account",
			Body:    "Someone tried to create an account with this email address, but an account already exists.\n\nIf this was you, sign in or use the password reset link on the sign-in page. If it was not you, no action is needed.",
		}, func() {
			s.logger.Error("failed to send account-already-exists email")
		})
	}

	return &api.UserInfo{ID: placeholderID, Email: emailAddr, Name: name}
}

// sendEmailAsync delivers msg on a detached goroutine bounded by
// backgroundEmailTimeout, so request latency does not depend on whether a
// message is sent at all (GH-528). onFail runs when delivery fails; the error
// itself is never surfaced to the caller.
func (s *Service) sendEmailAsync(ctx context.Context, msg email.Message, onFail func()) {
	// The request context is canceled as soon as the response is written.
	sendCtx := context.WithoutCancel(ctx)
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		ctx, cancel := context.WithTimeout(sendCtx, backgroundEmailTimeout)
		defer cancel()
		if err := s.email.Send(ctx, msg); err != nil {
			s.logger.Error("background email delivery failed", zap.String("subject", msg.Subject), zap.Error(err))
			onFail()
		}
	}()
}

// resetTokenKey is the Redis key for a reset token. The key holds the SHA-256
// digest, never the token itself, so a Redis dump or KEYS scan yields nothing
// that can be replayed against /auth/password/reset/confirm (GH-531).
func resetTokenKey(token string) string {
	return resetTokenPrefix + secretbox.Digest(token)
}

// waitBackground blocks until all detached email sends have finished.
func (s *Service) waitBackground() {
	s.background.Wait()
}

// issueEmailVerification generates a verification token, persists it with a
// 24h expiry, and emails the verification link. Every failure mode (token
// generation, persistence, or delivery) is logged and audited but swallowed —
// registration must succeed regardless, per GH-478.
func (s *Service) issueEmailVerification(ctx context.Context, tenantID uuid.UUID, user *domain.User) {
	token, err := generateResetToken()
	if err != nil {
		s.logger.Error("failed to generate email verify token", zap.String("user_id", user.ID), zap.Error(err))
		return
	}

	expiresAt := time.Now().UTC().Add(verifyTokenTTL)
	if err := s.users.SetEmailVerifyToken(ctx, tenantID, user.ID, token, expiresAt); err != nil {
		s.logger.Error("failed to persist email verify token", zap.String("user_id", user.ID), zap.Error(err))
		return
	}

	if s.email == nil {
		return
	}

	link := s.verifyURLBase + "?token=" + token
	msg := email.Message{
		To:      user.Email,
		Subject: "Verify your email",
		Body:    fmt.Sprintf("Use the link below to verify your email address:\n\n%s\n\nThis link expires in %s.", link, humanizeDuration(verifyTokenTTL)),
	}
	// Sent in the background, like the duplicate-registration notice, so a new
	// registration and one for an existing address take the same time (GH-528).
	// The token above is persisted first, so the link is valid once delivered.
	auditCtx := context.WithoutCancel(ctx)
	userID, userEmail := user.ID, user.Email
	s.sendEmailAsync(ctx, msg, func() {
		s.logger.Error("failed to send email verification email", zap.String("user_id", userID))
		s.audit.LogEvent(auditCtx, audit.Event{
			Type:     audit.EventEmailVerifyEmailFailed,
			ActorID:  userID,
			TargetID: userID,
			Metadata: map[string]string{"email": userEmail},
		})
	})
}

// VerifyEmail marks a user's email as verified using the token from the
// verification link. Idempotent: calling it again after success (e.g. the
// user double-clicks the link) still returns nil. Returns an error for any
// invalid or expired token; the handler maps all errors here to 400.
func (s *Service) VerifyEmail(ctx context.Context, token string) error {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.ConsumeEmailVerifyToken(ctx, tenantID, token)
	if err != nil {
		return fmt.Errorf("verify email: %w", err)
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventEmailVerified,
		ActorID:  user.ID,
		TargetID: user.ID,
	})

	return nil
}

// Login authenticates a user by email and password.
// Returns a generic ErrUnauthorized for all failure modes to prevent user enumeration.
//
// Per-account throttling: every failed attempt (unknown email included, so
// the lockout doesn't reveal which addresses exist) counts against the
// account key tenant + lower-cased email. Once the limit is reached, further
// attempts return ErrRateLimited (429) without verifying the password until
// the lockout expires. A correct password resets the counter.
func (s *Service) Login(ctx context.Context, email, pwd string) (*api.AuthResult, error) {
	email = domain.NormalizeEmail(email)
	tenantID := domain.TenantIDFromContext(ctx)
	account := loginAccountKey(tenantID, email)

	if s.loginLocked(ctx, account) {
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventLoginFailure,
			Metadata: map[string]string{"reason": "account_throttled"},
		})
		return nil, fmt.Errorf("too many failed login attempts: %w", api.ErrRateLimited)
	}

	user, err := s.users.FindByEmail(ctx, tenantID, email)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			// Spend the same Argon2id work as a known email so response time
			// does not reveal whether the address exists (GH-528). The result
			// is irrelevant; the hash never matches.
			_, _ = s.hasher.Verify(pwd, dummyPasswordHash)
			s.recordLoginFailure(ctx, account)
			s.audit.LogEvent(ctx, audit.Event{
				Type:     audit.EventLoginFailure,
				Metadata: map[string]string{"reason": "user_not_found"},
			})
			return nil, errInvalidCredentials()
		}
		s.logger.Error("failed to find user by email", zap.Error(err))
		return nil, fmt.Errorf("find user: %w", err)
	}

	// Decision (GH-528): the password is verified before the account state is
	// looked at. Locked/suspended is only revealed to a caller who proved they
	// know the password; everyone else gets the same generic failure as for an
	// unknown email or a wrong password.
	match, err := s.hasher.Verify(pwd, user.PasswordHash)
	if err != nil {
		s.logger.Error("password verification error", zap.Error(err))
		return nil, fmt.Errorf("verify password: %w", err)
	}
	if !match {
		s.recordLoginFailure(ctx, account)
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventLoginFailure,
			ActorID:  user.ID,
			TargetID: user.ID,
			Metadata: map[string]string{"reason": "invalid_password"},
		})
		return nil, errInvalidCredentials()
	}

	// Note: user.EmailVerified is intentionally NOT checked here. In v1, email
	// verification is informational only (GH-478) — gating login on it would
	// block dogfood and design-partner signups whose links may go unclicked.
	// Do not add an EmailVerified check without a product decision to enforce it.
	if user.DeletedAt != nil {
		s.recordLoginFailure(ctx, account)
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventLoginFailure,
			ActorID:  user.ID,
			TargetID: user.ID,
			Metadata: map[string]string{"reason": "account_suspended"},
		})
		return nil, fmt.Errorf("%w: %w", domain.ErrAccountSuspended, api.ErrUnauthorized)
	}
	if user.Locked {
		s.recordLoginFailure(ctx, account)
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventLoginFailure,
			ActorID:  user.ID,
			TargetID: user.ID,
			Metadata: map[string]string{"reason": "account_locked"},
		})
		return nil, fmt.Errorf("%w: %w", domain.ErrAccountLocked, api.ErrUnauthorized)
	}

	// The password is correct: the first factor succeeded, so the
	// consecutive-failure counter starts over (an MFA step, if any, has its
	// own counter).
	s.resetLoginFailures(ctx, account)

	// Transparent hash upgrade: re-hash bcrypt → argon2id on successful login.
	if s.hasher.NeedsUpgrade(user.PasswordHash) {
		newHash, hashErr := s.hasher.Hash(pwd)
		if hashErr != nil {
			s.logger.Error("failed to re-hash password", zap.String("user_id", user.ID), zap.Error(hashErr))
		} else {
			if upErr := s.users.UpdatePasswordHash(ctx, tenantID, user.ID, newHash); upErr != nil {
				s.logger.Error("failed to persist upgraded hash", zap.String("user_id", user.ID), zap.Error(upErr))
			} else {
				s.audit.LogEvent(ctx, audit.Event{
					Type:     audit.EventHashUpgraded,
					ActorID:  user.ID,
					TargetID: user.ID,
					Metadata: map[string]string{"from": "bcrypt", "to": "argon2id"},
				})
			}
		}
	}

	// Check force_password_change flag.
	if user.ForcePasswordChange {
		return &api.AuthResult{
			UserID:              user.ID,
			ForcePasswordChange: true,
		}, nil
	}

	// Check password expiration.
	if s.policy.IsExpired(user.PasswordChangedAt) {
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventPasswordExpired,
			ActorID:  user.ID,
			TargetID: user.ID,
		})
		return &api.AuthResult{
			UserID:              user.ID,
			ForcePasswordChange: true,
		}, nil
	}

	// Check MFA status: if enabled, return challenge instead of tokens.
	if s.mfa != nil {
		mfaEnabled, mfaErr := s.mfa.IsMFAEnabled(ctx, user.ID)
		if mfaErr != nil {
			s.logger.Error("failed to check mfa status", zap.String("user_id", user.ID), zap.Error(mfaErr))
			// Fail closed (NIST SP 800-63-4 AAL2): an MFA-status lookup error
			// must not silently downgrade an MFA-enrolled user to a
			// password-only (AAL1) login. An MFA-store outage blocks login
			// for MFA-enrolled users rather than letting the second factor
			// be bypassed by degrading the store (GH-488).
			s.audit.LogEvent(ctx, audit.Event{
				Type:     "mfa_status_check_failed",
				ActorID:  user.ID,
				TargetID: user.ID,
			})
			return nil, fmt.Errorf("check mfa status: %w", api.ErrInternalError)
		} else if mfaEnabled {
			mfaToken, tokenErr := s.mfa.GenerateMFAToken(ctx, user.ID)
			if tokenErr != nil {
				s.logger.Error("failed to generate mfa token", zap.String("user_id", user.ID), zap.Error(tokenErr))
				return nil, fmt.Errorf("generate mfa token: %w", tokenErr)
			}
			s.audit.LogEvent(ctx, audit.Event{
				Type:     "mfa_challenge_issued",
				ActorID:  user.ID,
				TargetID: user.ID,
			})
			return &api.AuthResult{
				MFARequired: true,
				MFAToken:    mfaToken,
				UserID:      user.ID,
			}, nil
		}
	}

	// Issue token pair. Password login (LoginRequest) carries no client_id —
	// there is no OAuth2 client context here to resolve a per-client
	// Audience from, so this always issues a global-JWT_AUDIENCE token
	// (GH-512). Products that need per-client audience isolation must use
	// the OIDC authorization code flow instead (see README.md's "Per-Client
	// Audience" section).
	result, err := s.issuer.IssueTokenPair(ctx, user.ID, user.Roles, nil, domain.ClientTypeUser)
	if err != nil {
		s.logger.Error("failed to issue token pair", zap.Error(err))
		return nil, fmt.Errorf("issue tokens: %w", err)
	}

	result.UserID = user.ID

	// Store refresh token signature in DB (best-effort — don't fail login).
	// Only the signature segment is persisted, never the full token
	// (GH-486): storing the full token broke introspection lookups, which
	// key on FindBySignature(parts[1]) alone.
	if sig, ok := domain.RefreshTokenSignature(result.RefreshToken); ok {
		ttl := s.refreshTokenTTL
		if ttl <= 0 {
			ttl = defaultRefreshTokenTTL
		}
		if err := s.tokens.Store(ctx, tenantID, sig, user.ID, time.Now().Add(ttl)); err != nil {
			s.logger.Error("failed to store refresh token signature", zap.String("user_id", user.ID), zap.Error(err))
		}
	} else {
		s.logger.Error("failed to parse refresh token signature, skipping DB store", zap.String("user_id", user.ID))
	}

	// Update last_login_at (best-effort — don't fail login).
	if err := s.users.UpdateLastLogin(ctx, tenantID, user.ID, time.Now().UTC()); err != nil {
		s.logger.Error("failed to update last_login_at", zap.String("user_id", user.ID), zap.Error(err))
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventLoginSuccess,
		ActorID:  user.ID,
		TargetID: user.ID,
	})

	return result, nil
}

// errInvalidCredentials is the single failure returned for every login
// attempt that has not proven knowledge of the password. The HTTP layer maps
// domain.ErrInvalidCredentials to a fixed "invalid credentials" body.
func errInvalidCredentials() error {
	return fmt.Errorf("%w: %w", domain.ErrInvalidCredentials, api.ErrUnauthorized)
}

// loginAccountKey is the per-account throttle key: tenant plus the
// lower-cased, trimmed email, so case variants of one address share a counter.
func loginAccountKey(tenantID uuid.UUID, email string) string {
	return "login:" + tenantID.String() + ":" + strings.ToLower(strings.TrimSpace(email))
}

// loginLocked reports whether the account is currently locked out.
//
// Decision: fail open. If the throttle store (Redis) errors, the error is
// logged and login proceeds; a Redis outage must not lock every user out.
// Password verification and the per-IP limiter still apply in that case.
func (s *Service) loginLocked(ctx context.Context, account string) bool {
	if s.loginThrottle == nil {
		return false
	}
	blocked, _, err := s.loginThrottle.CheckAccount(ctx, account)
	if err != nil {
		s.logger.Warn("login throttle check failed; continuing without per-account limit", zap.Error(err))
		return false
	}
	return blocked
}

// recordLoginFailure counts a failed login against the account. Errors are
// logged and otherwise ignored (fail open, see loginLocked).
func (s *Service) recordLoginFailure(ctx context.Context, account string) {
	if s.loginThrottle == nil {
		return
	}
	if _, _, err := s.loginThrottle.RecordFailure(ctx, account); err != nil {
		s.logger.Warn("failed to record login failure", zap.Error(err))
	}
}

// resetLoginFailures clears the account's failure counter after a correct
// password. Errors are logged and otherwise ignored (fail open, see
// loginLocked).
func (s *Service) resetLoginFailures(ctx context.Context, account string) {
	if s.loginThrottle == nil {
		return
	}
	if err := s.loginThrottle.ResetAttempts(ctx, account); err != nil {
		s.logger.Warn("failed to reset login failures", zap.Error(err))
	}
}

// ResetPassword initiates a password reset by generating a token, storing it in Redis,
// and emailing the reset link. Returns nil even if the email doesn't exist, and even if
// delivery fails, to prevent user enumeration via response timing/content.
func (s *Service) ResetPassword(ctx context.Context, emailAddr string) error {
	emailAddr = domain.NormalizeEmail(emailAddr)
	tenantID := domain.TenantIDFromContext(ctx)

	// Look up the user first: unknown addresses skip both token storage and
	// send entirely, so no reset token is ever minted for an address that
	// isn't registered.
	if _, err := s.users.FindByEmail(ctx, tenantID, emailAddr); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			s.logger.Info("password reset requested for unknown email", zap.String("email", emailAddr))
			return nil
		}
		s.logger.Error("failed to look up user for password reset", zap.Error(err))
		return fmt.Errorf("find user: %w", err)
	}

	token, err := generateResetToken()
	if err != nil {
		s.logger.Error("failed to generate reset token", zap.Error(err))
		return fmt.Errorf("generate reset token: %w", err)
	}

	key := resetTokenKey(token)
	if err := s.redis.Set(ctx, key, emailAddr, resetTokenTTL).Err(); err != nil {
		s.logger.Error("failed to store reset token in redis", zap.Error(err))
		return fmt.Errorf("store reset token: %w", err)
	}

	s.logger.Info("password reset token created",
		zap.String("email", emailAddr),
		zap.Duration("ttl", resetTokenTTL),
	)

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventPasswordReset,
		Metadata: map[string]string{"email": emailAddr},
	})

	if s.email != nil {
		link := s.resetURLBase + "?token=" + token
		msg := email.Message{
			To:      emailAddr,
			Subject: "Reset your password",
			Body:    fmt.Sprintf("Use the link below to reset your password:\n\n%s\n\nThis link expires in %s.", link, humanizeDuration(resetTokenTTL)),
		}
		// Sent in the background (GH-528) so response time does not depend on
		// whether the address exists. A delivery failure must not become an
		// enumeration oracle either: it is logged and audited only.
		auditCtx := context.WithoutCancel(ctx)
		s.sendEmailAsync(ctx, msg, func() {
			s.audit.LogEvent(auditCtx, audit.Event{
				Type:     audit.EventPasswordResetEmailFailed,
				Metadata: map[string]string{"email": emailAddr},
			})
		})
	}

	return nil
}

// ConfirmPasswordReset validates the reset token from Redis, updates the password,
// and revokes all sessions for the user.
func (s *Service) ConfirmPasswordReset(ctx context.Context, token, newPassword string) error {
	key := resetTokenKey(token)

	// Retrieve and delete the token atomically.
	email, err := s.redis.GetDel(ctx, key).Result()
	if err == redis.Nil {
		return fmt.Errorf("invalid or expired reset token: %w", api.ErrUnauthorized)
	}
	if err != nil {
		s.logger.Error("failed to retrieve reset token from redis", zap.Error(err))
		return fmt.Errorf("retrieve reset token: %w", err)
	}

	tenantID := domain.TenantIDFromContext(ctx)

	// Validate new password against policy.
	if err := s.policy.ValidatePassword(newPassword); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}

	if err := password.CheckNotBreached(ctx, s.breaches, s.logger, s.audit, "", "password_reset", newPassword); err != nil {
		return err
	}

	// Find user to get current hash for history.
	user, err := s.users.FindByEmail(ctx, tenantID, email)
	if err != nil {
		s.logger.Error("failed to find user for password reset", zap.String("email", email), zap.Error(err))
		return fmt.Errorf("find user: %w", err)
	}

	// Check password history for reuse.
	if s.policy.HistoryCount() > 0 {
		history, histErr := s.users.GetPasswordHistory(ctx, tenantID, user.ID, s.policy.HistoryCount())
		if histErr != nil {
			s.logger.Error("failed to get password history", zap.String("user_id", user.ID), zap.Error(histErr))
		} else if reuseErr := s.policy.CheckHistory(newPassword, history); reuseErr != nil {
			s.audit.LogEvent(ctx, audit.Event{
				Type:     audit.EventPasswordReused,
				ActorID:  user.ID,
				TargetID: user.ID,
			})
			return fmt.Errorf("password reuse: %w", reuseErr)
		}
	}

	// Hash new password.
	newHash, hashErr := s.hasher.Hash(newPassword)
	if hashErr != nil {
		return fmt.Errorf("hash new password: %w", hashErr)
	}

	// Save old hash to history.
	if s.policy.HistoryCount() > 0 {
		if histErr := s.users.AddPasswordHistory(ctx, tenantID, user.ID, user.PasswordHash); histErr != nil {
			s.logger.Error("failed to add password history", zap.String("user_id", user.ID), zap.Error(histErr))
		}
	}

	// Update password hash in database.
	if err := s.users.UpdatePasswordHash(ctx, tenantID, user.ID, newHash); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	// Revoke all sessions for this user.
	if err := s.tokens.RevokeAllForUser(ctx, tenantID, user.ID); err != nil {
		s.logger.Error("failed to revoke sessions after password reset", zap.String("user_id", user.ID), zap.Error(err))
	}

	s.logger.Info("password reset confirmed", zap.String("email", email))

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventPasswordResetConfm,
		Metadata: map[string]string{"email": email},
	})

	return nil
}

// GetMe returns the current user's profile.
func (s *Service) GetMe(ctx context.Context, userID string) (*api.UserInfo, error) {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.FindByID(ctx, tenantID, userID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, fmt.Errorf("user not found: %w", api.ErrNotFound)
		}
		return nil, fmt.Errorf("find user: %w", err)
	}

	return &api.UserInfo{
		ID:    user.ID,
		Email: user.Email,
		Name:  user.Name,
	}, nil
}

// UpdateProfile updates the authenticated user's display name.
func (s *Service) UpdateProfile(ctx context.Context, userID, name string) (*api.UserInfo, error) {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.FindByID(ctx, tenantID, userID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, fmt.Errorf("user not found: %w", api.ErrNotFound)
		}
		return nil, fmt.Errorf("find user: %w", err)
	}

	if err := s.users.UpdateName(ctx, tenantID, userID, name); err != nil {
		return nil, fmt.Errorf("update name: %w", err)
	}
	user.Name = name

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventProfileUpdated,
		ActorID:  userID,
		TargetID: userID,
	})

	return &api.UserInfo{
		ID:    user.ID,
		Email: user.Email,
		Name:  user.Name,
	}, nil
}

// ChangePassword changes the authenticated user's password.
// Validates old password, checks policy, checks history, then updates.
func (s *Service) ChangePassword(ctx context.Context, userID, oldPassword, newPassword string) error {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.FindByID(ctx, tenantID, userID)
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}

	// Verify old password.
	match, err := s.hasher.Verify(oldPassword, user.PasswordHash)
	if err != nil {
		return fmt.Errorf("verify old password: %w", err)
	}
	if !match {
		return fmt.Errorf("old password incorrect: %w", api.ErrUnauthorized)
	}

	// Validate new password against policy.
	if err := s.policy.ValidatePassword(newPassword); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}

	if err := password.CheckNotBreached(ctx, s.breaches, s.logger, s.audit, userID, "password_change", newPassword); err != nil {
		return err
	}

	// Check password history for reuse.
	if s.policy.HistoryCount() > 0 {
		history, histErr := s.users.GetPasswordHistory(ctx, tenantID, userID, s.policy.HistoryCount())
		if histErr != nil {
			s.logger.Error("failed to get password history", zap.String("user_id", userID), zap.Error(histErr))
		} else if reuseErr := s.policy.CheckHistory(newPassword, history); reuseErr != nil {
			s.audit.LogEvent(ctx, audit.Event{
				Type:     audit.EventPasswordReused,
				ActorID:  userID,
				TargetID: userID,
			})
			return fmt.Errorf("password reuse: %w", reuseErr)
		}
	}

	// Hash and store new password.
	newHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}

	// Save old hash to history before updating.
	if s.policy.HistoryCount() > 0 {
		if histErr := s.users.AddPasswordHistory(ctx, tenantID, userID, user.PasswordHash); histErr != nil {
			s.logger.Error("failed to add password history", zap.String("user_id", userID), zap.Error(histErr))
		}
	}

	if err := s.users.UpdatePasswordHash(ctx, tenantID, userID, newHash); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	// A new password ends every existing session: refresh tokens issued
	// under the old password stop working. Best-effort — the password is
	// already changed.
	if err := s.tokens.RevokeAllForUser(ctx, tenantID, userID); err != nil {
		s.logger.Error("failed to revoke sessions after password change",
			zap.String("user_id", userID), zap.Error(err))
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventPasswordChange,
		ActorID:  userID,
		TargetID: userID,
	})
	return nil
}

// Logout terminates a single session by revoking the access token via Redis
// blocklist and, when a refresh token is supplied, marking its DB row
// revoked so introspection reflects the logout (GH-486). The refresh token
// is optional and best-effort: its absence or a DB failure must not fail
// the logout, since the Redis blocklist entry is the primary revocation
// signal for the access token itself.
func (s *Service) Logout(ctx context.Context, userID, token, refreshToken string) error {
	// Revoke the access token via Redis blocklist.
	if err := s.issuer.Revoke(ctx, token); err != nil {
		s.logger.Error("failed to revoke access token",
			zap.String("user_id", userID),
			zap.Error(err),
		)
		return fmt.Errorf("revoke access token: %w", err)
	}

	// Revoke the refresh token: its Redis record (authoritative) and its
	// Postgres row. Best-effort — the access token is already revoked.
	if refreshToken != "" {
		if err := s.issuer.Revoke(ctx, refreshToken); err != nil {
			s.logger.Warn("failed to revoke refresh token on logout",
				zap.String("user_id", userID),
				zap.Error(err),
			)
		}
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventLogout,
		ActorID:  userID,
		TargetID: userID,
	})

	s.logger.Info("session terminated", zap.String("user_id", userID))
	return nil
}

// LogoutAll terminates all sessions for the user by revoking all refresh tokens.
func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	tenantID := domain.TenantIDFromContext(ctx)

	if err := s.tokens.RevokeAllForUser(ctx, tenantID, userID); err != nil {
		s.logger.Error("failed to revoke all refresh tokens",
			zap.String("user_id", userID),
			zap.Error(err),
		)
		return fmt.Errorf("revoke all sessions: %w", err)
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventLogoutAll,
		ActorID:  userID,
		TargetID: userID,
	})

	s.logger.Info("all sessions terminated", zap.String("user_id", userID))
	return nil
}

// RequestEmailChange initiates a change of the authenticated user's account
// email. The new address must be confirmed via a link mailed to it before
// the change takes effect (see ConfirmEmailChange); a link mailed to the
// current address allows reverting the change (see RevertEmailChange), since
// an email change is an account-takeover lever. Rate limited to
// emailChangeRateLimit requests per emailChangeRateWindow per user — every
// call counts against the limit, including ones that go on to fail the
// password check, so the limit can't be bypassed by guessing passwords. A
// second request while an unconfirmed change is pending replaces both pending
// tokens. While a confirmed change is still inside its revert window the
// request is rejected with ErrEmailChangeRevertWindowOpen (409), so the revert
// link already mailed to the previous address stays valid.
func (s *Service) RequestEmailChange(ctx context.Context, userID, newEmail, pwd string) (*api.EmailChangeResult, error) {
	newEmail = domain.NormalizeEmail(newEmail)
	tenantID := domain.TenantIDFromContext(ctx)

	if s.emailEnabled && (s.emailChangeConfirmURLBase == "" || s.emailChangeRevertURLBase == "") {
		return nil, fmt.Errorf("email change confirm/revert URL bases not configured: %w", api.ErrEmailChangeUnconfigured)
	}

	// Count every request against the per-user rate limit before doing any
	// other work, including the password check — otherwise an attacker can
	// probe passwords indefinitely by supplying a wrong one each time, since
	// a failed password check would never trip the limiter.
	allowed, err := s.checkEmailChangeRateLimit(ctx, tenantID, userID)
	if err != nil {
		s.logger.Error("failed to check email change rate limit", zap.String("user_id", userID), zap.Error(err))
		return nil, fmt.Errorf("check rate limit: %w", err)
	}
	if !allowed {
		return nil, fmt.Errorf("too many email change requests: %w", api.ErrRateLimited)
	}

	user, err := s.users.FindByID(ctx, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("find user: %w", err)
	}

	match, err := s.hasher.Verify(pwd, user.PasswordHash)
	if err != nil {
		return nil, fmt.Errorf("verify password: %w", err)
	}
	if !match {
		return nil, fmt.Errorf("password incorrect: %w", api.ErrInvalidPassword)
	}

	if strings.EqualFold(newEmail, user.Email) {
		return nil, fmt.Errorf("new email matches current email: %w", api.ErrConflict)
	}

	if existing, findErr := s.users.FindByEmail(ctx, tenantID, newEmail); findErr == nil {
		if existing.ID != userID {
			return nil, fmt.Errorf("email already in use: %w", api.ErrConflict)
		}
	} else if !errors.Is(findErr, storage.ErrNotFound) {
		return nil, fmt.Errorf("find user by email: %w", findErr)
	}

	changeToken, err := generateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate change token: %w", err)
	}
	revertToken, err := generateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate revert token: %w", err)
	}

	now := time.Now().UTC()
	if err := s.users.SetPendingEmailChange(ctx, tenantID, userID, newEmail, changeToken, now.Add(emailChangeTokenTTL), revertToken, now.Add(emailRevertTokenTTL)); err != nil {
		if errors.Is(err, storage.ErrEmailRevertWindowActive) {
			return nil, fmt.Errorf("previous email change can still be reverted: %w", api.ErrEmailChangeRevertWindowOpen)
		}
		return nil, fmt.Errorf("set pending email change: %w", err)
	}

	s.sendEmailChangeEmails(ctx, user, newEmail, changeToken, revertToken)

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventEmailChangeRequested,
		ActorID:  userID,
		TargetID: userID,
		Metadata: map[string]string{"new_email": newEmail},
	})

	return &api.EmailChangeResult{Status: "pending", PendingEmail: newEmail}, nil
}

// checkEmailChangeRateLimit is a fixed-window limiter over a per-tenant-per-user
// Redis counter. A single pipeline runs SET key 0 EX window NX followed by
// INCR: the SETNX creates the key with its TTL only on the first request of a
// window, so the window is fixed at the first attempt and later calls —
// including rejected ones — never extend it. The key also can never exist
// without a TTL (a crash between two separate round trips cannot leave one
// behind). Reports whether the caller is still under emailChangeRateLimit.
//
// Decision: SetNX rather than ExpireNX, which requires Redis 7 and the
// ElastiCache engine version is not pinned.
func (s *Service) checkEmailChangeRateLimit(ctx context.Context, tenantID uuid.UUID, userID string) (bool, error) {
	key := fmt.Sprintf("%s%s:%s", emailChangeRatePrefix, tenantID, userID)

	pipe := s.redis.Pipeline()
	pipe.SetNX(ctx, key, 0, emailChangeRateWindow)
	incrCmd := pipe.Incr(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, fmt.Errorf("check rate limit: %w", err)
	}

	return incrCmd.Val() <= emailChangeRateLimit, nil
}

// sendEmailChangeEmails sends the two notification emails for a requested
// email change: a confirmation link to the new address, and a revert link
// (naming only the new address's domain, not the full address) to the
// current one. Send failures are logged and audited but otherwise swallowed
// — the request has already succeeded and been persisted.
func (s *Service) sendEmailChangeEmails(ctx context.Context, user *domain.User, newEmail, changeToken, revertToken string) {
	if s.email == nil {
		return
	}

	changeLink := s.emailChangeConfirmURLBase + "?token=" + changeToken
	newMsg := email.Message{
		To:      newEmail,
		Subject: "Confirm your new email",
		Body:    fmt.Sprintf("Use the link below to confirm this is your new email address:\n\n%s\n\nThis link expires in %s.", changeLink, humanizeDuration(emailChangeTokenTTL)),
	}
	if sendErr := s.email.Send(ctx, newMsg); sendErr != nil {
		s.logger.Error("failed to send email change confirmation email", zap.String("user_id", user.ID), zap.Error(sendErr))
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventEmailChangeEmailFailed,
			ActorID:  user.ID,
			TargetID: user.ID,
			Metadata: map[string]string{"email": newEmail, "stage": "confirm"},
		})
	}

	revertLink := s.emailChangeRevertURLBase + "?token=" + revertToken
	oldMsg := email.Message{
		To:      user.Email,
		Subject: "Your email is being changed",
		Body: fmt.Sprintf(
			"Your account email is being changed to a new address at %s.\n\nIf you did not request this, use the link below to revert it:\n\n%s\n\nThis link expires in %s.",
			emailDomain(newEmail), revertLink, humanizeDuration(emailRevertTokenTTL),
		),
	}
	if sendErr := s.email.Send(ctx, oldMsg); sendErr != nil {
		s.logger.Error("failed to send email change notice email", zap.String("user_id", user.ID), zap.Error(sendErr))
		s.audit.LogEvent(ctx, audit.Event{
			Type:     audit.EventEmailChangeEmailFailed,
			ActorID:  user.ID,
			TargetID: user.ID,
			Metadata: map[string]string{"email": user.Email, "stage": "revert"},
		})
	}
}

// emailDomain returns the domain portion of an email address, or the whole
// string unchanged if it doesn't contain "@".
func emailDomain(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 && i+1 < len(addr) {
		return addr[i+1:]
	}
	return addr
}

// humanizeDuration renders d for user-facing mail copy: whole days ("7 days",
// "1 day"), else whole hours ("24 hours", "1 hour"), else minutes ("90
// minutes", "1 minute"). Durations under a minute round up to 1 minute.
func humanizeDuration(d time.Duration) string {
	plural := func(n int64, unit string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, unit)
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return plural(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int64(d/time.Hour), "hour")
	default:
		m := int64((d + time.Minute - 1) / time.Minute)
		if m < 1 {
			m = 1
		}
		return plural(m, "minute")
	}
}

// ConfirmEmailChange completes a pending email change using the token mailed
// to the new address by RequestEmailChange. Revokes all sessions since the
// account's email — a primary recovery/identity credential — has changed.
func (s *Service) ConfirmEmailChange(ctx context.Context, token string) error {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.ConsumeEmailChangeToken(ctx, tenantID, token)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			return fmt.Errorf("email change token: %w", api.ErrNotFound)
		case errors.Is(err, storage.ErrTokenExpired):
			return fmt.Errorf("email change token expired: %w", api.ErrGone)
		case errors.Is(err, storage.ErrDuplicateEmail):
			return fmt.Errorf("email already in use: %w", api.ErrConflict)
		default:
			return fmt.Errorf("confirm email change: %w", err)
		}
	}

	if err := s.tokens.RevokeAllForUser(ctx, tenantID, user.ID); err != nil {
		s.logger.Error("failed to revoke sessions after email change", zap.String("user_id", user.ID), zap.Error(err))
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventEmailChanged,
		ActorID:  user.ID,
		TargetID: user.ID,
		Metadata: map[string]string{"email": user.Email},
	})

	return nil
}

// RevertEmailChange reverts a pending or already-confirmed email change
// using the token mailed to the original address by RequestEmailChange. The
// repository also sets force_password_change, since the password was used to
// start a change the address owner did not want, and all sessions are
// revoked.
func (s *Service) RevertEmailChange(ctx context.Context, token string) error {
	tenantID := domain.TenantIDFromContext(ctx)

	user, err := s.users.ConsumeEmailRevertToken(ctx, tenantID, token)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			return fmt.Errorf("email revert token: %w", api.ErrNotFound)
		case errors.Is(err, storage.ErrTokenExpired):
			return fmt.Errorf("email revert token expired: %w", api.ErrGone)
		case errors.Is(err, storage.ErrDuplicateEmail):
			return fmt.Errorf("previous email already in use: %w", api.ErrConflict)
		default:
			return fmt.Errorf("revert email change: %w", err)
		}
	}

	if err := s.tokens.RevokeAllForUser(ctx, tenantID, user.ID); err != nil {
		s.logger.Error("failed to revoke sessions after email revert", zap.String("user_id", user.ID), zap.Error(err))
	}

	s.audit.LogEvent(ctx, audit.Event{
		Type:     audit.EventEmailChangeReverted,
		ActorID:  user.ID,
		TargetID: user.ID,
		Metadata: map[string]string{"email": user.Email},
	})

	return nil
}

// generateResetToken produces a cryptographically random hex-encoded token.
func generateResetToken() (string, error) {
	b := make([]byte, resetTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// generateID produces a short random hex ID for user IDs.
func generateID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
