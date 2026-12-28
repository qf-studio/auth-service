// Command server is the main entry point for the auth service.
// It bootstraps configuration, dependencies, and dual-port HTTP servers,
// then runs until it receives SIGTERM or SIGINT and shuts down gracefully.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/qf-studio/auth-service/internal/admin"
	"github.com/qf-studio/auth-service/internal/api"
	"github.com/qf-studio/auth-service/internal/audit"
	"github.com/qf-studio/auth-service/internal/auth"
	"github.com/qf-studio/auth-service/internal/config"
	"github.com/qf-studio/auth-service/internal/dpop"
	"github.com/qf-studio/auth-service/internal/email"
	grpcserver "github.com/qf-studio/auth-service/internal/grpc"
	"github.com/qf-studio/auth-service/internal/health"
	"github.com/qf-studio/auth-service/internal/hibp"
	"github.com/qf-studio/auth-service/internal/httpserver"
	"github.com/qf-studio/auth-service/internal/logger"
	"github.com/qf-studio/auth-service/internal/metrics"
	"github.com/qf-studio/auth-service/internal/mfa"
	"github.com/qf-studio/auth-service/internal/middleware"
	"github.com/qf-studio/auth-service/internal/oauth"
	"github.com/qf-studio/auth-service/internal/oidc"
	"github.com/qf-studio/auth-service/internal/password"
	"github.com/qf-studio/auth-service/internal/rbac"
	"github.com/qf-studio/auth-service/internal/secretbox"
	"github.com/qf-studio/auth-service/internal/session"
	"github.com/qf-studio/auth-service/internal/storage"
	"github.com/qf-studio/auth-service/internal/token"
	"github.com/qf-studio/auth-service/internal/webhook"
)

func main() {
	// Load config first so we can initialize the logger at the correct level.
	cfg, err := config.Load()
	if err != nil {
		panic(fmt.Sprintf("config load failed: %v", err))
	}

	if err := logger.Init(cfg.App.Env); err != nil {
		panic(fmt.Sprintf("logger init failed: %v", err))
	}
	log := logger.GetLogger()

	warnings, err := cfg.Validate()
	if err != nil {
		log.Fatal("config validation failed", zap.Error(err))
	}
	for _, w := range warnings {
		log.Warn("config guardrail violated; set CONFIG_STRICT=true once resolved",
			zap.String("violation", w), zap.String("app_env", cfg.App.Env))
	}

	if err := run(log, cfg); err != nil {
		log.Fatal("service failed", zap.Error(err))
	}
}

func run(log *zap.Logger, cfg *config.Config) error {
	defer func() { _ = log.Sync() }()

	if cfg.App.Env != "development" {
		gin.SetMode(gin.ReleaseMode)
	}

	// Decision: TLS_ENABLED was a no-op — every deployment terminates TLS at
	// the ingress (ALB/Caddy), and internal/httpserver always serves
	// plaintext (GH-507). Warn for one release cycle so anyone still
	// setting it notices before this check is dropped in the release
	// after next; note the removal in the changelog for that release.
	if _, ok := os.LookupEnv("TLS_ENABLED"); ok {
		log.Warn("TLS_ENABLED is ignored: TLS terminates at the ingress (this check will be removed in a future release)")
	}

	// ── Redis ─────────────────────────────────────────────────────────────
	redisClient, err := storage.NewRedisClient(cfg.Redis.Addr(), cfg.Redis.Password, cfg.Redis.DB, cfg.Redis.TLS)
	if err != nil {
		return fmt.Errorf("redis connection failed: %w", err)
	}
	defer func() { _ = redisClient.Close() }()

	// ── PostgreSQL ────────────────────────────────────────────────────────
	pgPool, err := storage.NewPostgresPool(cfg.Postgres.DSN(), cfg.Postgres.MaxConns)
	if err != nil {
		return fmt.Errorf("postgres connection failed: %w", err)
	}
	defer pgPool.Close()

	// ── Data encryption (TOTP + webhook secrets at rest) ─────────────────
	// Optional: without DATA_ENCRYPTION_KEY secrets stay plaintext.
	// Config.Validate has already logged a WARN for that, or refused to start
	// with CONFIG_STRICT=true in production.
	var secretBox *secretbox.Box
	if len(cfg.Encryption.Key) > 0 {
		secretBox, err = secretbox.New(cfg.Encryption.Key)
		if err != nil {
			return fmt.Errorf("data encryption init failed: %w", err)
		}
	}

	// ── Repositories ─────────────────────────────────────────────────────
	userRepo := storage.NewPostgresUserRepository(pgPool)
	refreshTokenRepo := storage.NewPostgresRefreshTokenRepository(pgPool)
	clientRepo := storage.NewPostgresClientRepository(pgPool)
	consentGrantRepo := storage.NewPostgresConsentGrantRepository(pgPool)

	// ── Metrics ───────────────────────────────────────────────────────────
	metricsCollector := metrics.New()

	// ── Audit ─────────────────────────────────────────────────────────────
	// Events go to zap and, in batches, to audit_logs; failures and buffer
	// overflow are counted in metricsCollector.
	auditSvc := audit.NewServiceWithOptions(log, 1024, audit.Options{
		Sink:          storage.NewPostgresAuditSink(pgPool),
		Drops:         metricsCollector,
		RetentionDays: cfg.Audit.RetentionDays,
	})

	// ── Services ─────────────────────────────────────────────────────────
	hasher := password.New([]byte(cfg.Argon2.Pepper))
	tokenSvc, err := token.NewService(cfg.JWT, cfg.OIDC, redisClient, log, auditSvc)
	if err != nil {
		return fmt.Errorf("token service init failed: %w", err)
	}
	// Enrich refresh-minted access tokens with the user's current roles (GH-432).
	tokenSvc.SetUserLookup(userRepo)
	// Keep Postgres refresh-token bookkeeping (used for introspection) truthful
	// across rotation (GH-486).
	tokenSvc.SetRefreshTokenStore(refreshTokenRepo)
	// Re-resolve a refresh token's originating client at refresh time so the
	// reissued access token keeps that client's Audience instead of falling
	// back to the global JWT_AUDIENCE (GH-512).
	tokenSvc.SetClientLookup(clientRepo)
	// Revoke-all-sessions paths (logout-all, password reset/change, email
	// change/revert, admin) go through this repository; the wrapper also
	// invalidates the user's refresh tokens in Redis, where refresh validity
	// is decided.
	sessionTokenRepo := tokenSvc.WrapRefreshTokenRepository(refreshTokenRepo)
	hibpClient := hibp.NewClient(&http.Client{Timeout: hibp.RequestTimeout}, cfg.HIBP.APIURL)

	// ── Email ────────────────────────────────────────────────────────────
	var emailSender email.EmailSender
	if cfg.Email.Enabled {
		emailSender = email.NewHTTPSender(cfg.Email.ServiceURL, cfg.Email.APIKey, cfg.Email.SenderAddress, nil)
	} else {
		emailSender = email.NewConsoleSender(log)
	}

	// Per-account login lockout (tenant + email), backed by Redis and
	// configured by RATE_LIMIT_MAX_FAILED_ATTEMPTS / RATE_LIMIT_LOCKOUT_DURATION.
	loginThrottle := middleware.NewAccountRateLimiter(redisClient, cfg.Rate)

	authSvc := auth.NewService(auth.ServiceDeps{
		Redis:                     redisClient,
		Logger:                    log,
		Auditor:                   auditSvc,
		Users:                     userRepo,
		Tokens:                    sessionTokenRepo,
		Issuer:                    tokenSvc,
		Hasher:                    hasher,
		Breaches:                  hibpClient,
		Email:                     emailSender,
		ResetURLBase:              cfg.Email.PasswordResetURLBase,
		VerifyURLBase:             cfg.Email.EmailVerifyURLBase,
		EmailEnabled:              cfg.Email.Enabled,
		EmailChangeConfirmURLBase: cfg.Email.EmailChangeConfirmURLBase,
		EmailChangeRevertURLBase:  cfg.Email.EmailChangeRevertURLBase,
		RefreshTokenTTL:           cfg.JWT.RefreshTokenTTL,
		LoginThrottle:             loginThrottle,
	})

	// ── Session ──────────────────────────────────────────────────────────
	// Redis-backed so every task behind the load balancer sees the same sessions;
	// each expires with the refresh token it belongs to.
	sessionStore := session.NewRedisStore(redisClient, cfg.JWT.RefreshTokenTTL)
	sessionSvc := session.NewService(sessionStore)

	// ── DPoP ─────────────────────────────────────────────────────────────
	var dpopAPISvc api.DPoPService
	var dpopMW gin.HandlerFunc
	if cfg.DPoP.Enabled {
		dpopCfg := dpop.NewConfig(cfg.DPoP)
		dpopValidator := dpop.NewValidator(dpopCfg, redisClient, log)
		dpopAPISvc = dpop.NewAPIAdapter(dpopValidator)
		dpopMW = middleware.DPoPMiddleware(dpop.NewMiddlewareValidator(dpopValidator), cfg.Proxy.TrustedCIDRs)
		log.Info("DPoP proof-of-possession enabled",
			zap.Duration("nonce_ttl", cfg.DPoP.NonceTTL),
			zap.Duration("jti_window", dpopCfg.JTIRetention()),
			zap.Bool("nonce_required", cfg.DPoP.NonceRequired),
			zap.String("ath_mode", cfg.DPoP.ATHMode),
		)
	}

	// ── MFA ──────────────────────────────────────────────────────────────
	mfaRepo := storage.NewPostgresMFARepository(pgPool, secretBox)
	mfaStore := storage.NewRedisMFAStore(redisClient)
	mfaCfg := mfa.Config{
		Issuer:          cfg.MFA.Issuer,
		Digits:          cfg.MFA.Digits,
		Period:          uint(cfg.MFA.Period), //nolint:gosec // non-negative from config
		BackupCodeCount: cfg.MFA.BackupCodeCount,
	}
	mfaSvc, err := mfa.NewService(mfaCfg, mfaRepo, mfaStore, tokenSvc, userRepo, log, auditSvc)
	if err != nil {
		return fmt.Errorf("mfa service init failed: %w", err)
	}

	// Self-service MFA disable re-checks the current password.
	mfaSvc.SetPasswordVerifier(hasher)

	// Inject MFA checker into auth service to enable MFA challenge on login.
	authSvc.SetMFAChecker(mfaSvc)

	// ── OAuth ─────────────────────────────────────────────────────────────
	var stateMgr *oauth.StateManager
	if cfg.OAuth.StateSecret != "" {
		stateMgr = oauth.NewStateManager(cfg.OAuth.StateSecret)
	}

	var oauthProviders []oauth.Provider
	if cfg.OAuth.Google.Enabled {
		oauthProviders = append(oauthProviders, oauth.NewGoogleProvider(cfg.OAuth.Google, stateMgr, nil))
	}
	if cfg.OAuth.GitHub.Enabled {
		oauthProviders = append(oauthProviders, oauth.NewGitHubProvider(cfg.OAuth.GitHub, stateMgr, nil))
	}
	if cfg.OAuth.Apple.Enabled {
		appleProvider, appleErr := oauth.NewAppleProvider(cfg.OAuth.Apple, stateMgr, nil)
		if appleErr != nil {
			return fmt.Errorf("apple oauth provider init failed: %w", appleErr)
		}
		oauthProviders = append(oauthProviders, appleProvider)
	}
	oauthSvc := oauth.NewService(cfg.OAuth, nil, tokenSvc, log, stateMgr, oauthProviders...)

	// ── OIDC Provider ─────────────────────────────────────────────────────
	oidcStore := oidc.NewRedisStore(redisClient, oidc.WithUsedCodeTTL(cfg.JWT.AccessTokenTTL))
	oidcSvc := oidc.NewProviderService(cfg.OIDC, cfg.JWT.Algorithm, oidcStore, clientRepo, userRepo, tokenSvc, hasher, log, auditSvc)
	log.Info("OIDC provider configuration loaded",
		zap.String("issuer", cfg.OIDC.IssuerURL),
		zap.Duration("id_token_ttl", cfg.OIDC.IDTokenTTL),
		zap.Strings("scopes", cfg.OIDC.SupportedScopes),
	)

	// Broker token service is registered in a subsequent issue.
	// Depends on the credential vault database schema and AES-256-GCM encryption layer.
	var brokerTokenSvc api.BrokerTokenService

	// SAML service is registered in a subsequent issue.
	// Depends on the SAML SP implementation in internal/saml/.
	var samlSvc api.SAMLService

	services := &api.Services{
		Auth:              authSvc,
		Token:             tokenSvc,
		Session:           sessionSvc,
		DPoP:              dpopAPISvc,
		MFA:               mfaSvc,
		OAuth:             oauthSvc,
		OIDC:              oidcSvc,
		Broker:            brokerTokenSvc,
		SAML:              samlSvc,
		TrustedProxyCIDRs: cfg.Proxy.TrustedCIDRs,
		Logger:            log,
	}

	// ── Health ─────────────────────────────────────────────────────────────
	healthCheckers := []health.Checker{
		health.NewRedisChecker(redisClient),
	}
	healthSvc := health.NewService(healthCheckers...)

	// ── Repositories (admin) ─────────────────────────────────────────────
	adminUserRepo := storage.NewPostgresAdminUserRepository(pgPool)
	apiKeyRepo := storage.NewPostgresAPIKeyRepository(pgPool)

	// ── Webhook repositories ─────────────────────────────────────────────
	webhookRepo := storage.NewPostgresWebhookRepository(pgPool, secretBox)
	webhookDeliveryRepo := storage.NewPostgresWebhookDeliveryRepository(pgPool)

	// ── Webhook dispatcher ───────────────────────────────────────────────
	webhookDispatcher := webhook.NewDispatcher(webhookRepo, webhookDeliveryRepo, log)

	// ── Admin services ────────────────────────────────────────────────────
	adminUserSvc := admin.NewUserService(adminUserRepo, hasher, log, auditSvc)
	adminUserSvc.SetBreachChecker(hibpClient)
	adminUserSvc.SetAuditReadRepo(storage.NewPostgresAuditReadRepository(pgPool))
	adminClientSvc := admin.NewClientService(clientRepo, hasher, log, auditSvc)
	adminTokenSvc := admin.NewTokenService(tokenSvc, sessionTokenRepo, "auth-service", log, auditSvc)
	adminAPIKeySvc := admin.NewAPIKeyService(apiKeyRepo, log, auditSvc)
	adminWebhookSvc := admin.NewWebhookService(webhookRepo, webhookDeliveryRepo, webhookDispatcher, log, auditSvc)

	// ── Middleware ─────────────────────────────────────────────────────────
	rateLimiter := middleware.NewRateLimiter(cfg.Rate)

	mw := &api.MiddlewareStack{
		CORS:            middleware.CORS(cfg.CORS),
		CorrelationID:   middleware.CorrelationID(log),
		SecurityHeaders: middleware.SecurityHeaders(),
		RateLimit:       rateLimiter.Handler(),
		RequestSize:     middleware.RequestSize(cfg.RequestLimit),
		APIKey:          middleware.APIKeyMiddleware(adminAPIKeySvc),
		Auth:            middleware.AuthMiddleware(tokenSvc),
		DPoP:            dpopMW,
		Metrics:         metricsCollector.Middleware(),
	}

	// ── Consent and client approval ──────────────────────────────────────
	consentSvc := oidc.NewConsentService(cfg.OIDC, oidcStore, clientRepo, userRepo, consentGrantRepo, log, auditSvc)
	clientApprovalSvc := oidc.NewApprovalService(clientRepo, hasher, log, auditSvc)

	// Broker credential admin service is registered in a subsequent issue.
	// Depends on the credential vault database schema and AES-256-GCM encryption layer.
	var adminBrokerSvc api.AdminBrokerService

	// Admin SAML service is registered in a subsequent issue.
	// Depends on the SAML IdP configuration storage in internal/saml/.
	var adminSAMLSvc api.AdminSAMLService

	adminServices := &api.AdminServices{
		Users:          adminUserSvc,
		Clients:        adminClientSvc,
		Tokens:         adminTokenSvc,
		APIKeys:        adminAPIKeySvc,
		MFA:            mfaSvc,
		Consent:        consentSvc,
		ClientApproval: clientApprovalSvc,
		Webhooks:       adminWebhookSvc,
		Brokers:        adminBrokerSvc,
		SAML:           adminSAMLSvc,
	}

	adminDeps := &api.AdminDeps{
		Health:            healthSvc,
		Metrics:           metricsCollector,
		TrustedProxyCIDRs: cfg.Proxy.TrustedCIDRs,
		APITokens:         cfg.Admin.APITokens,
		RequestSize:       middleware.RequestSize(cfg.RequestLimit),
	}
	if len(cfg.Admin.APITokens) == 0 {
		log.Error("ADMIN_API_TOKENS is not set: every /admin/* route will return 503 admin_api_disabled until it is configured")
	}

	// ── RBAC ─────────────────────────────────────────────────────────────
	rbacAdapter := rbac.NewPgAdapter(pgPool)
	rbacSvc, err := rbac.NewService(rbacAdapter, log)
	if err != nil {
		return fmt.Errorf("rbac service init failed: %w", err)
	}

	// ── gRPC server ──────────────────────────────────────────────────────
	if cfg.GRPC.AuthMode != config.GRPCAuthEnforce {
		log.Warn("grpc caller authentication is not enforced; set GRPC_AUTH_MODE=enforce once all consumers send a service token",
			zap.String("grpc_auth_mode", cfg.GRPC.AuthMode),
			zap.Int("grpc_client_tokens", len(cfg.GRPC.ClientTokens)),
		)
	}
	grpcSrv, err := grpcserver.NewServer(grpcserver.ServerDeps{
		TokenSvc:  tokenSvc,
		UserRepo:  userRepo,
		HealthSvc: healthSvc,
		Logger:    log,
		Port:      cfg.App.GRPCPort,
		Metrics:   metricsCollector,
		RBACSvc:   rbacSvc,

		AuthMode:     grpcserver.AuthMode(cfg.GRPC.AuthMode),
		ClientTokens: cfg.GRPC.ClientTokens,
	})
	if err != nil {
		return fmt.Errorf("grpc server init failed: %w", err)
	}

	// ── HTTP servers ──────────────────────────────────────────────────────
	publicRouter, err := api.NewPublicRouter(services, mw, healthSvc)
	if err != nil {
		return fmt.Errorf("public router init failed: %w", err)
	}
	adminRouter, err := api.NewAdminRouter(adminServices, adminDeps)
	if err != nil {
		return fmt.Errorf("admin router init failed: %w", err)
	}

	publicSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.App.PublicPort),
		Handler:           publicRouter,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.App.ReadTimeout,
		WriteTimeout:      cfg.App.WriteTimeout,
		IdleTimeout:       cfg.App.IdleTimeout,
	}
	adminSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.App.AdminPort),
		Handler:           adminRouter,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.App.ReadTimeout,
		WriteTimeout:      cfg.App.WriteTimeout,
		IdleTimeout:       cfg.App.IdleTimeout,
	}

	// Closers are released in order after HTTP drains: Redis first.
	// Decision: Redis is listed before any future DB closer so that
	// token-revocation lookups during drain can still reach the cache.
	closers := []httpserver.Closer{
		webhookDispatcher,
		auditSvc,
		&redisCloser{client: redisClient},
	}

	srv := httpserver.New(log, []*http.Server{publicSrv, adminSrv}, closers)
	if _, err := srv.Start(); err != nil {
		return fmt.Errorf("server start failed: %w", err)
	}

	if _, err := grpcSrv.Start(); err != nil {
		return fmt.Errorf("grpc server start failed: %w", err)
	}

	log.Info("auth service started",
		zap.Int("public_port", cfg.App.PublicPort),
		zap.Int("admin_port", cfg.App.AdminPort),
		zap.Int("grpc_port", cfg.App.GRPCPort),
		zap.String("env", cfg.App.Env),
	)

	// ── Block until OS signal ─────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGINT)
	sig := <-quit
	log.Info("shutdown signal received", zap.String("signal", sig.String()))

	ctx, cancel := context.WithTimeout(context.Background(), httpserver.ShutdownTimeout)
	defer cancel()

	// Shutdown gRPC first, then drain HTTP and release resources.
	grpcSrv.GracefulStop(ctx)
	srv.Shutdown(ctx)

	log.Info("auth service stopped")
	return nil
}

// redisCloser adapts *redis.Client to the httpserver.Closer interface.
type redisCloser struct {
	client *redis.Client
}

func (r *redisCloser) Name() string { return "redis" }
func (r *redisCloser) Close() error { return r.client.Close() }
