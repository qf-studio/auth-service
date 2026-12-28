package config

import (
	"encoding/base64"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requiredEnv returns a map of all required env vars with valid values.
func requiredEnv() map[string]string {
	return map[string]string{
		"APP_ENV":              "production",
		"POSTGRES_HOST":        "localhost",
		"POSTGRES_DB":          "auth_test",
		"POSTGRES_USER":        "testuser",
		"POSTGRES_PASSWORD":    "testpass",
		"REDIS_HOST":           "localhost",
		"JWT_PRIVATE_KEY_PATH": "/tmp/key.pem",
		"SYSTEM_SECRETS":       "secret1,secret2",
		"PASSWORD_PEPPER":      "peppercorn",
		"CORS_ALLOWED_ORIGINS": "https://example.com",
	}
}

// setEnv sets all given env vars and returns a cleanup function.
func setEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	for k, v := range vars {
		t.Setenv(k, v)
	}
}

func TestLoad_AllDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	// App defaults
	assert.Equal(t, "production", cfg.App.Env)
	assert.Equal(t, 4000, cfg.App.PublicPort)
	assert.Equal(t, 4001, cfg.App.AdminPort)
	assert.Equal(t, "info", cfg.App.LogLevel)

	// Postgres defaults
	assert.Equal(t, "localhost", cfg.Postgres.Host)
	assert.Equal(t, 5432, cfg.Postgres.Port)
	assert.Equal(t, "auth_test", cfg.Postgres.DB)
	assert.Equal(t, "testuser", cfg.Postgres.User)
	assert.Equal(t, "testpass", cfg.Postgres.Password)
	assert.Equal(t, "disable", cfg.Postgres.SSLMode)
	assert.Equal(t, 10, cfg.Postgres.MaxConns)

	// Redis defaults
	assert.Equal(t, "localhost", cfg.Redis.Host)
	assert.Equal(t, 6379, cfg.Redis.Port)
	assert.Equal(t, "", cfg.Redis.Password)
	assert.Equal(t, 0, cfg.Redis.DB)

	// JWT defaults
	assert.Equal(t, "/tmp/key.pem", cfg.JWT.PrivateKeyPath)
	assert.Equal(t, "ES256", cfg.JWT.Algorithm)
	assert.Equal(t, 15*time.Minute, cfg.JWT.AccessTokenTTL)
	assert.Equal(t, 7*24*time.Hour, cfg.JWT.RefreshTokenTTL)
	assert.Equal(t, []string{"secret1", "secret2"}, cfg.JWT.SystemSecrets)
	assert.Empty(t, cfg.JWT.Audience)

	// Argon2 defaults
	assert.Equal(t, uint32(19456), cfg.Argon2.Memory)
	assert.Equal(t, uint32(2), cfg.Argon2.Time)
	assert.Equal(t, uint8(1), cfg.Argon2.Parallelism)
	assert.Equal(t, "peppercorn", cfg.Argon2.Pepper)

	// Rate limit defaults
	assert.Equal(t, 50, cfg.Rate.RPS)
	assert.Equal(t, 100, cfg.Rate.Burst)

	// CORS
	assert.Equal(t, []string{"https://example.com"}, cfg.CORS.AllowedOrigins)

	// Email defaults
	assert.Equal(t, "", cfg.Email.ServiceURL)
	assert.Equal(t, "", cfg.Email.APIKey)
	assert.Equal(t, "", cfg.Email.SenderAddress)
	assert.False(t, cfg.Email.Enabled)
	assert.Equal(t, "", cfg.Email.PasswordResetURLBase)

	// DPoP defaults
	assert.False(t, cfg.DPoP.Enabled)
	assert.Equal(t, 5*time.Minute, cfg.DPoP.NonceTTL)
	assert.Equal(t, 1*time.Minute, cfg.DPoP.JTIWindow)
	assert.False(t, cfg.DPoP.NonceRequired)
	assert.Equal(t, DPoPATHWarn, cfg.DPoP.ATHMode)

	// OAuth defaults (all disabled)
	assert.False(t, cfg.OAuth.Google.Enabled)
	assert.False(t, cfg.OAuth.GitHub.Enabled)
	assert.False(t, cfg.OAuth.Apple.Enabled)

	// OIDC defaults
	assert.Equal(t, "https://auth.qf.studio", cfg.OIDC.IssuerURL)
	assert.Equal(t, 1*time.Hour, cfg.OIDC.IDTokenTTL)
	assert.Equal(t, []string{"openid", "profile", "email", "offline_access"}, cfg.OIDC.SupportedScopes)
	assert.Empty(t, cfg.OIDC.LoginUIURL)
	assert.Empty(t, cfg.OIDC.ConsentUIURL)

	// SAML defaults (disabled)
	assert.False(t, cfg.SAML.Enabled)
	assert.Empty(t, cfg.SAML.EntityID)

	// Proxy defaults: trust nothing.
	assert.Empty(t, cfg.Proxy.TrustedCIDRs)
}

func TestLoad_OIDCConfig(t *testing.T) {
	env := requiredEnv()
	env["OIDC_ISSUER_URL"] = "https://auth.example.com"
	env["OIDC_ID_TOKEN_TTL"] = "30m"
	env["OIDC_SUPPORTED_SCOPES"] = "openid,profile,email,groups"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, "https://auth.example.com", cfg.OIDC.IssuerURL)
	assert.Equal(t, 30*time.Minute, cfg.OIDC.IDTokenTTL)
	assert.Equal(t, []string{"openid", "profile", "email", "groups"}, cfg.OIDC.SupportedScopes)
}

func TestLoad_OIDCUIURLs(t *testing.T) {
	env := requiredEnv()
	env["OIDC_LOGIN_UI_URL"] = "https://login.example.com/login"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, "https://login.example.com/login", cfg.OIDC.LoginUIURL)
	assert.Equal(t, "https://login.example.com/login", cfg.OIDC.ConsentUIURL, "consent UI URL should default to login UI URL when unset")
}

func TestLoad_OIDCUIURLs_ConsentOverride(t *testing.T) {
	env := requiredEnv()
	env["OIDC_LOGIN_UI_URL"] = "https://login.example.com/login"
	env["OIDC_CONSENT_UI_URL"] = "https://login.example.com/consent"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, "https://login.example.com/login", cfg.OIDC.LoginUIURL)
	assert.Equal(t, "https://login.example.com/consent", cfg.OIDC.ConsentUIURL)
}

func TestLoad_EmailConfig(t *testing.T) {
	env := requiredEnv()
	env["EMAIL_SERVICE_URL"] = "https://email.internal"
	env["EMAIL_API_KEY"] = "secret-key"
	env["EMAIL_SENDER_ADDRESS"] = "noreply@example.com"
	env["EMAIL_ENABLED"] = "true"
	env["PASSWORD_RESET_URL_BASE"] = "https://app.example.com/reset-password"
	env["EMAIL_VERIFY_URL_BASE"] = "https://app.example.com/verify-email"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, "https://email.internal", cfg.Email.ServiceURL)
	assert.Equal(t, "secret-key", cfg.Email.APIKey)
	assert.Equal(t, "noreply@example.com", cfg.Email.SenderAddress)
	assert.True(t, cfg.Email.Enabled)
	assert.Equal(t, "https://app.example.com/reset-password", cfg.Email.PasswordResetURLBase)
	assert.Equal(t, "https://app.example.com/verify-email", cfg.Email.EmailVerifyURLBase)
}

func TestLoad_EmailEnabledMissingFields(t *testing.T) {
	env := requiredEnv()
	env["EMAIL_ENABLED"] = "true"
	// Missing EMAIL_SERVICE_URL, EMAIL_API_KEY, EMAIL_SENDER_ADDRESS, PASSWORD_RESET_URL_BASE, EMAIL_VERIFY_URL_BASE.
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "EMAIL_SERVICE_URL")
	assert.Contains(t, err.Error(), "EMAIL_API_KEY")
	assert.Contains(t, err.Error(), "EMAIL_SENDER_ADDRESS")
	assert.Contains(t, err.Error(), "PASSWORD_RESET_URL_BASE")
	assert.Contains(t, err.Error(), "EMAIL_VERIFY_URL_BASE")
}

func TestLoad_EmailDisabled_FieldsNotRequired(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	assert.False(t, cfg.Email.Enabled)
	assert.Empty(t, cfg.Email.PasswordResetURLBase)
	assert.Empty(t, cfg.Email.EmailVerifyURLBase)
}

func TestLoad_CustomValues(t *testing.T) {
	env := requiredEnv()
	env["PUBLIC_PORT"] = "8080"
	env["ADMIN_PORT"] = "8081"
	env["LOG_LEVEL"] = "debug"
	env["POSTGRES_PORT"] = "5433"
	env["POSTGRES_SSLMODE"] = "require"
	env["POSTGRES_MAX_CONNS"] = "25"
	env["REDIS_PORT"] = "6380"
	env["REDIS_PASSWORD"] = "redispass"
	env["REDIS_DB"] = "2"
	env["JWT_ALGORITHM"] = "EdDSA"
	env["ACCESS_TOKEN_TTL"] = "30m"
	env["REFRESH_TOKEN_TTL"] = "14d"
	env["ARGON2_MEMORY"] = "32768"
	env["ARGON2_TIME"] = "3"
	env["ARGON2_PARALLELISM"] = "2"
	env["RATE_LIMIT_RPS"] = "100"
	env["RATE_LIMIT_BURST"] = "200"
	env["CORS_ALLOWED_ORIGINS"] = "https://a.com, https://b.com"
	env["APP_ENV"] = "staging"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, "staging", cfg.App.Env)
	assert.Equal(t, 8080, cfg.App.PublicPort)
	assert.Equal(t, 8081, cfg.App.AdminPort)
	assert.Equal(t, "debug", cfg.App.LogLevel)

	assert.Equal(t, 5433, cfg.Postgres.Port)
	assert.Equal(t, "require", cfg.Postgres.SSLMode)
	assert.Equal(t, 25, cfg.Postgres.MaxConns)

	assert.Equal(t, 6380, cfg.Redis.Port)
	assert.Equal(t, "redispass", cfg.Redis.Password)
	assert.Equal(t, 2, cfg.Redis.DB)

	assert.Equal(t, "EdDSA", cfg.JWT.Algorithm)
	assert.Equal(t, 30*time.Minute, cfg.JWT.AccessTokenTTL)
	assert.Equal(t, 14*24*time.Hour, cfg.JWT.RefreshTokenTTL)

	assert.Equal(t, uint32(32768), cfg.Argon2.Memory)
	assert.Equal(t, uint32(3), cfg.Argon2.Time)
	assert.Equal(t, uint8(2), cfg.Argon2.Parallelism)

	assert.Equal(t, 100, cfg.Rate.RPS)
	assert.Equal(t, 200, cfg.Rate.Burst)

	assert.Equal(t, []string{"https://a.com", "https://b.com"}, cfg.CORS.AllowedOrigins)
}

func TestLoad_MissingRequired(t *testing.T) {
	// Set nothing — all required vars missing.
	// Clear any env that might leak from the test runner.
	for k := range requiredEnv() {
		t.Setenv(k, "")
	}

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing required environment variables")
	assert.Contains(t, err.Error(), "APP_ENV")
	assert.Contains(t, err.Error(), "POSTGRES_HOST")
	assert.Contains(t, err.Error(), "REDIS_HOST")
	assert.Contains(t, err.Error(), "JWT_PRIVATE_KEY_PATH")
	assert.Contains(t, err.Error(), "SYSTEM_SECRETS")
	assert.Contains(t, err.Error(), "PASSWORD_PEPPER")
	assert.Contains(t, err.Error(), "CORS_ALLOWED_ORIGINS")
}

func TestLoad_InvalidInteger(t *testing.T) {
	env := requiredEnv()
	env["PUBLIC_PORT"] = "not_a_number"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PUBLIC_PORT")
	assert.Contains(t, err.Error(), "invalid integer")
}

func TestLoad_InvalidBoolean(t *testing.T) {
	env := requiredEnv()
	env["CORS_ALLOW_CREDENTIALS"] = "maybe"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CORS_ALLOW_CREDENTIALS")
	assert.Contains(t, err.Error(), "invalid boolean")
}

func TestLoad_InvalidJWTAlgorithm(t *testing.T) {
	env := requiredEnv()
	env["JWT_ALGORITHM"] = "HS256"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported algorithm")
	assert.Contains(t, err.Error(), "HS256")
}

func TestLoad_InvalidAppEnv(t *testing.T) {
	env := requiredEnv()
	env["APP_ENV"] = "test"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "APP_ENV")
	assert.Contains(t, err.Error(), "unsupported value")
}

func TestLoad_InvalidDuration(t *testing.T) {
	env := requiredEnv()
	env["ACCESS_TOKEN_TTL"] = "forever"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ACCESS_TOKEN_TTL")
}

func TestLoad_InvalidDaysDuration(t *testing.T) {
	env := requiredEnv()
	env["REFRESH_TOKEN_TTL"] = "abcd"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "REFRESH_TOKEN_TTL")
}

func TestParseDuration(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
		wantErr  bool
	}{
		{"15m", 15 * time.Minute, false},
		{"1h", time.Hour, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"30d", 30 * 24 * time.Hour, false},
		{"500ms", 500 * time.Millisecond, false},
		{"bad", 0, true},
		{"xd", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			d, err := parseDuration(tt.input)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, d)
			}
		})
	}
}

func TestPostgresConfig_DSN(t *testing.T) {
	c := PostgresConfig{
		Host:     "db.example.com",
		Port:     5432,
		DB:       "mydb",
		User:     "myuser",
		Password: "mypass",
		SSLMode:  "require",
	}
	assert.Equal(t, "postgres://myuser:mypass@db.example.com:5432/mydb?sslmode=require", c.DSN())
}

func TestPostgresConfig_DSN_SpecialCharacters(t *testing.T) {
	c := PostgresConfig{ //nolint:gosec // fake test credential
		Host:     "db.example.com",
		Port:     5432,
		DB:       "mydb",
		User:     "my user",
		Password: "p@ss word's:/?#%&=",
		SSLMode:  "verify-full",
	}

	u, err := url.Parse(c.DSN())
	require.NoError(t, err)
	assert.Equal(t, "db.example.com:5432", u.Host)
	assert.Equal(t, "/mydb", u.Path)
	assert.Equal(t, "verify-full", u.Query().Get("sslmode"))
	assert.Equal(t, "my user", u.User.Username())
	pw, _ := u.User.Password()
	assert.Equal(t, "p@ss word's:/?#%&=", pw)

	// pgx must parse it back to exactly the original credentials.
	pgCfg, err := pgx.ParseConfig(c.DSN())
	require.NoError(t, err)
	assert.Equal(t, "db.example.com", pgCfg.Host)
	assert.Equal(t, uint16(5432), pgCfg.Port)
	assert.Equal(t, "mydb", pgCfg.Database)
	assert.Equal(t, "my user", pgCfg.User)
	assert.Equal(t, "p@ss word's:/?#%&=", pgCfg.Password)
}

func TestRedisConfig_Addr(t *testing.T) {
	c := RedisConfig{Host: "redis.example.com", Port: 6380}
	assert.Equal(t, "redis.example.com:6380", c.Addr())
}

func TestLoad_SystemSecretsTrimsWhitespace(t *testing.T) {
	env := requiredEnv()
	env["SYSTEM_SECRETS"] = " secret1 , secret2 , secret3 "
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, []string{"secret1", "secret2", "secret3"}, cfg.JWT.SystemSecrets)
}

func TestLoad_JWTAudience(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want []string
	}{
		{name: "unset", env: "", want: nil},
		{name: "single", env: "https://api.qf.studio", want: []string{"https://api.qf.studio"}},
		{name: "multiple with whitespace", env: " qf-api , qf-billing ", want: []string{"qf-api", "qf-billing"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := requiredEnv()
			if tt.env != "" {
				env["JWT_AUDIENCE"] = tt.env
			}
			setEnv(t, env)

			cfg, err := Load()
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.JWT.Audience)
		})
	}
}

func TestLoad_JWTAudienceEnforce(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want bool
	}{
		{name: "unset defaults to false", env: "", want: false},
		{name: "true", env: "true", want: true},
		{name: "false", env: "false", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := requiredEnv()
			if tt.env != "" {
				env["JWT_AUDIENCE_ENFORCE"] = tt.env
			}
			setEnv(t, env)

			cfg, err := Load()
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.JWT.AudienceEnforce)
		})
	}
}

func TestLoad_InvalidJWTAudienceEnforce(t *testing.T) {
	env := requiredEnv()
	env["JWT_AUDIENCE_ENFORCE"] = "maybe"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "JWT_AUDIENCE_ENFORCE")
	assert.Contains(t, err.Error(), "invalid boolean")
}

func TestLoad_CORSMultipleOrigins(t *testing.T) {
	env := requiredEnv()
	env["CORS_ALLOWED_ORIGINS"] = "https://a.com,https://b.com,https://c.com"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, []string{"https://a.com", "https://b.com", "https://c.com"}, cfg.CORS.AllowedOrigins)
}

func TestLoad_DevelopmentEnv(t *testing.T) {
	env := requiredEnv()
	env["APP_ENV"] = "development"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "development", cfg.App.Env)
}

func TestLoad_RateLimitDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, 50, cfg.Rate.RPS)
	assert.Equal(t, 100, cfg.Rate.Burst)
	assert.Equal(t, 5, cfg.Rate.ProgressiveDelayAfter)
	assert.Equal(t, 10, cfg.Rate.MaxFailedAttempts)
	assert.Equal(t, 15*time.Minute, cfg.Rate.LockoutDuration)
}

func TestLoad_RateLimitCustomValues(t *testing.T) {
	env := requiredEnv()
	env["RATE_LIMIT_PROGRESSIVE_DELAY_AFTER"] = "3"
	env["RATE_LIMIT_MAX_FAILED_ATTEMPTS"] = "7"
	env["RATE_LIMIT_LOCKOUT_DURATION"] = "30m"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, 3, cfg.Rate.ProgressiveDelayAfter)
	assert.Equal(t, 7, cfg.Rate.MaxFailedAttempts)
	assert.Equal(t, 30*time.Minute, cfg.Rate.LockoutDuration)
}

func TestLoad_CORSDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, cfg.CORS.AllowedMethods)
	assert.Equal(t, []string{"Authorization", "Content-Type", "X-Request-ID"}, cfg.CORS.AllowedHeaders)
	assert.Equal(t, []string{"X-Request-ID"}, cfg.CORS.ExposeHeaders)
	assert.False(t, cfg.CORS.AllowCredentials)
	assert.Equal(t, 12*time.Hour, cfg.CORS.MaxAge)
}

func TestLoad_CORSCustomValues(t *testing.T) {
	env := requiredEnv()
	env["CORS_ALLOWED_METHODS"] = "GET,POST"
	env["CORS_ALLOWED_HEADERS"] = "Authorization,X-Custom"
	env["CORS_EXPOSE_HEADERS"] = "X-RateLimit-Remaining"
	env["CORS_ALLOW_CREDENTIALS"] = "true"
	env["CORS_MAX_AGE"] = "1h"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, []string{"GET", "POST"}, cfg.CORS.AllowedMethods)
	assert.Equal(t, []string{"Authorization", "X-Custom"}, cfg.CORS.AllowedHeaders)
	assert.Equal(t, []string{"X-RateLimit-Remaining"}, cfg.CORS.ExposeHeaders)
	assert.True(t, cfg.CORS.AllowCredentials)
	assert.Equal(t, time.Hour, cfg.CORS.MaxAge)
}

func TestLoad_RequestLimitDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, int64(1<<20), cfg.RequestLimit.MaxBodySize)
	assert.Equal(t, 30*time.Second, cfg.RequestLimit.RequestTimeout)
}

func TestLoad_RequestLimitCustomValues(t *testing.T) {
	env := requiredEnv()
	env["REQUEST_MAX_BODY_SIZE"] = "5242880" // 5 MiB
	env["REQUEST_TIMEOUT"] = "60s"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.Equal(t, int64(5242880), cfg.RequestLimit.MaxBodySize)
	assert.Equal(t, 60*time.Second, cfg.RequestLimit.RequestTimeout)
}

func TestLoad_InvalidCORSMaxAge(t *testing.T) {
	env := requiredEnv()
	env["CORS_MAX_AGE"] = "invalid"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CORS_MAX_AGE")
}

func TestLoad_InvalidRequestTimeout(t *testing.T) {
	env := requiredEnv()
	env["REQUEST_TIMEOUT"] = "invalid"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "REQUEST_TIMEOUT")
}

func TestLoad_InvalidLockoutDuration(t *testing.T) {
	env := requiredEnv()
	env["RATE_LIMIT_LOCKOUT_DURATION"] = "invalid"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "RATE_LIMIT_LOCKOUT_DURATION")
}

func TestLoad_DPoPCustomValues(t *testing.T) {
	env := requiredEnv()
	env["DPOP_ENABLED"] = "true"
	env["DPOP_NONCE_TTL"] = "10m"
	env["DPOP_JTI_WINDOW"] = "2m"
	env["DPOP_NONCE_REQUIRED"] = "true"
	env["DPOP_ATH_MODE"] = "Enforce"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.True(t, cfg.DPoP.Enabled)
	assert.Equal(t, 10*time.Minute, cfg.DPoP.NonceTTL)
	assert.Equal(t, 2*time.Minute, cfg.DPoP.JTIWindow)
	assert.True(t, cfg.DPoP.NonceRequired)
	assert.Equal(t, DPoPATHEnforce, cfg.DPoP.ATHMode)
}

func TestLoad_InvalidDPoPSwitches(t *testing.T) {
	for name, value := range map[string]string{
		"DPOP_NONCE_REQUIRED": "maybe",
		"DPOP_ATH_MODE":       "off",
	} {
		t.Run(name, func(t *testing.T) {
			env := requiredEnv()
			env[name] = value
			setEnv(t, env)

			_, err := Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), name)
		})
	}
}

func TestLoad_InvalidDPoPNonceTTL(t *testing.T) {
	env := requiredEnv()
	env["DPOP_NONCE_TTL"] = "invalid"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "DPOP_NONCE_TTL")
}

func TestLoad_InvalidDPoPJTIWindow(t *testing.T) {
	env := requiredEnv()
	env["DPOP_JTI_WINDOW"] = "invalid"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "DPOP_JTI_WINDOW")
}

func TestLoad_OAuthDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)

	// All OAuth providers disabled by default.
	assert.False(t, cfg.OAuth.Google.Enabled)
	assert.False(t, cfg.OAuth.GitHub.Enabled)
	assert.False(t, cfg.OAuth.Apple.Enabled)
	assert.Empty(t, cfg.OAuth.Google.ClientID)
}

func TestLoad_OAuthEnabled(t *testing.T) {
	env := requiredEnv()
	env["OAUTH_STATE_SECRET"] = "test-state-secret-for-hmac-sign"
	env["OAUTH_GOOGLE_ENABLED"] = "true"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "google-client-id"
	env["OAUTH_GOOGLE_CLIENT_SECRET"] = "google-client-secret"
	env["OAUTH_GOOGLE_REDIRECT_URI"] = "https://example.com/auth/oauth/google/callback"
	env["OAUTH_GITHUB_ENABLED"] = "true"
	env["OAUTH_GITHUB_CLIENT_ID"] = "github-client-id"
	env["OAUTH_GITHUB_CLIENT_SECRET"] = "github-client-secret"
	env["OAUTH_GITHUB_REDIRECT_URI"] = "https://example.com/auth/oauth/github/callback"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.True(t, cfg.OAuth.Google.Enabled)
	assert.Equal(t, "google-client-id", cfg.OAuth.Google.ClientID)
	assert.Equal(t, "google-client-secret", cfg.OAuth.Google.ClientSecret)
	assert.Equal(t, "https://example.com/auth/oauth/google/callback", cfg.OAuth.Google.RedirectURI)

	assert.True(t, cfg.OAuth.GitHub.Enabled)
	assert.Equal(t, "github-client-id", cfg.OAuth.GitHub.ClientID)

	assert.False(t, cfg.OAuth.Apple.Enabled)
	assert.Equal(t, "test-state-secret-for-hmac-sign", cfg.OAuth.StateSecret)
}

func TestLoad_OAuthEnabledMissingClientID(t *testing.T) {
	env := requiredEnv()
	env["OAUTH_GOOGLE_ENABLED"] = "true"
	// Missing CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, STATE_SECRET
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OAUTH_GOOGLE_CLIENT_ID")
	assert.Contains(t, err.Error(), "OAUTH_GOOGLE_CLIENT_SECRET")
	assert.Contains(t, err.Error(), "OAUTH_GOOGLE_REDIRECT_URI")
	assert.Contains(t, err.Error(), "OAUTH_STATE_SECRET")
}

func TestLoad_OAuthInvalidEnabled(t *testing.T) {
	env := requiredEnv()
	env["OAUTH_GOOGLE_ENABLED"] = "notbool"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OAUTH_GOOGLE_ENABLED")
}

func TestLoad_SAMLEnabled(t *testing.T) {
	env := requiredEnv()
	env["SAML_ENABLED"] = "true"
	env["SAML_ENTITY_ID"] = "https://sp.example.com/saml/metadata"
	env["SAML_ACS_URL"] = "https://sp.example.com/saml/acs"
	env["SAML_KEY_PATH"] = "/etc/saml/sp.key"
	env["SAML_CERT_PATH"] = "/etc/saml/sp.crt"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)

	assert.True(t, cfg.SAML.Enabled)
	assert.Equal(t, "https://sp.example.com/saml/metadata", cfg.SAML.EntityID)
	assert.Equal(t, "https://sp.example.com/saml/acs", cfg.SAML.ACSURL)
	assert.Equal(t, "/etc/saml/sp.key", cfg.SAML.KeyPath)
	assert.Equal(t, "/etc/saml/sp.crt", cfg.SAML.CertPath)
}

func TestLoad_SAMLEnabledMissingFields(t *testing.T) {
	env := requiredEnv()
	env["SAML_ENABLED"] = "true"
	// Missing SAML_ENTITY_ID, SAML_ACS_URL, SAML_KEY_PATH, SAML_CERT_PATH
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SAML_ENTITY_ID")
	assert.Contains(t, err.Error(), "SAML_ACS_URL")
	assert.Contains(t, err.Error(), "SAML_KEY_PATH")
	assert.Contains(t, err.Error(), "SAML_CERT_PATH")
}

func TestLoad_SAMLInvalidEnabled(t *testing.T) {
	env := requiredEnv()
	env["SAML_ENABLED"] = "notbool"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SAML_ENABLED")
}

func TestLoad_HIBPDefault(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)
	assert.Empty(t, cfg.HIBP.APIURL)
}

func TestLoad_HIBPAPIURLOverride(t *testing.T) {
	env := requiredEnv()
	env["HIBP_API_URL"] = "http://127.0.0.1:9999/range/"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:9999/range/", cfg.HIBP.APIURL)
}

func TestLoad_TrustedProxyCIDRsDefault(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)
	assert.Empty(t, cfg.Proxy.TrustedCIDRs)
}

func TestLoad_TrustedProxyCIDRs(t *testing.T) {
	env := requiredEnv()
	env["TRUSTED_PROXY_CIDRS"] = "10.0.0.0/8, 172.16.0.0/12"
	setEnv(t, env)

	cfg, err := Load()
	require.NoError(t, err)
	require.Len(t, cfg.Proxy.TrustedCIDRs, 2)

	_, want1, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	_, want2, err := net.ParseCIDR("172.16.0.0/12")
	require.NoError(t, err)

	assert.Equal(t, want1.String(), cfg.Proxy.TrustedCIDRs[0].String())
	assert.Equal(t, want2.String(), cfg.Proxy.TrustedCIDRs[1].String())
}

func TestLoad_InvalidTrustedProxyCIDR(t *testing.T) {
	env := requiredEnv()
	env["TRUSTED_PROXY_CIDRS"] = "not-a-cidr"
	setEnv(t, env)

	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TRUSTED_PROXY_CIDRS")
	assert.Contains(t, err.Error(), "not-a-cidr")
}

func BenchmarkLoad(b *testing.B) {
	for k, v := range requiredEnv() {
		b.Setenv(k, v)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = Load()
	}
}

func TestLoad_AdminAPITokens(t *testing.T) {
	tokA := strings.Repeat("a", MinAdminTokenBytes)
	tokB := strings.Repeat("b", MinAdminTokenBytes)

	tests := []struct {
		name    string
		value   string
		want    []string
		wantErr string
	}{
		{"unset disables admin API", "", nil, ""},
		{"single", tokA, []string{tokA}, ""},
		{"two for rotation, whitespace trimmed", " " + tokA + " , " + tokB, []string{tokA, tokB}, ""},
		{"too short", strings.Repeat("a", MinAdminTokenBytes-1), nil, "ADMIN_API_TOKENS"},
		{"second too short", tokA + ",short", nil, "ADMIN_API_TOKENS"},
		{"production example placeholder", "CHANGE_ME_production_admin_api_token_at_least_32_bytes", nil, "placeholder"},
		{"placeholder lowercase", "change_me_" + tokA, nil, "placeholder"},
		{"placeholder mixed case", "Change_Me_" + tokA, nil, "placeholder"},
		{"placeholder second of two", tokA + ",CHANGE_ME_staging_admin_api_token_at_least_32_bytes", nil, "token 2 is a placeholder"},
		{"random hex token", "4f9c2a7e1b3d5f6a8c0e2b4d6f8a1c3e5b7d9f0a2c4e6b8d1f3a5c7e9b0d2f4a", []string{"4f9c2a7e1b3d5f6a8c0e2b4d6f8a1c3e5b7d9f0a2c4e6b8d1f3a5c7e9b0d2f4a"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := requiredEnv()
			env["ADMIN_API_TOKENS"] = tc.value
			setEnv(t, env)

			cfg, err := Load()
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				assert.NotContains(t, err.Error(), tokA, "error must not echo token values")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Admin.APITokens)
		})
	}
}

func TestLoad_AuditRetentionDays(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    int
		wantErr string
	}{
		{"unset defaults to 365", "", 365, ""},
		{"explicit", "30", 30, ""},
		{"zero keeps forever", "0", 0, ""},
		{"negative rejected", "-1", 0, "AUDIT_RETENTION_DAYS"},
		{"not a number", "abc", 0, "AUDIT_RETENTION_DAYS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := requiredEnv()
			if tc.value != "" {
				env["AUDIT_RETENTION_DAYS"] = tc.value
			}
			setEnv(t, env)

			cfg, err := Load()
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Audit.RetentionDays)
		})
	}
}

func TestLoad_GRPCDefaults(t *testing.T) {
	setEnv(t, requiredEnv())

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, GRPCAuthWarn, cfg.GRPC.AuthMode)
	assert.Empty(t, cfg.GRPC.ClientTokens)
}

func TestLoad_GRPCAuth(t *testing.T) {
	const (
		tokA = "fake-grpc-client-token-aaaaaaaaaaaaaaaa"
		tokB = "fake-grpc-client-token-bbbbbbbbbbbbbbbb"
	)
	tests := []struct {
		name       string
		mode       string
		tokens     string
		wantMode   string
		wantTokens []string
		wantErr    string
	}{
		{name: "enforce with tokens", mode: "enforce", tokens: tokA + ", " + tokB, wantMode: "enforce", wantTokens: []string{tokA, tokB}},
		{name: "mode is case-insensitive", mode: "OFF", wantMode: "off"},
		{name: "warn with token", mode: "warn", tokens: tokA, wantMode: "warn", wantTokens: []string{tokA}},
		{name: "unknown mode", mode: "strict", wantErr: "GRPC_AUTH_MODE"},
		{name: "enforce without tokens", mode: "enforce", wantErr: "GRPC_CLIENT_TOKENS"},
		{name: "short token", mode: "warn", tokens: "too-short", wantErr: "shorter than 32 bytes"},
		{name: "short second token", mode: "warn", tokens: tokA + ",short", wantErr: "entry 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := requiredEnv()
			env["GRPC_AUTH_MODE"] = tt.mode
			env["GRPC_CLIENT_TOKENS"] = tt.tokens
			setEnv(t, env)

			cfg, err := Load()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.NotContains(t, err.Error(), "too-short", "token values must not appear in errors")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantMode, cfg.GRPC.AuthMode)
			assert.Equal(t, tt.wantTokens, cfg.GRPC.ClientTokens)
		})
	}
}

func TestLoad_CORSWildcardWithCredentialsRejected(t *testing.T) {
	tests := []struct {
		name        string
		origins     string
		credentials string
		wantErr     bool
	}{
		{"wildcard + credentials", "*", "true", true},
		{"wildcard among origins + credentials", "https://a.example.com, *", "true", true},
		{"wildcard without credentials", "*", "false", false},
		{"explicit origins + credentials", "https://a.example.com", "true", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := requiredEnv()
			env["CORS_ALLOWED_ORIGINS"] = tt.origins
			env["CORS_ALLOW_CREDENTIALS"] = tt.credentials
			setEnv(t, env)

			_, err := Load()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "CORS_ALLOW_CREDENTIALS")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestLoad_HTTPTimeouts(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		setEnv(t, requiredEnv())
		cfg, err := Load()
		require.NoError(t, err)
		assert.Equal(t, 15*time.Second, cfg.App.ReadTimeout)
		assert.Equal(t, 30*time.Second, cfg.App.WriteTimeout)
		assert.Equal(t, 120*time.Second, cfg.App.IdleTimeout)
	})

	t.Run("overrides", func(t *testing.T) {
		env := requiredEnv()
		env["HTTP_READ_TIMEOUT"] = "5s"
		env["HTTP_WRITE_TIMEOUT"] = "1m"
		env["HTTP_IDLE_TIMEOUT"] = "90s"
		setEnv(t, env)
		cfg, err := Load()
		require.NoError(t, err)
		assert.Equal(t, 5*time.Second, cfg.App.ReadTimeout)
		assert.Equal(t, time.Minute, cfg.App.WriteTimeout)
		assert.Equal(t, 90*time.Second, cfg.App.IdleTimeout)
	})

	for _, key := range []string{"HTTP_READ_TIMEOUT", "HTTP_WRITE_TIMEOUT", "HTTP_IDLE_TIMEOUT"} {
		for _, bad := range []string{"soon", "0s", "-5s"} {
			t.Run(key+"="+bad, func(t *testing.T) {
				env := requiredEnv()
				env[key] = bad
				setEnv(t, env)
				_, err := Load()
				require.Error(t, err)
				assert.Contains(t, err.Error(), key)
			})
		}
	}
}

func TestLoad_ConfigStrictAndRedisTLS(t *testing.T) {
	setEnv(t, requiredEnv())
	cfg, err := Load()
	require.NoError(t, err)
	assert.False(t, cfg.App.Strict)
	assert.False(t, cfg.Redis.TLS)

	env := requiredEnv()
	env["CONFIG_STRICT"] = "true"
	env["REDIS_TLS"] = "true"
	setEnv(t, env)
	cfg, err = Load()
	require.NoError(t, err)
	assert.True(t, cfg.App.Strict)
	assert.True(t, cfg.Redis.TLS)

	env["CONFIG_STRICT"] = "maybe"
	setEnv(t, env)
	_, err = Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CONFIG_STRICT")
}

func TestLoad_DataEncryptionKey(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	tests := []struct {
		name    string
		appEnv  string
		strict  string
		key     string
		wantKey bool
		wantErr string
	}{
		{name: "unset, not strict", appEnv: "production"},
		{name: "unset, strict outside production", appEnv: "staging", strict: "true"},
		{name: "unset, CONFIG_STRICT=false in production", appEnv: "production", strict: "false"},
		// Load accepts this; Config.Validate refuses it (TestValidate_Rules).
		{name: "unset, strict in production", appEnv: "production", strict: "true"},
		{name: "valid, strict in production", appEnv: "production", strict: "true", key: validKey, wantKey: true},
		{name: "valid, not strict", appEnv: "development", key: validKey, wantKey: true},
		{name: "not base64", appEnv: "development", key: "!!!not-base64!!!", wantErr: "DATA_ENCRYPTION_KEY"},
		{name: "wrong length", appEnv: "development", key: base64.StdEncoding.EncodeToString(make([]byte, 16)), wantErr: "32 bytes"},
		{name: "invalid CONFIG_STRICT", appEnv: "development", strict: "maybe", wantErr: "CONFIG_STRICT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := requiredEnv()
			env["APP_ENV"] = tt.appEnv
			env["CONFIG_STRICT"] = tt.strict
			env["DATA_ENCRYPTION_KEY"] = tt.key
			setEnv(t, env)

			cfg, err := Load()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.wantKey {
				assert.Len(t, cfg.Encryption.Key, 32)
			} else {
				assert.Empty(t, cfg.Encryption.Key)
			}
		})
	}
}
