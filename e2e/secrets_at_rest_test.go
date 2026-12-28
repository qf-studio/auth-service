package e2e

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/qf-studio/auth-service/internal/domain"
	"github.com/qf-studio/auth-service/internal/secretbox"
	"github.com/qf-studio/auth-service/internal/storage"
	"github.com/qf-studio/auth-service/migrations"
)

// scratchDatabase creates an empty database on the suite's Postgres, so a test
// can move the schema up and down without touching the one the SUT uses. The
// package tests in migrations/ and internal/storage/ cover the same code but
// skip without TEST_DATABASE_URL, which CI does not set.
func scratchDatabase(t *testing.T) (*migrate.Migrate, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, suite.PostgresDSN)
	require.NoError(t, err, "connect to postgres")
	t.Cleanup(admin.Close)

	name := "scratch_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(ctx, "CREATE DATABASE "+name)
	require.NoError(t, err, "create scratch database")
	t.Cleanup(func() {
		_, dropErr := admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		require.NoError(t, dropErr, "drop scratch database")
	})

	dsn, err := url.Parse(suite.PostgresDSN)
	require.NoError(t, err)
	dsn.Path = "/" + name

	src, err := iofs.New(migrations.FS, ".")
	require.NoError(t, err)
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn.String())
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = m.Close() })

	pool, err := pgxpool.New(ctx, dsn.String())
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return m, pool
}

func createScratchUser(ctx context.Context, t *testing.T, repo *storage.PostgresUserRepository) string {
	t.Helper()
	now := time.Now().UTC()
	user, err := repo.Create(ctx, &domain.User{
		ID: uuid.NewString(), TenantID: domain.DefaultTenantID, Email: newE2EEmail("at-rest"),
		PasswordHash: "x", Name: "At Rest", Roles: []string{"user"}, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	return user.ID
}

// TestTokenDigestMigration_AfterRollout runs the order of the AWS deploy
// (GH-531): the new release is live on schema 23, then 000024 is applied. Links
// mailed by the old release (plaintext in the database) and links mailed by the
// new one before the migration must both work afterwards.
func TestTokenDigestMigration_AfterRollout(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode (requires Docker)")
	}
	m, pool := scratchDatabase(t)
	require.NoError(t, m.Migrate(23))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repo := storage.NewPostgresUserRepository(pool)
	tid := domain.DefaultTenantID
	exp := time.Now().UTC().Add(time.Hour)

	oldUser, newUser := createScratchUser(ctx, t, repo), createScratchUser(ctx, t, repo)
	_, err := pool.Exec(ctx, `
		UPDATE users SET email_verify_token = 'old-verify', email_verify_token_expires_at = $1,
		       pending_email = 'old-pending@example.com',
		       email_change_token = 'old-change', email_change_token_expires_at = $1,
		       email_revert_token = 'old-revert', email_revert_token_expires_at = $1
		WHERE id = $2`, exp, oldUser)
	require.NoError(t, err)
	require.NoError(t, repo.SetEmailVerifyToken(ctx, tid, newUser, "new-verify", exp))
	require.NoError(t, repo.SetPendingEmailChange(ctx, tid, newUser, "new-pending@example.com", "new-change", exp, "new-revert", exp))

	// The new release never accepts a value that is stored as is.
	_, err = repo.ConsumeEmailVerifyToken(ctx, tid, "old-verify")
	require.ErrorIs(t, err, storage.ErrNotFound)

	require.NoError(t, m.Migrate(24))

	for _, release := range []string{"old", "new"} {
		_, err = repo.ConsumeEmailVerifyToken(ctx, tid, release+"-verify")
		require.NoError(t, err, "%s release: verification link", release)
		_, err = repo.ConsumeEmailChangeToken(ctx, tid, release+"-change")
		require.NoError(t, err, "%s release: email change link", release)
		_, err = repo.ConsumeEmailRevertToken(ctx, tid, release+"-revert")
		require.NoError(t, err, "%s release: email revert link", release)
	}
}

// TestEncryptExistingSecrets_LegacyTOTP covers `migrate encrypt-secrets` on the
// real schema: a plaintext TOTP secret is sealed once, stays readable with the
// key, and is an error (never the ciphertext) without it.
func TestEncryptExistingSecrets_LegacyTOTP(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode (requires Docker)")
	}
	m, pool := scratchDatabase(t)
	require.NoError(t, m.Up())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tid := domain.DefaultTenantID
	userID := createScratchUser(ctx, t, storage.NewPostgresUserRepository(pool))
	box, err := secretbox.New(bytes.Repeat([]byte{0x24}, secretbox.KeySize))
	require.NoError(t, err)

	const totp = "JBSWY3DPEHPK3PXP"
	now := time.Now().UTC()
	keyless := storage.NewPostgresMFARepository(pool, nil)
	_, err = keyless.SaveSecret(ctx, &domain.MFASecret{
		ID: uuid.NewString(), TenantID: tid, UserID: userID, Type: "totp", Secret: totp, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)

	report, err := storage.EncryptExistingSecrets(ctx, pool, box)
	require.NoError(t, err)
	require.Equal(t, 1, report.MFASecrets)
	report, err = storage.EncryptExistingSecrets(ctx, pool, box)
	require.NoError(t, err)
	require.Zero(t, report.MFASecrets, "a second run must change nothing")

	got, err := storage.NewPostgresMFARepository(pool, box).GetSecret(ctx, tid, userID)
	require.NoError(t, err)
	require.Equal(t, totp, got.Secret)
	_, err = keyless.GetSecret(ctx, tid, userID)
	require.ErrorIs(t, err, secretbox.ErrKeyRequired)
}

// TestWebhookSecretsAtRest covers webhook signing secrets on the real schema
// (GH-590): a legacy plaintext row is sealed the first time it is used, and one
// row that the key cannot open does not hide the tenant's other webhooks.
func TestWebhookSecretsAtRest(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode (requires Docker)")
	}
	m, pool := scratchDatabase(t)
	require.NoError(t, m.Up())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tid := domain.DefaultTenantID
	box, err := secretbox.New(bytes.Repeat([]byte{0x24}, secretbox.KeySize))
	require.NoError(t, err)
	otherBox, err := secretbox.New(bytes.Repeat([]byte{0x42}, secretbox.KeySize))
	require.NoError(t, err)
	repo := storage.NewPostgresWebhookRepository(pool, box)

	create := func(r *storage.PostgresWebhookRepository, secret string) *domain.Webhook {
		t.Helper()
		now := time.Now().UTC()
		wh, createErr := r.Create(ctx, &domain.Webhook{
			ID: uuid.New(), TenantID: tid, URL: "https://hooks.example.com", SecretHash: secret,
			EventTypes: []string{"user.created"}, Active: true, CreatedAt: now, UpdatedAt: now,
		})
		require.NoError(t, createErr)
		return wh
	}
	stored := func(id uuid.UUID) string {
		t.Helper()
		var v string
		require.NoError(t, pool.QueryRow(ctx, "SELECT secret_hash FROM webhooks WHERE id = $1", id).Scan(&v))
		return v
	}

	// Written while no key was configured, then changed by an admin.
	patched := create(storage.NewPostgresWebhookRepository(pool, nil), "legacy-patched")
	require.Equal(t, "legacy-patched", stored(patched.ID))
	patched.URL = "https://hooks.example.com/changed"
	updated, err := repo.Update(ctx, patched)
	require.NoError(t, err)
	require.Equal(t, "legacy-patched", updated.SecretHash, "callers get the usable secret back")
	require.True(t, secretbox.IsEncrypted(stored(patched.ID)), "an update must seal a legacy secret")

	// Written while no key was configured, then used for a delivery.
	dispatched := create(storage.NewPostgresWebhookRepository(pool, nil), "legacy-dispatched")
	unreadable := create(storage.NewPostgresWebhookRepository(pool, otherBox), "other-key")

	active, err := repo.FindActiveByEventType(ctx, tid, "user.created")
	require.ErrorContains(t, err, unreadable.ID.String())
	secrets := map[uuid.UUID]string{}
	for _, wh := range active {
		secrets[wh.ID] = wh.SecretHash
	}
	require.Equal(t, map[uuid.UUID]string{patched.ID: "legacy-patched", dispatched.ID: "legacy-dispatched"}, secrets)
	require.True(t, secretbox.IsEncrypted(stored(dispatched.ID)), "a read must seal a legacy secret")
}
