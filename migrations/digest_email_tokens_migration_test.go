package migrations_test

import (
	"context"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/qf-studio/auth-service/internal/secretbox"
)

// TestMigration_DigestEmailTokens proves 000024 turns pending plaintext tokens
// into exactly the digests the repository looks up, leaves NULLs and digests
// that the new release has already written alone, and clears the digests on the
// way down.
func TestMigration_DigestEmailTokens(t *testing.T) {
	m, dsn := testMigrate(t)
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		require.NoError(t, err, "migrate up")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel) // registered first, so it runs after the restore cleanup below

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	t.Cleanup(func() {
		_, delErr := pool.Exec(ctx, `DELETE FROM users WHERE id LIKE 'gh531-%'`)
		require.NoError(t, delErr)
		if upErr := m.Up(); upErr != nil && upErr != migrate.ErrNoChange {
			t.Errorf("failed to restore schema to head after test: %v", upErr)
		}
	})

	require.NoError(t, m.Migrate(23))
	_, err = pool.Exec(ctx, `
		INSERT INTO users (id, tenant_id, email, password_hash, name, email_verify_token, email_change_token, email_revert_token)
		VALUES ('gh531-all', $1, 'gh531-all@test.com', 'x', 'n', 'raw-verify', 'raw-change', 'raw-revert'),
		       ('gh531-one', $1, 'gh531-one@test.com', 'x', 'n', NULL, NULL, 'raw-revert-2'),
		       ('gh531-new', $1, 'gh531-new@test.com', 'x', 'n', 'raw-verify-3', $2, $3),
		       ('gh531-none', $1, 'gh531-none@test.com', 'x', 'n', NULL, NULL, NULL)`,
		defaultTenantID, secretbox.Digest("new-change"), secretbox.Digest("new-revert"))
	require.NoError(t, err)

	tokens := func(id string) (verify, change, revert *string) {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT email_verify_token, email_change_token, email_revert_token FROM users WHERE id = $1`, id,
		).Scan(&verify, &change, &revert))
		return verify, change, revert
	}
	digest := func(token string) *string {
		d := secretbox.Digest(token)
		return &d
	}

	require.NoError(t, m.Migrate(24))
	verify, change, revert := tokens("gh531-all")
	require.Equal(t, digest("raw-verify"), verify)
	require.Equal(t, digest("raw-change"), change)
	require.Equal(t, digest("raw-revert"), revert)
	verify, change, revert = tokens("gh531-one")
	require.Nil(t, verify)
	require.Nil(t, change)
	require.Equal(t, digest("raw-revert-2"), revert)
	verify, change, revert = tokens("gh531-new")
	require.Equal(t, digest("raw-verify-3"), verify)
	require.Equal(t, digest("new-change"), change, "a digest must not be digested again")
	require.Equal(t, digest("new-revert"), revert, "a digest must not be digested again")
	verify, change, revert = tokens("gh531-none")
	require.Nil(t, verify)
	require.Nil(t, change)
	require.Nil(t, revert)

	require.NoError(t, m.Migrate(23))
	verify, change, revert = tokens("gh531-all")
	require.Nil(t, verify)
	require.Nil(t, change)
	require.Nil(t, revert)
}
