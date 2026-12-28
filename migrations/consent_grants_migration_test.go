package migrations_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/qf-studio/auth-service/migrations"
)

// testMigrate returns a *migrate.Migrate wired to the embedded migration
// source and TEST_DATABASE_URL. Skips the test if TEST_DATABASE_URL is not
// set, matching the convention used by internal/storage integration tests.
func testMigrate(t *testing.T) (*migrate.Migrate, string) {
	t.Helper()

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping migration integration test")
	}

	src, err := iofs.New(migrations.FS, ".")
	require.NoError(t, err)

	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = m.Close() })

	return m, dsn
}

// tableExists reports whether the given table exists in the public schema.
func tableExists(t *testing.T, dsn, table string) bool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	var exists bool
	err = pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)`,
		table,
	).Scan(&exists)
	require.NoError(t, err)

	return exists
}

// columnExists reports whether the given column exists on the given table in
// the public schema.
func columnExists(t *testing.T, dsn, table, column string) bool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	var exists bool
	err = pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)`,
		table, column,
	).Scan(&exists)
	require.NoError(t, err)

	return exists
}

// TestMigration_ConsentGrantsUpDown proves 000018_consent_grants,
// 000019_create_api_keys_table, 000020_add_client_audience, and
// 000021_add_email_change, 000022_users_email_case_insensitive_unique and
// 000023_audit_logs_user_agent apply and revert cleanly: after `up` both
// tables exist, clients has an audience column, users has a pending_email
// column and the case-insensitive email index, and audit_logs has a
// user_agent column; reverting the newest migration (000024)
// only clears pending email tokens, reverting the next (000023) drops
// user_agent, reverting the next (000022) drops that index, reverting the
// next (000021) drops the pending_email column,
// reverting the next one (000020) drops the audience column, and reverting
// the one after that (`steps -1` again, undoing 000019) drops api_keys
// while consent_grants — applied by the earlier, non-reverted 000018 — is
// untouched. Restores the schema to head afterward so other integration
// tests sharing TEST_DATABASE_URL see a fully-migrated database.
func TestMigration_ConsentGrantsUpDown(t *testing.T) {
	m, dsn := testMigrate(t)

	err := m.Up()
	if err != nil && err != migrate.ErrNoChange {
		require.NoError(t, err, "migrate up")
	}
	t.Cleanup(func() {
		if err := m.Up(); err != nil && err != migrate.ErrNoChange {
			t.Errorf("failed to restore schema to head after test: %v", err)
		}
	})

	version, dirty, err := m.Version()
	require.NoError(t, err)
	require.False(t, dirty, "schema should not be dirty after a clean up")
	require.Equal(t, uint(24), version, "expected embedded migrations to be at head version 24")

	require.True(t, tableExists(t, dsn, "consent_grants"), "consent_grants table should exist after migrate up")
	require.True(t, tableExists(t, dsn, "api_keys"), "api_keys table should exist after migrate up")
	require.True(t, columnExists(t, dsn, "clients", "audience"), "clients.audience column should exist after migrate up")
	require.True(t, columnExists(t, dsn, "users", "pending_email"), "users.pending_email column should exist after migrate up")

	require.True(t, indexExists(t, dsn, "idx_users_tenant_lower_email"), "case-insensitive email index should exist after migrate up")
	require.True(t, columnExists(t, dsn, "audit_logs", "user_agent"), "audit_logs.user_agent column should exist after migrate up")

	require.NoError(t, m.Steps(-1), "migrate down one step (000024 down)")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(23), version, "expected version 23 after reverting 000024")

	require.NoError(t, m.Steps(-1), "migrate down one step (000023 down)")
	require.False(t, columnExists(t, dsn, "audit_logs", "user_agent"), "audit_logs.user_agent column should be dropped after reverting 000023")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(22), version, "expected version 22 after reverting 000023")

	require.NoError(t, m.Steps(-1), "migrate down one step (000022 down)")
	require.False(t, indexExists(t, dsn, "idx_users_tenant_lower_email"), "case-insensitive email index should be dropped after reverting 000022")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(21), version, "expected version 21 after reverting 000022")

	require.NoError(t, m.Steps(-1), "migrate down one step (000021 down)")
	require.False(t, columnExists(t, dsn, "users", "pending_email"), "users.pending_email column should be dropped after reverting 000021")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(20), version, "expected version 20 after reverting 000021")

	require.NoError(t, m.Steps(-1), "migrate down one step (000020 down)")
	require.False(t, columnExists(t, dsn, "clients", "audience"), "clients.audience column should be dropped after reverting 000020")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(19), version, "expected version 19 after reverting 000020")

	require.NoError(t, m.Steps(-1), "migrate down one step (000019 down)")
	require.False(t, tableExists(t, dsn, "api_keys"), "api_keys table should be dropped after reverting 000019")
	require.True(t, tableExists(t, dsn, "consent_grants"), "consent_grants table should be unaffected by reverting 000019")

	version, dirty, err = m.Version()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, uint(18), version, "expected version 18 after reverting 000019")
}

// indexExists reports whether the given index exists in the public schema.
func indexExists(t *testing.T, dsn, index string) bool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	var exists bool
	err = pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1)`,
		index,
	).Scan(&exists)
	require.NoError(t, err)

	return exists
}
