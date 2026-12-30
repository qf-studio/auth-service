# TASK-10: ops(deploy): provision the production secrets and settings for hardening waves 2 and 3

**Created:** 2026-10-26
**Status:** 📋 Issue #568, assigned to Nelya (human ops task, no `pilot` label)
**Last Updated:** 2026-12-28

## Context

Hardening waves 2 and 3 add new configuration. A production deploy is started by hand from the private deploy repository (since 2026-12-02, #584), and the values must exist before the operator flips the strict switches. #524, #525 and #530 are live since v0.77.1 (2026-12-02) without these values; #531 (PR #577, follow-up #592) is live since v0.77.4 (2026-12-29), without the key. None of these changes takes production down when the value is missing; each one degrades to a WARN or a disabled endpoint:

| Variable | Issue | Kind | Behaviour when unset |
|---|---|---|---|
| `ADMIN_API_TOKENS` | #524 | secret, comma-separated, each ≥ 32 bytes | `/admin/*` returns 503 `admin_api_disabled`, one ERROR at startup |
| `GRPC_CLIENT_TOKENS` | #525 | secret, comma-separated, each ≥ 32 bytes | gRPC callers are not authenticated |
| `GRPC_AUTH_MODE` | #525 | plain env: `off` / `warn` / `enforce` | default `warn`: unauthenticated calls pass and log a WARN |
| `REDIS_PASSWORD` | #530 | secret | WARN at startup (`CONFIG_STRICT=false`) |
| `REDIS_TLS` | #530 | plain env, `true` | WARN at startup |
| `DATA_ENCRYPTION_KEY` | #531 | secret, 32 bytes, base64 | TOTP and webhook secrets stay plaintext, WARN at startup |
| `CONFIG_STRICT` | #530/#531 | plain env, `true` | default `false`: production rules only log WARN lines |

Where production configuration lives:

- Secrets are SSM Parameter Store SecureString parameters under `/quantflow/auth/<NAME>` (same as the existing `SYSTEM_SECRETS`, `PASSWORD_PEPPER`, `JWT_PRIVATE_KEY`).
- The ECS task definitions come from the CloudFormation template `aws.yml` in the private repository `auth-service-deploy`, next to the deploy workflow and `parameters.env`. A change there is a pull request with one approval from the other person. The template registers two task definitions, `TaskDefinition` and `MigrationTaskDefinition`; both carry the same `Environment` and `Secrets` lists.
- The admin API port 4001 is deliberately not mapped in production. gRPC port 4002 is served through the internal NLB.

## Implementation Plan

1. ~~**Template access.**~~ Done 2026-12-02: the template lives in `auth-service-deploy` (see above).
2. ~~**Execution role.**~~ Checked 2026-12-29: the role can read every parameter under `/quantflow/auth/`, but it can decrypt only with `alias/quantflow`. Create each SecureString with `--key-id alias/quantflow`; with the default AWS key the tasks cannot start.
3. **Admin API (#524, live):** create `/quantflow/auth/ADMIN_API_TOKENS` (`openssl rand -hex 32`). Add it to `Secrets` in both task definitions. Hand the token to the login UI owner only when :4001 gets a caller.
4. **gRPC callers (#525, live in `warn`):** create `/quantflow/auth/GRPC_CLIENT_TOKENS` with one token per gRPC caller. Add it to `Secrets`. Add `GRPC_AUTH_MODE=warn` to `Environment`. Give each caller its token. Set `enforce` only after the WARN lines stop.
5. **Redis (#530, live):** check whether the ElastiCache cluster supports AUTH and in-transit encryption without replacement. Plan the change window if it needs a new cluster. Then create `/quantflow/auth/REDIS_PASSWORD` and set `REDIS_TLS=true`.
6. **After #531 (PR #577) runs on every task, not before:** create `/quantflow/auth/DATA_ENCRYPTION_KEY` (`openssl rand -base64 32`), add it to `Secrets` in both task definitions and deploy again. Older releases cannot read encrypted secrets, so the release that brings #531 must first run without the key. Use a normal rolling deploy at a quiet hour (decision 2026-12-28): until the last old task stops, some MFA logins can fail, and a retry can work. Then run `/auth-migrate encrypt-secrets` one time with the migrate task definition; the deploy workflow does this with the input `encrypt_secrets` (auth-service-deploy#4). The secret itself is prepared as a draft in auth-service-deploy#5. After this deploy there is no rollback to a revision without the key. Back the key up outside SSM: losing it makes encrypted TOTP secrets unreadable.
7. **Last:** after a deploy shows no config WARN lines in `/quantflow/auth-service` logs, set `CONFIG_STRICT=true`.

## Technical Decisions

- Never put secret values in GitHub issues, PRs, Slack or this repo (the repo is public). Share tokens with callers through a secret manager.
- Plain settings (`GRPC_AUTH_MODE`, `REDIS_TLS`, `CONFIG_STRICT`) go in `Environment`, not in SSM.
- Each strict switch is flipped in its own deploy, so a failure points to one change.

## Dependencies

- Steps 3–5 are independent and can start now. Step 6 comes after the #531 release runs on every task. Step 7 needs steps 5 and 6.

## Verify

- `aws ecs describe-task-definition` for the service and migrate families lists the new names under `secrets` (names only; do not print values).
- After step 3: `/admin/*` returns 401 without a bearer and not 503.
- After step 4: the gRPC WARN count drops to zero once callers send tokens; then `enforce`.
- After `CONFIG_STRICT=true`: the service starts and `/health` returns 200.

## Done

- All seven variables are set in production, `CONFIG_STRICT=true` and `GRPC_AUTH_MODE=enforce` are live, and the template source of truth is recorded.

## Notes

- Template source of truth: `aws.yml` in `qf-studio/auth-service-deploy` (private), since 2026-12-02

## Refs

- Issue: https://github.com/qf-studio/auth-service/issues/568
- Hardening batch 2026-10-26: #524, #525, #530, #531.
