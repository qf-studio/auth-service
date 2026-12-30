# Auth Service - Development Navigator

**Project**: Authentication service for QuantFlow Studio ecosystem
**Tech Stack**: Go 1.24+, Gin, PostgreSQL (pgx/v5), Redis (go-redis/v9), JWT (ES256/EdDSA)
**Repo**: github.com/qf-studio/auth-service
**Updated**: 2026-12-30

---

## Quick Start

### New to This Project?
1. [Architecture Diagrams](./system/architecture-diagrams.md) - Visual system overview, flows, DB schema
2. [Project Architecture](./system/project-architecture.md) - Tech stack, structure, patterns
3. [Security Profile](./system/security-profile.md) - NIST SP 800-63-4, AAL2, crypto requirements
4. [Client Model](./system/client-model.md) - Users vs Systems (incl. AI agents), public/PKCE clients
5. [Tech Decisions](./system/tech-decisions.md) - Technology choices with rationale

### Starting a Feature?
1. Check [`tasks/`](#task-documentation) for existing plans
2. Read relevant system docs from [`system/`](#system-documentation)
3. Pick a GitHub issue or create one for Pilot execution

### Execution Model
- **Navigator** (ClaudeCode): Research, planning, issue creation
- **Pilot**: Executes GitHub issues labeled `pilot`, opens PRs. May decompose large issues into children (watch for post-PR state loss — see gh-436.md note)
- Issues use nav-task template (Context, Implementation Plan, Technical Decisions, Dependencies, Verify, Done)
- **Downstream consumer**: Pointer (getpointer.app) deploys pinned release tags to its own AWS env — see Deployment below

---

## Documentation Structure

```
.agent/
├── DEVELOPMENT-README.md          <- You are here (navigator)
├── tasks/                         <- Implementation plans
│   ├── TASK-00-research-and-plan.md   # Original research & architecture plan
│   ├── gh-NN.md                       # Per-issue specs (nav-task format)
│   └── archive/                       # Completed task docs
├── system/                        <- Architecture & design docs
│   ├── architecture-diagrams.md       # 8 visual diagrams (overview, flows, schema)
│   ├── project-architecture.md        # Tech stack, patterns, API surface
│   ├── security-profile.md            # NIST AAL2, crypto, session, audit
│   ├── client-model.md                # Users vs Systems, public clients, token policies
│   └── tech-decisions.md              # All choices with rationale + rejected alts
└── grafana/                       <- Navigator metrics dashboards
```

(No `sops/` yet — create on first SOP.)

---

## Current Focus

### Status (2026-12-30)
**Live at `auth.quantflow.studio`** (AWS ECS, see Deployment). In production: **v0.77.4** (deployed 2026-12-29 20:13 CET, ECS task def :20, 2/2; schema head `000024`). Earlier: v0.77.3 (2026-12-28), v0.77.2 (2026-12-02), v0.77.1 (2026-10-27, deployed 2026-12-02 with migrations `000022` and `000023`), v0.77.0 (never deployed), v0.76.1, v0.76.0. Train daily 16:00 Berlin (15:00Z in winter time, 14:00Z in summer time); manual `v*` cuts are safe. A release does not deploy: deploys are started by hand from the private deploy repository.

**Hardening batch 2026-10-26** (security review 004; local-only report `tasks/TASK-02-security-review-004.md`, not committed — public repo):
- v0.76.0 (PR #523, Navigator): refresh-token lifecycle, client IP from trusted proxies only, email-revert window, MFA disable step-up, login/MFA attempt limits.
- v0.76.1 (Pilot wave 1 + follow-ups): #544 OIDC scopes/PKCE/userinfo, #545 webhook target restrictions, #546 breached-password check, #547 dependency bumps (Go 1.26), #548 DPoP-bound refresh tokens, #549 deploy-workflow input handling, #550 OIDC refresh only with `offline_access`, #551 login-accept checks + audit.
- v0.77.0 / v0.77.1: #553 toolchain pin + govulncheck gate + pins + Dependabot; wave 2 #566 admin bearer (#524), #567 gRPC auth off/warn/enforce, default `warn` (#525), #569 email normalization + migration `000022` (#526), #571 audit persistence + migration `000023` (#527); #570 rejects `CHANGE_ME` admin tokens; #572 code-reuse revocation (#542); wave 3 #574 uniform auth responses (#528), #575 session store + revocation (#529), #576 production guardrails + HTTP timeouts (#530); #578 verification email sent in the background.
- v0.77.2 (2026-12-02): #583 Alpine 3.24 runtime, #584 AWS deploy workflow removed. v0.77.3 (2026-12-28): #588 Go 1.26.12 + `golang.org/x/net` v0.64.0 + e2e runs the image read-only as user 1000; deployed together with the read-only task definitions (auth-service-deploy#3).
- v0.77.4 (2026-12-29, live): #594 full `dpop.Validator` (#540; `DPOP_ENABLED` is off in production), #577 (#531, token digests + TOTP/webhook encryption at rest, migration `000024`) and its follow-up #592 (#590, webhook secrets). On main, not released: #595 (#593, webhook feature removed); from there only `/auth-migrate encrypt-secrets` seals the secrets left in the `webhooks` table. This was the last item of wave 3. **Next: the key deploy.** v0.77.4 runs without `DATA_ENCRYPTION_KEY`; the key exists (Doppler `auth-service`/`prd` and Parameter Store) and is wired by auth-service-deploy#4 and #5. There is no rollback to a revision without the key after it. Decision 2026-12-28 (Aleks): the key deploy is a normal rolling deploy at a quiet hour, not an outage; some MFA logins can fail until the last old task stops. Then run `/auth-migrate encrypt-secrets`. The deploy workflow migrates **after** the rollout, so a data migration must accept rows that the new release has already written.
- Since #591 `make test` needs no Docker, so the Pilot quality gate can run; `make test-all` runs the container suites.
- Dependabot: do not merge the golang 1.27 image bump (#585) while `go.mod` pins `toolchain go1.26.12`.
- Ops (TASK-10, #568, Nelya): `ADMIN_API_TOKENS` (else `/admin/*` 503), `GRPC_CLIENT_TOKENS` then `GRPC_AUTH_MODE=enforce`, `REDIS_PASSWORD` + `REDIS_TLS`, `DATA_ENCRYPTION_KEY`, then `CONFIG_STRICT=true`. The template is `aws.yml` in the private deploy repository; a change there needs one approval from the other person.
- Breaking for clients since v0.76.0: `POST /auth/mfa/disable` needs `{password, code}`; login 429 after repeated failures; email change inside the revert window → 409; OIDC code flow needs PKCE for all clients and `offline_access` for a refresh token; `go` minimum for `pkg/authclient` consumers is now 1.26; the `/admin/webhooks` routes are gone (#593, tables and `encrypt-secrets` stay).

**Open issues (non-hardening)**:
| # | Title | Notes |
|---|---|---|
| #513 | drop TLS_ENABLED deprecation WARN | due |
| #496 | canary repo (TASK-01 issue D) | built; awaiting `CANARY_GH_TOKEN` for first CI run |
| #465 | Pointer consumer actions | STALE — rewrite for the shared-instance model |
| #447 | Pointer deploy workflow relocation | Largely OBE (fa896d2); close or repurpose |

**Pilot operational notes** (instance v2.294.2 as of 2026-10-26):
0. Base-presence check (new, observed 2026-08-30): specs referencing a file path that doesn't exist on main verbatim get silently held ~2h then labeled `pilot-needs-human` with NO issue comment. Use full repo-relative paths in specs. Recovery: fix path, `gh issue edit NN --body-file <doc> --remove-label pilot-needs-human`, wait out repick backoff (~8-15 min).
1. Post-PR state loss: worker can die after opening a PR without closing the child issue → repick loop → `pilot-blocked` with all work actually done in open PRs. Check `gh pr list` before re-arming. Unverified against v2.246.1.
2. ~~False completion via merged-PR title scan~~ **RESOLVED**: the title-based completion scan was removed in Pilot v2.237.0 (pilot PRs #4178/#4192); running instance is v2.246.1, so this can no longer occur. Historical remediation (needed only on pre-v2.237 instances): retitle merged PRs matching `"GH-NN" in:title`, then remove the bogus `pilot-done` once.
3. Stale worker file state: PR branches can carry (a) reverts of files fixed on main after the branch was cut — #475 silently reverted a reviewed bugfix from #474 — and (b) polluted meta files (`.claude/settings.json` worker hook paths, stale `.agent/` doc restores). Before merging a Pilot PR: `git diff origin/main <branch>` (not the GitHub compare, which can show a stale merge base) and `git checkout origin/main -- <file>` the regressions on the branch. Unverified against v2.246.1 — keep checking.

4. CI-fix PRs can drop scope (2026-10-26): when a Pilot PR fails CI, autopilot files `GH-NNN: fix(ci): resolve CI failure from PR #X`; that PR can replace the original, carry only part of the plan, and close the issue as `pilot-superseded` (#532 → #547 dropped the govulncheck job and pins; re-filed as #552). Compare the merged file list with the original PR and the issue plan.
5. Autopilot merges green PRs without a Navigator review. Review merged Pilot PRs before labeling issues that build on them.

### Deployment (rewritten 2026-09-06 — AWS cutover)
- **Production**: `auth.quantflow.studio` — AWS ECS service `quantflow-svc-auth-service` behind a TLS-terminating ALB. Since 2026-12-02 the deploy does NOT run from this repository: this repository is public, and a public repository must not use the self-hosted deploy runner. The deploy workflow, the service template and its parameter values live in a private deploy repository. A deploy is started there by hand with a released `vX.Y.Z` tag: mirror GHCR→ECR `quantflow/auth-service` → deploy stack → run `/auth-migrate` in-VPC via the `quantflow-auth-service-migrate` task definition → verify. One deploy at a time (concurrency group).
- Because the ALB terminates TLS, `TRUSTED_PROXY_CIDRS` must be set (VPC CIDRs) or DPoP `htu` validation fails (GH-508).
- Old SSH deploy paths (`deploy-production.yml`/`deploy-staging.yml`) and `deploy-pointer-aws.yml` REMOVED 2026-09-06 (b3870b2, fa896d2). `scripts/deploy.sh` remains for local/VPS compose use only.
- **Release**: push to main / `v*` tag → GHCR image (multi-arch) + **migration dry-run gate** on fresh Postgres 16 (never break this gate) + `auth-service-smoke:<tag>` image (#505) — run it against any live deployment: `docker run --rm -e SMOKE_BASE_URL=https://auth.quantflow.studio ghcr.io/qf-studio/auth-service-smoke:<tag>`.
- **Consumers** (Pointer): its self-hosted auth copy is frozen; plan is to consume the shared `auth.quantflow.studio` instance (#465 checklist needs rewriting for that model).
- Migrations run via CLI before scale-up, never at startup (runtime DB user has no ALTER).
- This repository holds no AWS access and no deploy workflow. A release here (push to main, `v*` tag) only builds and pushes the images. Fork pull requests need approval for all external contributors (Settings → Actions).

---

## Task Documentation

| Task | Description | Status |
|---|---|---|
| [TASK-00](./tasks/TASK-00-research-and-plan.md) | Research & architecture plan (Hydra, NIST, agent auth) | ✅ Complete |
| [gh-436](./tasks/gh-436.md) | Public/PKCE client type + `aud` claim | ✅ Complete (v0.69.0) |
| [gh-435](./tasks/gh-435.md) | Migrate tool in image + multi-arch fix + real CI gate | ✅ Complete (v0.69.0) |
| [gh-431](./tasks/gh-431.md) | OIDC provider services implementation (children gh-467→470) | ✅ Complete (v0.70.0) |
| [gh-473](./tasks/gh-473.md) | Token-type hardening: gRPC qf_at_ gate + client_type claim gate | ✅ Complete (v0.70.0, PR #476) |
| [TASK-01](./tasks/TASK-01-e2e-canary-strategy.md) | E2E & canary test strategy | 🚀 L1 done; canary #496 awaiting token |
| TASK-02 (local only) | Security review 004 report — commit after waves 2–3 merge | 🚧 Waves 2–3 deployed (v0.77.4); encryption key pending |
| [TASK-03](./tasks/TASK-03-workflow-inputs-via-env.md) | Deploy workflow inputs via env + validation (#538) | ✅ #549 |
| [TASK-04](./tasks/TASK-04-dpop-bound-refresh-tokens.md) | DPoP-bound refresh tokens (#539) | ✅ #548 (reviewed) |
| [TASK-05](./tasks/TASK-05-dpop-use-full-validator.md) | Full `dpop.Validator` (#540) | ✅ #594 (reviewed) |
| [TASK-06](./tasks/TASK-06-oidc-refresh-only-with-offline-access.md) | OIDC refresh only with `offline_access` (#541) | ✅ #550 (reviewed) |
| [TASK-07](./tasks/TASK-07-oidc-revoke-tokens-on-code-reuse.md) | Revoke tokens on code reuse (#542) | ✅ #572 (reviewed) |
| [TASK-08](./tasks/TASK-08-oidc-login-accept-checks.md) | Login-accept checks + audit (#543) | ✅ #551 (reviewed) |
| [TASK-09](./tasks/TASK-09-govulncheck-gate-and-pins.md) | Toolchain pin, govulncheck gate, pins (#552) | ✅ #553 |
| [TASK-10](./tasks/TASK-10-prod-secrets-for-hardening-waves.md) | Prod secrets/settings for waves 2–3 (#568, Nelya) | 📋 Assigned |
| [TASK-11](./tasks/TASK-11-prod-email-collision-check.md) | Prod email case-collision check before migration 000022 (#573, Nelya) | ✅ Done 2026-12-02 (0 collisions) |
| `tasks/gh-NN.md` | Per-issue specs; active ones match open `pilot`-labeled issues | Various |

---

## System Documentation

| Document | Purpose | When to Read |
|---|---|---|
| [Architecture Diagrams](./system/architecture-diagrams.md) | 8 visual diagrams: overview, auth flows, DB schema, deployment | Starting work, onboarding |
| [Project Architecture](./system/project-architecture.md) | Tech stack, patterns, API surface, testing strategy | Implementing features |
| [Security Profile](./system/security-profile.md) | NIST AAL2, crypto params, session rules, audit requirements | Any security-related work |
| [Client Model](./system/client-model.md) | Users vs Systems, public clients, token policies, agent considerations | Client/auth design work |
| [Tech Decisions](./system/tech-decisions.md) | All tech choices with rationale, deps list, rejected alternatives | Understanding "why" |

---

## Project Structure (Actual)

```
auth-service/
├── cmd/
│   ├── server/main.go     # Bootstrap, DI, dual-port server (4000 public / 4001 admin)
│   └── migrate/main.go    # Migration runner (DATABASE_URL or POSTGRES_* env)
├── internal/
│   ├── config/            # Env-based config (JWTConfig, OIDCConfig, ...)
│   ├── domain/            # Core types: User, Client (service|agent|public), Token, Role, Claims
│   ├── auth/              # Login, register, password hashing, reset
│   ├── admin/             # Admin services incl. client management (NOT internal/client)
│   ├── api/               # Routers + handlers, public & admin; request DTOs + validation
│   ├── token/             # JWT creation/validation, JWKS, refresh; aud via JWT_AUDIENCE; IssueIDToken
│   ├── oauth/             # Social login (outbound PKCE helpers in pkce.go)
│   ├── oidc/              # OIDC provider: Redis challenge/code stores, provider/consent/approval services
│   ├── mfa/ rbac/ session/ audit/ dpop/ email/ grpc/
│   ├── middleware/ metrics/ health/ httpserver/ logger/ password/ hibp/
│   ├── storage/           # PostgreSQL + Redis repositories
│   └── testutil/          # Test containers, fixtures
├── pkg/authclient/        # Go SDK for token verification
├── migrations/            # SQL (embedded); highest: 000024. FKs to users.id are TEXT
├── api/                   # OpenAPI specs
├── deployments/           # Compose staging/production, Caddyfile, README
├── scripts/               # deploy.sh, rollback.sh, key generation
└── .github/workflows/     # test, release, spectral
```

⚠️ Known trap: `internal/domain/admin.go` has a **dead** `CreateClientRequest`/validator path; the live one is `internal/api/admin_services.go` (see gh-436.md).
⚠️ `OIDC_ISSUER_URL` now actually sets `iss` on issued tokens (GH-468; previously hardcoded). Consumers that pin `iss` break when a deployment first overrides it — see deployments/README.md.
⚠️ `migrations/consent_grants_migration_test.go` asserts head schema version == 24; the next migration must bump that assertion.
⚠️ Postgres integration tests in `internal/storage` and `migrations` skip without `TEST_DATABASE_URL`, and CI does not set it. As of 2026-12-28, 28 `internal/storage` tests fail on main when it is set (mostly test-schema drift).

---

## When to Read What

| Scenario | Load |
|---|---|
| Starting work / onboarding | This file + `architecture-diagrams.md` |
| Implementing a feature | Task doc + `project-architecture.md` |
| Security question | `security-profile.md` |
| Client type / auth flow design | `client-model.md` |
| "Why did we choose X?" | `tech-decisions.md` |
| Deploying / releases | Deployment section above + `deployments/README.md` |
| Full research context | `tasks/TASK-00-research-and-plan.md` |

---

**Last Updated**: 2026-12-30 (v0.77.4 live; encryption key pending)
**Powered By**: Navigator 8.4.11
