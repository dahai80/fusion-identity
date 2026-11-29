---
doc_id: fusion-identity/guide
product: fusion-identity
class: core
entry: service
doc_type: guide
title: { zh: "fusion-identity 工程指南", en: "fusion-identity engineering guide" }
audience: engineer
status: draft
version: 0.2.47
updated: 2026-11-24
owner: "@dahai"
source_of_truth:
  - CLAUDE.md
---

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`fusion-identity` — the **sole JWT issuer** and **tenant registry** for the Fusion ecosystem. Multi-tenant PRD §3 (tenant models), §4 (tenant context fabric), Appendix A (schema + JWT claims). Sits at the Base Framework layer alongside `fusion-core`; every other Fusion service consumes it, none re-implements it.

Binds **127.0.0.1 only** (PRD C8 — no external exposure; gateway fronts it).

## Environment

```bash
cd /Users/dahai/fusion
source .venv/bin/activate         # REQUIRED — shared monorepo venv, not a local one
pip install -e fusion-identity     # editable install; depends on fusion-core (pip install -e fusion-core first if not present)
```

## Packaging (PyPI + Homebrew)

Two distribution channels ship alongside the monorepo dev install; `fusion-core` is a real PyPI package (`pip install fusion-identity` just works):
- **PyPI**: sdist + wheel published by `.github/workflows/release-packages.yml` on release (Trusted Publishing — one-time pending-publisher registration on pypi.org: owner `dahai80`, repo `fusion-identity`, workflow `release-packages.yml`). No token secret.
- **Homebrew**: `packaging/homebrew/fusion-identity.rb` (in-repo source of truth) installs a pre-built relocatable venv tarball from the GitHub release — built by `scripts/package-venv.sh` (`venv --copies`, `__pycache__` stripped, pyvenv.cfg + shebangs rewritten against Homebrew `python@3.12` at install time, relocation smoke-tested before upload). 4 platforms: darwin-arm64/x64, linux-arm64/x64. On each release: copy the formula into `dahai80/homebrew-fusion-mlx` tap with the real tarball sha256s (manual, no tap automation).

## Required env (fail-closed — service refuses to start without both)

```bash
export FUSION_IDENTITY_JWT_KEY="$(openssl rand -hex 32)"        # HS256 signing key
export FUSION_IDENTITY_SERVICE_TOKEN="$(openssl rand -hex 24)"  # gates /verify
export FUSION_BOOTSTRAP_ADMIN_USER=admin
export FUSION_BOOTSTRAP_ADMIN_PASS=adminpass
```

Bootstrap runs only when the tenant table is empty. On an **empty** table with `FUSION_BOOTSTRAP_ADMIN_USER`/`PASS` unset, startup **refuses to start** (fail-closed — a fresh install must be seeded with a first admin; the service will not come up un-administerable). Bootstrap is a no-op when the table is **non-empty** (the operator pre-seeded the first admin out-of-band, e.g. via `psql`), so the service starts without those vars in that case.

Full env table (host/port/db/issuer/audience/TTL/refresh/log-level) is in `README.md`.

## Run / lifecycle

```bash
./start.sh start     # nohup fusion-identity → ~/.fusion-identity/identity.log, pid file ~/.fusion-identity/identity.pid
./start.sh stop|restart|status|log [-f]
curl -s http://127.0.0.1:11470/health
```

Entry point: `fusion-identity` console script → `fusion_identity.app:main` → uvicorn.

## Test / lint

```bash
pytest tests/ -v                       # offline, InMemoryStore (default excludes `integration`)
pytest tests/test_auth.py::test_login -v   # single test
pytest tests/ -m integration -v        # needs live Postgres fusion_identity (apply deploy/sql/schema.sql — GENERATED from migrations, issue #105)
ruff check . && ruff format --check .  # line-length 100, rules: E F W I UP B SIM; B008 ignored in routes/ and deps.py
```

Tests use Starlette `TestClient` against `build_app(store=InMemoryStore(), run_bootstrap=True)`. Fixtures in `tests/conftest.py` build a settings/store/app/client stack and expose `admin_token` (logs in `admin:adminpass` against the bootstrapped `default` tenant). Integration tests hit a real `fusion_identity` DB (issue #26: single canonical DB, legacy `fusion_tenant` retired) — mark them `@pytest.mark.integration`.

## Architecture

### App wiring (`app.py`)

`build_app(settings, store=None, run_bootstrap=True)` → FastAPI app via `fusion_core.http.create_app`. State held on `app.state`:
- `settings` — `Settings` (frozen dataclass from `config.load_settings()`, reads env, raises `ConfigError` on missing required vars). Includes `redis_url`, `grpc_port`, `lease_ttl_seconds`.
- `store` — `InMemoryStore` (default) or a `PgStore` injected by the operator
- `auth_service` — `AuthService(store, signing_key, issuer, audience, ttl, refresh_ttl)`
- `redis` / `cache` / `concurrency` / `grpc_server` — all `None` unless `redis_url` set; built on startup

Routers included: `auth`, `account`, `tenants`, `members`, `api_keys`, `quotas`, `audit`, `usage`, `metrics`, `jwks`, `idps`, `oidc`, `scim`, `mfa`, `admin`, `registration`, `join`. Tenant middleware installed from `fusion_core.tenant` with `TENANT_EXEMPT` paths (health/docs/login/verify/refresh/register/register-tenant/verify-email/password/reset-request/account-delete/account-export — exact-match only). Startup order: connect store → ensure_schema → build Redis → init cache+concurrency scripts → bootstrap → start gRPC (only if `grpc_port>0` AND concurrency present) → retention worker (issue #91, when `retention_sweep_seconds>0`) → stall watchdog (issue #64, when `stall_watchdog_seconds>0`). Shutdown: watchdog.stop → webhook/retention worker stops → grpc.stop → redis.aclose → store.close. Issue #91: a `RetentionWorker` (`fusion_identity/retention.py`, WebhookWorker-style asyncio task) sweeps every `FUSION_IDENTITY_RETENTION_SWEEP_SECONDS` (default 3600): due account purges (grace `FUSION_IDENTITY_DELETE_GRACE_SECONDS` default 7d) + tombstone audit `account.purged`, expired token-ledger pruning, audit pruning at `FUSION_IDENTITY_AUDIT_RETENTION_MONTHS` (default 12). All steps idempotent. Issue #64: a loop-independent `StallWatchdog` (`fusion_identity/watchdog.py`, `threading.Timer` outside asyncio) probes `/health` every `FUSION_IDENTITY_STALL_WATCHDOG` seconds (default 30, `0` = off; dataclass default 0 keeps tests off) and logs CRITICAL once on stall (TCP accepts, HTTP never answers) + WARNING on recovery — detection only, recovery is `fusion-sv restart fusion-identity`. All argon2 KDF calls (login incl. the L17 dummy verify, change/reset password, `create_user` in both stores) are wrapped in `asyncio.to_thread` so a 64MB-memory-cost hash cannot stall the loop. `start.sh` persists required env to `~/.fusion-identity/env` (0600, sourced before the fail-closed checks on every invocation) so clean-shell restart works.

Note: `build_app` defaults to `InMemoryStore` — production must inject a `PgStore`. The DDL in `deploy/sql/schema.sql` is applied by operator/CI; `PgStore.ensure_schema` only warns. Issue #105: `schema.sql` is GENERATED (pg_dump of a migrations-only build + re-appended roles/plan_templates seed block) — `migrations/` is the single source of truth for DDL; never hand-edit schema.sql, regenerate after adding a migration (drift-guard: `tests/test_schema_drift_issue105.py`). Issue #94: the migration runner (`migrations.py`) GRANTs `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public` to the app role (`FUSION_IDENTITY_APP_ROLE`, default `fusion_identity_app`) + `ALTER DEFAULT PRIVILEGES` on every startup, then runs a fail-closed privilege probe (tightened by issue #96 to all four privileges) — a table the app role lacks SELECT/INSERT/UPDATE/DELETE on aborts startup with a RuntimeError listing each `table:privilege` pair (migration 0024 shipped without its grant and 500'd the whole login plane on prod). Operator backstop: `deploy/sql/ensure-grants.sql`. The gRPC/cache/concurrency plane is **disabled** unless `FUSION_IDENTITY_REDIS_URL` is set.

### JWKS / RS256 keyring (`jwks.py`)

Issue #107: `FUSION_IDENTITY_JWT_KEYRING_PATH` is written IMMEDIATELY at startup (not only on `rotate()`/`prune()` — the old behavior meant the file never appeared until a rotation, so every restart rolled a fresh keypair and a new kid, invalidating all outstanding tokens). Restart recovers the persisted keypair (kid stable); rotation retires the old kid with a 24h verification grace (published in JWKS until pruned); initial persist failure refuses the start (fail-closed); file is 0600. Tests: `tests/test_jwks_persist_issue107.py`.

### Store layer (`store.py`, `db.py`)

Two interchangeable backends sharing a `StoreProto` (declared in `auth.py`):
- **`InMemoryStore`** — dicts in memory, seeds 4 roles from `ROLES_SEED`, creates default quota on tenant create. Used by all offline tests.
- **`PgStore`** — asyncpg connection pool, generic `fetchrow/fetch/fetchval/execute`.

Domain logic lives on the store (CRUD for tenants/users/members/api_keys/quotas/audit, jti revocation, email verification: `set_email_verify_token` / `verify_email_token` — migration `0017_email_verification.sql` adds `users.email_verified` (default TRUE for pre-existing users) + `email_verify_token_hash` / `email_verify_expires`). Routes are thin. `StoreConflict` = 409. Audit is append-only + hash-chained (`_chain_hash` links each record to the previous `chain_hash`, genesis = `"genesis"`).

Password hashing: scrypt (n=16384, r=8, p=1, fixed salt `"fusion-identity"`) via `scrypt_hash`/`verify_password` (constant-time `hmac.compare_digest`). API keys: `fmu_`-prefixed, SHA-256 hashed at rest, raw returned only on creation.

### Auth (`auth.py`, `jwt_utils.py`)

`AuthService` — login/verify/refresh/revoke + `resolve_bearer_claims` (used by deps).
- JWT HS256. Claims: `sub, tid, tenant, role, scope, iat, iss, aud, jti, type`. `verify_token` requires exp/iat/iss/aud/jti/sub/tid.
- **Role re-verification on every protected call**: token `role` claim is advisory. `verify` and `resolve_bearer_claims` re-fetch role from `tenant_members`; on drift they overwrite the claim's role/scope. Membership gone → 401.
- `bootstrap` — only runs when tenant table empty AND bootstrap creds set; creates `default` tenant + `usr_admin` tenant_admin.

4 unified roles: `tenant_admin` / `operator` / `member` / `viewer`. Scopes derived from `ROLES_SEED[role].permissions` as `{resource}:{action}`.

### Dependency injection (`deps.py`)

- `get_store` / `get_auth_service` / `get_settings` — pull from `request.app.state`.
- `require_bearer` — any valid token.
- `require_tenant_admin` — tenant_admin only; checks `X-Tenant-Id` header matches token `tid`.
- `require_tenant_admin_of(tenant_id_param)` — **cross-tenant guard**: compares token `tid` against BOTH the `X-Tenant-Id` header AND the path `{tenant_id}`. Mismatch → 403. Used by members/api-keys/quotas/audit routes.
- `require_service_token` — `hmac.compare_digest` against `settings.service_token`; gates `/verify`.

### Routes (`routes/*.py`)

All tenant-scoped routes require `Authorization: Bearer <jwt>` + `X-Tenant-Id: <tid>`; token `tid` must match both header and path.

- `auth` (`/api/v1/auth`): login (no auth), verify GET+POST (service token), refresh (no auth), revoke (tenant_admin), DELETE `/sessions` (service token, issue #29 — user-deletion flow revokes all access/session jtis + refresh families for `{sub, tenant_id}`, returns counts, 404 unknown tenant, audited). Issue #112: refresh rotation inserts the NEW refresh row BEFORE rotating the old one — `refresh_tokens.replaced_by` has an FK to `refresh_tokens(jti)`, so the old rotate-first order 500'd every rotation on PG (InMemoryStore has no FK → offline blind). F7 CAS unchanged: `rotate_refresh_token` fails when the old jti is not `active`; on CAS loss the family is revoked including the just-inserted row (same `family_id`). Regression: `tests/test_refresh_integration.py` (PG-only). Issue #39: login 403-blocks email-unverified users ("email not verified — check your inbox for the verification link"); `AuthService.login(..., skip_email_verification=True)` is the internal-only bypass used by register-tenant for its single at-signup issuance. Issue #47: `LoginRequest.tenant_id` is optional — omitted tenant is resolved post-password via `memberships_for_user` (both stores): single active membership → that tenant, multiple → 409 `{error:"tenant_ambiguous",tenants:[{tenant_id,display_name}]}` (never pre-password — membership-listing leak), none → `invalid credentials`; explicit tenant still wins; wrong-tenant login is 401 `tenant_mismatch`. `_record_failed_login` skips tenant audit when tenant-less (audit_log.tenant_id NOT NULL) but still counts lockout attempts. Issue #48: one-time SSO ticket plane — `POST /api/v1/auth/ticket` (bearer, non-exempt: X-Tenant-Id must match token tid) mints a `fsso_` ticket bound to sub+tenant (sha256 at rest, TTL `FUSION_IDENTITY_SSO_TICKET_TTL` default 60s clamped 5–600); `POST /api/v1/auth/ticket/exchange` (TENANT_EXEMPT — ticket is the secret; rate-limited) atomically consumes it (`used_at IS NULL AND expires_at > now()` WHERE clause on PG, InMemory check-and-set) and returns the standard token pair via the shared `_issue_login_pair` helper (role re-fetched from tenant_members, membership + tenant status re-checked, audit `auth.ticket_exchanged`). Table `sso_tickets` (migration `0019`). Issue #111: `POST /api/v1/auth/ticket/service` — service-token-gated minting of a one-time ticket for a NAMED user `{user_id, tenant_id}` (closes the gateway#715 local-password session bridge), TENANT_EXEMPT, rate-limited, fail-closed on the same predicate as exchange (user active, tenant active, membership present → else 404), audited `auth.ticket_issued.service` (role `service` marks the non-human actor); rides the #48 ticket store, no migration.
- `registration` (`/api/v1/auth/register*`, issue #39): public self-service signup (design `architecture/fusion-site-auth-1104.md`). `POST /register` — personal signup: create_user + auto-join `FUSION_IDENTITY_REGISTRATION_DEFAULT_TENANT` (default `community`, auto-created with the free plan template + `join_policy="open"` on first signup), role `member` — EXCEPT the founding signup that triggers the auto-create, which becomes `tenant_admin` (issue #63: an open-join community is never admin-less; later joiners stay `member`); verification on → email required (422) + `{status:"verification_required"}` + login 403 until `/verify-email`; off → immediate token pair. `POST /register-tenant` — wraps `provision_core` (zero duplicated tenant-creation logic), `Idempotency-Key` replay supported, admin password never echoed, immediate token pair via the skip flag. Issue #66: privileged creation paths (register-tenant, provision) seed the admin `email_verified=True` — a second login right after signup succeeds even with verification enforced (no SMTP lockout); only the PUBLIC `/register` path goes through the verification gate. Issue #63 cure endpoint: `POST /api/v1/admin/tenants/{id}/admins` (service-token) promotes an EXISTING member to `tenant_admin` (404 unknown tenant / non-member, idempotent `changed:false` replay). `POST /verify-email` — single-use expiring redemption (sha256 at rest, lookup by hash, columns cleared on success, uniform 400). `POST /verify-email/resend` — PUBLIC by design (unverified users hold no bearer; bearer-gating would deadlock), uniform `{resent}` (no enumeration). Verification tokens: `secrets.token_urlsafe(32)`, TTL `email_verify_ttl_seconds`; SMTP unset → token WARNING-logged with the `verify=` link line (dev fallback), delivery failures never fail signup. Issue #51: the emailed link is `{FUSION_IDENTITY_PUBLIC_BASE_URL}/auth/?verify={token}` (auth-portal contract, route owned by fusion-gateway `web/auth/app.js`); base unset → relative fallback + loud WARNING (delivery never refused). Audited to `_system` with `role="public"`: `auth.registered` / `auth.tenant_registered` / `auth.email_verified`. Issue #53: duplicate email pre-check via store method `get_user_by_email` (both stores); register-tenant pre-flights duplicate admin email before tenant creation. Issue #83: duplicate username 409 (`username already exists`) — documented accepted risk — now backed by the `users_username_uniq` UNIQUE index (migration `0023`; race falls into the `StoreConflict` catch → 409 fallback; InMemoryStore mirrors with a username check in `create_user`). Issue #84 (option 1, enum-free): duplicate email with verification ON is a SILENT NO-OP returning the exact fresh-signup 201 shape (`{status:"verification_required"}`, throwaway user_id, nothing persisted, NO verification email — recovery via public `/verify-email/resend`), replacing the #53 409 (account-existence oracle); verification OFF (dev) keeps the 409 — a live token pair for an existing account would be a takeover.
- `password recovery` (`/api/v1/auth/password/*`, issue #54): self-service reset for users who lost their password. `POST /password/forgot` `{email}` — ALWAYS `{sent:true}` (no enumeration; account lookup by case-insensitive email); on hit arms a single-use expiring token (sha256 at rest, TTL `FUSION_IDENTITY_PASSWORD_RESET_TTL` default 1800s — issue #90 tightened to ≤30min) and emails `{FUSION_IDENTITY_PUBLIC_BASE_URL}/auth/reset?token={token}`; real hits audited `auth.password_reset_requested` (issue #90). `POST /password/reset-request` (issue #90) — first-class alias delegating to the shared `_password_reset_request` helper, byte-identical behavior. `POST /password/reset` `{token,new_password}` — TENANT_EXEMPT (token is the secret), rate-limited; atomically consumes the token (`consume_password_reset_token`: expiry checked inside the UPDATE, columns cleared on success — uniform 400 on unknown/expired/replayed), rotates the argon2id hash via `hash_password`, revokes every refresh family (`revoke_user_sessions`), emails a "password was changed" confirmation (`send_password_reset_success_email` — delivery failure never fails the reset, issue #90), audits `auth.password_reset` to `_system`. Store methods `set_password_reset_token` / `consume_password_reset_token` on both stores; columns `users.password_reset_token_hash` / `users.password_reset_expires` (migration `0020`). Issue #98 hardening: delivery runs as a fire-and-forget task (`_spawn_reset_email`, hard-referenced task set; sync only in reveal_missing mode) so the hit path cannot become a timing oracle; `ResetBackoff` (`ratelimit.py`) throttles per requested email + client IP BEFORE account lookup — burst 2, doubling delay capped at `FUSION_IDENTITY_RESET_BACKOFF_CAP` (default 300s), 429 + `Retry-After`, spike WARNINGs, doubles as the per-target mail-bombing gate (`FUSION_IDENTITY_RESET_BACKOFF_BASE`, 0 disables); `change_password` clears any outstanding token via new store method `clear_password_reset_token` (both stores).
- `account` (`/api/v1/auth/account/*`, issue #91): self-service account lifecycle — tenant-middleware-EXEMPT (user-scoped, not tenant-scoped; bearer enforced by `require_bearer`). `POST /delete` `{password}` — password RE-CONFIRM via `run_kdf`/`verify_password` (a stolen bearer gets a grace window, not a wipe), then `request_account_deletion` (idempotent, first deadline wins), `revoke_user_sessions`, audit `account.delete_requested`; returns `{scheduled, purge_at, grace_seconds, cancel_until}`. `DELETE /delete` — cancel pending (404 when none), audit `account.delete_cancelled`. `GET /export` — `{profile, memberships (via memberships_for_user), audit_for_user(limit=500)}`; password hashes/session secrets/other tenants' data never leave. Deletion gate in `auth.py` at 4 sites (login, `resolve_bearer_claims`, `_authorize`, refresh): pending deletion → `_unauthorized("account is scheduled for deletion")`. Store methods on both stores: `request_account_deletion` / `cancel_account_deletion` / `pending_account_deletion` / `due_account_deletions` / `purge_account` / `audit_for_user` / `prune_expired_tokens` / `prune_audit`. Migration `0024_account_deletion.sql` → table `account_deletions` (user_id PK FK→users ON DELETE CASCADE, requested_at, purge_at NOT NULL, status; partial index on purge_at WHERE status='pending'; 29 tables). PgStore purge is ONE transaction (audit/tombstone NULLs → explicit deletes → users drop); PgStore `pending_account_deletion`/`request_account_deletion` normalize TIMESTAMPTZ → epoch floats to match the InMemory contract (#39/#40 class of bug).
- `join` (issue #40): the join-policy plane. Every tenant has admin-settable `join_policy` (`invite` default; `JOIN_POLICIES` frozenset in store.py; exposed on tenant create/PATCH, admin create/PUT, `ProvisionRequest.join_policy`; the auto-created `community` uses `open`). `invite` — `POST /api/v1/tenants/{tid}/invites` mints a single-use expiring `finv_` token (role pre-assigned, sha256 at rest, raw returned exactly once) + GET inventory (hashes never leave the store) + `POST /api/v1/auth/invites/redeem` (bearer; atomic single-use via `used_at IS NULL` WHERE clause; uniform 400). `open` — `POST /api/v1/auth/tenants/{tid}/join` (role FORCED `member`, 403 on non-open policy). `approval` — `POST /api/v1/tenants/{tid}/join-requests` submit (403 non-approval policy, 409 duplicate pending, re-apply after reject) + GET list + `approve`/`reject` (only pending decidable; approve grants membership role `member`). All rate-limited via `check_login_rate` pseudo keys; audited to the target tenant: `member.invited` / `member.joined` / `member.self_added` / `join.requested` / `join.approved` / `join.rejected`. Migration `0018_join_policy.sql`. Gotcha: PgStore returns TIMESTAMPTZ datetimes where InMemory returns epoch floats (`_invite_expired` in routes/join.py normalizes).
- `tenants` (`/api/v1/tenants`): list/create/get/patch/delete — `require_tenant_admin`.
- `members` (`/api/v1/tenants/{tenant_id}/members`): list, add-or-create, delete — `require_tenant_admin_of`.
- `api_keys` (`/api/v1/tenants/{tenant_id}/api-keys`): list/create/revoke — `require_tenant_admin_of`.
- `quotas` (`/api/v1/tenants/{tenant_id}/quotas`): get/PUT hot-update — `require_tenant_admin_of`.
- `audit` (`/api/v1/tenants/{tenant_id}/audit`): self-query only, limit 1..1000 — `require_tenant_admin_of`.
- `usage` (`/api/v1/tenants/{tenant_id}`): POST `/usage` (service token, emit), GET `/usage` + `/config` + `/export` (tenant_admin).
- `idps` (`/api/v1/tenants/{tenant_id}/idps`): list/create/GET-one/PATCH/delete — `require_tenant_admin_of`. PATCH re-encrypts `client_secret` if provided (`update_idp` store method).
- `oidc` (`/api/v1/auth/oidc/{idp_id}`): login/callback — tenant-middleware-exempt (synthetic `X-Tenant-Id: oidc` injected by `_OidcContextMiddleware`). `_STATES` is a bounded LRU+TTL `OrderedDict` (`_STATES_MAX=1024`, `_STATES_TTL=600`).
- `scim` (`/scim/v2`): `/Users` list/create (exempt) + `/Users/{id}` GET/PATCH/DELETE (non-exempt). `_OidcContextMiddleware` injects `X-Tenant-Id` from the `tenantId` query param for `/scim/v2/` paths so the tenant middleware accepts them. All gated by service token. Issue #119: User resources carry RFC 7644 `schemas` + `meta.resourceType`; deprovision (PATCH `active=false` or DELETE) calls `revoke_user_sessions_and_tokens` (reason `scim_deprovision`) in-request — all access jtis + refresh families revoked immediately.
- `tenants` data-classification (issue #119, migration `0027`): tenant-level `data_classification` ∈ {`standard` (default), `confidential`} — `DATA_CLASSIFICATIONS` frozenset in store.py, validated on create/update in BOTH stores. Settable via tenants PATCH + admin create/PUT (admin PUT catches `StoreConflict` → 409); consumer read `GET /api/v1/tenants/{tid}/data-classification` → `{data_classification, local_only}` (site#196 sensitivity selector consumes `local_only`); changes audited `tenant.data_classification_change`. `revoke_user_sessions_and_tokens(sub, tid, reason="user_deletion")` — the `reason` param is optional and backward compatible.
- `app_secrets` (`/api/v1/apps/{app_id}/secrets`): issue/list/rotate for business-app key material (issue #28) — `require_service_token`, raw `fms_` secret returned exactly once, sha256 hash at rest, rotation grace window (`FUSION_IDENTITY_SECRET_GRACE_SECONDS`), audit to tenant `_system`.
- `app_credentials` (`/api/v1/apps/{app_id}/credentials/{name}`): PUT/GET externally-issued SaaS credentials (issue #34) — `require_service_token`, AES-256-GCM under the KEK at rest (recoverable, unlike app_secrets' hash), fetch counter for anomaly detection, audit `app_credential.stored`/`fetched` to tenant `_system`.
- `admin` aggregation reads (issue #35, DC-3, for the fusion-security Admin Console): GET `/tenants/{tid}/members/summary` (count-only `{total,active,disabled,locked,by_role}`), GET `/tenants/{tid}/idps/summary` (`{configured,count,types,auto_provision}`, no secrets), GET `/app-secrets` (cross-app inventory, no key material). Plus `DELETE /api/v1/apps/{app_id}/secrets/{version}` — immediate revoke cuts a grace window short (UC-S3), audited `app_secret.revoked`.
- `admin` (`/api/v1/admin`): service-token gated, cross-tenant. GET/POST/PUT `/tenants` (+ quota fields `max_concurrency`→`concurrent`, `daily_token_limit`→`tpm`, `allowed_modules`, `allowed_models`), GET `/tenants/{id}/quota`, POST/DELETE api-keys (`/api-keys` + `/keys` alias), GET `/tenants/{id}/usage/today` (concurrency + token breakdown). Issue #79 operator purge/offboarding: GET `/tenants/{id}/members` (paginated `{total, items:[{user_id, username, email, role, status, joined_at}]}`, `limit` 1–200 default 50) + DELETE `/tenants/{id}/members/{user_id}` (same fail-closed pre-last-admin rule as the member plane, 403 on the final `tenant_admin`; audited `member.remove` role `service`; store method `admin_list_members` on both stores — PgStore LEFT JOINs users for username/status).
- `recharge` (`/api/v1/admin/tenants/{tid}/recharge/*`, issue #74): prepaid balance & recharge — `recharge.py`, service-token gated. POST `/orders` {tokens} (promo computed at creation: first paid order per tenant earns `FUSION_IDENTITY_FIRST_PURCHASE_PROMO_PCT` default 20%, 0 off), GET `/orders`, GET `/orders/{id}`, POST `/orders/{id}/pay` (provider from `FUSION_IDENTITY_PAYMENT_PROVIDER` default `stub`, unknown fail-closed 503; idempotent — ledger credit `tokens+promo_tokens` reason `recharge` only on the `created→paid` transition, single atomic UPDATE in PgStore), GET `/balance`. Audited `recharge.paid`. Tables `prepaid_orders` + `balance_ledger` (migration `0021`); balance is always SUM(delta) — no balance column. Consumption in `grpc_servicer.py`: free daily quota first, positive balance covers overflow; `BALANCE_EXHAUSTED` (enum 8, HTTP 429) only when quota used up AND balance ≤ 0; `ReportUsage` debits the overflow delta (NOT the whole report) via `record_token_usage`'s raw total and returns `remaining_balance`.
- `service_accounts` (issue #76): headless machine principals for acceptance suites / CI (fusion-site#37 verdict: NO captcha backdoor). Admin plane (`routes/service_accounts.py`, service-token gated): POST/GET `/api/v1/admin/tenants/{tid}/service-accounts` + DELETE `.../{account_id}` (audited `svc.created`/`svc.revoked`). Tenant-pinned account, `fsa_` credential sha256 at rest (raw returned once), revocable (migration `0022`). Machine login: `POST /api/v1/auth/service-accounts/token` `{credential}` (TENANT_EXEMPT, rate-limited) -> `AuthService.service_account_token`: ACCESS-only token (no refresh; machines re-exchange), role `service`, account scopes, TTL `FUSION_IDENTITY_SERVICE_ACCOUNT_TTL` default 900s. Issue #125: `POST /api/v1/tokens/resolve` `{token_source: "identity://<tenant>/<token-name>"}` (TENANT_EXEMPT, `routes/tokens.py`, service token OR tenant-matching bearer) maps the URI to the active service account by name (`get_service_account_by_name` on both stores, newest-wins on duplicates) and mints via the shared `AuthService.mint_service_token` (audit `token.resolved`); machine-readable 4xx: `invalid_token_source` / `tenant_mismatch` / `tenant_inactive` / `unknown_tenant` / `unknown_token_name`. Consumer: cowork multi-repo `resolve_repo_token`. The shared predicate (`_authorize` / `resolve_bearer_claims` / `/verify`) checks role=='service' BEFORE the user gates — validates the ACCOUNT (no users row, no membership), keeps the account scope, verify returns read-only shape (empty write_classes + allowed_menus). Audit role `service` distinguishes non-human sessions; revocation kills the credential AND in-flight tokens.

- `settings` (`/api/v1/auth/settings`, issue #101): per-user privacy surface — GET/PUT `data_reflow_enabled` (default TRUE, migration `0025` adds the column on `users`; unknown user reads True, PUT unknown → 404). User-scoped, tenant-middleware-EXEMPT (bearer via `require_bearer`). PUT audits `auth.settings_updated`; the `true→false` transition additionally emits `auth.data_reflow.optout` (hashed ids) so the ops-side pipeline purges/anonymizes stored samples — identity never stores prompt text, so the flag needs no local data action.

- `messaging` (`/api/messaging`, issue #109): tenant-scoped conversation threads for the operator↔customer ticket flow (unblocks fusion-web-shell#186). Server owner per architecture ruling 2026-11-24. Wire contract FROZEN by the shell parsers (`fusion-web-shell` `apps/shell/src/lib/messaging.ts`): snake_case fields, epoch-float timestamps, hyphenated statuses stored VERBATIM (client degrades unknown → `open`); contract changes must change parsers + router in the same PR. User-scoped tenant resolution: shell sends NO `X-Tenant-Id` — `_OidcContextMiddleware` (extended, `MESSAGING_PREFIX = "/api/messaging/"`) injects `x-tenant-id` from an unverified local decode of the bearer (full verification still happens downstream in the tenant middleware + `require_bearer`; no valid token → no injection → 401 fail-closed). Roles `tenant_admin`/`operator` = operators (all tenant threads, PATCH status/linked_issue_id); others customer-side (own threads only, 403 cross-user). `sender_role` map: admin/operator→`operator`, `service`→`system`, else `customer`; `sender` = username (`store.get_user` fallback sub). Unread = messages id > read marker AND sender ≠ viewer (tables `conversations`/`messages` BIGSERIAL → `?after=` numeric filter /`conversation_reads`, migration `0026_messaging.sql`). Audits `messaging.conversation_opened`/`messaging.conversation_updated`. Gateway note: fusion-gateway needs a `prefix: /api/messaging` route to identity — upstream issue, not this repo.

### Email delivery mode + env marker (issue #103)

`FUSION_IDENTITY_ENV` (default empty = development): `production` + missing `FUSION_IDENTITY_SMTP_HOST` raises `ConfigError` at startup — the logged dev fallback (verification link only in a WARNING log, registration still 201) is forbidden in prod (2026-11-19 incident). `/health` is identity-owned (`routes/health.py`, `create_app(..., enable_health=False)`) and returns the fusion_core liveness shape plus `email: "smtp" | "logged"` (`email_sender.email_mode(settings)`) so monitoring can alert on the fallback. `/ready` unchanged.

### Ops events (issue #99 — flywheel Loop A)

When `FUSION_IDENTITY_OPS_DSN` is set, startup builds a `fusion_core.ops.OpsEmitter` (`source="identity"`) on `app.state.ops_emitter` (fail-open: a failed start logs and leaves it None — auth never blocked). `ops_events.py` holds the helpers: `hash_user_id`/`hash_tenant_id` = `sha256("identity:{id}")[:16]` prefixed `u:`/`t:`; `claims_from_token`/`sub_from_token` = unverified local JWT decode (telemetry only). Emitters wired: login success/failure (failure carries NO user id — no account-existence oracle via the ops DB), token issued (`kind` refresh/sso/service) on refresh + SSO exchange + service-account login, api-key token counters from `ReportUsage` (`grpc_servicer` takes `emitter=`), hourly tenant/user totals piggybacked on `RetentionWorker.sweep_once`. Payload hygiene is a hard rule: no raw emails, usernames, JWTs, or passwords in any payload (test-grepped). Batch lookup for the ops pipeline: `POST /api/v1/admin/data-reflow/flags` (service token, ≤500 ids) → `{flags:{user_id:bool}}`, missing users read True.

### Models (`models.py`)

Pydantic v2 request/response schemas. No DB models — store layer uses plain dicts. `QuotaUpdate` accepts `allowed_modules` + `default_priority`. `AdminTenantCreate`/`AdminTenantUpdate` map PRD quota fields; `IdpUpdate` for PATCH.

### gRPC / concurrency / cache plane (PRD §3.1)

Issue #71: `start.sh` defaults `FUSION_IDENTITY_REDIS_URL=redis://127.0.0.1:6379/0` + `FUSION_IDENTITY_GRPC_PORT=50051` ON (opt out by exporting REDIS_URL set-but-empty / GRPC_PORT 0), and persists both in the env file — the enforcement plane (api-key authorize, concurrency lease, daily quota) is live by default instead of dark. `reserve_daily_quota` only reserves a 0-token placeholder — the counter moves on `ReportUsage`.

- **`grpc/identity.proto`** — `fusion.identity.v1.IdentityService` (`AuthorizeAndAcquire` / `ReleaseLease` / `ReportUsage`). Stubs generated via `grpc_tools.protoc`; import fixed to `from fusion_identity.grpc import identity_pb2`. The `grpc/*_pb2*.py` files are ruff-exempt (generated).
- **`grpc_servicer.py`** — `IdentityServiceServicer(store, cache, concurrency)`. Authorize flow: api-key cache lookup → store `get_api_key_by_hash` fallback → tenant active / module+model allowlist → daily quota (`cache.check_daily_quota`) → `concurrency.try_acquire` (Redis Lua atomic) → `TenantContext.priority` (from `default_priority` or tier map). Refuses with `AuthErrorCode` enum labels; refusal HTTP status mapped via `_error_http_status`. Records Prometheus metrics (`metrics_collector`) with `target_module` + `status_code` labels. `ReportUsage` records token usage then computes `remaining_daily_quota` via `cache.remaining_quota` (NOT `record_token_usage`'s returned total — that was BUG #1) using the tenant quota `tpm` limit. Issue #74: daily-quota exhaustion falls through to the prepaid balance gate (`get_balance`); refusal is `BALANCE_EXHAUSTED` only when both are gone, and the usage report debits `max(0, used_after-limit) - max(0, used_before-limit)` (overflow delta, from `record_token_usage`'s raw total) into the balance ledger.
- **`concurrency.py`** — `ConcurrencyManager(redis, lease_ttl)`. `ACQUIRE_LUA`/`RELEASE_LUA` scripts: `incr` with rollback-on-overflow, `set lease:{id} EX ttl`; release is `get→del→decr` (floor 0). Lease id = `{tid}:{uuid hex[:12]}`. `active_count(tid)` for admin usage reporting.
- **`cache.py`** — `IdentityCache(redis)`: api-key→tenant (sha256, ttl 300), tenant cache, daily quota counters (`incrby` + 7d expire, clamps `max(0, limit-used)`). `record_token_usage` returns the new running total; `remaining_quota(tid, limit)` returns `max(0, limit-used)`.
- **`grpc_server.py`** — `serve(app, host, port)` → `grpc.aio.server()` with the servicer + `grpc_health.v1` HealthServicer (SERVING for `""` and the service name).
- **`client/`** — gateway SDK: `IdentityClient` (long-lived channel, 10ms deadline, async release/report, `health()`; issue #71 — pass `service_token=`, the `ServiceTokenInterceptor` gates EVERY rpc and the generated health stub's capitalized `Check` is tolerated), `lease_guard` asynccontextmanager (raises `LeaseDenied`), `KV_PREFIX="fusion:identity:"`.
- **`metrics_collector.py`** — prometheus_client `CollectorRegistry` with 5 labeled metrics (auth_requests_total, rpc_latency_seconds, tenant_active_concurrency, tokens_consumed_total, quota_remaining). Exposed via `GET /metrics` alongside the store gauges.

## The three red lines (multi-tenant PRD — do not violate)

1. **Fail-closed** — missing `tenant_id`, invalid/expired token, missing required env, missing membership → 401 / refuse to start. No default-tenant degradation.
2. **Cross-tenant denied** — token `tid` must match both `X-Tenant-Id` header and path `{tenant_id}`. `require_tenant_admin_of()` is the enforcement point. Admin of tenant A cannot read tenant B's members/api-keys/quotas/audit.
3. **Data isolation layering** — strong = Postgres RLS (prod), medium = `tenant_id` column + guards (this service), namespace = key-prefix. Do not mix layers.

## Database

Postgres DB `fusion_identity` — single canonical DB (issue #26, DB-2; legacy `fusion_tenant` retired). Schema in `deploy/sql/schema.sql` (PRD Appendix A.1, independent of cowork RLS DB); migrations in `migrations/` (0001→0025) are the single source of truth for DDL — `schema.sql` is generated from them (issue #105, 33 tables incl. platform-scope `app_secrets` from issue #28, `app_credentials` from issue #34, `sso_tickets` #48, `service_accounts` #76, `prepaid_orders`+`balance_ledger` #74, `account_deletions` #91, `users.data_reflow_enabled` #99/#101 migration 0025). Apply with `psql` before first run. `PgStore.ensure_schema` only warns — DDL is operator/CI responsibility.

## Conventions

- setuptools backend, `[tool.setuptools.packages.find] include = ["fusion_identity*"]`.
- Python ≥3.12. No docstrings (per global rules). 4-space indentation. Always include logging.
- Tests: `asyncio_mode=auto`, `testpaths=["tests"]`, `addopts="-m 'not integration'"`.
