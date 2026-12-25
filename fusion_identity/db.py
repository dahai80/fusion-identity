from __future__ import annotations

import json
import logging
import os
import time
from datetime import UTC
from typing import Any

from fusion_identity.kdf import run_kdf
from fusion_identity.store import DATA_CLASSIFICATIONS, JOIN_POLICIES, StoreConflict

logger = logging.getLogger(__name__)

try:
    import asyncpg
except ImportError:
    asyncpg = None


class StoreError(RuntimeError):
    pass


class PgStore:
    def __init__(self, database_url: str, pool_max: int = 8) -> None:
        if asyncpg is None:
            raise StoreError("asyncpg not installed; cannot use PgStore")
        self._database_url = database_url
        # P2-8: pool cap was hard-coded to 8, shared across all HTTP + gRPC
        # concurrent requests. Make it operator-configurable so a multi-node
        # gateway deployment can size the pool to its concurrency target.
        self._pool_max = max(1, int(pool_max))
        self._pool: Any = None

    async def connect(self) -> None:
        logger.info(
            "pgstore: connecting to %s pool_max=%s", _safe_url(self._database_url), self._pool_max
        )
        self._pool = await asyncpg.create_pool(
            dsn=self._database_url, min_size=1, max_size=self._pool_max
        )
        logger.info("pgstore: pool ready")
        # C3: RLS strong-layer guard. Superusers and BYPASSRLS roles bypass
        # Postgres RLS, so a production connection as the operator's superuser
        # account silently disables the strong isolation layer (red-line #3).
        # Warn loudly by default; fail-closed when FUSION_IDENTITY_REQUIRE_RLS=1
        # so an operator who has explicitly opted into RLS cannot accidentally
        # deploy with a superuser DSN.
        async with self._pool.acquire() as conn:
            is_super = await conn.fetchval("SELECT current_setting('is_superuser')::boolean")
        if is_super:
            msg = (
                "pgstore: connected as a superuser — Postgres RLS is BYPASSED. "
                "Connect as the fusion_identity_app role (migration 0007) for the "
                "strong isolation layer to bind."
            )
            if os.environ.get("FUSION_IDENTITY_REQUIRE_RLS", "0").strip() in ("1", "true", "yes"):
                logger.error(msg)
                await self._pool.close()
                self._pool = None
                raise StoreError(
                    "FUSION_IDENTITY_REQUIRE_RLS=1 but connection is superuser (RLS bypassed)"
                )
            logger.warning(msg)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None
            logger.info("pgstore: pool closed")

    async def _acquire(self):
        return self._pool.acquire()

    def _tenant_guc(self) -> str:
        # D1: narrow app.current_tenant to the request's tenant so the strong
        # RLS layer (migration 0007) enforces per-request. Read from the
        # fusion_core TenantContext contextvar set by the HTTP tenant middleware
        # (or the gRPC servicer). No context → '_system' (platform scope:
        # login/verify/refresh/api-key-by-hash/admin/stats/bootstrap), which is
        # the DB-default GUC and spans tenants by design.
        try:
            from fusion_core.tenant.context import current

            ctx = current()
            if ctx is not None and ctx.tenant_id:
                return ctx.tenant_id
        except Exception:
            pass
        return "_system"

    async def _set_guc(self, conn) -> None:
        tid = self._tenant_guc()
        if tid == "_system":
            # _system is the connection reset default (ALTER DATABASE); no-op so
            # a platform-scope call reuses the pooled connection's GUC directly.
            return
        await conn.execute("SELECT set_config('app.current_tenant', $1, false)", tid)

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        async with self._pool.acquire() as conn:
            await self._set_guc(conn)
            row = await conn.fetchrow(sql, *args)
            return dict(row) if row is not None else None

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        async with self._pool.acquire() as conn:
            await self._set_guc(conn)
            rows = await conn.fetch(sql, *args)
            return [dict(r) for r in rows]

    async def fetchval(self, sql: str, *args: Any) -> Any:
        async with self._pool.acquire() as conn:
            await self._set_guc(conn)
            return await conn.fetchval(sql, *args)

    async def execute(self, sql: str, *args: Any) -> str:
        async with self._pool.acquire() as conn:
            await self._set_guc(conn)
            return await conn.execute(sql, *args)

    async def ensure_schema(self) -> None:
        from fusion_identity.migrations import run_migrations

        if self._pool is None:
            logger.warning("pgstore.ensure_schema: pool not ready, skip migrations")
            return
        applied = await run_migrations(self._pool)
        logger.info("pgstore.ensure_schema: migrations applied=%s", applied)

    async def is_empty_tenants(self) -> bool:
        return await self.fetchval("SELECT COUNT(*) = 0 FROM tenants WHERE status <> 'deleted'")

    async def create_tenant(
        self,
        tenant_id: str,
        display_name: str,
        plan: str = "team",
        join_policy: str = "invite",
        data_classification: str = "standard",
    ) -> dict[str, Any]:
        if join_policy not in JOIN_POLICIES:
            raise StoreConflict(f"unknown join_policy {join_policy!r}")
        if data_classification not in DATA_CLASSIFICATIONS:
            raise StoreConflict(f"unknown data_classification {data_classification!r}")
        try:
            row = await self.fetchrow(
                "INSERT INTO tenants(tenant_id, display_name, plan, join_policy, "
                "data_classification) VALUES ($1,$2,$3,$4,$5) RETURNING *",
                tenant_id,
                display_name,
                plan,
                join_policy,
                data_classification,
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict(f"tenant {tenant_id} exists") from exc
        await self.fetchrow(
            "INSERT INTO quotas(tenant_id) VALUES ($1) ON CONFLICT DO NOTHING", tenant_id
        )
        return row

    async def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM tenants WHERE tenant_id=$1", tenant_id)

    async def get_tenant_status(self, tenant_id: str) -> str | None:
        return await self.fetchval("SELECT status FROM tenants WHERE tenant_id=$1", tenant_id)

    async def list_tenants(self) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT * FROM tenants WHERE status <> 'deleted' ORDER BY created_at"
        )

    async def list_tenants_for(self, tenant_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT * FROM tenants WHERE tenant_id=$1 AND status <> 'deleted'", tenant_id
        )

    async def update_tenant(self, tenant_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = ("display_name", "status", "plan", "join_policy", "data_classification")
        jp = fields.get("join_policy")
        if jp is not None and jp not in JOIN_POLICIES:
            raise StoreConflict(f"unknown join_policy {jp!r}")
        dc = fields.get("data_classification")
        if dc is not None and dc not in DATA_CLASSIFICATIONS:
            raise StoreConflict(f"unknown data_classification {dc!r}")
        # Present fields must get CONTIGUOUS placeholders ($2, $3, ...) — a
        # positional index derived from the allowed-tuple position ($5 for
        # join_policy) references a parameter that was never bound
        # (IndeterminateDatatypeError at prepare time; found by live-PG
        # verification of issue #40).
        sets: list[str] = []
        params: list[Any] = [tenant_id]
        for k in allowed:
            if k in fields and fields[k] is not None:
                sets.append(f"{k}=${len(params) + 1}")
                params.append(fields[k])
        if not sets:
            return await self.get_tenant(tenant_id)
        # F19: disabled_at CASE binds the status value, not $2 (which is display_name
        # when present). Compute a dedicated status param so the toggle is correct
        # regardless of which fields are set.
        status_val = fields.get("status")
        if status_val is not None:
            params.append(status_val)
            case_sql = (
                f"disabled_at=CASE WHEN ${len(params)}='disabled' "
                "THEN COALESCE(disabled_at, now()) ELSE NULL END"
            )
        else:
            case_sql = "disabled_at=disabled_at"
        sql = f"UPDATE tenants SET {', '.join(sets)}, {case_sql} WHERE tenant_id=$1 RETURNING *"
        return await self.fetchrow(sql, *params)

    async def set_join_policy(self, tenant_id: str, join_policy: str) -> dict[str, Any] | None:
        # Issue #40: admin-settable join policy (invite|proof|approval|open).
        if join_policy not in JOIN_POLICIES:
            raise StoreConflict(f"unknown join_policy {join_policy!r}")
        row = await self.fetchrow(
            "UPDATE tenants SET join_policy=$2 WHERE tenant_id=$1 RETURNING *",
            tenant_id,
            join_policy,
        )
        logger.info("set_join_policy: tenant=%s join_policy=%s", tenant_id, join_policy)
        return row

    async def create_invite(
        self,
        invite_id: str,
        tenant_id: str,
        token_hash: str,
        role: str,
        expires_at: float,
        email: str | None = None,
        created_by: str | None = None,
    ) -> dict[str, Any]:
        # role validity mirrors add_member's rule (built-in or custom role of
        # THIS tenant).
        if not await self.is_valid_role(tenant_id, role):
            raise StoreConflict(f"unknown role {role} for tenant {tenant_id}")
        try:
            row = await self.fetchrow(
                "INSERT INTO tenant_invites(invite_id, tenant_id, token_hash, role, email, "
                "created_by, expires_at) "
                "VALUES ($1,$2,$3,$4,$5,$6,to_timestamp($7)) RETURNING *",
                invite_id,
                tenant_id,
                token_hash,
                role,
                email,
                created_by,
                expires_at,
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict("invite token hash collision") from exc
        logger.info("create_invite: tenant=%s invite=%s role=%s", tenant_id, invite_id, role)
        return row

    async def get_invite_by_hash(self, token_hash: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM tenant_invites WHERE token_hash=$1", token_hash)

    async def list_invites(self, tenant_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT * FROM tenant_invites WHERE tenant_id=$1 ORDER BY created_at DESC",
            tenant_id,
        )

    async def mark_invite_used(self, invite_id: str, user_id: str) -> bool:
        # Single-use: the WHERE clause makes concurrent redemption race-safe —
        # only the first caller flips used_at.
        val = await self.fetchval(
            "UPDATE tenant_invites SET used_at=now(), used_by=$2 "
            "WHERE invite_id=$1 AND used_at IS NULL RETURNING invite_id",
            invite_id,
            user_id,
        )
        return val is not None

    async def create_join_request(
        self, request_id: str, tenant_id: str, user_id: str
    ) -> dict[str, Any]:
        try:
            row = await self.fetchrow(
                "INSERT INTO join_requests(request_id, tenant_id, user_id) "
                "VALUES ($1,$2,$3) RETURNING *",
                request_id,
                tenant_id,
                user_id,
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict("join request already pending") from exc
        logger.info("create_join_request: tenant=%s user=%s", tenant_id, user_id)
        return row

    async def get_join_request(self, request_id: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM join_requests WHERE request_id=$1", request_id)

    async def list_join_requests(
        self, tenant_id: str, status: str | None = None
    ) -> list[dict[str, Any]]:
        if status is not None:
            return await self.fetch(
                "SELECT * FROM join_requests WHERE tenant_id=$1 AND status=$2 "
                "ORDER BY created_at DESC",
                tenant_id,
                status,
            )
        return await self.fetch(
            "SELECT * FROM join_requests WHERE tenant_id=$1 ORDER BY created_at DESC",
            tenant_id,
        )

    async def decide_join_request(
        self, request_id: str, status: str, decided_by: str
    ) -> dict[str, Any] | None:
        # status is the DECISION: approved | rejected (also cancelled by the
        # requester). Only a pending request can be decided.
        if status not in ("approved", "rejected", "cancelled"):
            raise StoreConflict(f"invalid decision status {status!r}")
        row = await self.fetchrow(
            "UPDATE join_requests SET status=$2, decided_by=$3, decided_at=now() "
            "WHERE request_id=$1 AND status='pending' RETURNING *",
            request_id,
            status,
            decided_by,
        )
        if row is None:
            existing = await self.get_join_request(request_id)
            if existing is None:
                return None
            raise StoreConflict(f"join request already {existing['status']}")
        logger.info("decide_join_request: request=%s status=%s", request_id, status)
        return row

    async def delete_tenant(self, tenant_id: str) -> bool:
        val = await self.fetchval(
            "UPDATE tenants SET status='deleted', deleted_at=now() "
            "WHERE tenant_id=$1 AND status<>'deleted' RETURNING tenant_id",
            tenant_id,
        )
        if val is None:
            return False
        await self.execute(
            "UPDATE api_keys SET revoked_at=now() WHERE tenant_id=$1 AND revoked_at IS NULL",
            tenant_id,
        )
        await self.execute(
            "UPDATE refresh_tokens SET status='revoked' WHERE tenant_id=$1 AND status<>'revoked'",
            tenant_id,
        )
        await self.execute("DELETE FROM tenant_members WHERE tenant_id=$1", tenant_id)
        logger.info("delete_tenant: cascaded tenant=%s", tenant_id)
        return True

    async def create_user(
        self,
        user_id: str,
        username: str,
        password: str,
        email: str | None = None,
        *,
        must_change_password: bool = False,
        email_verified: bool = True,
        display_name: str | None = None,
    ) -> dict[str, Any]:
        from fusion_identity.store import hash_password

        # Issue #64: argon2 off the event loop (CPU-bound).
        pw_hash, salt, algo = await run_kdf(hash_password, password)
        try:
            return await self.fetchrow(
                "INSERT INTO users(user_id, username, email, password_hash_v, "
                "salt, password_algo, must_change_password, email_verified, "
                "display_name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *",
                user_id,
                username,
                email,
                pw_hash,
                salt,
                algo,
                must_change_password,
                email_verified,
                display_name,
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict(f"user {user_id} exists") from exc

    async def set_email_verify_token(
        self, user_id: str, token_hash: str, expires_at: float
    ) -> bool:
        # Issue #39: mirrors InMemoryStore.set_email_verify_token. Overwrite
        # invalidates any previous token.
        val = await self.fetchval(
            "UPDATE users SET email_verify_token_hash=$2, email_verify_expires=$3 "
            "WHERE user_id=$1 RETURNING user_id",
            user_id,
            token_hash,
            _ts_from_epoch(expires_at),
        )
        return val is not None

    async def verify_email_token(self, token_hash: str) -> str | None:
        # Issue #39: mirrors InMemoryStore.verify_email_token — single use
        # (token columns cleared) + expiry checked inside the UPDATE.
        val = await self.fetchval(
            "UPDATE users SET email_verified=TRUE, email_verify_token_hash=NULL, "
            "email_verify_expires=NULL "
            "WHERE email_verify_token_hash=$1 "
            "AND (email_verify_expires IS NULL OR email_verify_expires > now()) "
            "RETURNING user_id",
            token_hash,
        )
        if val is None:
            logger.warning("verify_email_token: no matching unexpired token")
        return val

    async def set_password_reset_token(
        self, user_id: str, token_hash: str, expires_at: float
    ) -> bool:
        # Issue #54: mirrors InMemoryStore.set_password_reset_token. Overwrite
        # invalidates any previous token.
        val = await self.fetchval(
            "UPDATE users SET password_reset_token_hash=$2, password_reset_expires=$3 "
            "WHERE user_id=$1 RETURNING user_id",
            user_id,
            token_hash,
            _ts_from_epoch(expires_at),
        )
        return val is not None

    async def consume_password_reset_token(self, token_hash: str) -> str | None:
        # Issue #54: mirrors InMemoryStore — single use + expiry checked inside
        # the UPDATE (atomic under concurrency).
        val = await self.fetchval(
            "UPDATE users SET password_reset_token_hash=NULL, password_reset_expires=NULL "
            "WHERE password_reset_token_hash=$1 "
            "AND (password_reset_expires IS NULL OR password_reset_expires > now()) "
            "RETURNING user_id",
            token_hash,
        )
        if val is None:
            logger.warning("consume_password_reset_token: no matching unexpired token")
        return val

    async def clear_password_reset_token(self, user_id: str) -> bool:
        # Issue #98: mirrors InMemoryStore.clear_password_reset_token.
        val = await self.fetchval(
            "UPDATE users SET password_reset_token_hash=NULL, password_reset_expires=NULL "
            "WHERE user_id=$1 RETURNING user_id",
            user_id,
        )
        return val is not None

    async def data_reflow_enabled(self, user_id: str) -> bool:
        # Issue #99/#101: mirrors InMemoryStore.data_reflow_enabled —
        # default TRUE for unknown users and NULL-less pre-migration rows.
        val = await self.fetchval(
            "SELECT COALESCE(data_reflow_enabled, TRUE) FROM users WHERE user_id=$1",
            user_id,
        )
        return True if val is None else bool(val)

    async def set_data_reflow_enabled(self, user_id: str, enabled: bool) -> bool:
        val = await self.fetchval(
            "UPDATE users SET data_reflow_enabled=$2 WHERE user_id=$1 RETURNING user_id",
            user_id,
            bool(enabled),
        )
        if val is not None:
            logger.info("set_data_reflow_enabled: user=%s enabled=%s", user_id, enabled)
        return val is not None

    async def data_reflow_flags(self, user_ids: list[str]) -> dict[str, bool]:
        # Batch read for reflow emitters; unknown ids read as True (opted-in
        # default), matching the single-user getter.
        rows = await self.fetch(
            "SELECT user_id, COALESCE(data_reflow_enabled, TRUE) AS enabled "
            "FROM users WHERE user_id = ANY($1)",
            list(user_ids),
        )
        known = {r["user_id"]: bool(r["enabled"]) for r in rows}
        return {uid: known.get(uid, True) for uid in user_ids}

    async def count_tenants(self) -> int:
        # Active-tenant count for the hourly ops stats snapshot.
        return await self.fetchval("SELECT COUNT(*) FROM tenants WHERE status='active'") or 0

    async def count_users(self) -> int:
        return await self.fetchval("SELECT COUNT(*) FROM users") or 0

    async def request_account_deletion(self, user_id: str, purge_at: float) -> dict[str, Any]:
        # Issue #91: schedule purge. Idempotent — ON CONFLICT keeps the FIRST
        # deadline so re-requests cannot move the window.
        row = await self.fetchrow(
            "INSERT INTO account_deletions (user_id, purge_at) VALUES ($1, $2) "
            "ON CONFLICT (user_id) DO UPDATE SET status='pending' RETURNING user_id, "
            "requested_at, purge_at, status",
            user_id,
            _ts_from_epoch(purge_at),
        )
        logger.info("request_account_deletion: user=%s purge_at=%s", user_id, purge_at)
        out = dict(row)
        out["requested_at"] = out["requested_at"].timestamp()
        out["purge_at"] = out["purge_at"].timestamp()
        return out

    async def cancel_account_deletion(self, user_id: str) -> bool:
        val = await self.execute(
            "DELETE FROM account_deletions WHERE user_id=$1 AND status='pending'", user_id
        )
        return val == "DELETE 1"

    async def pending_account_deletion(self, user_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT user_id, requested_at, purge_at, status FROM account_deletions "
            "WHERE user_id=$1 AND status='pending' AND purge_at > now()",
            user_id,
        )
        if row is None:
            return None
        # InMemory contract returns epoch floats — normalize TIMESTAMPTZ here
        # so callers compare like with like (#39/#40 class of bug).
        out = dict(row)
        out["requested_at"] = out["requested_at"].timestamp()
        out["purge_at"] = out["purge_at"].timestamp()
        return out

    async def due_account_deletions(self, now: float) -> list[str]:
        rows = await self.fetch(
            "SELECT user_id FROM account_deletions WHERE status='pending' AND purge_at <= $1",
            _ts_from_epoch(now),
        )
        return [r["user_id"] for r in rows]

    async def purge_account(self, user_id: str) -> None:
        # Issue #91: the whole PII purge is ONE transaction. FK map:
        #   cleared (nullable refs preserved as tombstones) — audit_log.user_id
        #     (no FK, chain untouched), tenant_members.added_by,
        #     tenant_invites.created_by, api_keys.user_id;
        #   deleted — tenant_members, refresh_tokens, issued_jtis (principal
        #     label), revoked_jtis (principal label), user_mfa,
        #     join_requests + sso_tickets (CASCADE would also cover them;
        #     explicit deletes keep the order obvious);
        #   dropped — account_deletions row, users row.
        # Identity holds no user-scoped commerce rows (prepaid_orders and
        # balance_ledger are tenant-scoped).
        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute("UPDATE audit_log SET user_id=NULL WHERE user_id=$1", user_id)
            await conn.execute("UPDATE tenant_members SET added_by=NULL WHERE added_by=$1", user_id)
            await conn.execute(
                "UPDATE tenant_invites SET created_by=NULL WHERE created_by=$1", user_id
            )
            await conn.execute("UPDATE api_keys SET user_id=NULL WHERE user_id=$1", user_id)
            for stmt in (
                "DELETE FROM tenant_members WHERE user_id=$1",
                "DELETE FROM refresh_tokens WHERE user_id=$1",
                "DELETE FROM issued_jtis WHERE user_id=$1",
                "DELETE FROM revoked_jtis WHERE user_id=$1",
                "DELETE FROM user_mfa WHERE user_id=$1",
                "DELETE FROM join_requests WHERE user_id=$1",
                "DELETE FROM sso_tickets WHERE user_id=$1",
                "DELETE FROM account_deletions WHERE user_id=$1",
                "DELETE FROM users WHERE user_id=$1",
            ):
                await conn.execute(stmt, user_id)
        logger.info("purge_account: user=%s purged", user_id)

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM users WHERE username=$1", username)

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        # Issue #53: case-insensitive email lookup (mirrors InMemoryStore).
        return await self.fetchrow("SELECT * FROM users WHERE lower(email)=lower($1)", email)

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM users WHERE user_id=$1", user_id)

    async def get_user_status(self, user_id: str) -> str | None:
        return await self.fetchval("SELECT status FROM users WHERE user_id=$1", user_id)

    async def update_user(self, user_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = (
            "password_hash",
            "password_hash_v",
            "salt",
            "password_algo",
            "status",
            "failed_attempts",
            "locked_until",
            "must_change_password",
            "last_login_at",
            "display_name",
            "email",
        )
        sets = []
        params: list[Any] = [user_id]
        idx = 2
        # Callers pass epoch floats (time.time()) for these columns; the DDL
        # declares them TIMESTAMPTZ, so convert here (found by live-PG
        # verification of issue #39 — every login 500'd on this encode).
        ts_columns = {"last_login_at", "locked_until", "password_changed_at"}
        for k in allowed:
            if k in fields and fields[k] is not None:
                sets.append(f"{k}=${idx}")
                val = fields[k]
                if k in ts_columns and isinstance(val, (int, float)):
                    val = _ts_from_epoch(val)
                params.append(val)
                idx += 1
        if not sets:
            return await self.get_user(user_id)
        sql = f"UPDATE users SET {', '.join(sets)} WHERE user_id=$1 RETURNING *"
        return await self.fetchrow(sql, *params)

    async def add_member(
        self,
        tenant_id: str,
        user_id: str,
        role: str,
        added_by: str | None = None,
    ) -> dict[str, Any]:
        # Issue #12: role must be built-in or a custom role of THIS tenant.
        if not await self.is_valid_role(tenant_id, role):
            raise StoreConflict(f"unknown role {role}")
        try:
            return await self.fetchrow(
                "INSERT INTO tenant_members(tenant_id, user_id, role, added_by) "
                "VALUES ($1,$2,$3,$4) RETURNING *",
                tenant_id,
                user_id,
                role,
                added_by,
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict(f"member {user_id} already in {tenant_id}") from exc

    async def get_member(self, tenant_id: str, user_id: str) -> dict[str, Any] | None:
        return await self.fetchrow(
            "SELECT * FROM tenant_members WHERE tenant_id=$1 AND user_id=$2", tenant_id, user_id
        )

    async def get_member_role(self, tenant_id: str, user_id: str) -> str | None:
        return await self.fetchval(
            "SELECT role FROM tenant_members WHERE tenant_id=$1 AND user_id=$2", tenant_id, user_id
        )

    async def memberships_for_user(self, user_id: str) -> list[dict[str, Any]]:
        # Issue #47: tenant resolution for tenant-less logins.
        rows = await self.fetch(
            "SELECT tenant_id, user_id, role FROM tenant_members WHERE user_id=$1", user_id
        )
        return [dict(r) for r in rows]

    async def create_sso_ticket(
        self, ticket_hash: str, user_id: str, tenant_id: str, expires_at: float
    ) -> None:
        # Issue #48: one-time SSO ticket (hash at rest). Epoch float →
        # TIMESTAMPTZ via _ts_from_epoch (same class as the #39/#40 bugs).
        await self.execute(
            "INSERT INTO sso_tickets (ticket_hash, user_id, tenant_id, expires_at)"
            " VALUES ($1, $2, $3, $4) ON CONFLICT (ticket_hash) DO NOTHING",
            ticket_hash,
            user_id,
            tenant_id,
            _ts_from_epoch(expires_at),
        )

    async def consume_sso_ticket(self, ticket_hash: str) -> dict[str, Any] | None:
        # Atomic single-use: the WHERE clause is the lock — a replayed or
        # expired ticket updates zero rows.
        row = await self.fetchrow(
            "UPDATE sso_tickets SET used_at=now()"
            " WHERE ticket_hash=$1 AND used_at IS NULL AND expires_at > now()"
            " RETURNING user_id, tenant_id",
            ticket_hash,
        )
        return dict(row) if row else None

    async def update_member_role(
        self,
        tenant_id: str,
        user_id: str,
        role: str,
    ) -> dict[str, Any] | None:
        # Issue #12: role must be built-in or a custom role of THIS tenant.
        if not await self.is_valid_role(tenant_id, role):
            raise StoreConflict(f"unknown role {role}")
        return await self.fetchrow(
            "UPDATE tenant_members SET role=$3 WHERE tenant_id=$1 AND user_id=$2 RETURNING *",
            tenant_id,
            user_id,
            role,
        )

    async def list_members(self, tenant_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT * FROM tenant_members WHERE tenant_id=$1 ORDER BY joined_at", tenant_id
        )

    async def count_members_by_role(self, tenant_id: str, role: str) -> int:
        return await self.fetchval(
            "SELECT COUNT(*) FROM tenant_members WHERE tenant_id=$1 AND role=$2", tenant_id, role
        )

    async def remove_member(self, tenant_id: str, user_id: str) -> bool:
        val = await self.fetchval(
            "DELETE FROM tenant_members WHERE tenant_id=$1 AND user_id=$2 RETURNING user_id",
            tenant_id,
            user_id,
        )
        return val is not None

    async def ops_user_stats(self, window_start: float) -> dict[str, Any]:
        # Issue #130: platform-level count-only aggregate for ops reporting.
        # No emails, no user ids, no tenant names — counts and day buckets only.
        total = await self.fetchval("SELECT COUNT(*) FROM users")
        new = await self.fetchval(
            "SELECT COUNT(*) FROM users WHERE created_at >= to_timestamp($1)", window_start
        )
        active = await self.fetchval(
            "SELECT COUNT(*) FROM users WHERE last_login_at >= to_timestamp($1)", window_start
        )
        rows = await self.fetch(
            "SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day, COUNT(*) AS n "
            "FROM users WHERE created_at >= to_timestamp($1) GROUP BY day ORDER BY day",
            window_start,
        )
        daily = {r["day"]: int(r["n"]) for r in rows}
        logger.info(
            "ops_user_stats: total=%s new=%s active=%s buckets=%d", total, new, active, len(daily)
        )
        return {
            "total_users": int(total or 0),
            "new_users": int(new or 0),
            "active_users": int(active or 0),
            "daily_registrations": daily,
        }

    async def admin_list_members(
        self, tenant_id: str, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        # Issue #79: service-plane member enumeration. LEFT JOIN keeps members
        # whose users row was deleted out of the total count but still listed
        # with username=None — membership is the authoritative row here.
        total = await self.fetchval(
            "SELECT COUNT(*) FROM tenant_members WHERE tenant_id=$1", tenant_id
        )
        rows = await self.fetch(
            "SELECT m.user_id, u.username, u.email, m.role, u.status, m.joined_at "
            "FROM tenant_members m LEFT JOIN users u ON u.user_id = m.user_id "
            "WHERE m.tenant_id=$1 ORDER BY m.joined_at LIMIT $2 OFFSET $3",
            tenant_id,
            limit,
            offset,
        )
        return {"total": total, "items": [dict(r) for r in rows]}

    async def create_api_key(
        self,
        tenant_id: str,
        user_id: str | None,
        scopes: list[str],
    ) -> tuple[str, dict[str, Any]]:
        import secrets as _s

        from fusion_identity.store import sha256_hash

        raw = "fmu_" + _s.token_urlsafe(24)
        key_id = "key_" + _s.token_hex(6)
        row = await self.fetchrow(
            "INSERT INTO api_keys(key_id, tenant_id, user_id, key_hash, prefix, scopes) "
            "VALUES ($1,$2,$3,$4,$5,$6::jsonb) RETURNING *",
            key_id,
            tenant_id,
            user_id,
            sha256_hash(raw),
            raw[:8] + "****",
            json.dumps(scopes),
        )
        return raw, row

    async def get_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT * FROM api_keys WHERE key_hash=$1 AND revoked_at IS NULL", key_hash
        )
        return _decode_scopes(row) if row else None

    async def list_api_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM api_keys WHERE tenant_id=$1 AND revoked_at IS NULL ORDER BY created_at",
            tenant_id,
        )
        return [_decode_scopes(r) for r in rows]

    async def revoke_api_key(self, key_id: str) -> bool:
        val = await self.fetchval(
            "UPDATE api_keys SET revoked_at=now() WHERE key_id=$1 "
            "AND revoked_at IS NULL RETURNING key_id",
            key_id,
        )
        return val is not None

    # ------------------------------------------------------------------
    # Issue #74: prepaid balance & recharge. mark_prepaid_order_paid is a
    # single atomic UPDATE ... WHERE status='created' — the ledger credit
    # fires only when that row transitions, so a replayed pay call can never
    # double-credit even under concurrency.
    # ------------------------------------------------------------------

    async def create_prepaid_order(
        self, tenant_id: str, tokens: int, promo_tokens: int, provider: str
    ) -> dict[str, Any]:
        import secrets as _s

        order_id = "pre_" + _s.token_hex(8)
        row = await self.fetchrow(
            "INSERT INTO prepaid_orders(order_id, tenant_id, tokens, promo_tokens, provider) "
            "VALUES ($1,$2,$3,$4,$5) RETURNING *",
            order_id,
            tenant_id,
            tokens,
            promo_tokens,
            provider,
        )
        logger.info(
            "create_prepaid_order: %s tenant=%s tokens=%d promo=%d provider=%s",
            order_id,
            tenant_id,
            tokens,
            promo_tokens,
            provider,
        )
        return row

    async def get_prepaid_order(self, order_id: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM prepaid_orders WHERE order_id=$1", order_id)

    async def list_prepaid_orders(self, tenant_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT * FROM prepaid_orders WHERE tenant_id=$1 ORDER BY created_at DESC",
            tenant_id,
        )

    async def count_paid_prepaid_orders(self, tenant_id: str) -> int:
        val = await self.fetchval(
            "SELECT count(*) FROM prepaid_orders WHERE tenant_id=$1 AND status='paid'",
            tenant_id,
        )
        return int(val or 0)

    async def mark_prepaid_order_paid(
        self, order_id: str, provider_ref: str | None
    ) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "UPDATE prepaid_orders SET status='paid', provider_ref=$2, paid_at=now() "
            "WHERE order_id=$1 AND status='created' RETURNING *",
            order_id,
            provider_ref,
        )
        if row is not None:
            total = row["tokens"] + row["promo_tokens"]
            await self.fetchrow(
                "INSERT INTO balance_ledger(tenant_id, delta, reason, ref_id) "
                "VALUES ($1,$2,'recharge',$3)",
                row["tenant_id"],
                total,
                order_id,
            )
            logger.info(
                "mark_prepaid_order_paid: %s tenant=%s credited=%d",
                order_id,
                row["tenant_id"],
                total,
            )
            return row
        existing = await self.get_prepaid_order(order_id)
        if existing is None:
            return None
        if existing["status"] == "paid":
            logger.info("mark_prepaid_order_paid: %s already paid (idempotent replay)", order_id)
            return existing
        logger.warning(
            "mark_prepaid_order_paid: %s in status=%s — refusing", order_id, existing["status"]
        )
        return None

    async def get_balance(self, tenant_id: str) -> int:
        val = await self.fetchval(
            "SELECT COALESCE(SUM(delta),0) FROM balance_ledger WHERE tenant_id=$1",
            tenant_id,
        )
        return int(val or 0)

    async def debit_balance(self, tenant_id: str, tokens: int, ref_id: str | None) -> int:
        if tokens > 0:
            await self.fetchval(
                "INSERT INTO balance_ledger(tenant_id, delta, reason, ref_id) "
                "VALUES ($1,$2,'consumption',$3)",
                tenant_id,
                -tokens,
                ref_id,
            )
            logger.info("debit_balance: tenant=%s tokens=%d ref=%s", tenant_id, tokens, ref_id)
        return await self.get_balance(tenant_id)

    async def grant_balance(self, tenant_id: str, tokens: int, ref_id: str | None) -> int:
        if tokens > 0:
            await self.fetchval(
                "INSERT INTO balance_ledger(tenant_id, delta, reason, ref_id) "
                "VALUES ($1,$2,'grant',$3)",
                tenant_id,
                tokens,
                ref_id,
            )
            logger.info("grant_balance: tenant=%s tokens=%d ref=%s", tenant_id, tokens, ref_id)
        return await self.get_balance(tenant_id)

    # ------------------------------------------------------------------
    # gateway#779: personal access tokens + quota flags. Single-active per
    # user; the raw fmk_ credential is returned exactly once at creation.
    # ------------------------------------------------------------------

    async def create_personal_token(
        self, user_id: str, token_hash: str, prefix: str, token_id: str
    ) -> dict[str, Any]:
        row = await self.fetchrow(
            "INSERT INTO personal_tokens(token_id, user_id, token_hash, prefix) "
            "VALUES ($1,$2,$3,$4) RETURNING *",
            token_id,
            user_id,
            token_hash,
            prefix,
        )
        return row

    async def list_personal_tokens(self, user_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            "SELECT token_id, prefix, created_at, last_used_at, revoked "
            "FROM personal_tokens WHERE user_id=$1 ORDER BY created_at DESC",
            user_id,
        )

    async def revoke_all_personal_tokens(self, user_id: str) -> int:
        val = await self.fetchval(
            "WITH moved AS ("
            "UPDATE personal_tokens SET revoked=TRUE "
            "WHERE user_id=$1 AND revoked=FALSE RETURNING 1) "
            "SELECT count(*) FROM moved",
            user_id,
        )
        return int(val or 0)

    async def revoke_personal_token(self, user_id: str, token_id: str) -> bool:
        row = await self.fetchrow(
            "UPDATE personal_tokens SET revoked=TRUE "
            "WHERE user_id=$1 AND token_id=$2 AND revoked=FALSE RETURNING token_id",
            user_id,
            token_id,
        )
        return row is not None

    async def get_personal_token_by_hash(self, token_hash: str) -> dict[str, Any] | None:
        return await self.fetchrow("SELECT * FROM personal_tokens WHERE token_hash=$1", token_hash)

    async def touch_personal_token(self, token_id: str) -> None:
        await self.execute(
            "UPDATE personal_tokens SET last_used_at=now() WHERE token_id=$1", token_id
        )

    async def set_user_quota_unlimited(self, user_id: str, unlimited: bool) -> None:
        await self.execute(
            "UPDATE users SET quota_unlimited=$2 WHERE user_id=$1", user_id, unlimited
        )

    # ------------------------------------------------------------------
    # Issue #76: headless service accounts (mirrors InMemoryStore). The
    # raw fsa_ credential is returned exactly once; only the sha256 hash
    # is stored. Cred lookup matches active accounts only.
    # ------------------------------------------------------------------

    async def create_service_account(
        self, tenant_id: str, name: str, scopes: list[str], created_by: str | None
    ) -> tuple[str, dict[str, Any]]:
        import secrets as _s

        from fusion_identity.store import sha256_hash

        raw = "fsa_" + _s.token_urlsafe(32)
        account_id = "sac_" + _s.token_hex(6)
        row = await self.fetchrow(
            "INSERT INTO service_accounts(account_id, tenant_id, name, scopes, "
            "cred_hash, prefix, created_by) "
            "VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7) RETURNING *",
            account_id,
            tenant_id,
            name,
            json.dumps(scopes),
            sha256_hash(raw),
            raw[:8] + "****",
            created_by,
        )
        logger.info(
            "create_service_account: %s tenant=%s name=%s scopes=%s",
            account_id,
            tenant_id,
            name,
            scopes,
        )
        # asyncpg returns jsonb as a raw string — decode like api_keys scopes.
        return raw, _decode_scopes(row)

    async def get_service_account(self, account_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow("SELECT * FROM service_accounts WHERE account_id=$1", account_id)
        return _decode_scopes(row) if row else None

    async def list_service_accounts(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT account_id, tenant_id, name, scopes, prefix, status, created_by, "
            "created_at, revoked_at, last_used_at FROM service_accounts "
            "WHERE tenant_id=$1 ORDER BY created_at DESC",
            tenant_id,
        )
        return [_decode_scopes(r) for r in rows]

    async def revoke_service_account(self, account_id: str) -> bool:
        val = await self.fetchval(
            "UPDATE service_accounts SET status='revoked', revoked_at=now() "
            "WHERE account_id=$1 AND status='active' RETURNING account_id",
            account_id,
        )
        return val is not None

    async def get_service_account_by_cred(self, cred_hash: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "UPDATE service_accounts SET last_used_at=now() "
            "WHERE cred_hash=$1 AND status='active' RETURNING *",
            cred_hash,
        )
        return _decode_scopes(row) if row else None

    async def get_service_account_by_name(self, tenant_id: str, name: str) -> dict[str, Any] | None:
        # Issue #125: name-based lookup for the token-resolve plane
        # (`identity://<tenant>/<token-name>`). Duplicate names resolve to the
        # most recently created account (no unique constraint on name).
        row = await self.fetchrow(
            "UPDATE service_accounts SET last_used_at=now() "
            "WHERE account_id = (SELECT account_id FROM service_accounts "
            "WHERE tenant_id=$1 AND name=$2 AND status='active' "
            "ORDER BY created_at DESC LIMIT 1) RETURNING *",
            tenant_id,
            name,
        )
        return _decode_scopes(row) if row else None

    async def declare_ownership(
        self, tenant_id: str, resource_type: str, resource_ref: str, epoch: int
    ) -> dict[str, Any]:
        # Issue #137 (settlement P5): mirrors InMemoryStore.declare_ownership.
        # One transaction: floor check -> floor raise (GREATEST, never
        # decreases) -> resource upsert -> append-only declaration log. The
        # floor table is independent of the resource row.
        async with self._pool.acquire() as conn, conn.transaction():
            floor = await conn.fetchval(
                "SELECT floor_epoch FROM ownership_epoch_floor WHERE resource_ref=$1 FOR UPDATE",
                resource_ref,
            )
            floor = floor or 0
            if epoch <= floor:
                raise StoreConflict(f"epoch {epoch} at or below floor {floor}")
            await conn.execute(
                "INSERT INTO ownership_epoch_floor (resource_ref, floor_epoch, updated_at) "
                "VALUES ($1, $2, now()) "
                "ON CONFLICT (resource_ref) DO UPDATE SET "
                "floor_epoch = GREATEST(ownership_epoch_floor.floor_epoch, EXCLUDED.floor_epoch), "
                "updated_at = now()",
                resource_ref,
                epoch,
            )
            row = await conn.fetchrow(
                "INSERT INTO ownership_resources "
                "(resource_ref, resource_type, owner_tenant, epoch, updated_at) "
                "VALUES ($1, $2, $3, $4, now()) "
                "ON CONFLICT (resource_ref) DO UPDATE SET "
                "resource_type = EXCLUDED.resource_type, owner_tenant = EXCLUDED.owner_tenant, "
                "epoch = EXCLUDED.epoch, updated_at = now() "
                "RETURNING resource_ref, resource_type, owner_tenant, epoch, "
                "created_at, updated_at",
                resource_ref,
                resource_type,
                tenant_id,
                epoch,
            )
            await conn.execute(
                "INSERT INTO ownership_declarations "
                "(tenant_id, resource_type, resource_ref, epoch) VALUES ($1, $2, $3, $4)",
                tenant_id,
                resource_type,
                resource_ref,
                epoch,
            )
        logger.info(
            "ownership: declared tenant=%s %s ref=%s epoch=%d floor=%d",
            tenant_id,
            resource_type,
            resource_ref,
            epoch,
            epoch,
        )
        return {
            "resource_ref": row["resource_ref"],
            "resource_type": row["resource_type"],
            "owner_tenant": row["owner_tenant"],
            "epoch": row["epoch"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def get_ownership(self, resource_ref: str) -> dict[str, Any] | None:
        # Issue #137: current resource row plus the independent floor.
        row = await self.fetchrow(
            "SELECT r.resource_ref, r.resource_type, r.owner_tenant, r.epoch, "
            "COALESCE(f.floor_epoch, 0) AS floor "
            "FROM ownership_resources r "
            "LEFT JOIN ownership_epoch_floor f ON f.resource_ref = r.resource_ref "
            "WHERE r.resource_ref = $1",
            resource_ref,
        )
        return dict(row) if row else None

    async def get_ownership_floor(self, resource_ref: str) -> int:
        val = await self.fetchval(
            "SELECT floor_epoch FROM ownership_epoch_floor WHERE resource_ref=$1",
            resource_ref,
        )
        return val or 0

    async def issue_app_secret(
        self, app_id: str, grace_seconds: int
    ) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
        # Issue #28: mirrors InMemoryStore.issue_app_secret. The whole
        # demote-and-insert runs in one transaction; the unique index on
        # (app_id, version) turns a concurrent double-issue into StoreConflict.
        import secrets as _s

        from fusion_identity.store import sha256_hash

        raw = "fms_" + _s.token_urlsafe(32)
        secret_id = "sec_" + _s.token_hex(6)
        async with self._pool.acquire() as conn, conn.transaction():
            version = await conn.fetchval(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM app_secrets WHERE app_id=$1",
                app_id,
            )
            prev = await conn.fetchrow(
                "SELECT * FROM app_secrets WHERE app_id=$1 AND status='current'",
                app_id,
            )
            if prev is not None:
                await conn.execute(
                    "UPDATE app_secrets SET status='grace', "
                    "grace_until=now() + make_interval(secs => $2) "
                    "WHERE secret_id=$1",
                    prev["secret_id"],
                    grace_seconds,
                )
            try:
                row = await conn.fetchrow(
                    "INSERT INTO app_secrets"
                    "(secret_id, app_id, version, secret_hash, prefix, status) "
                    "VALUES ($1,$2,$3,$4,$5,'current') RETURNING *",
                    secret_id,
                    app_id,
                    version,
                    sha256_hash(raw),
                    raw[:8] + "****",
                )
            except asyncpg.UniqueViolationError as exc:
                raise StoreConflict(f"app secret version race for {app_id}") from exc
        rec = _decode_app_secret(row)
        prev_rec = _decode_app_secret(prev) if prev is not None else None
        if prev_rec is not None:
            # prev was fetched before the UPDATE, so reflect the demotion the
            # caller will see on the next list call.
            prev_rec["status"] = "grace"
            prev_rec["grace_until"] = time.time() + grace_seconds
        logger.info(
            "issue_app_secret: %s app=%s version=%s prev_demoted=%s",
            secret_id,
            app_id,
            rec["version"],
            prev_rec["version"] if prev_rec else None,
        )
        return raw, rec, prev_rec

    async def get_current_app_secret(self, app_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT * FROM app_secrets WHERE app_id=$1 AND status='current'",
            app_id,
        )
        return _decode_app_secret(row) if row else None

    async def has_app_secrets(self, app_id: str) -> bool:
        val = await self.fetchval("SELECT 1 FROM app_secrets WHERE app_id=$1 LIMIT 1", app_id)
        return val is not None

    async def list_app_secrets(self, app_id: str) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM app_secrets WHERE app_id=$1 ORDER BY version DESC",
            app_id,
        )
        out = []
        now = time.time()
        for row in rows:
            item = _decode_app_secret(row, strip_hash=True)
            if (
                item["status"] == "grace"
                and item["grace_until"] is not None
                and item["grace_until"] < now
            ):
                item["status"] = "expired"
            out.append(item)
        return out

    async def list_all_app_secrets(self) -> list[dict[str, Any]]:
        # Issue #35: mirrors InMemoryStore.list_all_app_secrets.
        rows = await self.fetch("SELECT * FROM app_secrets ORDER BY app_id, version DESC")
        out = []
        now = time.time()
        for row in rows:
            item = _decode_app_secret(row, strip_hash=True)
            if (
                item["status"] == "grace"
                and item["grace_until"] is not None
                and item["grace_until"] < now
            ):
                item["status"] = "expired"
            out.append(item)
        return out

    async def revoke_app_secret_version(self, app_id: str, version: int) -> dict[str, Any] | None:
        # Issue #35: mirrors InMemoryStore.revoke_app_secret_version. Single
        # UPDATE — durable revoked status, grace window cleared.
        row = await self.fetchrow(
            "UPDATE app_secrets SET status='revoked', grace_until=NULL "
            "WHERE app_id=$1 AND version=$2 RETURNING *",
            app_id,
            version,
        )
        if row is None:
            return None
        logger.info("revoke_app_secret_version: app=%s version=%s", app_id, version)
        return _decode_app_secret(row, strip_hash=True)

    async def get_member_summary(self, tenant_id: str) -> dict[str, Any]:
        # Issue #35: count-only aggregate, computed in SQL — no member rows
        # (usernames/emails) ever leave the store.
        rows = await self.fetch(
            "SELECT u.status AS status, m.role AS role, COUNT(*) AS n "
            "FROM tenant_members m JOIN users u ON u.user_id = m.user_id "
            "WHERE m.tenant_id=$1 GROUP BY u.status, m.role",
            tenant_id,
        )
        summary = {"total": 0, "active": 0, "disabled": 0, "locked": 0, "by_role": {}}
        for r in rows:
            n = int(r["n"])
            summary["total"] += n
            if r["status"] in summary:
                summary[r["status"]] += n
            else:
                logger.warning(
                    "get_member_summary: unknown user status=%s tenant=%s",
                    r["status"],
                    tenant_id,
                )
            summary["by_role"][r["role"]] = summary["by_role"].get(r["role"], 0) + n
        return summary

    async def get_idp_summary(self, tenant_id: str) -> dict[str, Any]:
        # Issue #35: mirrors InMemoryStore.get_idp_summary — capability state
        # only, client_secret_enc never selected.
        rows = await self.fetch(
            "SELECT type, auto_provision FROM identity_providers WHERE tenant_id=$1",
            tenant_id,
        )
        return {
            "configured": len(rows) > 0,
            "count": len(rows),
            "types": sorted({r["type"] for r in rows}),
            "auto_provision": any(r["auto_provision"] for r in rows),
        }

    async def put_app_credential(self, app_id: str, name: str, secret_enc: str) -> dict[str, Any]:
        # Issue #34: mirrors InMemoryStore.put_app_credential. Upsert on the
        # (app_id, name) PK — re-PUT is the operator-side rotation path for
        # third-party-issued SaaS keys.
        row = await self.fetchrow(
            "INSERT INTO app_credentials(app_id, name, secret_enc) "
            "VALUES ($1,$2,$3) "
            "ON CONFLICT (app_id, name) DO UPDATE "
            "SET secret_enc=EXCLUDED.secret_enc, updated_at=now() "
            "RETURNING *",
            app_id,
            name,
            secret_enc,
        )
        logger.info("put_app_credential: app=%s name=%s", app_id, name)
        return _decode_app_credential(row)

    async def get_app_credential(self, app_id: str, name: str) -> dict[str, Any] | None:
        # Issue #34: atomic fetch-and-count — the UPDATE doubles as the read.
        row = await self.fetchrow(
            "UPDATE app_credentials SET fetch_count=fetch_count+1, "
            "last_fetched_at=now() WHERE app_id=$1 AND name=$2 RETURNING *",
            app_id,
            name,
        )
        if row is None:
            return None
        logger.info(
            "get_app_credential: app=%s name=%s fetch_count=%s",
            app_id,
            name,
            row["fetch_count"],
        )
        return _decode_app_credential(row)

    async def get_quota(self, tenant_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow("SELECT * FROM quotas WHERE tenant_id=$1", tenant_id)
        return _decode_quota(row) if row else None

    async def put_quota(self, tenant_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = (
            "rpm",
            "tpm",
            "concurrent",
            "storage_mb",
            "allowed_models",
            "allowed_modules",
            "default_priority",
        )
        sets = ["updated_at=now()"]
        params: list[Any] = [tenant_id]
        idx = 2
        for k in allowed:
            if k in fields and fields[k] is not None:
                if k in ("allowed_models", "allowed_modules"):
                    sets.append(f"{k}=${idx}::jsonb")
                    params.append(json.dumps(fields[k]))
                else:
                    sets.append(f"{k}=${idx}")
                    params.append(fields[k])
                idx += 1
        sql = f"UPDATE quotas SET {', '.join(sets)} WHERE tenant_id=$1 RETURNING *"
        row = await self.fetchrow(sql, *params)
        return _decode_quota(row) if row else None

    # ------------------------------------------------------------------
    # Issue #14: provisioning plane — plan templates / idempotency / outbox
    # ------------------------------------------------------------------

    async def list_plan_templates(self) -> list[dict[str, Any]]:
        rows = await self.fetch("SELECT plan, quota, updated_at FROM plan_templates ORDER BY plan")
        return [
            {
                "plan": r["plan"],
                "quota": _decode_jsonb(r.get("quota")),
                "updated_at": _iso(r.get("updated_at")),
            }
            for r in rows
        ]

    async def get_plan_template(self, plan: str) -> dict[str, Any] | None:
        row = await self.fetchrow("SELECT quota FROM plan_templates WHERE plan=$1", plan)
        return _decode_jsonb(row.get("quota")) if row else None

    async def put_plan_template(self, plan: str, quota: dict[str, Any]) -> dict[str, Any]:
        from fusion_identity.store import StoreConflict, _valid_id

        if not _valid_id(plan):
            raise StoreConflict(f"invalid plan id {plan!r}")
        merged = dict(await self.get_plan_template(plan) or {})
        if not merged:
            from fusion_identity.store import DEFAULT_QUOTA

            merged = dict(DEFAULT_QUOTA)
        for k in (
            "rpm",
            "tpm",
            "concurrent",
            "storage_mb",
            "allowed_models",
            "allowed_modules",
            "default_priority",
        ):
            if k in quota and quota[k] is not None:
                merged[k] = quota[k]
        await self.execute(
            "INSERT INTO plan_templates(plan, quota, updated_at) VALUES ($1,$2::jsonb, now()) "
            "ON CONFLICT (plan) DO UPDATE SET quota=excluded.quota, updated_at=now()",
            plan,
            json.dumps(merged),
        )
        logger.info("put_plan_template: plan=%s", plan)
        return dict(merged)

    async def get_idempotency(self, idem_key: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT idem_key, endpoint, response, created_at FROM idempotency_keys "
            "WHERE idem_key=$1",
            idem_key,
        )
        if not row:
            return None
        out = dict(row)
        out["response"] = _decode_jsonb(row.get("response"))
        out["created_at"] = _iso(row.get("created_at"))
        return out

    async def put_idempotency(self, idem_key: str, endpoint: str, response: dict[str, Any]) -> None:
        await self.execute(
            "INSERT INTO idempotency_keys(idem_key, endpoint, response) VALUES ($1,$2,$3::jsonb) "
            "ON CONFLICT (idem_key) DO NOTHING",
            idem_key,
            endpoint,
            # PgStore rows carry datetime objects (created_at etc.); the
            # InMemory store does not serialize so this only surfaces on
            # Postgres. ISO-strings on replay are acceptable.
            json.dumps(response, default=str),
        )
        logger.info("put_idempotency: key=%s endpoint=%s", idem_key, endpoint)

    async def append_event(
        self, event_type: str, tenant_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        import secrets as _s

        event_id = "evt_" + _s.token_hex(8)
        row = await self.fetchrow(
            "INSERT INTO event_outbox(event_id, event_type, tenant_id, payload) "
            "VALUES ($1,$2,$3,$4::jsonb) RETURNING event_id, seq, event_type, tenant_id, "
            "payload, status, attempts, created_at, updated_at",
            event_id,
            event_type,
            tenant_id,
            json.dumps(payload),
        )
        logger.info("append_event: %s tenant=%s seq=%s", event_type, tenant_id, row["seq"])
        return _decode_event(row)

    async def list_events(self, cursor: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT event_id, seq, event_type, tenant_id, payload, status, attempts, "
            "created_at, updated_at FROM event_outbox WHERE seq > $1 ORDER BY seq LIMIT $2",
            cursor,
            limit,
        )
        return [_decode_event(r) for r in rows]

    async def pending_events(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT event_id, seq, event_type, tenant_id, payload, status, attempts, "
            "created_at, updated_at FROM event_outbox WHERE status='pending' "
            "ORDER BY seq LIMIT $1",
            limit,
        )
        return [_decode_event(r) for r in rows]

    async def mark_event(self, event_id: str, status: str, attempts: int | None = None) -> bool:
        if attempts is not None:
            val = await self.fetchval(
                "UPDATE event_outbox SET status=$2, attempts=$3, updated_at=now() "
                "WHERE event_id=$1 RETURNING event_id",
                event_id,
                status,
                attempts,
            )
        else:
            val = await self.fetchval(
                "UPDATE event_outbox SET status=$2, updated_at=now() "
                "WHERE event_id=$1 RETURNING event_id",
                event_id,
                status,
            )
        return val is not None

    async def create_department(
        self,
        tenant_id: str,
        name: str,
        *,
        parent_id: str | None = None,
        tool_allowlist: list[str] | None = None,
    ) -> dict[str, Any]:
        row = await self.fetchrow(
            """INSERT INTO departments (tenant_id, name, parent_id, tool_allowlist)
               VALUES ($1, $2, $3, $4::jsonb)
               RETURNING dept_id::text, tenant_id, name, parent_id,
                         tool_allowlist, created_at, updated_at""",
            tenant_id,
            name,
            parent_id,
            json.dumps(list(tool_allowlist or [])),
        )
        logger.info("create_department: %s tenant=%s", row["dept_id"], tenant_id)
        return dict(row)

    async def get_department(self, tenant_id: str, dept_id: str) -> dict[str, Any] | None:
        return await self.fetchrow(
            """SELECT dept_id::text, tenant_id, name, parent_id,
                      tool_allowlist, created_at, updated_at
               FROM departments WHERE tenant_id=$1 AND dept_id=$2""",
            tenant_id,
            dept_id,
        )

    async def list_departments(self, tenant_id: str) -> list[dict[str, Any]]:
        return await self.fetch(
            """SELECT dept_id::text, tenant_id, name, parent_id,
                      tool_allowlist, created_at, updated_at
               FROM departments WHERE tenant_id=$1 ORDER BY created_at""",
            tenant_id,
        )

    async def update_department(
        self, tenant_id: str, dept_id: str, **fields: Any
    ) -> dict[str, Any] | None:
        col_map = {"name": "name", "parent_id": "parent_id", "tool_allowlist": "tool_allowlist"}
        sets = ["updated_at=now()"]
        params: list[Any] = [tenant_id, dept_id]
        idx = 3
        for k, col in col_map.items():
            if k in fields and fields[k] is not None:
                if k == "tool_allowlist":
                    sets.append(f"{col}=${idx}::jsonb")
                    params.append(json.dumps(fields[k]))
                else:
                    sets.append(f"{col}=${idx}")
                    params.append(fields[k])
                idx += 1
        sql = (
            f"UPDATE departments SET {', '.join(sets)} "
            f"WHERE tenant_id=$1 AND dept_id=$2::uuid "
            f"RETURNING dept_id::text, tenant_id, name, parent_id, "
            f"tool_allowlist, created_at, updated_at"
        )
        row = await self.fetchrow(sql, *params)
        return dict(row) if row else None

    async def delete_department(self, tenant_id: str, dept_id: str) -> bool:
        n = await self.fetchval(
            "DELETE FROM departments WHERE tenant_id=$1 AND dept_id=$2::uuid", tenant_id, dept_id
        )
        if n:
            logger.info("delete_department: %s tenant=%s", dept_id, tenant_id)
        return bool(n)

    async def is_valid_role(self, tenant_id: str, role: str) -> bool:
        from fusion_identity.store import ROLES_SEED

        if role in ROLES_SEED:
            return True
        return (
            await self.fetchval(
                "SELECT 1 FROM custom_roles WHERE tenant_id=$1 AND role_id=$2", tenant_id, role
            )
            is not None
        )

    async def get_role(self, tenant_id: str, role_id: str) -> dict[str, Any] | None:
        from fusion_identity.store import ROLES_SEED, WRITE_CLASSES

        if role_id in ROLES_SEED:
            return {
                "role_id": role_id,
                "tenant_id": tenant_id,
                "display_name": ROLES_SEED[role_id]["display_name"],
                "write_classes": list(WRITE_CLASSES[role_id]),
                "built_in": True,
                "menus": await self.get_role_menus(tenant_id, role_id),
            }
        row = await self.fetchrow(
            "SELECT role_id, tenant_id, display_name, write_classes, created_at, updated_at "
            "FROM custom_roles WHERE tenant_id=$1 AND role_id=$2",
            tenant_id,
            role_id,
        )
        if row is None:
            return None
        rec = _decode_json(row, "write_classes")
        rec["built_in"] = False
        rec["menus"] = await self.get_role_menus(tenant_id, role_id)
        return rec

    async def list_roles(self, tenant_id: str) -> list[dict[str, Any]]:
        from fusion_identity.store import ROLES_SEED

        roles = [await self.get_role(tenant_id, r) for r in ROLES_SEED]
        rows = await self.fetch(
            "SELECT role_id FROM custom_roles WHERE tenant_id=$1 ORDER BY created_at", tenant_id
        )
        roles += [await self.get_role(tenant_id, r["role_id"]) for r in rows]
        return roles

    async def create_custom_role(
        self,
        tenant_id: str,
        role_id: str,
        display_name: str,
        write_classes: list[str],
    ) -> dict[str, Any]:
        from fusion_identity.store import ROLES_SEED, _valid_id, _valid_write_classes

        if not _valid_id(role_id):
            raise StoreConflict(f"invalid role id {role_id!r}")
        if role_id in ROLES_SEED:
            raise StoreConflict(f"role {role_id} is built-in and immutable")
        if not _valid_write_classes(write_classes):
            raise StoreConflict("invalid write_classes")
        try:
            row = await self.fetchrow(
                "INSERT INTO custom_roles(role_id, tenant_id, display_name, write_classes) "
                "VALUES ($1,$2,$3,$4::jsonb) RETURNING role_id, tenant_id, display_name, "
                "write_classes, created_at, updated_at",
                role_id,
                tenant_id,
                display_name,
                json.dumps(list(write_classes)),
            )
        except asyncpg.UniqueViolationError as exc:
            raise StoreConflict(f"role {role_id} exists") from exc
        logger.info("create_custom_role: role=%s tenant=%s", role_id, tenant_id)
        return dict(_decode_json(row, "write_classes"), built_in=False)

    async def update_custom_role(
        self,
        tenant_id: str,
        role_id: str,
        *,
        display_name: str | None = None,
        write_classes: list[str] | None = None,
    ) -> dict[str, Any] | None:
        from fusion_identity.store import ROLES_SEED, _valid_write_classes

        if role_id in ROLES_SEED:
            raise StoreConflict(f"role {role_id} is built-in and immutable")
        sets = ["updated_at=now()"]
        params: list[Any] = [tenant_id, role_id]
        idx = 3
        if display_name is not None:
            sets.append(f"display_name=${idx}")
            params.append(display_name)
            idx += 1
        if write_classes is not None:
            if not _valid_write_classes(write_classes):
                raise StoreConflict("invalid write_classes")
            sets.append(f"write_classes=${idx}::jsonb")
            params.append(json.dumps(list(write_classes)))
            idx += 1
        row = await self.fetchrow(
            f"UPDATE custom_roles SET {', '.join(sets)} WHERE tenant_id=$1 AND role_id=$2 "
            "RETURNING role_id, tenant_id, display_name, write_classes, created_at, updated_at",
            *params,
        )
        return dict(_decode_json(row, "write_classes"), built_in=False) if row else None

    async def delete_custom_role(self, tenant_id: str, role_id: str) -> bool:
        from fusion_identity.store import ROLES_SEED

        if role_id in ROLES_SEED:
            raise StoreConflict(f"role {role_id} is built-in and immutable")
        in_use = await self.count_members_by_role(tenant_id, role_id)
        if in_use:
            raise StoreConflict(f"role {role_id} still assigned to {in_use} member(s)")
        n = await self.fetchval(
            "DELETE FROM custom_roles WHERE tenant_id=$1 AND role_id=$2 RETURNING role_id",
            tenant_id,
            role_id,
        )
        if n:
            await self.fetchval(
                "DELETE FROM role_menu_matrix WHERE tenant_id=$1 AND role_id=$2",
                tenant_id,
                role_id,
            )
            logger.info("delete_custom_role: role=%s tenant=%s", role_id, tenant_id)
        return n is not None

    async def set_role_menus(self, tenant_id: str, role_id: str, menus: list[str]) -> list[str]:
        from fusion_identity.store import (
            DEFAULT_ROLE_MENUS,
            MAX_MENUS_PER_ROLE,
            _valid_id,
        )

        if not await self.is_valid_role(tenant_id, role_id):
            raise StoreConflict(f"unknown role {role_id}")
        if len(menus) > MAX_MENUS_PER_ROLE:
            raise StoreConflict(f"menu limit {MAX_MENUS_PER_ROLE} per role")
        known = set(await self.list_known_menus(tenant_id)) | {
            m for defaults in DEFAULT_ROLE_MENUS.values() for m in defaults
        }
        for m in menus:
            if not (isinstance(m, str) and _valid_id(m)):
                raise StoreConflict(f"invalid menu id {m!r}")
            if m not in known:
                raise StoreConflict(f"menu {m} not registered for tenant")
        await self.fetchval(
            "INSERT INTO role_menu_matrix(tenant_id, role_id, menus) VALUES ($1,$2,$3::jsonb) "
            "ON CONFLICT (tenant_id, role_id) DO UPDATE SET menus=$3::jsonb, updated_at=now()",
            tenant_id,
            role_id,
            json.dumps(list(dict.fromkeys(menus))),
        )
        logger.info("set_role_menus: role=%s tenant=%s menus=%d", role_id, tenant_id, len(menus))
        return list(dict.fromkeys(menus))

    async def get_role_menus(self, tenant_id: str, role_id: str) -> list[str]:
        from fusion_identity.store import DEFAULT_ROLE_MENUS

        val = await self.fetchval(
            "SELECT menus FROM role_menu_matrix WHERE tenant_id=$1 AND role_id=$2",
            tenant_id,
            role_id,
        )
        if val is not None:
            return json.loads(val) if isinstance(val, str) else list(val)
        return list(DEFAULT_ROLE_MENUS.get(role_id, []))

    async def reset_role_menus(self, tenant_id: str, role_id: str) -> list[str]:
        from fusion_identity.store import DEFAULT_ROLE_MENUS

        if not await self.is_valid_role(tenant_id, role_id):
            raise StoreConflict(f"unknown role {role_id}")
        await self.fetchval(
            "DELETE FROM role_menu_matrix WHERE tenant_id=$1 AND role_id=$2", tenant_id, role_id
        )
        logger.info("reset_role_menus: role=%s tenant=%s", role_id, tenant_id)
        return list(DEFAULT_ROLE_MENUS.get(role_id, []))

    async def add_known_menus(self, tenant_id: str, menus: list[str]) -> list[str]:
        from fusion_identity.store import MAX_MENUS_PER_TENANT, _valid_id

        if len(menus) > MAX_MENUS_PER_TENANT:
            raise StoreConflict(f"menu limit {MAX_MENUS_PER_TENANT} per tenant")
        for m in menus:
            if not (isinstance(m, str) and _valid_id(m)):
                raise StoreConflict(f"invalid menu id {m!r}")
        for m in dict.fromkeys(menus):
            await self.fetchval(
                "INSERT INTO known_menus(tenant_id, menu) VALUES ($1,$2) "
                "ON CONFLICT (tenant_id, menu) DO NOTHING",
                tenant_id,
                m,
            )
        return await self.list_known_menus(tenant_id)

    async def list_known_menus(self, tenant_id: str) -> list[str]:
        rows = await self.fetch(
            "SELECT menu FROM known_menus WHERE tenant_id=$1 ORDER BY created_at", tenant_id
        )
        return [r["menu"] for r in rows]

    async def append_audit(
        self,
        tenant_id: str,
        user_id: str | None,
        jti: str | None,
        role: str | None,
        action: str,
        resource: str | None,
        detail: Any,
    ) -> dict[str, Any]:
        from fusion_identity.store import _audit_fields, _chain_hash

        # F10: serialize per-tenant append under a transaction + advisory lock so
        # concurrent appends read the same prev_hash and chain without forking.
        async with self._pool.acquire() as conn, conn.transaction():
            await self._set_guc(conn)
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", tenant_id)
            prev = (
                await conn.fetchval(
                    "SELECT chain_hash FROM audit_log WHERE tenant_id=$1 "
                    "ORDER BY seq DESC LIMIT 1 FOR UPDATE",
                    tenant_id,
                )
                or "genesis"
            )
            seq = await conn.fetchval("SELECT nextval('audit_seq_seq')")
            # F11: round ts to microsecond precision so TIMESTAMPTZ storage and the
            # float re-read in verify_audit_chain produce identical _chain_hash input.
            ts = round(time.time(), 6)
            fields = _audit_fields(tenant_id, user_id, jti, role, action, resource, detail, ts)
            chain = _chain_hash(prev, fields)
            row = await conn.fetchrow(
                "INSERT INTO audit_log(seq, tenant_id, user_id, jti, role, action, "
                "resource, detail, chain_hash, prev_hash, ts) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,to_timestamp($11)) RETURNING *",
                seq,
                tenant_id,
                user_id,
                jti,
                role,
                action,
                resource,
                json.dumps(detail, default=str),
                chain,
                prev,
                ts,
            )
            return dict(row)

    async def list_audit(
        self,
        tenant_id: str,
        *,
        limit: int = 100,
        since: float | None = None,
        until: float | None = None,
        cursor: int | None = None,
    ) -> list[dict[str, Any]]:
        conds = ["tenant_id=$1"]
        params: list[Any] = [tenant_id]
        idx = 2
        if since is not None:
            conds.append(f"ts >= to_timestamp(${idx})")
            params.append(since)
            idx += 1
        if until is not None:
            conds.append(f"ts <= to_timestamp(${idx})")
            params.append(until)
            idx += 1
        if cursor is not None:
            conds.append(f"id < ${idx}")
            params.append(cursor)
            idx += 1
        params.append(limit)
        # F19: DESC newest-first, id < cursor — align with InMemory (newest window).
        sql = f"SELECT * FROM audit_log WHERE {' AND '.join(conds)} ORDER BY id DESC LIMIT ${idx}"
        return await self.fetch(sql, *params)

    async def verify_audit_chain(self, tenant_id: str) -> dict[str, Any]:
        import hmac as _hmac

        from fusion_identity.store import _audit_fields, _chain_hash

        rows = await self.fetch(
            "SELECT * FROM audit_log WHERE tenant_id=$1 ORDER BY id ASC", tenant_id
        )
        prev = "genesis"
        for a in rows:
            # asyncpg returns jsonb as a raw string — chain was computed over
            # the dict at write time, so verify must decode detail back to a
            # dict or EVERY row mismatches (found live on prod, v0.2.49 drill).
            expected = _chain_hash(
                prev,
                _audit_fields(
                    a["tenant_id"],
                    a["user_id"],
                    a["jti"],
                    a["role"],
                    a["action"],
                    a["resource"],
                    _decode_jsonb(a["detail"]),
                    a["ts"].timestamp(),
                ),
            )
            if not _hmac.compare_digest(expected, a["chain_hash"]):
                return {"valid": False, "broken_at": a["id"]}
            prev = a["chain_hash"]
        return {"valid": True, "broken_at": None}

    async def revoke_jti(
        self,
        jti: str,
        *,
        tenant_id: str = "",
        user_id: str | None = None,
        reason: str = "admin_revoke",
        expires_at: float | None = None,
    ) -> None:
        await self.execute(
            "INSERT INTO revoked_jtis(jti, tenant_id, user_id, reason, expires_at) "
            "VALUES ($1,$2,$3,$4,to_timestamp($5)) ON CONFLICT (jti) DO NOTHING",
            jti,
            tenant_id,
            user_id,
            reason,
            expires_at or (time.time() + 86400),
        )

    async def is_jti_revoked(self, jti: str) -> bool:
        return await self.fetchval("SELECT EXISTS(SELECT 1 FROM revoked_jtis WHERE jti=$1)", jti)

    async def insert_refresh_token(
        self,
        jti: str,
        family_id: str,
        tenant_id: str,
        user_id: str,
        expires_at: float,
        replaced_by: str | None = None,
        status: str = "active",
    ) -> dict[str, Any]:
        return await self.fetchrow(
            "INSERT INTO refresh_tokens(jti, family_id, tenant_id, user_id, status, "
            "expires_at, replaced_by) "
            "VALUES ($1,$2,$3,$4,$5,to_timestamp($6),$7) RETURNING *",
            jti,
            family_id,
            tenant_id,
            user_id,
            status,
            expires_at,
            replaced_by,
        )

    async def get_refresh_token(self, jti: str) -> dict[str, Any] | None:
        row = await self.fetchrow("SELECT * FROM refresh_tokens WHERE jti=$1", jti)
        if row:
            row = dict(row)
            if row.get("expires_at"):
                row["expires_at"] = row["expires_at"].timestamp()
        return row

    async def rotate_refresh_token(self, old_jti: str, new_jti: str) -> bool:
        val = await self.fetchval(
            "UPDATE refresh_tokens SET status='rotated', replaced_by=$2 "
            "WHERE jti=$1 AND status='active' RETURNING jti",
            old_jti,
            new_jti,
        )
        return val is not None

    async def revoke_refresh_family(self, family_id: str) -> int:
        return await self.fetchval(
            "WITH u AS (UPDATE refresh_tokens SET status='revoked' "
            "WHERE family_id=$1 AND status<>'revoked' RETURNING 1) "
            "SELECT COUNT(*) FROM u",
            family_id,
        )

    async def record_issued_jti(self, jti: str, tenant_id: str, user_id: str) -> None:
        # F4: persist the (tenant, user) an access-token jti was issued to so
        # /revoke can assert ownership. ON CONFLICT refreshes expires_at in case
        # of a (vanishingly unlikely) jti collision.
        ttl_seconds = int(os.environ.get("FUSION_IDENTITY_JWT_TTL", "900"))
        await self.execute(
            "INSERT INTO issued_jtis (jti, tenant_id, user_id, expires_at) "
            "VALUES ($1,$2,$3, now() + ($4 || ' seconds')::interval) "
            "ON CONFLICT (jti) DO UPDATE SET expires_at = excluded.expires_at",
            jti,
            tenant_id,
            user_id,
            str(ttl_seconds),
        )

    async def get_jti_owner(self, jti: str) -> tuple[str, str | None] | None:
        # F4: resolve jti ownership from revoked_jtis, then issued_jtis (active
        # access tokens), then refresh_tokens.
        row = await self.fetchrow("SELECT tenant_id, user_id FROM revoked_jtis WHERE jti=$1", jti)
        if row and row.get("tenant_id"):
            return row["tenant_id"], row.get("user_id")
        row = await self.fetchrow("SELECT tenant_id, user_id FROM issued_jtis WHERE jti=$1", jti)
        if row:
            return row["tenant_id"], row.get("user_id")
        row = await self.fetchrow("SELECT tenant_id, user_id FROM refresh_tokens WHERE jti=$1", jti)
        if row:
            return row["tenant_id"], row.get("user_id")
        return None

    async def revoke_user_sessions(self, user_id: str) -> int:
        # L10: revoke all active refresh tokens for a user.
        return await self.fetchval(
            "WITH u AS (UPDATE refresh_tokens SET status='revoked' "
            "WHERE user_id=$1 AND status<>'revoked' RETURNING 1) "
            "SELECT COUNT(*) FROM u",
            user_id,
        )

    async def audit_for_user(self, user_id: str, limit: int = 500) -> list[dict[str, Any]]:
        # Issue #91: the user's own audit trail for the data export.
        rows = await self.fetch(
            "SELECT ts, action, detail FROM audit_log WHERE user_id=$1 ORDER BY id DESC LIMIT $2",
            user_id,
            limit,
        )
        return [dict(r) for r in rows]

    async def prune_expired_tokens(self, now: float) -> int:
        # Issue #91: retention sweep for token ledgers — dead refresh rows,
        # expired revoked-jti and issued-jti records.
        count = 0
        count += _deleted_rows(
            await self.execute(
                "DELETE FROM refresh_tokens WHERE status='revoked' OR expires_at <= $1",
                _ts_from_epoch(now),
            )
        )
        count += _deleted_rows(
            await self.execute(
                "DELETE FROM revoked_jtis WHERE expires_at <= $1", _ts_from_epoch(now)
            )
        )
        count += _deleted_rows(
            await self.execute(
                "DELETE FROM issued_jtis WHERE expires_at <= $1", _ts_from_epoch(now)
            )
        )
        if count:
            logger.info("prune_expired_tokens: pruned=%d", count)
        return count

    async def prune_audit(self, before_ts: float) -> int:
        # Issue #91: audit retention window — the per-tenant chain stays
        # internally consistent within the retained window (head pruning is
        # the documented retention policy).
        val = await self.execute("DELETE FROM audit_log WHERE ts < $1", _ts_from_epoch(before_ts))
        count = _deleted_rows(val)
        if count:
            logger.info("prune_audit: removed=%d", count)
        return count

    async def revoke_user_issued_jtis(
        self,
        user_id: str,
        tenant_id: str | None = None,
        reason: str = "user_deletion",
    ) -> int:
        # Issue #29: mirror of InMemoryStore.revoke_user_issued_jtis. One CTE
        # moves every unexpired issued jti onto the revocation ledger; ON
        # CONFLICT keeps it idempotent for a re-invoked deletion flow.
        return await self.fetchval(
            "WITH active AS ("
            "  SELECT jti, tenant_id, user_id, expires_at FROM issued_jtis"
            "  WHERE user_id=$1 AND ($2::text IS NULL OR tenant_id=$2)"
            "    AND expires_at > now()"
            "), ins AS ("
            "  INSERT INTO revoked_jtis(jti, tenant_id, user_id, reason, expires_at)"
            "  SELECT jti, tenant_id, user_id, $3, expires_at FROM active"
            "  ON CONFLICT (jti) DO NOTHING"
            "  RETURNING 1"
            ") SELECT COUNT(*) FROM ins",
            user_id,
            tenant_id,
            reason,
        )

    async def record_usage(
        self,
        tenant_id: str,
        user_id: str | None,
        metric: str,
        value: int,
        source: str,
        model: str | None = None,
    ) -> dict[str, Any]:
        await self.execute(
            "INSERT INTO usage_ledger"
            "(tenant_id, user_id, metric, value, source, model, bucket_hour) "
            "VALUES ($1,$2,$3,$4,$5,$6, date_trunc('hour', now())) "
            "ON CONFLICT (tenant_id, bucket_hour, metric, source, model) "
            "DO UPDATE SET value=usage_ledger.value+EXCLUDED.value",
            tenant_id,
            user_id,
            metric,
            value,
            source,
            model,
        )
        return {"tenant_id": tenant_id, "metric": metric, "value": value, "source": source}

    async def aggregate_usage(
        self,
        tenant_id: str,
        since: float | None = None,
        until: float | None = None,
        metric: str | None = None,
    ) -> list[dict[str, Any]]:
        conds = ["tenant_id=$1"]
        params: list[Any] = [tenant_id]
        idx = 2
        if since is not None:
            conds.append(f"bucket_hour >= to_timestamp(${idx})")
            params.append(since)
            idx += 1
        if until is not None:
            conds.append(f"bucket_hour <= to_timestamp(${idx})")
            params.append(until)
            idx += 1
        if metric is not None:
            conds.append(f"metric=${idx}")
            params.append(metric)
            idx += 1
        return await self.fetch(
            f"SELECT tenant_id, bucket_hour, metric, source, sum(value) as value "
            f"FROM usage_ledger WHERE {' AND '.join(conds)} "
            "GROUP BY tenant_id, bucket_hour, metric, source "
            "ORDER BY bucket_hour ASC",
            *params,
        )

    async def usage_summary(
        self,
        tenant_id: str,
        *,
        since: float | None = None,
        until: float | None = None,
    ) -> dict[str, Any]:
        # Issue #10: aggregated usage report (totals per metric/source/model).
        conds = ["tenant_id=$1"]
        params: list[Any] = [tenant_id]
        idx = 2
        if since is not None:
            conds.append(f"bucket_hour >= to_timestamp(${idx})")
            params.append(since)
            idx += 1
        if until is not None:
            conds.append(f"bucket_hour <= to_timestamp(${idx})")
            params.append(until)
            idx += 1
        rows = await self.fetch(
            f"SELECT metric, source, model, sum(value) AS value, "
            f"sum(CASE WHEN bucket_hour IS NOT NULL THEN 1 ELSE 0 END) AS buckets "
            f"FROM usage_ledger WHERE {' AND '.join(conds)} "
            "GROUP BY metric, source, model",
            *params,
        )
        totals: dict[str, int] = {}
        by_source: dict[str, int] = {}
        by_model: dict[str, int] = {}
        events = 0
        for r in rows:
            value = int(r.get("value", 0))
            totals[r["metric"]] = totals.get(r["metric"], 0) + value
            src = r.get("source") or "unknown"
            by_source[src] = by_source.get(src, 0) + value
            model = r.get("model") or "unspecified"
            by_model[model] = by_model.get(model, 0) + value
            events += int(r.get("buckets", 0))
        return {
            "events": events,
            "totals": totals,
            "by_source": by_source,
            "by_model": by_model,
        }

    async def stats(self) -> dict[str, Any]:
        counts = {
            "tenants": "SELECT count(*) FROM tenants WHERE status <> 'deleted'",
            "users": "SELECT count(*) FROM users",
            "members": "SELECT count(*) FROM tenant_members",
            "api_keys": "SELECT count(*) FROM api_keys WHERE revoked_at IS NULL",
            "audit_records": "SELECT count(*) FROM audit_log",
            "revoked_jtis": "SELECT count(*) FROM revoked_jtis",
            "refresh_tokens": "SELECT count(*) FROM refresh_tokens WHERE status='active'",
            "idps": "SELECT count(*) FROM identity_providers",
            "mfa": "SELECT count(*) FROM user_mfa",
            # P1-5: dormant legacy-scrypt accounts (fixed salt). >0 → operator
            # force-resets; mechanism rehashes active ones on login.
            "legacy_scrypt_users": "SELECT count(*) FROM users WHERE password_algo='scrypt'",
        }
        out: dict[str, Any] = {}
        for key, sql in counts.items():
            out[key] = await self.fetchval(sql)
        return out

    async def create_idp(
        self,
        idp_id: str,
        tenant_id: str,
        *,
        type: str = "oidc",
        issuer_url: str | None = None,
        client_id: str | None = None,
        client_secret_enc: str | None = None,
        scopes: str | None = None,
        auto_provision: bool = False,
    ) -> dict[str, Any]:
        row = await self.fetchrow(
            """INSERT INTO identity_providers
               (idp_id, tenant_id, type, issuer_url, client_id, client_secret_enc,
                scopes, auto_provision)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
               RETURNING *""",
            idp_id,
            tenant_id,
            type,
            issuer_url,
            client_id,
            client_secret_enc,
            scopes,
            auto_provision,
        )
        logger.info("create_idp: %s tenant=%s", idp_id, tenant_id)
        return dict(row)

    async def get_idp(self, idp_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow("SELECT * FROM identity_providers WHERE idp_id=$1", idp_id)
        return dict(row) if row else None

    async def list_idps(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM identity_providers WHERE tenant_id=$1 ORDER BY created_at", tenant_id
        )
        return [dict(r) for r in rows]

    async def list_all_idps(self) -> list[dict[str, Any]]:
        # D2: cross-tenant KEK re-encrypt sweep. MUST run under the _system GUC
        # (the admin endpoint sets X-Tenant-Id: _system) or RLS fences out other
        # tenants' IdPs. Only rows with a stored secret need re-encryption.
        rows = await self.fetch(
            "SELECT * FROM identity_providers WHERE client_secret_enc IS NOT NULL "
            "ORDER BY created_at"
        )
        return [dict(r) for r in rows]

    async def delete_idp(self, idp_id: str) -> bool:
        status = await self.execute("DELETE FROM identity_providers WHERE idp_id=$1", idp_id)
        logger.info("delete_idp: %s status=%s", idp_id, status)
        return status.startswith("DELETE") and not status.endswith(" 0")

    async def update_idp(self, idp_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = (
            "type",
            "issuer_url",
            "client_id",
            "client_secret_enc",
            "scopes",
            "auto_provision",
        )
        sets: list[str] = []
        params: list[Any] = [idp_id]
        idx = 2
        for k in allowed:
            if k in fields and fields[k] is not None:
                sets.append(f"{k}=${idx}")
                params.append(fields[k])
                idx += 1
        if not sets:
            return await self.get_idp(idp_id)
        sql = f"UPDATE identity_providers SET {', '.join(sets)} WHERE idp_id=$1 RETURNING *"
        row = await self.fetchrow(sql, *params)
        return dict(row) if row else None

    async def upsert_mfa(
        self,
        user_id: str,
        method: str,
        *,
        secret_enc: str,
        enabled: bool = True,
    ) -> dict[str, Any]:
        row = await self.fetchrow(
            """INSERT INTO user_mfa (user_id, method, secret_enc, enabled)
               VALUES ($1,$2,$3,$4)
               ON CONFLICT (user_id, method)
               DO UPDATE SET secret_enc=EXCLUDED.secret_enc, enabled=EXCLUDED.enabled
               RETURNING *""",
            user_id,
            method,
            secret_enc,
            enabled,
        )
        logger.info("upsert_mfa: user=%s method=%s", user_id, method)
        return dict(row)

    async def get_mfa(self, user_id: str, method: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT * FROM user_mfa WHERE user_id=$1 AND method=$2", user_id, method
        )
        return dict(row) if row else None

    async def list_mfa(self, user_id: str) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM user_mfa WHERE user_id=$1 ORDER BY enrolled_at", user_id
        )
        return [dict(r) for r in rows]

    async def list_all_mfa(self) -> list[dict[str, Any]]:
        # D2: KEK re-encrypt sweep. user_mfa is not tenant-scoped (no RLS), so
        # the _system context is not required, but the sweep is still gated by
        # the service-token admin endpoint.
        rows = await self.fetch("SELECT * FROM user_mfa ORDER BY enrolled_at")
        return [dict(r) for r in rows]

    async def delete_mfa(self, user_id: str, method: str) -> bool:
        # F19: DELETE with RETURNING; plain fetchval returns None always.
        val = await self.fetchval(
            "DELETE FROM user_mfa WHERE user_id=$1 AND method=$2 RETURNING user_id",
            user_id,
            method,
        )
        return val is not None

    async def log_lease(
        self, tenant_id: str, lease_id: str, action: str, reason: str | None = None
    ) -> None:
        await self.execute(
            "INSERT INTO lease_log(tenant_id, lease_id, action, reason) VALUES ($1,$2,$3,$4)",
            tenant_id,
            lease_id,
            action,
            reason,
        )
        logger.debug("log_lease: tenant=%s lease=%s action=%s", tenant_id, lease_id, action)

    async def create_conversation(
        self, tenant_id: str, conv_id: str, scope: str, ref: str, subject: str, created_by: str
    ) -> dict[str, Any]:
        # Issue #109: tenant-scoped messaging threads (factory ticket flow).
        row = await self.fetchrow(
            "INSERT INTO conversations(id, tenant_id, scope, ref, subject, created_by) "
            "VALUES ($1,$2,$3,$4,$5,$6) RETURNING *",
            conv_id,
            tenant_id,
            scope,
            ref,
            subject,
            created_by,
        )
        logger.info(
            "create_conversation: tenant=%s conv=%s scope=%s ref=%s", tenant_id, conv_id, scope, ref
        )
        return _norm_conv(row)

    async def get_conversation(self, tenant_id: str, conversation_id: str) -> dict[str, Any] | None:
        row = await self.fetchrow(
            "SELECT * FROM conversations WHERE id=$1 AND tenant_id=$2", conversation_id, tenant_id
        )
        return _norm_conv(row) if row else None

    async def list_conversations(
        self,
        tenant_id: str,
        created_by: str | None = None,
        viewer_id: str = "",
        viewer_username: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        # viewer_id drives the read markers; viewer_username excludes the
        # caller's own messages from the unread count.
        base = (
            "SELECT c.*, COALESCE(r.last_read_id, 0) AS last_read_id, "
            "(SELECT COUNT(*) FROM messages m WHERE m.conversation_id = c.id "
            " AND m.id > COALESCE(r.last_read_id, 0) AND m.sender <> $2) AS unread "
            "FROM conversations c "
            "LEFT JOIN conversation_reads r ON r.conversation_id = c.id AND r.user_id = $3 "
            "WHERE c.tenant_id = $1"
        )
        if created_by is not None:
            rows = await self.fetch(
                base + " AND c.created_by = $4 ORDER BY c.updated_at DESC LIMIT $5",
                tenant_id,
                viewer_username,
                viewer_id,
                created_by,
                limit,
            )
        else:
            rows = await self.fetch(
                base + " ORDER BY c.updated_at DESC LIMIT $4",
                tenant_id,
                viewer_username,
                viewer_id,
                limit,
            )
        return [_norm_conv(r) for r in rows]

    async def append_message(
        self, tenant_id: str, conversation_id: str, sender: str, sender_role: str, content: str
    ) -> dict[str, Any] | None:
        async with self._pool.acquire() as conn:
            await self._set_guc(conn)
            async with conn.transaction():
                row = await conn.fetchrow(
                    "INSERT INTO messages(conversation_id, tenant_id, sender, sender_role, "
                    "content) VALUES ($1,$2,$3,$4,$5) RETURNING *",
                    conversation_id,
                    tenant_id,
                    sender,
                    sender_role,
                    content,
                )
                if row is None:
                    return None
                await conn.execute(
                    "UPDATE conversations SET updated_at = now() WHERE id=$1 AND tenant_id=$2",
                    conversation_id,
                    tenant_id,
                )
        return _norm_msg(row)

    async def list_messages(
        self, tenant_id: str, conversation_id: str, after_id: int = 0, limit: int = 200
    ) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM messages WHERE conversation_id=$1 AND tenant_id=$2 AND id > $3 "
            "ORDER BY id LIMIT $4",
            conversation_id,
            tenant_id,
            after_id,
            limit,
        )
        return [_norm_msg(r) for r in rows]

    async def set_conversation(
        self,
        tenant_id: str,
        conversation_id: str,
        status: str | None = None,
        linked_issue_id: str | None = None,
    ) -> bool:
        sets: list[str] = []
        args: list[Any] = [conversation_id, tenant_id]
        n = 3
        if status is not None:
            sets.append(f"status = ${n}")
            args.append(status)
            n += 1
        if linked_issue_id is not None:
            sets.append(f"linked_issue_id = ${n}")
            args.append(linked_issue_id)
            n += 1
        if not sets:
            return False
        sets.append("updated_at = now()")
        val = await self.fetchval(
            f"UPDATE conversations SET {', '.join(sets)} WHERE id=$1 AND tenant_id=$2 RETURNING id",
            *args,
        )
        if val is not None:
            logger.info(
                "set_conversation: tenant=%s conv=%s status=%s issue=%s",
                tenant_id,
                conversation_id,
                status,
                linked_issue_id,
            )
        return val is not None

    async def mark_conversation_read(
        self, tenant_id: str, conversation_id: str, user_id: str, last_read_id: int
    ) -> None:
        await self.execute(
            "INSERT INTO conversation_reads(conversation_id, user_id, last_read_id) "
            "VALUES ($1,$2,$3) ON CONFLICT (conversation_id, user_id) "
            "DO UPDATE SET last_read_id = "
            "GREATEST(conversation_reads.last_read_id, EXCLUDED.last_read_id)",
            conversation_id,
            user_id,
            last_read_id,
        )

    async def list_lease_log(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = await self.fetch(
            "SELECT * FROM lease_log WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2",
            tenant_id,
            limit,
        )
        return [dict(r) for r in rows]


def _ts_from_epoch(epoch: float) -> Any:
    # Issue #39: unix-epoch float → tz-aware datetime for TIMESTAMPTZ params
    # (asyncpg rejects naive datetimes).
    from datetime import datetime

    return datetime.fromtimestamp(epoch, tz=UTC)


def _deleted_rows(status: str) -> int:
    # asyncpg execute() returns a PostgreSQL command tag ("DELETE 12") —
    # parse the affected-row count out of it.
    try:
        return int(str(status).rsplit(" ", 1)[-1])
    except ValueError:
        return 0


def _decode_app_secret(row: dict[str, Any], strip_hash: bool = False) -> dict[str, Any]:
    rec = dict(row)
    # Normalize TIMESTAMPTZ datetimes to unix-epoch floats so PgStore records
    # match InMemoryStore's shape (models declare created_at/grace_until as
    # float). Raw key material never leaves the store — hash only, and even
    # that is stripped for list responses.
    for key in ("created_at", "grace_until"):
        val = rec.get(key)
        rec[key] = val.timestamp() if hasattr(val, "timestamp") else val
    if strip_hash:
        rec.pop("secret_hash", None)
    return rec


def _decode_app_credential(row: dict[str, Any]) -> dict[str, Any]:
    # Issue #34: normalize TIMESTAMPTZ datetimes to unix-epoch floats so
    # PgStore records match InMemoryStore's shape. The ciphertext blob stays
    # opaque here — decryption happens in the route under the KEK.
    rec = dict(row)
    for key in ("created_at", "updated_at", "last_fetched_at"):
        val = rec.get(key)
        rec[key] = val.timestamp() if hasattr(val, "timestamp") else val
    return rec


def _decode_scopes(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    if isinstance(r.get("scopes"), str):
        r["scopes"] = json.loads(r["scopes"])
    return r


def _decode_json(row: dict[str, Any], key: str) -> dict[str, Any]:
    r = dict(row)
    if isinstance(r.get(key), str):
        r[key] = json.loads(r[key])
    return r


def _decode_quota(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    if isinstance(r.get("allowed_models"), str):
        r["allowed_models"] = json.loads(r["allowed_models"])
    if isinstance(r.get("allowed_modules"), str):
        r["allowed_modules"] = json.loads(r["allowed_modules"])
    return r


def _decode_jsonb(value: Any) -> Any:
    # asyncpg returns jsonb as str unless a codec is registered; decode both.
    if isinstance(value, str):
        return json.loads(value)
    return value


def _iso(value: Any) -> str | None:
    return value.isoformat() if hasattr(value, "isoformat") else value


def _decode_event(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    r["payload"] = _decode_jsonb(r.get("payload"))
    r["created_at"] = _iso(r.get("created_at"))
    r["updated_at"] = _iso(r.get("updated_at"))
    return r


def _epoch(value: Any) -> float:
    # #39/#40 class: PgStore TIMESTAMPTZ datetimes must normalize to epoch
    # floats to match the InMemory contract.
    if hasattr(value, "timestamp"):
        return value.timestamp()
    return float(value or 0.0)


def _norm_conv(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    r["created_at"] = _epoch(r.get("created_at"))
    r["updated_at"] = _epoch(r.get("updated_at"))
    return r


def _norm_msg(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    r["id"] = int(r.get("id") or 0)
    r["created_at"] = _epoch(r.get("created_at"))
    return r


def _safe_url(url: str) -> str:
    if "@" in url:
        scheme, rest = url.split("://", 1)
        host = rest.split("@", 1)[1]
        return f"{scheme}://***@{host}"
    return url
