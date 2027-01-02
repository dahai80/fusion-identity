from __future__ import annotations

import logging
import sys
from typing import Any

from fusion_core.http import create_app
from fusion_core.logging import setup_logging
from fusion_core.tenant import install_tenant_middleware

from fusion_identity.auth import AuthService, bootstrap
from fusion_identity.config import Settings, load_settings
from fusion_identity.store import InMemoryStore

logger = logging.getLogger(__name__)


async def _build_redis(settings: Settings) -> Any:
    # F13: when redis_url is set the operator intends the quota/concurrency
    # plane to be active. A connection failure must fail-closed (refuse to
    # start) rather than silently degrading to "no concurrency limits, no
    # quota cache". Only an explicitly unset redis_url is a valid opt-out.
    if not settings.redis_url:
        logger.info("build_app: redis disabled (FUSION_IDENTITY_REDIS_URL unset)")
        return None
    try:
        import redis.asyncio as aioredis

        client = aioredis.from_url(settings.redis_url, decode_responses=True)
        await client.ping()
        logger.info("build_app: redis connected url=%s", settings.redis_url)
        return client
    except Exception as exc:
        logger.error("build_app: redis connect failed (%s) — refusing to start", exc)
        raise RuntimeError(
            f"redis connect failed but FUSION_IDENTITY_REDIS_URL is set: {exc}"
        ) from exc


PREFIX_EXEMPT = ("/api/v1/auth/oidc/",)
SCIM_PREFIX = "/scim/v2/"
# Issue #109: messaging is user-scoped like the account plane — the shell
# sends NO X-Tenant-Id, tenant comes from the bearer token's tid claim.
MESSAGING_PREFIX = "/api/messaging/"


def _query_param(scope, name: str) -> str | None:
    qs = scope.get("query_string", b"")
    if not qs:
        return None
    from urllib.parse import parse_qs

    params = parse_qs(qs.decode("latin-1"))
    vals = params.get(name)
    return vals[0] if vals else None


def _bearer_claims(headers: list[tuple[bytes, bytes]]) -> dict[str, Any] | None:
    # Unverified local decode for context injection ONLY — the tenant
    # middleware still fully verifies the JWT afterwards; routes enforce
    # require_bearer. A missing/invalid token injects nothing, so the tenant
    # middleware 401s (fail-closed, red line #1).
    for k, v in headers:
        if k == b"authorization":
            scheme, _, token = v.decode("latin-1").partition(" ")
            if scheme.lower() != "bearer" or not token:
                return None
            try:
                from fusion_core.tenant.jwt_utils import decode_jwt_claims

                return decode_jwt_claims(token)
            except Exception:
                return None
    return None


class _OidcContextMiddleware:
    def __init__(self, app) -> None:
        self._app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path") or ""
            headers = list(scope.get("headers") or [])
            changed = False
            if path.startswith(PREFIX_EXEMPT):
                if not any(k == b"x-tenant-id" for k, _ in headers):
                    headers.append((b"x-tenant-id", b"oidc"))
                    changed = True
            elif path.startswith(SCIM_PREFIX) and not any(k == b"x-tenant-id" for k, _ in headers):
                tid = _query_param(scope, "tenantId")
                if tid:
                    headers.append((b"x-tenant-id", tid.encode("latin-1")))
                    changed = True
            elif path.startswith(MESSAGING_PREFIX) and not any(
                k == b"x-tenant-id" for k, _ in headers
            ):
                claims = _bearer_claims(headers)
                tid = str(claims.get("tid") or "") if claims else ""
                if tid:
                    headers.append((b"x-tenant-id", tid.encode("latin-1")))
                    changed = True
            if changed:
                scope["headers"] = headers
        await self._app(scope, receive, send)


class _SecurityHeadersMiddleware:
    # P1-6: attach baseline security response headers to every HTTP response.
    # No X-Content-Type-Options/ nosniff on the HTML /docs routes left a
    # content-sniffing surface; HSTS + X-Frame-Options harden the service
    # regardless of upstream proxy. This is ASGI, not a FastAPI BaseHTTPMiddleware,
    # to avoid the known request-body buffering overhead.
    def __init__(self, app) -> None:
        self._app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        async def _send(message):
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                for name, val in (
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
                    (b"x-xss-protection", b"0"),
                    (b"referrer-policy", b"no-referrer"),
                ):
                    if not any(k.lower() == name for k, _ in headers):
                        headers.append((name, val))
                message = {**message, "headers": headers}
            await send(message)

        await self._app(scope, receive, _send)


TENANT_EXEMPT = frozenset(
    {
        "/health",
        "/ready",
        "/docs",
        "/openapi.json",
        "/redoc",
        "/.well-known/jwks.json",
        "/.well-known/jwks/rotate",
        "/metrics",
        "/api/v1/auth/login",
        # Principal checks its own access bearer and derives the tenant from it.
        "/api/v1/auth/principal",
        "/api/v1/auth/verify",
        "/api/v1/auth/refresh",
        "/api/v1/auth/introspect",
        "/api/v1/auth/ticket/exchange",
        "/api/v1/auth/ticket/service",
        "/api/v1/auth/service-accounts/token",
        # Issue #125: token brokering — the target tenant comes from the
        # identity:// URI, not an X-Tenant-Id header; caller auth is enforced
        # by the route itself (service token or tenant-matching bearer).
        "/api/v1/tokens/resolve",
        # Issue #137 (settlement P5): ownership authority plane — the target
        # tenant comes from the request body, not a header; caller auth is
        # the service token, enforced by require_service_token in the route.
        "/v1/ownership/declare",
        "/v1/ownership/get",
        "/api/v1/auth/session",
        "/api/v1/auth/session/verify",
        "/api/v1/auth/sessions",
        "/api/v1/auth/register",
        "/api/v1/auth/register-tenant",
        "/api/v1/auth/verify-email",
        "/api/v1/auth/verify-email/resend",
        "/api/v1/auth/password/forgot",
        "/api/v1/auth/password/reset",
        "/api/v1/auth/password/reset-request",
        # Issue #91: the account plane is user-scoped, not tenant-scoped —
        # bearer auth is enforced by the routes themselves (multi-tenant
        # users must not need an X-Tenant-Id here).
        "/api/v1/auth/account/delete",
        "/api/v1/auth/account/export",
        # Issue #101: user-scoped privacy surface (bearer enforced by route).
        "/api/v1/auth/settings",
        # gateway#779: personal access tokens are user-scoped (bearer enforced
        # by route); introspect authenticates with the service token.
        "/api/v1/personal-tokens",
        "/api/v1/personal-tokens/introspect",
        "/scim/v2/Users",
    }
)


def _build_store(settings: Settings) -> Any:
    url = settings.database_url
    # F14: when use_pgstore=True the operator intends production persistence.
    # A PgStore init failure must refuse to start, not silently fall back to
    # InMemoryStore (which would lose all tenant data on restart and has no
    # consistency across workers). Only use_pgstore=False opts into InMemory.
    if settings.use_pgstore and url:
        from fusion_identity.db import PgStore

        store = PgStore(url, pool_max=settings.db_pool_max)
        logger.info(
            "build_app: store=PgStore url=%s pool_max=%s (production)",
            _safe_url(url),
            settings.db_pool_max,
        )
        return store
    logger.warning("build_app: store=InMemoryStore (NOT for production)")
    return InMemoryStore()


def _build_auth_service(settings: Settings, store: Any) -> AuthService:
    key_ring: Any = None
    if settings.jwt_algorithm == "RS256":
        from fusion_identity.jwks import KeyRing

        key_ring = KeyRing.rs256(
            settings.jwt_private_key_pem,
            public_keys_pem=settings.jwt_public_keys,
            persist_path=settings.jwt_keyring_path,
        )
        logger.info("build_app: KeyRing RS256 kid=%s", key_ring.kid)
    return AuthService(
        store,
        signing_key=settings.jwt_signing_key,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        ttl=settings.jwt_ttl_seconds,
        refresh_ttl=settings.refresh_ttl_seconds,
        key_ring=key_ring,
        kek=settings.kek,
        kek_prev=settings.kek_prev,
        mfa_enforce_admin=settings.mfa_enforce_admin,
        email_verification_required=settings.email_verification_required,
        sso_ticket_ttl=settings.sso_ticket_ttl_seconds,
        service_account_ttl=settings.service_account_ttl_seconds,
    )


def _package_version() -> str:
    # Live-read the installed distribution version instead of a hardcoded
    # literal that drifts from pyproject.toml on every release.
    try:
        from importlib.metadata import version

        return version("fusion-identity")
    except Exception:
        logger.warning("build_app: fusion-identity metadata unavailable, fallback 0.0.0")
        return "0.0.0"


def build_app(settings: Settings, *, store: Any | None = None, run_bootstrap: bool = True) -> Any:
    setup_logging("fusion_identity", level=settings.log_level, json_format=settings.log_json)
    app = create_app(
        "fusion-identity",
        version=_package_version(),
        # Issue #103: /health is registered by routes/health.py instead — same
        # liveness shape plus the email delivery mode (monitoring alertable).
        enable_health=False,
    )
    app.state.settings = settings
    app.state.version = _package_version()
    app.state.store = store if store is not None else _build_store(settings)
    app.state.auth_service = _build_auth_service(settings, app.state.store)
    app.state.redis = None
    app.state.cache = None
    app.state.concurrency = None
    app.state.grpc_server = None

    from fusion_identity.routes.account import router as account_router
    from fusion_identity.routes.admin import router as admin_router
    from fusion_identity.routes.api_keys import router as api_keys_router
    from fusion_identity.routes.app_credentials import router as app_credentials_router
    from fusion_identity.routes.app_secrets import router as app_secrets_router
    from fusion_identity.routes.audit import router as audit_router
    from fusion_identity.routes.auth import router as auth_router
    from fusion_identity.routes.departments import router as departments_router
    from fusion_identity.routes.health import router as health_router
    from fusion_identity.routes.idps import router as idps_router
    from fusion_identity.routes.join import router as join_router
    from fusion_identity.routes.jwks import router as jwks_router
    from fusion_identity.routes.members import router as members_router
    from fusion_identity.routes.messaging import router as messaging_router
    from fusion_identity.routes.metrics import router as metrics_router
    from fusion_identity.routes.mfa import router as mfa_router
    from fusion_identity.routes.oidc import router as oidc_router
    from fusion_identity.routes.ownership import router as ownership_router
    from fusion_identity.routes.personal_tokens import admin_router as token_economy_admin_router
    from fusion_identity.routes.personal_tokens import router as personal_tokens_router
    from fusion_identity.routes.provisioning import router as provisioning_router
    from fusion_identity.routes.quotas import router as quotas_router
    from fusion_identity.routes.rbac import router as rbac_router
    from fusion_identity.routes.recharge import router as recharge_router
    from fusion_identity.routes.registration import router as registration_router
    from fusion_identity.routes.scim import router as scim_router
    from fusion_identity.routes.service_accounts import admin_router as sa_admin_router
    from fusion_identity.routes.service_accounts import auth_router as sa_auth_router
    from fusion_identity.routes.settings import router as settings_router
    from fusion_identity.routes.tenants import router as tenants_router
    from fusion_identity.routes.tokens import router as tokens_router
    from fusion_identity.routes.usage import router as usage_router

    app.include_router(auth_router)
    app.include_router(account_router)
    app.include_router(settings_router)
    app.include_router(health_router)
    app.include_router(tenants_router)
    app.include_router(tokens_router)
    app.include_router(members_router)
    app.include_router(api_keys_router)
    app.include_router(quotas_router)
    app.include_router(audit_router)
    app.include_router(departments_router)
    app.include_router(rbac_router)
    app.include_router(usage_router)
    app.include_router(metrics_router)
    app.include_router(jwks_router)
    app.include_router(idps_router)
    app.include_router(oidc_router)
    app.include_router(ownership_router)
    app.include_router(scim_router)
    app.include_router(mfa_router)
    app.include_router(admin_router)
    from fusion_identity.routes.admin import ops_router as admin_ops_router

    app.include_router(admin_ops_router)
    app.include_router(recharge_router)
    app.include_router(personal_tokens_router)
    app.include_router(token_economy_admin_router)
    app.include_router(sa_admin_router)
    app.include_router(sa_auth_router)
    app.include_router(app_secrets_router)
    app.include_router(app_credentials_router)
    app.include_router(provisioning_router)
    app.include_router(registration_router)
    app.include_router(join_router)
    app.include_router(messaging_router)
    app.state.webhook_worker = None
    app.state.retention_worker = None
    app.state.watchdog = None
    app.state.ops_emitter = None

    def _verify_jwt(token: str) -> dict[str, Any] | None:
        try:
            parts = token.split(".")
        except (AttributeError, ValueError):
            return None
        if len(parts) != 3:
            return None
        try:
            from fusion_core.tenant.jwt_utils import decode_jwt_claims

            return decode_jwt_claims(token)
        except Exception as exc:
            logger.debug("tenant middleware: non-jwt bearer skipped: %s", exc)
            return None

    install_tenant_middleware(
        app, exempt_paths=TENANT_EXEMPT, verify_jwt=_verify_jwt, require_jwt=False
    )
    app.add_middleware(_OidcContextMiddleware)
    app.add_middleware(_SecurityHeadersMiddleware)
    logger.info("build_app: tenant-identity service wired, port=%s", settings.port)

    @app.on_event("startup")
    async def _startup() -> None:
        await app.state.store.connect()
        if hasattr(app.state.store, "ensure_schema"):
            await app.state.store.ensure_schema()
        redis = await _build_redis(settings)
        app.state.redis = redis
        if redis is not None:
            from fusion_identity.cache import IdentityCache
            from fusion_identity.concurrency import ConcurrencyManager

            app.state.cache = IdentityCache(redis)
            app.state.concurrency = ConcurrencyManager(redis, settings.lease_ttl_seconds)
            await app.state.cache.init_scripts()
            await app.state.concurrency.init_scripts()
        if run_bootstrap:
            # F15: bootstrap establishes the first admin — a failure must
            # fail-closed (refuse to start), not be swallowed. A silently
            # started service with no admin locks operators out.
            await bootstrap(
                app.state.store,
                settings.bootstrap_admin_user,
                settings.bootstrap_admin_pass,
                settings.bootstrap_tenants,
            )
        # Issue #99 (flywheel Loop A): async ops-event emission into the
        # fusion_ops PG database. Best-effort telemetry — startup NEVER fails
        # because the ops plane is down; the emitter drops and counts under
        # backpressure instead of blocking the auth path.
        app.state.ops_emitter = None
        if settings.ops_dsn:
            try:
                from fusion_core.ops import OpsEmitter

                emitter = OpsEmitter(settings.ops_dsn, source="identity")
                await emitter.start()
                app.state.ops_emitter = emitter
                logger.info("build_app: ops emitter started (source=identity)")
            except Exception as exc:
                logger.error("build_app: ops emitter failed to start, ops events off (%s)", exc)
        if settings.grpc_port > 0 and app.state.concurrency is not None:
            try:
                from fusion_identity.grpc_server import serve as serve_grpc

                app.state.grpc_server = await serve_grpc(
                    app, host=settings.host, port=settings.grpc_port
                )
                logger.info("build_app: grpc listening on %s:%s", settings.host, settings.grpc_port)
            except Exception as exc:
                # P0-2: fail-closed — gRPC is the authorization control plane.
                # A swallowed start failure leaves HTTP healthy (200) while every
                # AuthorizeAndAcquire dead-ends, causing a silent gateway
                # meltdown. Re-raise so the service refuses to come up, consistent
                # with F13 (redis) / F14 (store) fail-closed semantics.
                logger.error("build_app: grpc start failed, aborting startup (%s)", exc)
                raise
        # Issue #14 (M-B): push plane — drain the event outbox to the signed
        # webhook endpoint when configured; without it consumers pull via
        # GET /api/v1/admin/events.
        if settings.webhook_url and settings.webhook_secret:
            from fusion_identity.events import WebhookWorker

            app.state.webhook_worker = WebhookWorker(
                app.state.store,
                settings.webhook_url,
                settings.webhook_secret,
                tick_seconds=settings.webhook_tick_seconds,
                max_attempts=settings.webhook_max_attempts,
            )
            app.state.webhook_worker.start()
            logger.info("build_app: webhook worker started url=%s", settings.webhook_url)
        # Issue #91: retention sweep — due account purges, token-ledger and
        # audit-log pruning. Runs in-process on a tick; all steps idempotent.
        if settings.retention_sweep_seconds > 0:
            from fusion_identity.retention import RetentionWorker

            app.state.retention_worker = RetentionWorker(
                app.state.store,
                audit_retention_months=settings.audit_retention_months,
                tick_seconds=settings.retention_sweep_seconds,
                emitter=app.state.ops_emitter,
            )
            app.state.retention_worker.start()
            logger.info(
                "build_app: retention worker started tick=%ss audit_months=%s",
                settings.retention_sweep_seconds,
                settings.audit_retention_months,
            )
        # Issue #64: stall watchdog — a threading.Timer OUTSIDE the event loop
        # probes /health so a stalled loop is at least observable (CRITICAL
        # log). Detection only; recovery is the operator's fusion-sv restart.
        if settings.stall_watchdog_seconds > 0:
            from fusion_identity.watchdog import StallWatchdog

            app.state.watchdog = StallWatchdog(
                settings.port,
                host=settings.host,
                interval=settings.stall_watchdog_seconds,
            )
            app.state.watchdog.start()

    @app.on_event("shutdown")
    async def _shutdown() -> None:
        if app.state.watchdog is not None:
            app.state.watchdog.stop()
            app.state.watchdog = None
        if app.state.ops_emitter is not None:
            try:
                await app.state.ops_emitter.stop()
            except Exception as exc:
                logger.warning("ops emitter stop: %s", exc)
            app.state.ops_emitter = None
        if app.state.webhook_worker is not None:
            try:
                await app.state.webhook_worker.stop()
            except Exception as exc:
                logger.warning("webhook worker stop: %s", exc)
            app.state.webhook_worker = None
        if app.state.retention_worker is not None:
            try:
                await app.state.retention_worker.stop()
            except Exception as exc:
                logger.warning("retention worker stop: %s", exc)
            app.state.retention_worker = None
        if app.state.grpc_server is not None:
            try:
                await app.state.grpc_server.stop(grace=2.0)
            except Exception as exc:
                logger.warning("grpc stop: %s", exc)
        if app.state.redis is not None:
            try:
                await app.state.redis.aclose()
            except Exception as exc:
                logger.warning("redis close: %s", exc)
        await app.state.store.close()

    return app


def main() -> None:
    # Homebrew formula test block (and operators) need a version probe that
    # does not boot the whole fail-closed settings/app stack.
    if "--version" in sys.argv or "-V" in sys.argv:
        print(f"fusion-identity {_package_version()}")
        return

    import uvicorn

    settings = load_settings()
    app = build_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level=settings.log_level.lower())


def _safe_url(url: str) -> str:
    if "@" in url:
        scheme, rest = url.split("://", 1)
        host = rest.split("@", 1)[1]
        return f"{scheme}://***@{host}"
    return url


if __name__ == "__main__":
    main()
