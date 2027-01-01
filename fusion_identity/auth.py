from __future__ import annotations

import contextlib
import hashlib
import logging
import secrets
import time
from typing import Any, Protocol

from fusion_identity.jwt_utils import (
    extract_bearer,
    issue_token,
    jwt_get_unverified_header,
    verify_token,
)
from fusion_identity.kdf import run_kdf
from fusion_identity.models import (
    LoginRequest,
    MfaStatusResponse,
    MfaVerifyRequest,
    PrincipalResponse,
    RefreshRequest,
    RevokeRequest,
    TokenResponse,
    VerifyRequest,
    VerifyResponse,
)
from fusion_identity.store import (
    LOCK_DURATION_SECONDS,
    LOCK_THRESHOLD,
    InMemoryStore,
    StoreConflict,
    hash_password,
    verify_password,
)

logger = logging.getLogger(__name__)

# L17: a real argon2id hash of a random dummy password, computed once at import
# so the unknown-username login path runs a comparable KDF (no timing side
# channel for username enumeration).
_DUMMY_HASH_V = hash_password("fusion-identity-dummy-non secret")[0]


class StoreProto(Protocol):
    async def get_user_by_username(self, username: str) -> dict[str, Any] | None: ...
    async def get_user(self, user_id: str) -> dict[str, Any] | None: ...
    async def get_user_status(self, user_id: str) -> str | None: ...
    async def update_user(self, user_id: str, **fields: Any) -> dict[str, Any] | None: ...
    async def get_tenant_status(self, tenant_id: str) -> str | None: ...
    async def get_member_role(self, tenant_id: str, user_id: str) -> str | None: ...
    async def memberships_for_user(self, user_id: str) -> list[dict[str, Any]]: ...
    async def create_sso_ticket(
        self, ticket_hash: str, user_id: str, tenant_id: str, expires_at: float
    ) -> None: ...
    async def consume_sso_ticket(self, ticket_hash: str) -> dict[str, Any] | None: ...
    async def is_valid_role(self, tenant_id: str, role: str) -> bool: ...
    async def get_role(self, tenant_id: str, role_id: str) -> dict[str, Any] | None: ...
    async def get_role_menus(self, tenant_id: str, role_id: str) -> list[str]: ...
    async def get_quota(self, tenant_id: str) -> dict[str, Any] | None: ...
    async def get_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None: ...
    async def is_jti_revoked(self, jti: str) -> bool: ...
    async def revoke_jti(
        self,
        jti: str,
        *,
        tenant_id: str = "",
        user_id: str | None = None,
        reason: str = "admin_revoke",
        expires_at: float | None = None,
    ) -> None: ...
    async def insert_refresh_token(
        self,
        jti: str,
        family_id: str,
        tenant_id: str,
        user_id: str,
        expires_at: float,
        replaced_by: str | None = None,
        status: str = "active",
    ) -> dict[str, Any]: ...
    async def get_refresh_token(self, jti: str) -> dict[str, Any] | None: ...
    async def rotate_refresh_token(self, old_jti: str, new_jti: str) -> bool: ...
    async def revoke_refresh_family(self, family_id: str) -> int: ...
    async def record_issued_jti(self, jti: str, tenant_id: str, user_id: str) -> None: ...
    async def get_jti_owner(self, jti: str) -> tuple[str, str | None] | None: ...
    async def revoke_user_sessions(self, user_id: str) -> int: ...
    async def revoke_user_issued_jtis(
        self,
        user_id: str,
        tenant_id: str | None = None,
        reason: str = "user_deletion",
    ) -> int: ...
    async def append_audit(
        self,
        tenant_id: str,
        user_id: str | None,
        jti: str | None,
        role: str | None,
        action: str,
        resource: str | None,
        detail: Any,
    ) -> dict[str, Any]: ...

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
    ) -> dict[str, Any]: ...

    async def get_idp(self, idp_id: str) -> dict[str, Any] | None: ...

    async def list_idps(self, tenant_id: str) -> list[dict[str, Any]]: ...

    async def list_all_idps(self) -> list[dict[str, Any]]: ...

    async def delete_idp(self, idp_id: str) -> bool: ...

    async def upsert_mfa(
        self,
        user_id: str,
        method: str,
        *,
        secret_enc: str,
        enabled: bool = True,
    ) -> dict[str, Any]: ...

    async def get_mfa(self, user_id: str, method: str) -> dict[str, Any] | None: ...

    async def list_mfa(self, user_id: str) -> list[dict[str, Any]]: ...

    async def list_all_mfa(self) -> list[dict[str, Any]]: ...

    async def delete_mfa(self, user_id: str, method: str) -> bool: ...


class AuthService:
    def __init__(
        self,
        store: StoreProto,
        *,
        signing_key: str,
        issuer: str,
        audience: str,
        ttl: int,
        refresh_ttl: int,
        key_ring: Any = None,
        kek: str | None = None,
        kek_prev: str | None = None,
        mfa_enforce_admin: bool = False,
        email_verification_required: bool = False,
        sso_ticket_ttl: int = 60,
        service_account_ttl: int = 900,
    ) -> None:
        self._store = store
        self._issuer = issuer
        self._audience = audience
        self._ttl = ttl
        self._refresh_ttl = refresh_ttl
        self._kek = kek or signing_key
        # D2: KEK rotation dual-window — old secrets still decrypt via kek_prev
        # until the re-encrypt sweep converts them to the current kek.
        self._kek_prev = kek_prev
        self._mfa_enforce_admin = mfa_enforce_admin
        # Issue #39: when True, a user with email_verified=False cannot log in
        # until the verification token is redeemed. Privileged creation paths
        # default users to verified, so this only gates public signups.
        self._email_verification_required = email_verification_required
        # Issue #48: one-time SSO ticket lifetime (fusion-site → shell handoff)
        self._sso_ticket_ttl = max(5, min(int(sso_ticket_ttl), 600))
        # Issue #76: service-account session token TTL (short — machines
        # re-exchange their credential instead of holding a long bearer).
        self._service_account_ttl = max(60, int(service_account_ttl))
        if key_ring is not None:
            self._key_ring = key_ring
        else:
            from fusion_identity.jwks import KeyRing

            self._key_ring = KeyRing.hs256(signing_key)
        # F17: do NOT snapshot signing_key/kid/algorithm here — read them live
        # from the key ring on every issue/verify so rotate() takes effect.

    def _signing_key(self) -> str:
        # F17: live read so rotate() changes the signing material immediately.
        return self._key_ring.signing_key()

    @property
    def _algorithm(self) -> str:
        # F17: live read — rotate() may switch algorithm (e.g. RS256 rotation).
        return self._key_ring.algorithm

    @property
    def _kid(self) -> str | None:
        # F17: live read of the current kid.
        return self._key_ring.kid

    def _verify(self, token: str, *, token_type: str | None = None) -> dict[str, Any]:
        try:
            header = jwt_get_unverified_header(token)
        except Exception:
            header = {}
        hk = header.get("kid")
        key = self._key_ring.verify_key_for(hk)
        algos = [self._algorithm] if self._algorithm != "HS256" else ["HS256"]
        return verify_token(
            token,
            key,
            self._issuer,
            self._audience,
            token_type=token_type,
            algorithms=algos,
            kid=hk,
        )

    async def _authorize(self, claims: dict[str, Any]) -> str:
        # L19/F6: single authorization predicate shared by verify/introspect/
        # refresh/resolve_bearer_claims. Fail-closed on revoked jti, tenant
        # status, user status (None == deleted == deny), and membership.
        jti = claims["jti"]
        if await self._store.is_jti_revoked(jti):
            logger.warning("_authorize: revoked jti=%s", jti)
            raise _unauthorized("revoked token")
        tenant_status = await self._store.get_tenant_status(claims["tid"])
        if tenant_status in (None, "disabled", "deleted"):
            logger.warning("_authorize: tenant=%s not active (%s)", claims["tid"], tenant_status)
            raise _unauthorized("tenant disabled")
        # Issue #76: service-account principals are not users — they carry no
        # user row, no membership and no human role. Validate the ACCOUNT
        # before the user checks (a sac_ sub has no users row).
        if claims.get("role") == "service":
            account = await self._store.get_service_account(claims["sub"])
            if account is None or account["status"] != "active":
                logger.warning("_authorize: service account=%s not active", claims["sub"])
                raise _unauthorized("service account revoked")
            claims["scope"] = list(account.get("scopes") or [])
            return "service"
        user_status = await self._store.get_user_status(claims["sub"])
        # F6: None (deleted user) must deny, not pass. Locked also denies.
        if user_status in (None, "disabled", "locked"):
            logger.warning("_authorize: user=%s status=%s — deny", claims["sub"], user_status)
            raise _unauthorized("account disabled")
        # Issue #91: pending self-service deletion denies the enforcement
        # plane too.
        if await self._store.pending_account_deletion(claims["sub"]) is not None:
            raise _unauthorized("account is scheduled for deletion")
        role = await self._store.get_member_role(claims["tid"], claims["sub"])
        if role is None:
            logger.warning(
                "_authorize: membership gone sub=%s tid=%s", claims["sub"], claims["tid"]
            )
            raise _unauthorized("membership revoked")
        if role != claims.get("role"):
            logger.warning(
                "_authorize: role drift token=%s db=%s sub=%s",
                claims.get("role"),
                role,
                claims["sub"],
            )
            claims["role"] = role
            claims["scope"] = _role_scopes(role)
        return role

    async def login(
        self, req: LoginRequest, *, skip_email_verification: bool = False
    ) -> TokenResponse:
        # Issue #47: tenant_id is optional — when omitted it is resolved from
        # the user's memberships AFTER the password check (never pre-auth, or
        # the ambiguity response would leak tenant membership by username).
        tenant_status = (
            await self._store.get_tenant_status(req.tenant_id) if req.tenant_id else "active"
        )
        if tenant_status in (None, "disabled", "deleted"):
            logger.warning("login: tenant=%s not active (%s)", req.tenant_id, tenant_status)
            raise _unauthorized("invalid credentials")
        user = await self._store.get_user_by_username(req.username)
        if user is None:
            # L17: run a dummy KDF so the unknown-username path takes roughly
            # the same time as the known-username path (no enumeration side channel).
            # Issue #64: argon2 is CPU-bound (64MB memory_cost) — offload to a
            # worker thread so the event loop keeps serving /health.
            await run_kdf(
                verify_password,
                req.password,
                password_hash_v=_DUMMY_HASH_V,
                password_hash="",
                salt="",
                algo="argon2id",
            )
            logger.warning("login: unknown username=%s tid=%s", req.username, req.tenant_id)
            raise _unauthorized("invalid credentials")
        if _is_locked(user):
            logger.warning(
                "login: user=%s locked until %s", user["user_id"], user.get("locked_until")
            )
            raise _locked()
        # L15: check user status BEFORE the expensive KDF so disabled accounts
        # fail fast instead of revealing the disabled state via timing.
        user_status = user.get("status", "active")
        if user_status in ("disabled", "locked"):
            logger.warning("login: user=%s status=%s", user["user_id"], user_status)
            raise _unauthorized("account disabled")
        # Issue #91: a pending self-service deletion disables the account for
        # the whole grace window (still reversible via the cancel endpoint).
        if await self._store.pending_account_deletion(user["user_id"]) is not None:
            logger.warning("login: user=%s pending deletion", user["user_id"])
            raise _unauthorized("account is scheduled for deletion")
        # Issue #39: email verification gate — checked after credentials so the
        # error state is unambiguous for the UI ("check your inbox"), but
        # before token issuance. 403 (not 401) so clients can distinguish
        # "bad credentials" from "verified account required". The skip flag is
        # internal-only: the register-tenant route uses it for the ONE
        # token issuance at signup (credentials were just presented in the
        # request itself); all later logins still go through the gate.
        from fastapi import HTTPException

        if (
            self._email_verification_required
            and not skip_email_verification
            and not user.get("email_verified", True)
        ):
            logger.warning("login: user=%s email not verified", user["user_id"])
            raise HTTPException(
                status_code=403,
                detail="email not verified — check your inbox for the verification link",
            )
        # Issue #64: argon2 off the event loop (CPU-bound, 64MB memory_cost).
        ok, needs_rehash = await run_kdf(
            verify_password,
            req.password,
            password_hash_v=user.get("password_hash_v", ""),
            password_hash=user.get("password_hash", ""),
            salt=user.get("salt", ""),
            algo=user.get("password_algo", "argon2id"),
        )
        if not ok:
            await self._record_failed_login(user, req.tenant_id)
            raise _unauthorized("invalid credentials")
        if needs_rehash:
            new_hash, new_salt, new_algo = await run_kdf(hash_password, req.password)
            await self._store.update_user(
                user["user_id"],
                password_hash_v=new_hash,
                salt=new_salt,
                password_algo=new_algo,
            )
            logger.info("login: rehashed user=%s algo=%s", user["user_id"], new_algo)
        # Issue #47: resolve the tenant from memberships when the request
        # omitted it. Single active membership → that tenant; multiple → 409
        # with display names (client re-prompts with a picker); none → the
        # same generic failure as bad credentials (no membership probing).
        tenant_id = req.tenant_id
        if not tenant_id:
            tenant_id = await self._resolve_login_tenant(user)
        role = await self._store.get_member_role(tenant_id, user["user_id"])
        if role is None:
            logger.warning("login: user=%s not member of tenant=%s", user["user_id"], tenant_id)
            raise _unauthorized("tenant_mismatch")
        mfa_rec = await self._store.get_mfa(user["user_id"], "totp")
        mfa_required = bool(mfa_rec and mfa_rec.get("enabled"))
        enforce = self._mfa_enforce_admin and role == "tenant_admin"
        if enforce and not mfa_required:
            logger.warning(
                "login: admin=%s mfa enforced but not enrolled (tid=%s)",
                user["user_id"],
                tenant_id,
            )
            raise _unauthorized("mfa enrollment required for admin")
        if mfa_required:
            if not req.mfa_code:
                logger.info("login: mfa required user=%s", user["user_id"])
                return TokenResponse(
                    access_token="",
                    refresh_token="",
                    expires_in=0,
                    mfa_required=True,
                )
            if not _verify_totp(mfa_rec, req.mfa_code, self._kek, self._kek_prev):
                logger.warning("login: mfa code rejected user=%s", user["user_id"])
                await self._record_failed_login(user, tenant_id)
                raise _unauthorized("invalid mfa code")
        await self._store.update_user(
            user["user_id"],
            failed_attempts=0,
            locked_until=None,
            last_login_at=time.time(),
        )
        return await self._issue_login_pair(user, tenant_id, role, req.username)

    async def _issue_login_pair(
        self,
        user: dict[str, Any],
        tenant_id: str,
        role: str,
        username: str,
        audit_action: str = "auth.login",
    ) -> TokenResponse:
        scopes = _role_scopes(role)
        access, jti = issue_token(
            sub=user["user_id"],
            tid=tenant_id,
            role=role,
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=self._ttl,
            token_type="access",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        # F4: record ownership so /revoke can bind the access jti to its tenant.
        await self._store.record_issued_jti(jti, tenant_id, user["user_id"])
        family_id = secrets.token_hex(8)
        refresh, rjti = issue_token(
            sub=user["user_id"],
            tid=tenant_id,
            role=role,
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=self._refresh_ttl,
            token_type="refresh",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        await self._store.insert_refresh_token(
            rjti,
            family_id,
            tenant_id,
            user["user_id"],
            expires_at=time.time() + self._refresh_ttl,
        )
        await self._store.append_audit(
            tenant_id,
            user["user_id"],
            jti,
            role,
            audit_action,
            "session",
            {"username": username},
        )
        return TokenResponse(
            access_token=access,
            refresh_token=refresh,
            expires_in=self._ttl,
            must_change_password=bool(user.get("must_change_password")),
        )

    async def _resolve_login_tenant(self, user: dict[str, Any]) -> str:
        from fastapi import HTTPException

        memberships = await self._store.memberships_for_user(user["user_id"])
        active: list[dict[str, Any]] = []
        for m in memberships:
            status = await self._store.get_tenant_status(m["tenant_id"])
            if status == "active":
                active.append(m)
        if not active:
            logger.warning(
                "login: user=%s has no active membership (tenant-less login)", user["user_id"]
            )
            raise _unauthorized("invalid credentials")
        if len(active) > 1:
            tenants = []
            for m in active:
                t = await self._store.get_tenant(m["tenant_id"])
                tenants.append(
                    {"tenant_id": m["tenant_id"], "display_name": (t or {}).get("display_name")}
                )
            logger.info(
                "login: user=%s ambiguous across %d tenants — picker required",
                user["user_id"],
                len(active),
            )
            raise HTTPException(
                status_code=409,
                detail={"error": "tenant_ambiguous", "tenants": tenants},
            )
        resolved = active[0]["tenant_id"]
        logger.info(
            "login: resolved tenant=%s for user=%s (tenant-less login)", resolved, user["user_id"]
        )
        return resolved

    async def issue_sso_ticket(self, user_id: str, tenant_id: str, role: str) -> dict[str, Any]:
        # Issue #48: one-time SSO ticket for fusion-site → web-shell handoff.
        # Only the sha256 hash is stored; the raw ticket is returned exactly
        # once and lives for sso_ticket_ttl seconds (clamped 5..600).
        raw = "fsso_" + secrets.token_urlsafe(32)
        ticket_hash = hashlib.sha256(raw.encode()).hexdigest()
        expires_at = time.time() + self._sso_ticket_ttl
        await self._store.create_sso_ticket(ticket_hash, user_id, tenant_id, expires_at)
        await self._store.append_audit(
            tenant_id, user_id, None, role, "auth.ticket_issued", "session", {}
        )
        logger.info(
            "sso ticket: issued user=%s tid=%s ttl=%d", user_id, tenant_id, self._sso_ticket_ttl
        )
        return {"ticket": raw, "expires_in": self._sso_ticket_ttl}

    async def issue_service_ticket(self, user_id: str, tenant_id: str) -> dict[str, Any]:
        # Issue #111: service-token ticket minting for a NAMED user. Closes
        # the gateway#715 local-password gap: a shell session that carries no
        # identity principal can be translated into a real user bearer via
        # the #48 exchange, without the gateway ever holding a password or a
        # signing key. Same single-use fsso_ machinery as issue_sso_ticket;
        # the difference is the actor (service credential, not the user's
        # own bearer) — so the audit action is distinct and grep-able:
        # auth.ticket_issued.service, role "service" marks the non-human
        # actor (same convention as messaging sender_role).
        # Fail-closed on the same predicate as exchange_sso_ticket: user
        # active, tenant active, membership present. Unknown user / no
        # membership → uniform 404 (service plane is operator-facing).
        from fastapi import HTTPException

        user = await self._store.get_user(user_id)
        if user is None or _is_locked(user) or user.get("status") in ("disabled", "locked"):
            logger.warning("service ticket: user=%s not issuable", user_id)
            raise HTTPException(status_code=404, detail="user not issuable")
        tenant_status = await self._store.get_tenant_status(tenant_id)
        if tenant_status != "active":
            logger.warning("service ticket: tenant=%s not active (%s)", tenant_id, tenant_status)
            raise HTTPException(status_code=404, detail="tenant not active")
        role = await self._store.get_member_role(tenant_id, user_id)
        if role is None:
            logger.warning("service ticket: user=%s not a member of tenant=%s", user_id, tenant_id)
            raise HTTPException(status_code=404, detail="user is not a member")
        raw = "fsso_" + secrets.token_urlsafe(32)
        ticket_hash = hashlib.sha256(raw.encode()).hexdigest()
        expires_at = time.time() + self._sso_ticket_ttl
        await self._store.create_sso_ticket(ticket_hash, user_id, tenant_id, expires_at)
        await self._store.append_audit(
            tenant_id, user_id, None, "service", "auth.ticket_issued.service", "session", {}
        )
        logger.info(
            "service ticket: issued user=%s tid=%s ttl=%d",
            user_id,
            tenant_id,
            self._sso_ticket_ttl,
        )
        return {"ticket": raw, "expires_in": self._sso_ticket_ttl}

    async def exchange_sso_ticket(self, ticket: str) -> TokenResponse:
        # Issue #48: exchange a one-time ticket for the standard token pair.
        # Atomic single-use consume; expired/replayed/unknown are uniform 401.
        ticket_hash = hashlib.sha256(ticket.encode()).hexdigest()
        rec = await self._store.consume_sso_ticket(ticket_hash)
        if rec is None:
            logger.warning("sso exchange: unknown/expired/replayed ticket rejected")
            raise _unauthorized("invalid ticket")
        user = await self._store.get_user(rec["user_id"])
        if user is None or _is_locked(user) or user.get("status") in ("disabled", "locked"):
            logger.warning("sso exchange: user=%s not exchangeable", rec["user_id"])
            raise _unauthorized("invalid ticket")
        tenant_status = await self._store.get_tenant_status(rec["tenant_id"])
        if tenant_status != "active":
            logger.warning(
                "sso exchange: tenant=%s not active (%s)", rec["tenant_id"], tenant_status
            )
            raise _unauthorized("invalid ticket")
        # Role is re-fetched from tenant_members (token role is advisory, L17).
        role = await self._store.get_member_role(rec["tenant_id"], rec["user_id"])
        if role is None:
            logger.warning(
                "sso exchange: user=%s no longer member of tenant=%s",
                rec["user_id"],
                rec["tenant_id"],
            )
            raise _unauthorized("invalid ticket")
        logger.info("sso exchange: ok user=%s tid=%s", rec["user_id"], rec["tenant_id"])
        return await self._issue_login_pair(
            user, rec["tenant_id"], role, user["username"], audit_action="auth.ticket_exchanged"
        )

    async def service_account_token(self, credential: str) -> dict[str, Any]:
        # Issue #76: headless machine login. Pre-provisioned `fsa_` credential
        # (sha256 at rest) exchanged for a short-TTL, tenant-pinned ACCESS-only
        # token with role "service" — no captcha, no refresh token (machines
        # re-exchange the credential), audited as a non-human session.
        cred_hash = hashlib.sha256(credential.encode()).hexdigest()
        account = await self._store.get_service_account_by_cred(cred_hash)
        if account is None:
            logger.warning("service account token: unknown/inactive credential rejected")
            raise _unauthorized("invalid credential")
        tenant_id = account["tenant_id"]
        tenant_status = await self._store.get_tenant_status(tenant_id)
        if tenant_status != "active":
            logger.warning(
                "service account token: tenant=%s not active (%s)", tenant_id, tenant_status
            )
            raise _unauthorized("invalid credential")
        return await self.mint_service_token(account)

    async def mint_service_token(
        self, account: dict[str, Any], audit_action: str = "svc.token_issued"
    ) -> dict[str, Any]:
        # Shared tail of the service-token plane (issue #125): credential
        # exchange (#76) and name-based resolution both land here — same
        # short TTL, same role "service", same jti ledger + audit chain.
        tenant_id = account["tenant_id"]
        scopes = list(account.get("scopes") or [])
        access, jti = issue_token(
            sub=account["account_id"],
            tid=tenant_id,
            role="service",
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=self._service_account_ttl,
            token_type="access",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        await self._store.record_issued_jti(jti, tenant_id, account["account_id"])
        await self._store.append_audit(
            tenant_id,
            account["account_id"],
            jti,
            "service",
            audit_action,
            "session",
            {"account": account["account_id"], "name": account["name"]},
        )
        logger.info(
            "service token minted: account=%s tid=%s ttl=%d scopes=%s action=%s",
            account["account_id"],
            tenant_id,
            self._service_account_ttl,
            scopes,
            audit_action,
        )
        return {
            "access_token": access,
            "token_type": "bearer",
            "expires_in": self._service_account_ttl,
            "scope": scopes,
        }

    async def verify(self, req: VerifyRequest) -> VerifyResponse:
        claims = self._verify(req.token, token_type="access")
        # L19/F6: shared authorization predicate (fail-closed on deleted user).
        await self._authorize(claims)
        tenant_status = await self._store.get_tenant_status(claims["tid"])
        quota = await self._store.get_quota(claims["tid"]) or {}
        # Issue #76: service principals have no role row — the account IS the
        # authorization surface (already re-validated inside _authorize).
        # Empty write classes + menus: read-only by construction.
        if claims.get("role") == "service":
            return VerifyResponse(
                tid=claims["tid"],
                role="service",
                scopes=list(claims.get("scope", [])),
                quota=quota,
                tenant_status=tenant_status or "active",
                write_classes=[],
                allowed_menus=[],
            )
        # Issue #12 (E5): the verify response is the enforcement surface —
        # role + write classes + allowed menus so the shell and gateway enforce
        # server-side, never client-only. A role that no longer resolves
        # (custom role deleted while a token was in flight) fails closed.
        role_rec = await self._store.get_role(claims["tid"], claims["role"])
        if role_rec is None:
            logger.warning(
                "verify: role=%s no longer resolvable tid=%s — deny", claims["role"], claims["tid"]
            )
            raise _unauthorized("role no longer resolvable")
        return VerifyResponse(
            tid=claims["tid"],
            role=claims["role"],
            scopes=list(claims.get("scope", [])),
            quota=quota,
            tenant_status=tenant_status or "active",
            write_classes=role_rec.get("write_classes", []),
            allowed_menus=role_rec.get("menus", []),
        )

    SESSION_DEFAULT_TTL = 43200
    SESSION_MAX_TTL = 86400

    async def issue_session_token(
        self,
        sub: str,
        *,
        tenant_id: str = "local",
        role: str = "member",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        # Issue #9 (Union Web R-2): gateway-issued browser session token for
        # single-tenant local mode. The "local" tenant is created idempotently
        # on first use; any other tenant must already exist and be active.
        ttl = ttl_seconds or self.SESSION_DEFAULT_TTL
        ttl = max(60, min(int(ttl), self.SESSION_MAX_TTL))
        tenant_status = await self._store.get_tenant_status(tenant_id)
        if tenant_status is None:
            if tenant_id != "local":
                logger.warning("issue_session_token: tenant=%s not found (fail-closed)", tenant_id)
                raise _unauthorized("tenant not found")
            with contextlib.suppress(StoreConflict):
                await self._store.create_tenant(tenant_id, "Local (single-tenant mode)")
                logger.info("issue_session_token: auto-created local tenant")
            tenant_status = await self._store.get_tenant_status(tenant_id)
        if tenant_status not in ("active",):
            logger.warning(
                "issue_session_token: tenant=%s not active (%s)", tenant_id, tenant_status
            )
            raise _unauthorized("tenant disabled")
        # Issue #12: role must resolve (built-in or per-tenant custom role).
        if not await self._store.is_valid_role(tenant_id, role):
            logger.warning("issue_session_token: invalid role=%s tid=%s", role, tenant_id)
            raise _unauthorized("invalid role")
        scopes = _role_scopes(role)
        access, jti = issue_token(
            sub=sub,
            tid=tenant_id,
            role=role,
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=ttl,
            token_type="session",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        await self._store.record_issued_jti(jti, tenant_id, sub)
        await self._store.append_audit(
            tenant_id,
            sub,
            jti,
            role,
            "auth.session_issue",
            "session",
            {"ttl_seconds": ttl, "issued_for": "gateway"},
        )
        logger.info("issue_session_token: sub=%s tid=%s ttl=%d jti=%s", sub, tenant_id, ttl, jti)
        return {"access_token": access, "jti": jti, "expires_in": ttl, "role": role}

    async def verify_session_token(self, token: str) -> dict[str, Any]:
        # Gateway-only validation (issue #9): cryptographic verify + jti
        # revocation + tenant status. No user/membership check — the browser
        # principal is synthetic in local mode and may not exist in
        # tenant_members; only trusted service callers reach this path.
        claims = self._verify(token, token_type="session")
        if await self._store.is_jti_revoked(claims["jti"]):
            logger.warning("verify_session_token: revoked jti=%s", claims["jti"])
            raise _unauthorized("revoked token")
        tenant_status = await self._store.get_tenant_status(claims["tid"])
        if tenant_status in (None, "disabled", "deleted"):
            logger.warning(
                "verify_session_token: tenant=%s not active (%s)", claims["tid"], tenant_status
            )
            raise _unauthorized("tenant disabled")
        logger.debug("verify_session_token: ok sub=%s tid=%s", claims["sub"], claims["tid"])
        return claims

    async def revoke_user_sessions_and_tokens(
        self, sub: str, tenant_id: str, reason: str = "user_deletion"
    ) -> dict[str, int]:
        # Issue #29: user-deletion flow for business apps. Account deletion must
        # invalidate credentials, not just delete rows (App Store requirement):
        # every unexpired issued jti (access + session tokens) goes onto the
        # revocation ledger so /verify and /session/verify reject them, and
        # every refresh-token family is revoked so nothing can be renewed.
        from fastapi import HTTPException

        tenant_status = await self._store.get_tenant_status(tenant_id)
        if tenant_status is None:
            logger.warning(
                "revoke_user_sessions_and_tokens: tenant=%s not found (fail-closed)", tenant_id
            )
            raise HTTPException(status_code=404, detail="tenant not found")
        revoked_jtis = await self._store.revoke_user_issued_jtis(
            sub, tenant_id=tenant_id, reason=reason
        )
        revoked_refresh = await self._store.revoke_user_sessions(sub)
        await self._store.append_audit(
            tenant_id,
            sub,
            None,
            "service",
            "auth.user_sessions_revoked",
            sub,
            {
                "revoked_access_jtis": revoked_jtis,
                "revoked_refresh_tokens": revoked_refresh,
                "reason": reason,
            },
        )
        logger.info(
            "revoke_user_sessions_and_tokens: sub=%s tid=%s jtis=%d refresh=%d reason=%s",
            sub,
            tenant_id,
            revoked_jtis,
            revoked_refresh,
            reason,
        )
        return {
            "revoked_access_jtis": revoked_jtis,
            "revoked_refresh_tokens": revoked_refresh,
        }

    async def introspect(self, token: str) -> dict[str, Any]:
        from fastapi import HTTPException

        from fusion_identity.jwt_utils import JwtError

        inactive = {"active": False}
        try:
            claims = self._verify(token, token_type="access")
        except JwtError as exc:
            logger.info("introspect: rejected: %s", exc)
            return inactive
        # L19/F6: shared authorization predicate. introspect returns inactive
        # (not 401) on any denial, so wrap _authorize's HTTPException.
        try:
            await self._authorize(claims)
        except HTTPException as exc:
            logger.info("introspect: inactive (%s): %s", exc.status_code, exc.detail)
            return inactive
        user = await self._store.get_user(claims["sub"])
        username = (user or {}).get("username")
        scopes = list(claims.get("scope", []))
        logger.info("introspect: active sub=%s tid=%s", claims["sub"], claims["tid"])
        return {
            "active": True,
            "scope": " ".join(scopes),
            "client_id": claims["tid"],
            "username": username,
            "sub": claims["sub"],
            "tenant_id": claims["tid"],
            "role": claims["role"],
            "token_type": "Bearer",
            "iat": claims.get("iat"),
            "exp": claims.get("exp"),
            "jti": claims["jti"],
            "iss": claims.get("iss"),
            "aud": claims.get("aud"),
        }

    async def refresh(self, req: RefreshRequest) -> TokenResponse:
        claims = self._verify(req.refresh_token, token_type="refresh")
        jti = claims["jti"]
        rt = await self._store.get_refresh_token(jti)
        if rt is None:
            logger.warning("refresh: unknown jti=%s", jti)
            raise _unauthorized("invalid refresh token")
        if rt["status"] == "revoked":
            raise _unauthorized("revoked refresh token")
        if rt["status"] == "rotated":
            logger.warning("refresh: reuse detected jti=%s family=%s", jti, rt["family_id"])
            await self._store.revoke_refresh_family(rt["family_id"])
            await self._store.append_audit(
                claims["tid"],
                claims["sub"],
                jti,
                None,
                "auth.refresh_reuse",
                "session",
                {"family_id": rt["family_id"]},
            )
            raise _unauthorized("refresh token reuse detected")
        tenant_status = await self._store.get_tenant_status(claims["tid"])
        if tenant_status in (None, "disabled", "deleted"):
            raise _unauthorized("tenant disabled")
        # L19/F6: shared authorization predicate (fail-closed on deleted user,
        # revoked jti, membership). refresh does not call _authorize directly
        # because the jti revocation check above is against the refresh-token
        # ledger, not the access-token revoked_jtis set — but user/tenant/
        # membership status must still be fail-closed here.
        user_status = await self._store.get_user_status(claims["sub"])
        if user_status in (None, "disabled", "locked"):
            raise _unauthorized("account disabled")
        # Issue #91: pending self-service deletion blocks refresh too.
        if await self._store.pending_account_deletion(claims["sub"]) is not None:
            raise _unauthorized("account is scheduled for deletion")
        role = await self._store.get_member_role(claims["tid"], claims["sub"])
        if role is None:
            raise _unauthorized("membership revoked")
        scopes = _role_scopes(role)
        new_family_id = rt["family_id"]
        new_refresh, nrjti = issue_token(
            sub=claims["sub"],
            tid=claims["tid"],
            role=role,
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=self._refresh_ttl,
            token_type="refresh",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        # Issue #112: the new refresh row MUST be inserted BEFORE the old one
        # is rotated — refresh_tokens.replaced_by has an FK to refresh_tokens
        # (jti), so rotating first violated the constraint on PG and 500'd
        # every rotation. The F7 CAS still gates the rotation: rotate_
        # refresh_token returns False if the old jti is no longer 'active'
        # (concurrent refresh won the race). On False, treat it as reuse: the
        # whole family is revoked — including the row just inserted, since it
        # carries the same family_id — so the reuse-detection guarantee holds.
        await self._store.insert_refresh_token(
            nrjti,
            new_family_id,
            claims["tid"],
            claims["sub"],
            expires_at=time.time() + self._refresh_ttl,
        )
        ok = await self._store.rotate_refresh_token(jti, nrjti)
        if not ok:
            logger.warning("refresh: CAS lost jti=%s family=%s — reuse path", jti, rt["family_id"])
            await self._store.revoke_refresh_family(rt["family_id"])
            await self._store.append_audit(
                claims["tid"],
                claims["sub"],
                jti,
                None,
                "auth.refresh_reuse",
                "session",
                {"family_id": rt["family_id"], "reason": "cas_lost"},
            )
            raise _unauthorized("refresh token reuse detected")
        access, ajti = issue_token(
            sub=claims["sub"],
            tid=claims["tid"],
            role=role,
            scopes=scopes,
            signing_key=self._signing_key(),
            issuer=self._issuer,
            audience=self._audience,
            ttl_seconds=self._ttl,
            token_type="access",
            algorithm=self._algorithm,
            kid=self._kid,
        )
        # F4: record ownership of the new access jti.
        await self._store.record_issued_jti(ajti, claims["tid"], claims["sub"])
        await self._store.append_audit(
            claims["tid"],
            claims["sub"],
            ajti,
            role,
            "auth.refresh",
            "session",
            {"rotated_from": jti},
        )
        return TokenResponse(access_token=access, refresh_token=new_refresh, expires_in=self._ttl)

    async def revoke(
        self, req: RevokeRequest, caller_tid: str, caller_uid: str | None
    ) -> dict[str, Any]:
        # F4: ownership — jti must belong to the caller's tenant. Without this,
        # a tenant_admin of A could revoke tokens issued to tenant B by guessing
        # or enumerating a jti. Cross-tenant revoke denied.
        owner = await self._store.get_jti_owner(req.jti)
        if owner is None:
            logger.warning("revoke: jti=%s has no known owner — denied", req.jti)
            raise _forbidden("jti does not belong to caller tenant")
        owner_tid, _owner_uid = owner
        if owner_tid != caller_tid:
            logger.warning(
                "revoke: cross-tenant denied jti=%s owner=%s caller=%s",
                req.jti,
                owner_tid,
                caller_tid,
            )
            raise _forbidden("jti does not belong to caller tenant")
        await self._store.revoke_jti(
            req.jti,
            tenant_id=caller_tid,
            user_id=caller_uid,
            reason="admin_revoke",
        )
        await self._store.append_audit(
            caller_tid, caller_uid, req.jti, None, "auth.revoke", "session", {"jti": req.jti}
        )
        return {"revoked": True, "jti": req.jti}

    async def logout(self, claims: dict[str, Any], refresh_token: str | None) -> dict[str, Any]:
        await self._store.revoke_jti(
            claims["jti"],
            tenant_id=claims["tid"],
            user_id=claims["sub"],
            reason="logout",
            expires_at=claims.get("exp", time.time()),
        )
        if refresh_token:
            # F18: only the decode step may be suppressed (a stale/invalid
            # refresh token on logout should not block the logout). Store
            # failures (get_refresh_token / revoke_refresh_family) must
            # propagate — swallowing them hides a broken store behind a
            # silent 200, violating fail-closed.
            rclaims = None
            with contextlib.suppress(Exception):
                rclaims = self._verify(refresh_token, token_type="refresh")
            if rclaims is not None:
                rt = await self._store.get_refresh_token(rclaims["jti"])
                if rt:
                    await self._store.revoke_refresh_family(rt["family_id"])
        await self._store.append_audit(
            claims["tid"],
            claims["sub"],
            claims["jti"],
            claims.get("role"),
            "auth.logout",
            "session",
            {},
        )
        return {"logged_out": True}

    async def change_password(
        self,
        user_id: str,
        old_password: str,
        new_password: str,
        *,
        tenant_id: str = "",
    ) -> dict[str, Any]:
        user = await self._store.get_user(user_id)
        if user is None:
            raise _unauthorized("user not found")
        # Issue #64: argon2 off the event loop (CPU-bound).
        ok, _ = await run_kdf(
            verify_password,
            old_password,
            password_hash_v=user.get("password_hash_v", ""),
            password_hash=user.get("password_hash", ""),
            salt=user.get("salt", ""),
            algo=user.get("password_algo", "argon2id"),
        )
        if not ok:
            # L11: a wrong old-password attempt is a login failure against this
            # account — record it so the lockout counter advances, instead of
            # silently 401-ing. This closes an account-takeover bypass where an
            # attacker could brute-force the old password via change_password
            # without tripping the lock.
            await self._record_failed_login(user, tenant_id)
            raise _unauthorized("invalid credentials")
        pw_hash, salt, algo = await run_kdf(hash_password, new_password)
        await self._store.update_user(
            user_id,
            password_hash_v=pw_hash,
            salt=salt,
            password_algo=algo,
            must_change_password=False,
        )
        # Issue #98: any password change invalidates an outstanding reset
        # token — a reset link emailed before the rotation must not keep
        # working afterwards.
        try:
            await self._store.clear_password_reset_token(user_id)
        except Exception:
            logger.exception("change_password: clear reset token failed user=%s", user_id)
        # L10: password change invalidates all existing sessions — revoke every
        # refresh token issued to this user so no old credential survives the
        # rotation. The current caller's access token expires on its own TTL.
        revoked = await self._store.revoke_user_sessions(user_id)
        logger.info("change_password: user=%s revoked_sessions=%s", user_id, revoked)
        await self._store.append_audit(
            tenant_id,
            user_id,
            None,
            None,
            "auth.password_change",
            "session",
            {"revoked_sessions": revoked},
        )
        return {"changed": True}

    async def enroll_mfa(self, user_id: str) -> dict[str, Any]:
        import pyotp

        from fusion_identity.crypto import encrypt_secret

        raw = pyotp.random_base32()
        # L12: a freshly generated TOTP secret must be enrolled disabled — the
        # factor is only active after verify_mfa proves the user can produce a
        # valid code. Storing enabled=True here would let an attacker lock the
        # real user out by enrolling a factor the user never validated, or skip
        # the verification step entirely.
        rec = await self._store.upsert_mfa(
            user_id, "totp", secret_enc=encrypt_secret(raw, self._kek), enabled=False
        )
        user = await self._store.get_user(user_id)
        label = (user or {}).get("username", user_id)
        uri = pyotp.TOTP(raw).provisioning_uri(name=label, issuer_name="fusion-identity")
        logger.warning("enroll_mfa: user=%s totp secret generated", user_id)
        return {"method": "totp", "secret": raw, "otpauth_uri": uri, "enabled": rec["enabled"]}

    async def verify_mfa(self, user_id: str, req: MfaVerifyRequest) -> MfaStatusResponse:
        import pyotp

        from fusion_identity.crypto import decrypt_secret

        rec = await self._store.get_mfa(user_id, req.method)
        if rec is None:
            raise _unauthorized("mfa not enrolled")
        raw = decrypt_secret(rec["secret_enc"], self._kek, self._kek_prev)
        if not pyotp.TOTP(raw).verify(req.code, valid_window=1):
            logger.warning("verify_mfa: bad code user=%s", user_id)
            raise _unauthorized("invalid mfa code")
        await self._store.upsert_mfa(
            user_id, req.method, secret_enc=rec["secret_enc"], enabled=True
        )
        logger.info("verify_mfa: enabled user=%s method=%s", user_id, req.method)
        return MfaStatusResponse(
            method=req.method, enabled=True, enrolled_at=rec.get("enrolled_at")
        )

    async def list_mfa(self, user_id: str) -> list[dict[str, Any]]:
        rows = await self._store.list_mfa(user_id)
        return [
            {"method": r["method"], "enabled": r["enabled"], "enrolled_at": r.get("enrolled_at")}
            for r in rows
        ]

    async def delete_mfa(self, user_id: str, method: str) -> bool:
        ok = await self._store.delete_mfa(user_id, method)
        logger.warning("delete_mfa: user=%s method=%s ok=%s", user_id, method, ok)
        return ok

    async def current_principal(self, auth_header: str) -> PrincipalResponse:
        claims = self._verify(extract_bearer(auth_header), token_type="access")
        sub, tid, jti = (claims[key] for key in ("sub", "tid", "jti"))
        signed_role = claims.get("role")
        signed_scopes = claims.get("scope")
        exp = claims["exp"]
        if not all(isinstance(value, str) and value for value in (sub, tid, jti, signed_role)):
            raise _unauthorized("invalid principal claims")
        if signed_role == "service":
            raise _unauthorized("human principal required")
        if (
            type(exp) is not int
            or not isinstance(signed_scopes, list)
            or not all(isinstance(scope, str) for scope in signed_scopes)
        ):
            raise _unauthorized("invalid principal claims")
        if await self._store.is_jti_revoked(jti):
            raise _unauthorized("revoked token")
        if await self._store.get_tenant_status(tid) != "active":
            raise _unauthorized("tenant inactive")
        if await self._store.get_user_status(sub) != "active":
            raise _unauthorized("account inactive")
        if await self._store.pending_account_deletion(sub) is not None:
            raise _unauthorized("account pending deletion")
        # Unlike the legacy bearer resolver, this contract never upgrades a token.
        role = await self._store.get_member_role(tid, sub)
        if role is None or role != signed_role:
            raise _unauthorized("membership missing or changed")
        if exp <= time.time():
            raise _unauthorized("expired token")
        return PrincipalResponse(
            tenant_id=tid,
            sub=sub,
            role=role,
            exp=exp,
            scopes=sorted(set(signed_scopes).intersection(_role_scopes(role))),
        )

    async def resolve_bearer_claims(self, auth_header: str) -> dict[str, Any]:
        from fusion_identity.jwt_utils import JwtError, extract_bearer

        try:
            token = extract_bearer(auth_header)
            claims = self._verify(token, token_type="access")
        except JwtError as exc:
            logger.warning("resolve_bearer_claims: rejected: %s", exc)
            raise _unauthorized("invalid token") from exc
        if await self._store.is_jti_revoked(claims["jti"]):
            raise _unauthorized("revoked token")
        tenant_status = await self._store.get_tenant_status(claims["tid"])
        if tenant_status in (None, "disabled", "deleted"):
            raise _unauthorized("tenant disabled")
        # F6/L19: fail-closed on user status — a deleted/disabled/locked account
        # must not pass even with a valid signature. None means no user record
        # (deleted) → deny.
        # Issue #76: service-account principals — validate the account BEFORE
        # the user checks (a sac_ sub has no users row), keep the token scope
        # (account scopes, not a human role matrix).
        if claims.get("role") == "service":
            account = await self._store.get_service_account(claims["sub"])
            if account is None or account["status"] != "active":
                logger.warning(
                    "resolve_bearer_claims: service account=%s not active", claims["sub"]
                )
                raise _unauthorized("service account revoked")
            claims["scope"] = list(account.get("scopes") or [])
            return claims
        user_status = await self._store.get_user_status(claims["sub"])
        if user_status in (None, "disabled", "locked"):
            raise _unauthorized("account disabled")
        # Issue #91: pending self-service deletion — the bearer plane dies
        # with the login plane for the whole grace window.
        if await self._store.pending_account_deletion(claims["sub"]) is not None:
            raise _unauthorized("account is scheduled for deletion")
        role = await self._store.get_member_role(claims["tid"], claims["sub"])
        if role is None:
            raise _unauthorized("membership revoked")
        claims["role"] = role
        claims["scope"] = _role_scopes(role)
        return claims

    async def _record_failed_login(self, user: dict[str, Any], tenant_id: str | None) -> None:
        attempts = user.get("failed_attempts", 0) + 1
        fields: dict[str, Any] = {"failed_attempts": attempts}
        if attempts >= LOCK_THRESHOLD:
            fields["locked_until"] = time.time() + LOCK_DURATION_SECONDS
        if tenant_id:
            if attempts >= LOCK_THRESHOLD:
                await self._store.append_audit(
                    tenant_id,
                    user["user_id"],
                    None,
                    None,
                    "auth.account_locked",
                    "session",
                    {"attempts": attempts},
                )
            await self._store.update_user(user["user_id"], **fields)
            # M7: do not suppress append_audit failures. A swallowed audit error
            # here would let the failed-login counter advance silently while the
            # audit trail loses the record — the security event must surface.
            try:
                await self._store.append_audit(
                    tenant_id,
                    user["user_id"],
                    None,
                    None,
                    "auth.login_failed",
                    "session",
                    {"username": user["username"]},
                )
            except Exception:
                logger.exception(
                    "login_failed audit append failed user=%s tenant=%s", user["user_id"], tenant_id
                )
                raise
        else:
            # Issue #47: tenant-less login — no tenant to audit against
            # (audit_log.tenant_id is NOT NULL); the counter still applies.
            logger.warning(
                "login: failed attempt user=%s count=%d (tenant-less, no tenant audit)",
                user["user_id"],
                attempts,
            )
            await self._store.update_user(user["user_id"], **fields)


def _verify_totp(mfa_rec: dict[str, Any], code: str, kek: str, kek_prev: str | None = None) -> bool:
    import pyotp

    from fusion_identity.crypto import decrypt_secret

    raw = decrypt_secret(mfa_rec["secret_enc"], kek, kek_prev)
    return pyotp.TOTP(raw).verify(code, valid_window=1)


def _is_locked(user: dict[str, Any]) -> bool:
    lu = user.get("locked_until")
    if lu is None:
        return False
    return isinstance(lu, (int, float)) and lu > time.time()


def _role_scopes(role: str) -> list[str]:
    from fusion_identity.store import ROLES_SEED

    perms = ROLES_SEED.get(role, {}).get("permissions", {})
    scopes: list[str] = []
    for resource, actions in perms.items():
        for action in actions:
            scopes.append(f"{resource}:{action}")
    return scopes


def _unauthorized(detail: str):
    from fastapi import HTTPException

    return HTTPException(status_code=401, detail=detail)


def _forbidden(detail: str):
    from fastapi import HTTPException

    return HTTPException(status_code=403, detail=detail)


def _locked():
    from fastapi import HTTPException

    return HTTPException(status_code=429, detail="account locked, retry later")


async def bootstrap(
    store: InMemoryStore,
    admin_user: str | None,
    admin_pass: str | None,
    bootstrap_tenants: str | None = None,
) -> None:
    if not await store.is_empty_tenants():
        logger.info("bootstrap: tenants exist, skip")
        return
    if not admin_user or not admin_pass:
        logger.error(
            "bootstrap: empty tenants but FUSION_BOOTSTRAP_ADMIN_USER/PASS unset (fail-closed)"
        )
        raise RuntimeError(
            "bootstrap requires FUSION_BOOTSTRAP_ADMIN_USER and FUSION_BOOTSTRAP_ADMIN_PASS"
        )
    await store.create_tenant("default", "Default Tenant", plan="team")
    # L16: do not swallow StoreConflict on create_user. We are in the
    # empty-tenants branch, so a pre-existing usr_admin is an inconsistent
    # state — surfacing it (rather than silently skipping) prevents bootstrap
    # from wiring a stale/foreign admin into the default tenant.
    try:
        await store.create_user(
            "usr_admin",
            admin_user,
            admin_pass,
            must_change_password=False,
        )
    except StoreConflict as exc:
        logger.error("bootstrap: usr_admin already exists in empty-tenant state: %s", exc)
        raise RuntimeError("bootstrap conflict: usr_admin already exists") from exc
    await store.add_member("default", "usr_admin", "tenant_admin")
    logger.info("bootstrap: created default tenant + tenant_admin user=%s", admin_user)

    if bootstrap_tenants:
        import json as _json

        try:
            extra = _json.loads(bootstrap_tenants)
        except (ValueError, TypeError) as exc:
            logger.error("bootstrap: invalid FUSION_BOOTSTRAP_TENANTS JSON: %s", exc)
            raise RuntimeError(f"invalid FUSION_BOOTSTRAP_TENANTS JSON: {exc}") from exc
        if not isinstance(extra, list):
            raise RuntimeError("FUSION_BOOTSTRAP_TENANTS must be a JSON array")
        for item in extra:
            if not isinstance(item, dict) or not item.get("tenant_id"):
                raise RuntimeError("bootstrap tenant entry missing tenant_id")
            tid = str(item["tenant_id"])
            display = str(item.get("display_name", tid))
            plan = str(item.get("plan", "team"))
            # L16: same reasoning — a conflicting extra tenant in the empty
            # branch is inconsistent; surface instead of swallowing.
            await store.create_tenant(tid, display, plan=plan)
            logger.info("bootstrap: seeded tenant=%s plan=%s", tid, plan)
