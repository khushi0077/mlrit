"""Authentication, session verification, and backend RBAC enforcement.

Security model:
  - Roles are NEVER accepted from CLI arguments or user input.
  - When masking roles are provisioned in PostgreSQL / MySQL, authentication
    verifies `(username, password)` directly against the database and derives
    the authoritative role from database role membership mapped via policy.yaml.
  - Before `apply` has provisioned DB roles, ONLY verified Admin bootstrap
    authentication is permitted; restricted roles cannot access an unmasked DB.
  - Restricted roles (`Support`, `Analyst`, `Auditor`) always execute data
    queries over their own authenticated role-scoped DB connection.
"""

from __future__ import annotations

import hmac
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

import psycopg2
import pymysql

from .config import get_role_password, load_user_roster
from .security_store import (
    AuditEventRecord,
    MySQLSecurityStore,
    PostgresSecurityStore,
    SecurityStore,
    new_id,
    utc_now,
)

logger = logging.getLogger(__name__)

_TOKEN_SENTINEL = object()
_DEFAULT_SESSION_TTL_SECONDS = 8 * 3600
_REVOKED_SESSION_IDS: set[str] = set()


def invalidate_session(session: "AuthSession | None") -> None:
    """Revoke *session* immediately so subsequent service/DB calls fail."""
    if session is not None and session.session_id:
        _REVOKED_SESSION_IDS.add(session.session_id)


class AuthenticationError(Exception):
    """Raised when login credentials or DB authentication fail."""


class AuthorizationError(Exception):
    """Raised when a session lacks permission for a backend operation."""


@dataclass(frozen=True)
class AuthSession:
    """Verified user session issued exclusively by AuthService."""

    session_id: str
    username: str
    display_name: str
    role: str
    db_backend: str
    db_role: str
    db_schema: str
    auth_source: str     # postgres_db | mysql_db | bootstrap_admin | test_verifier
    issued_at: datetime
    _password: str = field(repr=False, compare=False)
    ttl_seconds: int = _DEFAULT_SESSION_TTL_SECONDS
    _seal: object = field(default=_TOKEN_SENTINEL, repr=False, compare=False)

    @property
    def is_expired(self) -> bool:
        age = (utc_now() - self.issued_at).total_seconds()
        return age > self.ttl_seconds or age < -60

    @property
    def is_verified(self) -> bool:
        return (
            self._seal is _TOKEN_SENTINEL
            and bool(self.username)
            and bool(self.role)
            and not self.is_expired
            and self.session_id not in _REVOKED_SESSION_IDS
        )


def _policy_role_maps(policy: dict[str, Any]) -> tuple[dict[str, dict], dict[str, dict]]:
    by_name: dict[str, dict] = {}
    by_db_role: dict[str, dict] = {}
    for rc in policy.get("roles", []):
        by_name[rc["name"]] = rc
        by_db_role[rc["db_role"]] = rc
    return by_name, by_db_role


def open_role_connection(
    session: AuthSession,
    settings: dict[str, Any],
    *,
    read_only: bool = True,
    schema_only: bool = False,
):
    """Open a DB connection authenticated AS the session user (`session.username`).

    Privileged DB owner / root credentials (`PG_PASSWORD`, `MYSQL_ROOT_PASSWORD`)
    are NEVER used here. For bootstrap Admin pre-`apply`, callers must handle
    that trust boundary explicitly.
    """
    if not session.is_verified:
        raise AuthorizationError("Unverified session cannot open DB connections.")
    if session.auth_source == "bootstrap_admin":
        raise AuthenticationError(
            "Database roles are not provisioned yet; run `apply` first."
        )

    if session.db_backend == "postgres":
        search_path = (
            session.db_schema if schema_only
            else f"{session.db_schema},public"
        )
        opts = [f"-c search_path={search_path}"]
        if read_only:
            opts.append("-c default_transaction_read_only=on")
            opts.append("-c statement_timeout=15000")
        conn = psycopg2.connect(
            host=settings["pg_host"],
            port=settings["pg_port"],
            dbname=settings["pg_db"],
            user=session.username,
            password=session._password,
            options=" ".join(opts),
        )
        conn.autocommit = read_only
        return conn

    conn = pymysql.connect(
        host=settings["mysql_host"],
        port=settings["mysql_port"],
        database=session.db_schema,
        user=session.username,
        password=session._password,
        charset="utf8mb4",
        use_unicode=True,
        autocommit=read_only,
    )
    if read_only:
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
            cur.execute("SET SESSION MAX_EXECUTION_TIME = 15000")
    return conn


def require_roles(
    session: AuthSession | None,
    allowed_roles: set[str] | frozenset[str],
    *,
    store: SecurityStore | None = None,
    resource: str = "unknown",
) -> AuthSession:
    """Enforce backend RBAC. Audits denied attempts before raising."""
    if session is None or not isinstance(session, AuthSession) or not session.is_verified:
        if store is not None:
            _best_effort_audit(
                store,
                actor="anonymous",
                actor_role="NONE",
                event_type="AUTHZ_DENIED",
                severity="HIGH",
                database_id="unknown",
                resource=resource,
                outcome="DENIED",
                details={"reason": "unauthenticated"},
            )
        raise AuthorizationError("Authentication required.")

    if session.role not in allowed_roles:
        if store is not None:
            _best_effort_audit(
                store,
                actor=session.username,
                actor_role=session.role,
                event_type="AUTHZ_DENIED",
                severity="HIGH",
                database_id=session.db_backend,
                resource=resource,
                outcome="DENIED",
                details={
                    "required_roles": sorted(allowed_roles),
                    "actual_role": session.role,
                },
            )
        raise AuthorizationError(
            f"Access denied for role '{session.role}' on '{resource}'."
        )
    return session


def _best_effort_audit(
    store: SecurityStore,
    *,
    actor: str,
    actor_role: str,
    event_type: str,
    severity: str,
    database_id: str,
    resource: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    try:
        store.append_audit_event(
            AuditEventRecord(
                event_id=new_id("AUD"),
                ts=utc_now(),
                actor=actor,
                actor_role=actor_role,
                event_type=event_type,
                severity=severity,
                database_id=database_id,
                resource=resource,
                outcome=outcome,
                details=details or {},
            )
        )
    except Exception as exc:  # pragma: no cover - never suppress primary error
        logger.debug("Audit write skipped: %s", exc)


class AuthService:
    """Authenticates users against DB credentials / trusted roster."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        *,
        store_factory: Callable[[AuthSession], SecurityStore] | None = None,
        offline_store: SecurityStore | None = None,
        roster: list[dict[str, str]] | None = None,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._store_factory = store_factory
        self._offline_store = offline_store
        self._roster = {
            u["username"]: u
            for u in (roster if roster is not None else load_user_roster())
        }

    def invalidate_session(self, session: AuthSession | None) -> None:
        """Invalidate a session explicitly (e.g. on CLI logout)."""
        invalidate_session(session)

    def get_store(self, session: AuthSession) -> SecurityStore:
        if self._offline_store is not None:
            return self._offline_store
        if self._store_factory is not None:
            return self._store_factory(session)
        if session.db_backend == "postgres":
            return PostgresSecurityStore(
                lambda: open_role_connection(session, self._settings, read_only=False)
            )
        return MySQLSecurityStore(
            lambda: open_role_connection(session, self._settings, read_only=False)
        )

    def authenticate(
        self,
        username: str,
        password: str,
        db_backend: str,
        *,
        _verifier: Callable[[str, str, str], tuple[str, str] | None] | None = None,
    ) -> AuthSession:
        """Authenticate *username* + *password* and derive role from trusted source."""
        uname = (username or "").strip()
        db = (db_backend or "").strip().lower()
        if db not in ("postgres", "mysql"):
            raise AuthenticationError(f"Unsupported database backend: {db_backend!r}")
        if not uname or not password:
            raise AuthenticationError("Username and password are required.")

        by_name, by_db_role = _policy_role_maps(self._policy)
        user_meta = self._roster.get(uname)
        display_name = user_meta["display_name"] if user_meta else uname

        if _verifier is not None:
            verified = _verifier(uname, password, db)
            if verified is None:
                self._audit_failed_login(uname, db, "invalid_credentials")
                raise AuthenticationError("Invalid username or password.")
            role_name, auth_source = verified
            rc = by_name.get(role_name)
            if rc is None:
                raise AuthenticationError(f"Unknown policy role: {role_name}")
            session = AuthSession(
                session_id=new_id("SES"),
                username=uname,
                display_name=display_name,
                role=role_name,
                db_backend=db,
                db_role=rc["db_role"],
                db_schema=rc["db_schema"],
                auth_source=auth_source,
                issued_at=utc_now(),
                _password=password,
            )
            self._audit_success_login(session)
            return session

        # Live database authentication
        roles_provisioned = self._check_roles_provisioned(db, by_db_role)
        if roles_provisioned:
            db_role = self._authenticate_live_db(uname, password, db, by_db_role)
            rc = by_db_role[db_role]
            session = AuthSession(
                session_id=new_id("SES"),
                username=uname,
                display_name=display_name,
                role=rc["name"],
                db_backend=db,
                db_role=rc["db_role"],
                db_schema=rc["db_schema"],
                auth_source=f"{db}_db",
                issued_at=utc_now(),
                _password=password,
            )
            self._audit_success_login(session)
            return session

        # Pre-apply bootstrap: ONLY Admin from trusted roster is permitted
        if user_meta and user_meta["role"] == "Admin":
            expected_pw = get_role_password(self._settings, "Admin")
            if hmac.compare_digest(password, expected_pw):
                rc = by_name["Admin"]
                session = AuthSession(
                    session_id=new_id("SES"),
                    username=uname,
                    display_name=display_name,
                    role="Admin",
                    db_backend=db,
                    db_role=rc["db_role"],
                    db_schema=rc["db_schema"],
                    auth_source="bootstrap_admin",
                    issued_at=utc_now(),
                    _password=password,
                )
                return session

        self._audit_failed_login(uname, db, "pre_apply_or_bad_credentials")
        raise AuthenticationError(
            "Authentication failed (or masking roles are not yet applied; Admin must run 'apply' first)."
        )

    def _check_roles_provisioned(
        self, db_backend: str, by_db_role: dict[str, dict]
    ) -> bool:
        """Check whether policy DB roles already exist in the target database."""
        expected_roles = tuple(by_db_role.keys())
        if db_backend == "postgres":
            try:
                conn = psycopg2.connect(
                    host=self._settings["pg_host"],
                    port=self._settings["pg_port"],
                    dbname=self._settings["pg_db"],
                    user=self._settings["pg_user"],
                    password=self._settings["pg_password"],
                    connect_timeout=5,
                )
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT COUNT(*) FROM pg_roles WHERE rolname = ANY(%s)",
                            (list(expected_roles),),
                        )
                        return int(cur.fetchone()[0]) > 0
                finally:
                    conn.close()
            except Exception as exc:
                raise AuthenticationError(f"PostgreSQL unavailable: {exc}") from exc

        try:
            conn = pymysql.connect(
                host=self._settings["mysql_host"],
                port=self._settings["mysql_port"],
                user="root",
                password=self._settings["mysql_root_password"],
                charset="utf8mb4",
                connect_timeout=5,
            )
            try:
                with conn.cursor() as cur:
                    placeholders = ",".join(["%s"] * len(expected_roles))
                    cur.execute(
                        f"SELECT COUNT(*) FROM mysql.user WHERE User IN ({placeholders})",
                        expected_roles,
                    )
                    return int(cur.fetchone()[0]) > 0
            finally:
                conn.close()
        except Exception as exc:
            raise AuthenticationError(f"MySQL unavailable: {exc}") from exc

    def _authenticate_live_db(
        self,
        username: str,
        password: str,
        db_backend: str,
        by_db_role: dict[str, dict],
    ) -> str:
        """Verify username/password against PG or MySQL and query DB role membership."""
        if db_backend == "postgres":
            try:
                conn = psycopg2.connect(
                    host=self._settings["pg_host"],
                    port=self._settings["pg_port"],
                    dbname=self._settings["pg_db"],
                    user=username,
                    password=password,
                    connect_timeout=5,
                )
            except Exception as exc:
                self._audit_failed_login(username, db_backend, "db_auth_rejected")
                raise AuthenticationError("Invalid database username or password.") from exc

            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT r.rolname
                        FROM pg_auth_members m
                        JOIN pg_roles r ON r.oid = m.roleid
                        JOIN pg_roles u ON u.oid = m.member
                        WHERE u.rolname = session_user
                        """
                    )
                    roles = [row[0] for row in cur.fetchall() if row[0] in by_db_role]
                if not roles:
                    raise AuthenticationError(
                        f"User '{username}' holds no recognized policy role in PostgreSQL."
                    )
                if len(roles) > 1:
                    raise AuthenticationError(
                        f"User '{username}' holds ambiguous policy roles: {roles}."
                    )
                return roles[0]
            finally:
                conn.close()

        # MySQL: connect using the user's own credentials, then inspect active role grants
        try:
            conn = pymysql.connect(
                host=self._settings["mysql_host"],
                port=self._settings["mysql_port"],
                user=username,
                password=password,
                charset="utf8mb4",
                connect_timeout=5,
            )
        except Exception as exc:
            self._audit_failed_login(username, db_backend, "db_auth_rejected")
            raise AuthenticationError("Invalid database username or password.") from exc

        try:
            with conn.cursor() as cur:
                cur.execute("SHOW GRANTS FOR CURRENT_USER()")
                grants_text = "\n".join(str(r[0]) for r in cur.fetchall())
            matched = [
                db_role for db_role in by_db_role
                if re.search(rf"GRANT\s+`?{re.escape(db_role)}`?(?:@`?[^`\s]+`?)?\s+TO\b", grants_text)
            ]
            if not matched:
                raise AuthenticationError(
                    f"User '{username}' holds no recognized policy role in MySQL."
                )
            if len(matched) > 1:
                raise AuthenticationError(
                    f"User '{username}' holds ambiguous policy roles: {matched}."
                )
            return matched[0]
        finally:
            conn.close()

    def _audit_success_login(self, session: AuthSession) -> None:
        try:
            store = self.get_store(session)
            _best_effort_audit(
                store,
                actor=session.username,
                actor_role=session.role,
                event_type="LOGIN_SUCCESS",
                severity="INFO",
                database_id=session.db_backend,
                resource="auth",
                outcome="SUCCESS",
                details={"auth_source": session.auth_source},
            )
        except Exception as exc:
            logger.debug("Login audit skipped: %s", exc)

    def _audit_failed_login(self, username: str, db_backend: str, reason: str) -> None:
        if self._offline_store is not None:
            _best_effort_audit(
                self._offline_store,
                actor=username or "anonymous",
                actor_role="UNKNOWN",
                event_type="LOGIN_FAILED",
                severity="MEDIUM",
                database_id=db_backend,
                resource="auth",
                outcome="DENIED",
                details={"reason": reason},
            )
            return
        # When live DB roles exist, use a lightweight privileged audit append if configured,
        # never exposing credentials to the caller.
        try:
            store = self._privileged_audit_store(db_backend)
            if store is not None:
                store.append_audit_event(
                    AuditEventRecord(
                        event_id=new_id("AUD"),
                        ts=utc_now(),
                        actor=username or "anonymous",
                        actor_role="UNKNOWN",
                        event_type="LOGIN_FAILED",
                        severity="MEDIUM",
                        database_id=db_backend,
                        resource="auth",
                        outcome="DENIED",
                        details={"reason": reason},
                    )
                )
        except Exception as exc:
            logger.debug("Failed-login DB audit skipped: %s", exc)

    def _privileged_audit_store(self, db_backend: str) -> SecurityStore | None:
        """Internal-only store used solely for logging failed anonymous logins."""
        if db_backend == "postgres" and self._settings.get("pg_password"):
            return PostgresSecurityStore(
                lambda: psycopg2.connect(
                    host=self._settings["pg_host"],
                    port=self._settings["pg_port"],
                    dbname=self._settings["pg_db"],
                    user=self._settings["pg_user"],
                    password=self._settings["pg_password"],
                )
            )
        if db_backend == "mysql" and self._settings.get("mysql_root_password"):
            return MySQLSecurityStore(
                lambda: pymysql.connect(
                    host=self._settings["mysql_host"],
                    port=self._settings["mysql_port"],
                    database=self._settings["mysql_db"],
                    user="root",
                    password=self._settings["mysql_root_password"],
                    charset="utf8mb4",
                )
            )
        return None
