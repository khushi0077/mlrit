"""Backend controller and opaque server-side session registry for Streamlit UI.

Security guarantees:
  - Browser / `st.session_state` stores ONLY an opaque random `web_token` and
    harmless UI navigation/result caches — NEVER plaintext passwords, database
    credentials, HMAC keys, or unsealed role labels.
  - Authoritative role & identity are resolved exclusively from `AuthSession`
    stored in `ServerSessionRegistry` and verified by `is_verified` +
    `require_roles` on every service action.
  - Zero business logic is reimplemented here; every action delegates directly
    to existing `AuthService`, `AdminService`, `QueryService`,
    `BreakGlassService`, `ExposureMapService`, and `SecurityAlertService`.
"""

from __future__ import annotations

import contextlib
import io
import secrets
import threading
from dataclasses import dataclass
from typing import Any, MutableMapping

from .. import config
from ..alerts.models import AIAnalysisResult
from ..alerts.service import SecurityAlertService
from ..auth import AuthService, AuthSession, require_roles
from ..masking.apply import ApplySummary, _secrets, redact_secrets
from ..masking.audit import AuditSummary
from ..security_store import (
    AuditEventRecord,
    BreakGlassGrantRecord,
    BreakGlassRequestRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    ScanHistoryRecord,
    SecurityAlertRecord,
    SecurityStore,
)
from ..services.admin_service import ALLOWED_MASKING_ACTIONS, AdminService
from ..services.break_glass_service import BreakGlassService
from ..services.exposure_service import ExposureMapService, ExposureView, human_location_label
from ..services.query_service import QueryResult, QueryService

SESSION_TOKEN_KEY = "saffron_web_token"
NAV_PAGE_KEY = "saffron_nav_page"
ADMIN_TARGET_DB_KEY = "saffron_admin_target_db"

EPHEMERAL_STATE_KEYS: tuple[str, ...] = (
    SESSION_TOKEN_KEY,
    NAV_PAGE_KEY,
    ADMIN_TARGET_DB_KEY,
    "saffron_login_error",
    "saffron_admin_scan_rec",
    "saffron_admin_apply_res",
    "saffron_admin_audit_res",
    "saffron_admin_exposure_snap",
    "saffron_admin_alerts_res",
    "saffron_admin_selected_alert",
    "saffron_analyst_sql_res",
    "saffron_analyst_sql_err",
    "saffron_support_lookup_res",
    "saffron_support_lookup_cid",
    "saffron_support_browse_res",
    "saffron_support_browse_tbl",
    "saffron_support_bg_msg",
)

ROLE_PAGES: dict[str, tuple[str, ...]] = {
    "Admin": (
        "Dashboard & DB Status",
        "PII Scanner & Inventory",
        "Masking Policy & Enforcement",
        "Break-Glass Governance",
        "Card Exposure Map",
        "AI Security Alert Center",
        "Audit Logs & Security Incidents",
    ),
    "Analyst": (
        "Analyst Dashboard",
        "Permitted Masked Views",
        "Masked SQL Query",
        "Card Exposure Map",
        "My Audit Trail",
    ),
    "Support": (
        "Support Dashboard",
        "Customer Case Lookup",
        "Browse Support Views",
        "Request Break-Glass Access",
        "My Break-Glass Requests & Grants",
    ),
    "Auditor": (
        "Oversight Dashboard",
        "Scan & Compliance History",
        "Break-Glass History",
        "Card Exposure Summary",
        "Alerts & Audit Logs",
    ),
}

PAGE_ALLOWED_ROLES: dict[str, frozenset[str]] = {}
for _role, _pages in ROLE_PAGES.items():
    for _page in _pages:
        PAGE_ALLOWED_ROLES[_page] = PAGE_ALLOWED_ROLES.get(_page, frozenset()) | {_role}


class ServerSessionRegistry:
    """Thread-safe server-side map from opaque browser tokens to `AuthSession`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, AuthSession] = {}

    def register(self, session: AuthSession) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked()
            self._sessions[token] = session
        return token

    def resolve(self, token: Any) -> AuthSession | None:
        if not isinstance(token, str) or not token:
            return None
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if not session.is_verified:
                self._sessions.pop(token, None)
                return None
            return session

    def remove(self, token: Any) -> AuthSession | None:
        if not isinstance(token, str) or not token:
            return None
        with self._lock:
            return self._sessions.pop(token, None)

    def _prune_locked(self) -> None:
        dead = [k for k, s in self._sessions.items() if not s.is_verified]
        for k in dead:
            self._sessions.pop(k, None)


@dataclass
class WebRuntime:
    """Container holding shared configuration, auth service, and session registry."""

    settings: dict[str, Any]
    policy: dict[str, Any]
    rules: dict[str, Any]
    auth_service: AuthService
    registry: ServerSessionRegistry
    offline_store: SecurityStore | None = None


def build_web_runtime(
    *,
    settings: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    rules: dict[str, Any] | None = None,
    offline_store: SecurityStore | None = None,
    auth_service: AuthService | None = None,
    registry: ServerSessionRegistry | None = None,
) -> WebRuntime:
    """Initialize config via `config.load()` and assemble the shared backend runtime."""
    if settings is None or policy is None or rules is None:
        if not config.settings or not config.rules or not config.policy:
            config.load()
    eff_settings = settings if settings is not None else config.settings
    eff_policy = policy if policy is not None else config.policy
    eff_rules = rules if rules is not None else config.rules
    eff_auth = auth_service or AuthService(
        eff_settings, eff_policy, offline_store=offline_store
    )
    eff_registry = registry or ServerSessionRegistry()
    return WebRuntime(
        settings=eff_settings,
        policy=eff_policy,
        rules=eff_rules,
        auth_service=eff_auth,
        registry=eff_registry,
        offline_store=offline_store,
    )


def sanitize_message(text: Any, settings: dict[str, Any]) -> str:
    """Redact credentials, HMAC keys, and API tokens from UI error/log messages."""
    raw = str(text or "").strip()
    if not raw:
        return "Operation could not be completed."
    redacted = redact_secrets(raw, _secrets(settings))
    # Never expose raw connection strings if present in unexpected driver messages
    for prefix in ("password=", "pwd=", "PASS="):
        if prefix.lower() in redacted.lower():
            return "Database operation failed safely; contact an administrator if needed."
    return redacted


def clear_client_session_state(state: MutableMapping[str, Any]) -> None:
    """Remove all user-scoped UI keys from `st.session_state` on logout/expiry."""
    for key in EPHEMERAL_STATE_KEYS:
        state.pop(key, None)


class WebController:
    """Stateless per-request facade enforcing session validity and RBAC via services."""

    def __init__(self, runtime: WebRuntime) -> None:
        self.runtime = runtime

    # ── Authentication & Session Lifecycle ────────────────────────────────────

    def login(
        self,
        username: str,
        password: str,
        db_backend: str,
        state: MutableMapping[str, Any],
    ) -> AuthSession:
        # Clear any prior user's cached results before issuing a new session
        clear_client_session_state(state)
        session = self.runtime.auth_service.authenticate(username, password, db_backend)
        token = self.runtime.registry.register(session)
        state[SESSION_TOKEN_KEY] = token
        state[ADMIN_TARGET_DB_KEY] = session.db_backend
        pages = ROLE_PAGES.get(session.role, ())
        if pages:
            state[NAV_PAGE_KEY] = pages[0]
        return session

    def logout(self, state: MutableMapping[str, Any]) -> None:
        token = state.get(SESSION_TOKEN_KEY)
        session = self.runtime.registry.remove(token)
        self.runtime.auth_service.invalidate_session(session)
        clear_client_session_state(state)

    def current_session(self, state: MutableMapping[str, Any]) -> AuthSession | None:
        token = state.get(SESSION_TOKEN_KEY)
        session = self.runtime.registry.resolve(token)
        if token and session is None:
            clear_client_session_state(state)
        return session

    def permitted_pages(self, session: AuthSession) -> tuple[str, ...]:
        if not session.is_verified:
            return ()
        return ROLE_PAGES.get(session.role, ())

    def resolve_active_page(
        self, session: AuthSession, requested_page: str | None
    ) -> str:
        """Enforce backend page authorization; deny & audit role-spoofing attempts."""
        store = self._store_for(session)
        pages = self.permitted_pages(session)
        if not pages:
            require_roles(session, set(), store=store, resource="web_page:unknown")
        candidate = requested_page or pages[0]
        allowed = PAGE_ALLOWED_ROLES.get(candidate)
        if allowed is None:
            require_roles(session, set(), store=store, resource=f"web_page:{candidate}")
        require_roles(session, allowed, store=store, resource=f"web_page:{candidate}")
        return candidate

    # ── Shared Service Builders ───────────────────────────────────────────────

    def _store_for(self, session: AuthSession) -> SecurityStore:
        return self.runtime.auth_service.get_store(session)

    def _admin_svc(self, session: AuthSession) -> AdminService:
        return AdminService(
            self.runtime.settings,
            self.runtime.policy,
            self.runtime.rules,
            self._store_for(session),
        )

    def _query_svc(self, session: AuthSession) -> QueryService:
        return QueryService(
            self.runtime.settings,
            self.runtime.policy,
            self._store_for(session),
        )

    def _bg_svc(self, session: AuthSession) -> BreakGlassService:
        return BreakGlassService(
            self.runtime.settings,
            self.runtime.policy,
            self._store_for(session),
        )

    def _exp_svc(self, session: AuthSession) -> ExposureMapService:
        return ExposureMapService(
            self.runtime.settings,
            self.runtime.policy,
            self._store_for(session),
        )

    def _alert_svc(self, session: AuthSession) -> SecurityAlertService:
        return SecurityAlertService(
            self.runtime.settings,
            self.runtime.rules,
            self._store_for(session),
        )

    # ── Admin & Auditor Read/Oversight Calls ──────────────────────────────────

    def check_both_db_statuses(self, session: AuthSession) -> list[dict[str, Any]]:
        svc = self._admin_svc(session)
        return [
            svc.check_db_status(session, "postgres"),
            svc.check_db_status(session, "mysql"),
        ]

    def get_admin_dashboard_metrics(
        self, session: AuthSession, active_db: str
    ) -> dict[str, Any]:
        admin_svc = self._admin_svc(session)
        bg_svc = self._bg_svc(session)
        alert_svc = self._alert_svc(session)
        require_roles(session, {"Admin"}, store=self._store_for(session), resource="admin_dashboard")
        pending = len(bg_svc.list_requests(session, status="PENDING"))
        active_grants = len(bg_svc.list_grants(session, status="ACTIVE"))
        open_alerts = alert_svc.list_alerts(session, status="OPEN")
        crit_high = sum(1 for a in open_alerts if a.severity in ("CRITICAL", "HIGH"))
        scans = admin_svc.get_scan_history(session, active_db, limit=1)
        last_scan = f"{scans[0].scan_id} ({scans[0].column_count} cols)" if scans else "None recorded"
        return {
            "active_db": active_db,
            "last_scan": last_scan,
            "pending_bg": pending,
            "active_grants": active_grants,
            "open_alerts": len(open_alerts),
            "crit_high_alerts": crit_high,
        }

    def run_pii_scan(
        self, session: AuthSession, db_backend: str, *, sample_size: int = 0
    ) -> ScanHistoryRecord:
        return self._admin_svc(session).run_pii_scan(
            session, db_backend, sample_size=int(sample_size)
        )

    def get_scan_history(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]:
        return self._admin_svc(session).get_scan_history(
            session, db_backend=db_backend, limit=limit
        )

    def get_sensitive_inventory(
        self, session: AuthSession, db_backend: str, *, tag_filter: str | None = None
    ) -> list[dict[str, Any]]:
        return self._admin_svc(session).get_sensitive_inventory(
            session, db_backend, tag_filter=tag_filter
        )

    def inspect_role_permissions(
        self, session: AuthSession, db_backend: str
    ) -> list[dict[str, Any]]:
        return self._admin_svc(session).inspect_role_permissions(session, db_backend)

    def get_policy_overview(self, session: AuthSession) -> dict[str, Any]:
        return self._admin_svc(session).get_policy_overview(session)

    def update_pii_type_policy(
        self,
        session: AuthSession,
        *,
        pii_type: str,
        role_name: str,
        action: str,
        format_name: str | None = None,
        redact_as: str | None = None,
    ) -> dict[str, Any]:
        return self._admin_svc(session).update_pii_type_policy(
            session,
            pii_type=pii_type,
            role_name=role_name,
            action=action,
            format_name=format_name,
            redact_as=redact_as,
        )

    def apply_masking(
        self, session: AuthSession, db_backend: str, *, dry_run: bool = False
    ) -> tuple[ApplySummary, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            summary = self._admin_svc(session).apply_masking(
                session, db_backend, dry_run=dry_run
            )
        preview = redact_secrets(buf.getvalue(), _secrets(self.runtime.settings))
        return summary, preview

    def verify_integrity(
        self, session: AuthSession, db_backend: str, *, sample: int = 0
    ) -> AuditSummary:
        return self._admin_svc(session).verify_integrity(
            session, db_backend, sample=int(sample)
        )

    def get_masking_history(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]:
        return self._admin_svc(session).get_masking_history(
            session, db_backend=db_backend, limit=limit
        )

    def remove_masking(self, session: AuthSession, db_backend: str) -> None:
        self._admin_svc(session).remove_masking(session, db_backend)

    def list_audit_logs(
        self, session: AuthSession, *, event_type: str | None = None, limit: int = 100
    ) -> list[AuditEventRecord]:
        return self._admin_svc(session).list_audit_logs(
            session, event_type=event_type, limit=limit
        )

    # ── Analyst & Support Queries ─────────────────────────────────────────────

    def list_permitted_views(self, session: AuthSession) -> list[dict[str, Any]]:
        return self._query_svc(session).list_permitted_views(session)

    def execute_analyst_sql(
        self, session: AuthSession, sql: str, *, max_rows: int = 25
    ) -> QueryResult:
        return self._query_svc(session).execute_analyst_sql(
            session, sql, max_rows=int(max_rows)
        )

    def get_own_audit_trail(
        self, session: AuthSession, *, limit: int = 50
    ) -> list[AuditEventRecord]:
        return self._query_svc(session).get_own_audit_trail(session, limit=limit)

    def lookup_support_customer(
        self, session: AuthSession, customer_id: str
    ) -> dict[str, QueryResult]:
        return self._query_svc(session).lookup_support_customer(session, customer_id)

    def browse_support_table(
        self, session: AuthSession, table_name: str, *, limit: int = 10, offset: int = 0
    ) -> QueryResult:
        return self._query_svc(session).browse_support_table(
            session, table_name, limit=int(limit), offset=int(offset)
        )

    # ── Break-Glass Workflow ──────────────────────────────────────────────────

    def list_eligible_break_glass_fields(
        self, session: AuthSession, db_backend: str
    ) -> dict[str, list[dict[str, str]]]:
        return self._bg_svc(session).list_eligible_fields(session, db_backend)

    def submit_break_glass_request(
        self,
        session: AuthSession,
        db_backend: str,
        table_name: str,
        column_name: str,
        justification: str,
    ) -> BreakGlassRequestRecord:
        return self._bg_svc(session).submit_request(
            session, db_backend, table_name, column_name, justification
        )

    def list_break_glass_requests(
        self, session: AuthSession, *, status: str | None = None
    ) -> list[BreakGlassRequestRecord]:
        return self._bg_svc(session).list_requests(session, status=status)

    def list_break_glass_grants(
        self, session: AuthSession, *, status: str | None = None
    ) -> list[BreakGlassGrantRecord]:
        return self._bg_svc(session).list_grants(session, status=status)

    def approve_break_glass_request(
        self, session: AuthSession, request_id: str, duration_minutes: int, *, note: str = ""
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord]:
        return self._bg_svc(session).approve_request(
            session, request_id, int(duration_minutes), note=note
        )

    def reject_break_glass_request(
        self, session: AuthSession, request_id: str, *, reason: str = ""
    ) -> BreakGlassRequestRecord:
        return self._bg_svc(session).reject_request(session, request_id, reason=reason)

    def revoke_break_glass_grant(
        self, session: AuthSession, grant_id: str
    ) -> BreakGlassGrantRecord:
        return self._bg_svc(session).revoke_grant(session, grant_id)

    # ── Exposure Map & Security Alerts ────────────────────────────────────────

    def scan_exposure(self, session: AuthSession, db_backend: str) -> ExposureSnapshotRecord:
        return self._exp_svc(session).scan_exposure(session, db_backend)

    def get_exposure_view(
        self,
        session: AuthSession,
        db_backend: str | None = None,
        *,
        card_query: str | None = None,
        top_n: int = 20,
    ) -> ExposureView | None:
        return self._exp_svc(session).get_exposure_view(
            session, db_backend, card_query=card_query, top_n=top_n
        )

    def list_exposure_snapshots(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]:
        return self._exp_svc(session).list_snapshot_history(
            session, db_backend=db_backend, limit=limit
        )

    def run_security_analysis(
        self, session: AuthSession, db_backend: str
    ) -> tuple[list[SecurityAlertRecord], AIAnalysisResult]:
        return self._alert_svc(session).run_analysis(session, db_backend)

    def list_alerts(
        self,
        session: AuthSession,
        *,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[SecurityAlertRecord]:
        return self._alert_svc(session).list_alerts(
            session, severity=severity, status=status
        )

    def get_alert_detail(self, session: AuthSession, alert_id: str) -> SecurityAlertRecord:
        return self._alert_svc(session).get_alert_detail(session, alert_id)

    def acknowledge_alert(self, session: AuthSession, alert_id: str) -> SecurityAlertRecord:
        return self._alert_svc(session).acknowledge_alert(session, alert_id)

    def resolve_alert(
        self, session: AuthSession, alert_id: str, note: str
    ) -> SecurityAlertRecord:
        return self._alert_svc(session).resolve_alert(session, alert_id, note)


# Re-export read helpers for view presentation without bypassing services
__all__ = [
    "ADMIN_TARGET_DB_KEY",
    "ALLOWED_MASKING_ACTIONS",
    "BreakGlassService",
    "NAV_PAGE_KEY",
    "PAGE_ALLOWED_ROLES",
    "ROLE_PAGES",
    "SESSION_TOKEN_KEY",
    "ServerSessionRegistry",
    "WebController",
    "WebRuntime",
    "build_web_runtime",
    "clear_client_session_state",
    "human_location_label",
    "sanitize_message",
]
