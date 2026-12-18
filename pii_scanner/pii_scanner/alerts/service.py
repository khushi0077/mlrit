"""Security Alert Engine service with RBAC enforcement and lifecycle management."""

from __future__ import annotations

import logging
from typing import Any

from ..auth import AuthSession, require_roles
from ..config import get_ai_config
from ..masking.apply import _secrets
from ..security_store import AuditEventRecord, SecurityAlertRecord, SecurityStore, new_id, utc_now
from .ai_analyzer import AIAnalyzer
from .models import AIAnalysisResult, ALERT_STATUSES, SEVERITIES
from .rules_engine import evaluate_deterministic_rules
from .sanitizer import build_sanitised_bundle

logger = logging.getLogger(__name__)


class SecurityAlertService:
    """Coordinates deterministic security rules, isolated AI correlation, and alert workflow."""

    def __init__(
        self,
        settings: dict[str, Any],
        rules: dict[str, Any],
        store: SecurityStore,
        *,
        ai_analyzer: AIAnalyzer | None = None,
    ) -> None:
        self._settings = settings
        self._rules = rules
        self._store = store
        self._ai_analyzer = ai_analyzer or AIAnalyzer(get_ai_config(settings), rules)

    def run_analysis(
        self, session: AuthSession, db_backend: str
    ) -> tuple[list[SecurityAlertRecord], AIAnalysisResult]:
        """Run deterministic rules + optional isolated AI correlation (Admin only)."""
        require_roles(session, {"Admin"}, store=self._store, resource=f"alerts_analyze:{db_backend}")
        db = db_backend.lower()

        try:
            self._store.sync_expired_grants()
        except Exception as exc:
            logger.debug("Pre-analysis expired grant sync skipped: %s", exc)

        alerts = evaluate_deterministic_rules(self._store, db, self._rules)

        bundle = build_sanitised_bundle(
            database_id=db,
            alerts=alerts,
            audit_events=self._store.list_audit_events(limit=500),
            bg_requests=self._store.list_break_glass_requests(limit=500),
            bg_grants=self._store.list_break_glass_grants(limit=500),
            exposure_snaps=self._store.list_exposure_snapshots(database_id=db, limit=5),
            masking_runs=self._store.list_masking_history(database_id=db, limit=10),
            scan_runs=self._store.list_scan_history(database_id=db, limit=5),
        )
        ai_result = self._ai_analyzer.analyze(
            bundle, forbidden_secrets=_secrets(self._settings)
        )

        # Persist grounded AI correlation alerts ONLY if provider actually ran and cited real alerts
        if ai_result.status == "COMPLETED":
            now = utc_now()
            for note in ai_result.correlated_notes:
                corr = SecurityAlertRecord(
                    alert_id=new_id("ALT"),
                    fingerprint=f"AI_CORR:{db}:{','.join(sorted(note['cited_alert_ids']))}",
                    created_at=now,
                    updated_at=now,
                    severity=note["severity"],
                    title=note["title"],
                    database_id=db,
                    resource=f"{db}:correlated",
                    evidence={
                        "cited_alert_ids": note["cited_alert_ids"],
                        "ai_status": ai_result.status,
                    },
                    explanation=note["explanation"],
                    recommendation=note["recommendation"],
                    status="OPEN",
                    source="AI_CORRELATED",
                )
                alerts.append(self._store.upsert_alert(corr))

        self._audit(
            session,
            event_type="SECURITY_ANALYSIS_RUN",
            severity="INFO",
            database_id=db,
            resource=db,
            outcome="SUCCESS",
            details={"alerts_count": len(alerts), "ai_status": ai_result.status},
        )
        return alerts, ai_result

    def list_alerts(
        self,
        session: AuthSession,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[SecurityAlertRecord]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="alerts_list")
        if severity and severity not in SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")
        if status and status not in ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status}")
        return self._store.list_alerts(severity=severity, status=status, limit=limit)

    def get_alert_detail(self, session: AuthSession, alert_id: str) -> SecurityAlertRecord:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource=f"alert_detail:{alert_id}")
        alert = self._store.get_alert(alert_id)
        if alert is None:
            raise KeyError(f"Alert not found: {alert_id}")
        return alert

    def acknowledge_alert(self, session: AuthSession, alert_id: str) -> SecurityAlertRecord:
        require_roles(session, {"Admin"}, store=self._store, resource=f"alert_ack:{alert_id}")
        updated = self._store.update_alert_status(
            alert_id, status="ACKNOWLEDGED", actor=session.username
        )
        self._audit(
            session,
            event_type="ALERT_ACKNOWLEDGED",
            severity="INFO",
            database_id=updated.database_id,
            resource=updated.alert_id,
            outcome="SUCCESS",
            details={"title": updated.title},
        )
        return updated

    def resolve_alert(
        self, session: AuthSession, alert_id: str, note: str
    ) -> SecurityAlertRecord:
        require_roles(session, {"Admin"}, store=self._store, resource=f"alert_resolve:{alert_id}")
        clean_note = (note or "").strip()
        if len(clean_note) < 5:
            raise ValueError("Resolution note is required (minimum 5 characters).")
        updated = self._store.update_alert_status(
            alert_id, status="RESOLVED", actor=session.username, note=clean_note
        )
        self._audit(
            session,
            event_type="ALERT_RESOLVED",
            severity="INFO",
            database_id=updated.database_id,
            resource=updated.alert_id,
            outcome="SUCCESS",
            details={"title": updated.title, "note_length": len(clean_note)},
        )
        return updated

    def _audit(
        self,
        session: AuthSession,
        *,
        event_type: str,
        severity: str,
        database_id: str,
        resource: str,
        outcome: str,
        details: dict[str, Any],
    ) -> None:
        try:
            self._store.append_audit_event(
                AuditEventRecord(
                    event_id=new_id("AUD"),
                    ts=utc_now(),
                    actor=session.username,
                    actor_role=session.role,
                    event_type=event_type,
                    severity=severity,
                    database_id=database_id,
                    resource=resource,
                    outcome=outcome,
                    details=details,
                )
            )
        except Exception as exc:
            logger.debug("Alert audit skipped: %s", exc)
