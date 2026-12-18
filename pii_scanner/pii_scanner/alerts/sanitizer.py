"""Outbound sanitization firewall for the AI Security Alert Engine.

Guarantees Condition 5.F:
  - AI never receives raw customer records, card numbers, PAN/SSN/Aadhaar/phone/
    email values, DB credentials, or cryptographic keys.
  - Only aggregated counts, metadata, rule codes, timestamps, and sanitised
    identifiers may leave the local security boundary.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..detectors.regex_detector import RegexDetector
from ..security_store import (
    AuditEventRecord,
    BreakGlassGrantRecord,
    BreakGlassRequestRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    ScanHistoryRecord,
    SecurityAlertRecord,
    utc_iso,
)
from ..services.exposure_service import extract_valid_cards
from .models import SanitisedSecurityBundle

_BLOCKED_KEY_RE = re.compile(
    r"(?:password|passwd|secret|hmac_key|api_key|private_key|dsn|"
    r"connection_string|credential|raw_value|card_no|pan_no|aadhaar|ssn)",
    re.IGNORECASE,
)


class SanitizationError(Exception):
    """Raised when outbound AI telemetry contains forbidden secrets or raw PII."""


def sanitize_and_validate_outbound(
    payload: dict[str, Any],
    rules: dict[str, Any],
    *,
    forbidden_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Verify *payload* contains zero secret keys, known secrets, or detectable PII."""
    det = RegexDetector(rules) if rules.get("regex_detectors") else None
    secrets = [s for s in (forbidden_secrets or []) if s and len(s) >= 6]

    def _walk(obj: Any, path: str) -> Any:
        if isinstance(obj, dict):
            clean: dict[str, Any] = {}
            for k, v in obj.items():
                k_str = str(k)
                if _BLOCKED_KEY_RE.search(k_str):
                    raise SanitizationError(f"Blocked sensitive key in AI payload: {path}.{k_str}")
                clean[k_str] = _walk(v, f"{path}.{k_str}")
            return clean
        if isinstance(obj, list):
            return [_walk(item, f"{path}[{i}]") for i, item in enumerate(obj)]
        if isinstance(obj, str):
            for sec in secrets:
                if sec in obj:
                    raise SanitizationError(f"Secret substring detected in AI payload at {path}")
            if extract_valid_cards(obj):
                raise SanitizationError(f"Luhn-valid card number detected in AI payload at {path}")
            if det is not None:
                hits = det.scan_batches(iter([[obj]]), "free_text", column_name="")
                if hits:
                    types = [h.pii_type for h in hits]
                    raise SanitizationError(
                        f"Raw PII pattern(s) {types} detected in AI payload at {path}"
                    )
            return obj
        return obj

    cleaned = _walk(payload, "root")
    # Ensure round-trip JSON serializability
    json.dumps(cleaned)
    return cleaned


def build_sanitised_bundle(
    *,
    database_id: str,
    alerts: list[SecurityAlertRecord],
    audit_events: list[AuditEventRecord],
    bg_requests: list[BreakGlassRequestRecord],
    bg_grants: list[BreakGlassGrantRecord],
    exposure_snaps: list[ExposureSnapshotRecord],
    masking_runs: list[MaskingHistoryRecord],
    scan_runs: list[ScanHistoryRecord],
) -> SanitisedSecurityBundle:
    """Distill store records into strictly aggregate, zero-PII security metadata."""
    event_counts: dict[str, int] = {}
    denied_actors: dict[str, int] = {}
    for ev in audit_events:
        event_counts[ev.event_type] = event_counts.get(ev.event_type, 0) + 1
        if ev.outcome == "DENIED":
            denied_actors[ev.actor] = denied_actors.get(ev.actor, 0) + 1

    latest_exp = exposure_snaps[0] if exposure_snaps else None
    latest_mask = masking_runs[0] if masking_runs else None
    latest_scan = scan_runs[0] if scan_runs else None

    return SanitisedSecurityBundle(
        database_id=database_id,
        generated_at=utc_iso(),
        deterministic_alerts=[
            {
                "alert_id": a.alert_id,
                "severity": a.severity,
                "title": a.title,
                "resource": a.resource,
                "status": a.status,
                "evidence_keys": sorted(a.evidence.keys()),
            }
            for a in alerts[:25]
        ],
        audit_summary={
            "total_events": len(audit_events),
            "event_type_counts": event_counts,
            "denied_actor_counts": denied_actors,
        },
        break_glass_summary={
            "total_requests": len(bg_requests),
            "pending": sum(1 for r in bg_requests if r.status == "PENDING"),
            "rejected": sum(1 for r in bg_requests if r.status == "REJECTED"),
            "active_grants": sum(1 for g in bg_grants if g.grant_status == "ACTIVE"),
            "expired_grants": sum(1 for g in bg_grants if g.grant_status == "EXPIRED"),
            "revoked_grants": sum(1 for g in bg_grants if g.grant_status == "REVOKED"),
        },
        exposure_summary={
            "unique_cards_count": latest_exp.unique_cards_count if latest_exp else 0,
            "total_occurrences": latest_exp.total_occurrences if latest_exp else 0,
            "location_counts": latest_exp.location_counts if latest_exp else {},
            "overall_protection": (
                latest_exp.protection_status.get("overall", "UNKNOWN")
                if latest_exp else "UNKNOWN"
            ),
        },
        masking_summary={
            "last_operation": latest_mask.operation if latest_mask else None,
            "checksum_verified": latest_mask.checksum_verified if latest_mask else None,
            "residual_count": latest_mask.residual_count if latest_mask else None,
            "status": latest_mask.status if latest_mask else None,
        },
        scan_summary={
            "latest_scan_id": latest_scan.scan_id if latest_scan else None,
            "tag_counts": latest_scan.tag_counts if latest_scan else {},
        },
    )
