"""Deterministic Security Rules Engine (10 required alert scenarios).

Produces evidence-backed alerts strictly from observed SecurityStore state.
Distinguishes confirmed control failures from suspicious access patterns and
never fabricates alerts when supporting evidence is absent.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from ..detectors.column_hint import is_safe_column
from ..security_store import (
    AuditEventRecord,
    BreakGlassGrantRecord,
    BreakGlassRequestRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    ScanHistoryRecord,
    SecurityAlertRecord,
    SecurityStore,
    new_id,
    utc_now,
)

# Configurable thresholds
SPIKE_24H_THRESHOLD = 5
REPEATED_FIELD_THRESHOLD = 3
REPEATED_REJECT_THRESHOLD = 3
SUSPICIOUS_SQL_THRESHOLD = 2


def evaluate_deterministic_rules(
    store: SecurityStore,
    database_id: str,
    rules: dict[str, Any],
) -> list[SecurityAlertRecord]:
    """Evaluate all 10 deterministic security alert rules against *store*."""
    now = utc_now()
    window_24h = now - timedelta(hours=24)
    window_7d = now - timedelta(days=7)

    audit_events = store.list_audit_events(limit=500)
    bg_requests = store.list_break_glass_requests(limit=500)
    bg_grants = store.list_break_glass_grants(limit=500)
    masking_runs = store.list_masking_history(database_id=database_id, limit=20)
    scan_runs = store.list_scan_history(database_id=database_id, limit=10)
    exposure_snaps = store.list_exposure_snapshots(database_id=database_id, limit=10)

    candidates: list[SecurityAlertRecord] = []
    candidates += _rule_bg_request_spike(database_id, bg_requests, window_24h, now)
    candidates += _rule_bg_repeated_field(database_id, bg_requests, window_7d, now)
    candidates += _rule_repeated_rejected_access(database_id, bg_requests, audit_events, window_24h, now)
    candidates += _rule_expired_grant_attempts(database_id, audit_events, now)
    candidates += _rule_unexpected_pii_in_safe_cols(database_id, scan_runs, rules, now)
    candidates += _rule_masking_integrity(database_id, masking_runs, now)
    candidates += _rule_exposure_spike(database_id, exposure_snaps, now)
    candidates += _rule_inconsistent_protection(database_id, exposure_snaps, now)
    candidates += _rule_suspicious_access_patterns(database_id, audit_events, window_24h, now)
    candidates += _rule_classification_drift(database_id, scan_runs, now)

    persisted: list[SecurityAlertRecord] = []
    for alert in candidates:
        persisted.append(store.upsert_alert(alert))
    return persisted


def _mk_alert(
    *,
    fingerprint: str,
    severity: str,
    title: str,
    database_id: str,
    resource: str,
    evidence: dict[str, Any],
    explanation: str,
    recommendation: str,
    now,
) -> SecurityAlertRecord:
    return SecurityAlertRecord(
        alert_id=new_id("ALT"),
        fingerprint=fingerprint,
        created_at=now,
        updated_at=now,
        severity=severity,
        title=title,
        database_id=database_id,
        resource=resource,
        evidence=evidence,
        explanation=explanation,
        recommendation=recommendation,
        status="OPEN",
        source="DETERMINISTIC",
    )


def _rule_bg_request_spike(
    db: str, reqs: list[BreakGlassRequestRecord], cutoff, now
) -> list[SecurityAlertRecord]:
    recent = [r for r in reqs if r.database_id == db and r.requested_at >= cutoff]
    if len(recent) < SPIKE_24H_THRESHOLD:
        return []
    sev = "HIGH" if len(recent) >= SPIKE_24H_THRESHOLD * 2 else "MEDIUM"
    return [
        _mk_alert(
            fingerprint=f"BG_REQUEST_SPIKE:{db}",
            severity=sev,
            title="Unusual increase in Break-Glass access requests",
            database_id=db,
            resource=f"{db}:break_glass_requests",
            evidence={
                "pattern_type": "SUSPICIOUS_PATTERN",
                "requests_last_24h": len(recent),
                "threshold": SPIKE_24H_THRESHOLD,
                "requesters": dict(Counter(r.requesting_user for r in recent)),
            },
            explanation=(
                f"Suspicious pattern detected: {len(recent)} break-glass requests submitted "
                f"on '{db}' within 24 hours (threshold: {SPIKE_24H_THRESHOLD})."
            ),
            recommendation=(
                "Review recent pending and approved break-glass justifications with Support leads "
                "to confirm legitimate ticket volume."
            ),
            now=now,
        )
    ]


def _rule_bg_repeated_field(
    db: str, reqs: list[BreakGlassRequestRecord], cutoff, now
) -> list[SecurityAlertRecord]:
    counts = Counter(
        (r.table_name, r.column_name)
        for r in reqs
        if r.database_id == db and r.requested_at >= cutoff
    )
    alerts: list[SecurityAlertRecord] = []
    for (tbl, col), cnt in counts.items():
        if cnt < REPEATED_FIELD_THRESHOLD:
            continue
        users = sorted({
            r.requesting_user for r in reqs
            if r.database_id == db and r.table_name == tbl and r.column_name == col and r.requested_at >= cutoff
        })
        alerts.append(
            _mk_alert(
                fingerprint=f"BG_REPEATED_FIELD:{db}:{tbl}.{col}",
                severity="HIGH" if cnt >= 5 else "MEDIUM",
                title="Repeated Break-Glass requests for same sensitive field",
                database_id=db,
                resource=f"{tbl}.{col}",
                evidence={
                    "pattern_type": "SUSPICIOUS_PATTERN",
                    "request_count_7d": cnt,
                    "threshold": REPEATED_FIELD_THRESHOLD,
                    "requesters": users,
                },
                explanation=(
                    f"Suspicious pattern detected: field '{tbl}.{col}' was requested "
                    f"{cnt} times via break-glass in the past 7 days by {users}."
                ),
                recommendation=(
                    f"Verify whether Support legitimately needs operational partial masking for "
                    f"'{tbl}.{col}' or whether unauthorized field harvesting is occurring."
                ),
                now=now,
            )
        )
    return alerts


def _rule_repeated_rejected_access(
    db: str,
    reqs: list[BreakGlassRequestRecord],
    events: list[AuditEventRecord],
    cutoff,
    now,
) -> list[SecurityAlertRecord]:
    alerts: list[SecurityAlertRecord] = []
    rej_by_user = Counter(
        r.requesting_user for r in reqs if r.database_id == db and r.status == "REJECTED"
    )
    for user, cnt in rej_by_user.items():
        if cnt >= REPEATED_REJECT_THRESHOLD:
            alerts.append(
                _mk_alert(
                    fingerprint=f"REPEATED_REJECTED_BG:{db}:{user}",
                    severity="HIGH",
                    title="Repeated rejected Break-Glass requests",
                    database_id=db,
                    resource=f"user:{user}",
                    evidence={
                        "pattern_type": "SUSPICIOUS_PATTERN",
                        "rejected_requests_count": cnt,
                        "threshold": REPEATED_REJECT_THRESHOLD,
                    },
                    explanation=(
                        f"Suspicious pattern detected: user '{user}' accumulated {cnt} rejected "
                        "break-glass requests."
                    ),
                    recommendation="Interview requester and inspect rejected justifications for policy misuse.",
                    now=now,
                )
            )

    denied_by_actor = Counter(
        e.actor
        for e in events
        if e.database_id == db
        and e.ts >= cutoff
        and e.outcome == "DENIED"
        and e.event_type in ("AUTHZ_DENIED", "LOGIN_FAILED")
    )
    for actor, cnt in denied_by_actor.items():
        if cnt >= REPEATED_REJECT_THRESHOLD:
            alerts.append(
                _mk_alert(
                    fingerprint=f"REPEATED_ACCESS_DENIALS:{db}:{actor}",
                    severity="HIGH",
                    title="Repeated unauthorized access or login denials",
                    database_id=db,
                    resource=f"actor:{actor}",
                    evidence={
                        "pattern_type": "SUSPICIOUS_PATTERN",
                        "denied_attempts_24h": cnt,
                        "threshold": REPEATED_REJECT_THRESHOLD,
                    },
                    explanation=(
                        f"Suspicious pattern detected: actor '{actor}' triggered {cnt} access/login "
                        "denials within 24 hours."
                    ),
                    recommendation="Verify account integrity, check for credential guessing or privilege probing.",
                    now=now,
                )
            )
    return alerts


def _rule_expired_grant_attempts(
    db: str, events: list[AuditEventRecord], now
) -> list[SecurityAlertRecord]:
    expired_attempts = [
        e for e in events
        if e.database_id == db and e.event_type == "BREAK_GLASS_EXPIRED_ATTEMPT"
    ]
    if not expired_attempts:
        return []
    by_resource = Counter((e.actor, e.resource) for e in expired_attempts)
    alerts: list[SecurityAlertRecord] = []
    for (actor, resource), cnt in by_resource.items():
        alerts.append(
            _mk_alert(
                fingerprint=f"EXPIRED_GRANT_ATTEMPT:{db}:{actor}:{resource}",
                severity="HIGH",
                title="Access attempts involving expired or revoked Break-Glass grant",
                database_id=db,
                resource=resource,
                evidence={
                    "pattern_type": "CONFIRMED_EVENT",
                    "actor": actor,
                    "attempt_count": cnt,
                    "grant_ids": sorted({
                        str(e.details.get("grant_id", ""))
                        for e in expired_attempts
                        if e.actor == actor and e.resource == resource
                    }),
                },
                explanation=(
                    f"Confirmed audit event: '{actor}' queried '{resource}' {cnt} time(s) "
                    "after an approved break-glass grant expired or was revoked. Database views "
                    "remained masked."
                ),
                recommendation=(
                    "Confirm whether the user requires an extension via a new approved request or "
                    "was attempting post-expiry data access."
                ),
                now=now,
            )
        )
    return alerts


def _rule_unexpected_pii_in_safe_cols(
    db: str, scans: list[ScanHistoryRecord], rules: dict[str, Any], now
) -> list[SecurityAlertRecord]:
    if not scans:
        return []
    latest = scans[0]
    flagged: list[dict[str, Any]] = []
    for col in latest.columns:
        cname = col.get("column", "")
        tag = col.get("tag", "")
        pii_types = col.get("pii_types") or []
        if is_safe_column(cname, rules) and tag in ("PII_HIGH", "FINANCIAL_CONFIDENTIAL") and pii_types:
            # Exclude intentional rules.yaml overrides like branch_phone/EXP_MM
            if not any(
                ov.get("table") == col.get("table") and ov.get("column") == cname
                for ov in rules.get("overrides", [])
            ):
                flagged.append({
                    "table": col.get("table"),
                    "column": cname,
                    "tag": tag,
                    "pii_types": pii_types,
                })
    if not flagged:
        return []
    return [
        _mk_alert(
            fingerprint=f"UNEXPECTED_PII_SAFE_COL:{db}:{latest.scan_id}",
            severity="CRITICAL",
            title="Unexpected sensitive PII detected in safe-named column(s)",
            database_id=db,
            resource=", ".join(f"{f['table']}.{f['column']}" for f in flagged[:5]),
            evidence={"pattern_type": "CONFIRMED_DETECTION", "scan_id": latest.scan_id, "columns": flagged},
            explanation=(
                f"Confirmed scan detection: {len(flagged)} column(s) matching safe naming hints "
                "contained detectable PII/financial values."
            ),
            recommendation="Inspect affected columns immediately and re-run `apply` so updated masking views enforce protection.",
            now=now,
        )
    ]


def _rule_masking_integrity(
    db: str, runs: list[MaskingHistoryRecord], now
) -> list[SecurityAlertRecord]:
    if not runs:
        return []
    latest = runs[0]
    failures: list[str] = []
    if not latest.checksum_verified:
        failures.append("raw_table_checksum_unverified")
    if latest.residual_count > 0:
        failures.append(f"residual_pii_count={latest.residual_count}")
    if latest.status == "FAILED":
        failures.append("operation_status=FAILED")
    if not failures:
        return []
    return [
        _mk_alert(
            fingerprint=f"MASKING_INTEGRITY_FAILURE:{db}:{latest.run_id}",
            severity="CRITICAL",
            title="Masking integrity verification failure",
            database_id=db,
            resource=db,
            evidence={
                "pattern_type": "CONFIRMED_FAILURE",
                "run_id": latest.run_id,
                "operation": latest.operation,
                "failures": failures,
                "residual_count": latest.residual_count,
                "checksum_verified": latest.checksum_verified,
            },
            explanation=(
                f"Confirmed control failure on '{db}': masking verification run {latest.run_id} "
                f"reported {', '.join(failures)}."
            ),
            recommendation=(
                "Halt restricted-role access if residual PII > 0, inspect policy.yaml / view DDL, "
                "re-run `apply` and `audit` immediately."
            ),
            now=now,
        )
    ]


def _rule_exposure_spike(
    db: str, snaps: list[ExposureSnapshotRecord], now
) -> list[SecurityAlertRecord]:
    if len(snaps) < 2:
        return []
    curr, prev = snaps[0], snaps[1]
    delta = curr.total_occurrences - prev.total_occurrences
    new_locs = sorted(set(curr.location_counts.keys()) - set(prev.location_counts.keys()))
    pct = (delta / prev.total_occurrences) if prev.total_occurrences > 0 else (1.0 if delta > 0 else 0.0)
    if not ((delta >= 50 and pct >= 0.15) or new_locs):
        return []
    return [
        _mk_alert(
            fingerprint=f"EXPOSURE_SPIKE:{db}:{curr.snapshot_id}",
            severity="HIGH" if new_locs or pct >= 0.30 else "MEDIUM",
            title="Unusual card exposure increase across database locations",
            database_id=db,
            resource=db,
            evidence={
                "pattern_type": "CONFIRMED_DELTA",
                "previous_occurrences": prev.total_occurrences,
                "current_occurrences": curr.total_occurrences,
                "delta": delta,
                "percent_increase": round(pct * 100, 1),
                "new_locations": new_locs,
            },
            explanation=(
                f"Card exposure changed from {prev.total_occurrences} to {curr.total_occurrences} "
                f"occurrences (delta {delta:+d}, new locations: {new_locs or 'none'})."
            ),
            recommendation="Verify newly exposed tables/columns are scanned and masked across all restricted roles.",
            now=now,
        )
    ]


def _rule_inconsistent_protection(
    db: str, snaps: list[ExposureSnapshotRecord], now
) -> list[SecurityAlertRecord]:
    if not snaps:
        return []
    curr = snaps[0]
    locs = curr.protection_status.get("locations", {})
    unmasked = [k for k, v in locs.items() if v.get("status") == "UNMASKED"]
    unknown = [k for k, v in locs.items() if v.get("status") == "UNKNOWN"]
    alerts: list[SecurityAlertRecord] = []
    if unmasked:
        alerts.append(
            _mk_alert(
                fingerprint=f"EXPOSURE_UNMASKED:{db}",
                severity="CRITICAL",
                title="Unmasked card exposure confirmed on restricted views",
                database_id=db,
                resource=", ".join(unmasked),
                evidence={
                    "pattern_type": "CONFIRMED_FAILURE",
                    "snapshot_id": curr.snapshot_id,
                    "unmasked_locations": {k: locs[k] for k in unmasked},
                },
                explanation=(
                    f"Confirmed exposure failure: restricted role view verification detected raw "
                    f"Luhn-valid card leakage or raw table access in {unmasked}."
                ),
                recommendation="Run PII scan + `apply` immediately and audit restricted role permissions.",
                now=now,
            )
        )
    if unknown:
        alerts.append(
            _mk_alert(
                fingerprint=f"EXPOSURE_PROTECTION_UNKNOWN:{db}",
                severity="HIGH",
                title="Incomplete or failed masking protection verification",
                database_id=db,
                resource=", ".join(unknown),
                evidence={
                    "pattern_type": "VERIFICATION_INCOMPLETE",
                    "snapshot_id": curr.snapshot_id,
                    "unknown_locations": {k: locs[k] for k in unknown},
                },
                explanation=(
                    f"Protection verification could not confirm masking for {unknown}; "
                    "status reported as UNKNOWN (fail-closed)."
                ),
                recommendation="Verify database connectivity, restricted role users, and re-run Exposure Map verification.",
                now=now,
            )
        )
    return alerts


def _rule_suspicious_access_patterns(
    db: str, events: list[AuditEventRecord], cutoff, now
) -> list[SecurityAlertRecord]:
    sql_bypass = [
        e for e in events
        if e.database_id == db and e.ts >= cutoff and e.event_type == "SUSPICIOUS_SQL_ATTEMPT"
    ]
    if not sql_bypass:
        return []
    by_actor = Counter(e.actor for e in sql_bypass)
    alerts: list[SecurityAlertRecord] = []
    for actor, cnt in by_actor.items():
        sev = "HIGH" if cnt >= SUSPICIOUS_SQL_THRESHOLD else "MEDIUM"
        alerts.append(
            _mk_alert(
                fingerprint=f"SUSPICIOUS_SQL_BYPASS:{db}:{actor}",
                severity=sev,
                title="Repeated Analyst SQL masking-bypass or forbidden-schema attempts",
                database_id=db,
                resource=f"actor:{actor}",
                evidence={
                    "pattern_type": "SUSPICIOUS_PATTERN",
                    "blocked_queries_24h": cnt,
                    "reasons": [str(e.details.get("reason", "")) for e in sql_bypass if e.actor == actor][:5],
                },
                explanation=(
                    f"Suspicious pattern detected: Analyst '{actor}' submitted {cnt} query(ies) "
                    "blocked by SQLGuard (e.g. referencing raw schemas or forbidden statements)."
                ),
                recommendation="Review Analyst audit trail and reinforce read-only masked view boundaries.",
                now=now,
            )
        )
    return alerts


def _rule_classification_drift(
    db: str, scans: list[ScanHistoryRecord], now
) -> list[SecurityAlertRecord]:
    if len(scans) < 2:
        return []
    curr, prev = scans[0], scans[1]
    prev_map = {(c["table"], c["column"]): c["tag"] for c in prev.columns}
    curr_map = {(c["table"], c["column"]): c["tag"] for c in curr.columns}
    changes: list[dict[str, str]] = []
    for key, new_tag in curr_map.items():
        old_tag = prev_map.get(key)
        if old_tag and old_tag != new_tag:
            changes.append({
                "column": f"{key[0]}.{key[1]}",
                "previous_tag": old_tag,
                "current_tag": new_tag,
            })
    if not changes:
        return []
    downgraded = any(c["current_tag"] == "NON_SENSITIVE" for c in changes)
    return [
        _mk_alert(
            fingerprint=f"CLASSIFICATION_DRIFT:{db}:{curr.scan_id}",
            severity="HIGH" if downgraded else "MEDIUM",
            title="Unexpected change in sensitive-column classification",
            database_id=db,
            resource=", ".join(c["column"] for c in changes[:5]),
            evidence={
                "pattern_type": "CONFIRMED_DRIFT",
                "previous_scan": prev.scan_id,
                "current_scan": curr.scan_id,
                "changes": changes,
            },
            explanation=(
                f"Column classification changed between scan {prev.scan_id} and {curr.scan_id} "
                f"for {len(changes)} column(s)."
            ),
            recommendation="Verify schema or data changes and confirm masking policy coverage before re-applying views.",
            now=now,
        )
    ]
