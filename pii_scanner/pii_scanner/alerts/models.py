"""Data models for the Security Alert Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
ALERT_STATUSES = ("OPEN", "ACKNOWLEDGED", "RESOLVED")


@dataclass(frozen=True)
class SanitisedSecurityBundle:
    """Strictly sanitised security telemetry bundle safe for AI analysis."""

    database_id: str
    generated_at: str
    deterministic_alerts: list[dict[str, Any]]
    audit_summary: dict[str, Any]
    break_glass_summary: dict[str, Any]
    exposure_summary: dict[str, Any]
    masking_summary: dict[str, Any]
    scan_summary: dict[str, Any]


@dataclass
class AIAnalysisResult:
    """Outcome of optional isolated AI correlation."""

    status: str         # DISABLED | COMPLETED | UNAVAILABLE | BLOCKED_BY_SANITIZER
    summary: str
    correlated_notes: list[dict[str, Any]] = field(default_factory=list)
