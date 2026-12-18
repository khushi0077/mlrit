"""Isolated optional AI Security Analyst adapter.

Constraints enforced:
  - Receives ONLY `ai_config` (never DB passwords or HMAC keys) and
    `SanitisedSecurityBundle` validated by `sanitize_and_validate_outbound`.
  - Default `AI_PROVIDER=none`: zero network calls, zero fabricated findings.
  - When unavailable or unconfigured, security controls continue unhindered.
  - AI output is advisory only and must cite real input event/alert IDs.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import Any

import httpx

from .models import AIAnalysisResult, SanitisedSecurityBundle
from .sanitizer import SanitizationError, sanitize_and_validate_outbound

logger = logging.getLogger(__name__)


class AIAnalyzer:
    """Isolated optional LLM correlator for sanitised security metadata."""

    def __init__(
        self,
        ai_config: dict[str, Any],
        rules: dict[str, Any],
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._provider = (ai_config.get("provider") or "none").strip().lower()
        self._base_url = (ai_config.get("base_url") or "").strip().rstrip("/")
        self._api_key = (ai_config.get("api_key") or "").strip()
        self._model = (ai_config.get("model") or "").strip()
        self._timeout = float(ai_config.get("timeout_seconds") or 15.0)
        self._rules = rules
        self._http_client = http_client

    def analyze(
        self,
        bundle: SanitisedSecurityBundle,
        *,
        forbidden_secrets: list[str] | None = None,
    ) -> AIAnalysisResult:
        if self._provider == "none" or not self._provider:
            return AIAnalysisResult(
                status="DISABLED",
                summary="AI provider is disabled (AI_PROVIDER=none). Deterministic security rules active.",
            )
        if not self._base_url or not self._model:
            return AIAnalysisResult(
                status="DISABLED",
                summary="AI provider endpoint/model not configured. Deterministic security rules active.",
            )

        raw_payload = asdict(bundle)
        try:
            clean_payload = sanitize_and_validate_outbound(
                raw_payload, self._rules, forbidden_secrets=forbidden_secrets
            )
        except SanitizationError as exc:
            logger.error("Outbound AI payload blocked by sanitization firewall: %s", exc)
            return AIAnalysisResult(
                status="BLOCKED_BY_SANITIZER",
                summary=f"Outbound AI call blocked to protect sensitive data: {exc}",
            )

        valid_alert_ids = {a["alert_id"] for a in bundle.deterministic_alerts}
        try:
            response_data = self._call_provider(clean_payload)
            return self._parse_grounded_response(response_data, valid_alert_ids)
        except Exception as exc:
            logger.warning("AI provider unavailable (%s); continuing deterministic-only.", exc)
            return AIAnalysisResult(
                status="UNAVAILABLE",
                summary=f"AI service unavailable ({exc}); deterministic security controls remain active.",
            )

    def _call_provider(self, clean_payload: dict[str, Any]) -> dict[str, Any]:
        prompt = (
            "You are a bank database security analyst. Analyze ONLY the sanitised "
            "JSON security telemetry below. Respond with strict JSON containing "
            "`summary` (string) and `correlations` (list of objects with `title`, "
            "`severity` in CRITICAL|HIGH|MEDIUM|LOW, `cited_alert_ids`, `explanation`, "
            "`recommendation`). Never invent events or cite IDs not present in input.\n\n"
            + json.dumps(clean_payload)
        )
        client = self._http_client or httpx.Client(timeout=self._timeout)
        close_after = self._http_client is None
        try:
            if self._provider == "ollama":
                resp = client.post(
                    f"{self._base_url}/api/generate",
                    json={"model": self._model, "prompt": prompt, "stream": False, "format": "json"},
                )
                resp.raise_for_status()
                return json.loads(resp.json().get("response", "{}"))
            if self._provider == "anthropic":
                resp = client.post(
                    f"{self._base_url}/v1/messages",
                    headers={
                        "x-api-key": self._api_key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": self._model,
                        "max_tokens": 800,
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
                resp.raise_for_status()
                text = resp.json()["content"][0]["text"]
                return json.loads(text)
            # Default: openai_compatible
            headers = {"Content-Type": "application/json"}
            if self._api_key:
                headers["Authorization"] = f"Bearer {self._api_key}"
            resp = client.post(
                f"{self._base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self._model,
                    "response_format": {"type": "json_object"},
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            return json.loads(content)
        finally:
            if close_after:
                client.close()

    @staticmethod
    def _parse_grounded_response(
        data: dict[str, Any], valid_alert_ids: set[str]
    ) -> AIAnalysisResult:
        notes: list[dict[str, Any]] = []
        for item in data.get("correlations", []):
            cited = [cid for cid in (item.get("cited_alert_ids") or []) if cid in valid_alert_ids]
            # Discard ungrounded hallucinations that cite no real input alert IDs
            if not cited:
                continue
            sev = str(item.get("severity", "MEDIUM")).upper()
            if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                sev = "MEDIUM"
            notes.append({
                "title": str(item.get("title", "AI Security Correlation"))[:160],
                "severity": sev,
                "cited_alert_ids": cited,
                "explanation": str(item.get("explanation", ""))[:500],
                "recommendation": str(item.get("recommendation", ""))[:500],
            })
        return AIAnalysisResult(
            status="COMPLETED",
            summary=str(data.get("summary", "AI correlation completed."))[:500],
            correlated_notes=notes,
        )
