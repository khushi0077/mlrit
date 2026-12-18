"""Evidence-backed Sensitive Card Exposure Map service.

Discovers Luhn-valid card occurrences across database tables/columns, correlates
them via keyed HMAC-SHA256 digests (`crypto.compute_hmac_token`), computes both
aggregate location exposure and per-card exposure counts, and verifies live
protection status directly against restricted role database views.

Security invariants:
  - Plaintext card numbers are NEVER stored in ExposureSnapshotRecord or displayed.
  - Cryptographic keys (`MASKING_HMAC_KEY`) are never exposed to CLI views.
  - Protection status is NEVER assumed from `policy.yaml`; it is verified via
    restricted-role view queries and raw-table denial checks (`UNKNOWN` if any
    verification check fails or cannot complete).
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable

import psycopg2
import pymysql

from ..adapters.base import AbstractAdapter
from ..adapters.mysql import MySQLAdapter
from ..adapters.postgres import PostgresAdapter
from ..auth import AuthSession, require_roles
from ..config import get_role_password, load_user_roster
from ..crypto import compute_hmac_token, mask_hmac_display
from ..detectors.freetext import _extract_json_strings
from ..detectors.luhn import luhn_check
from ..security_store import (
    AuditEventRecord,
    ExposureCardRecord,
    ExposureSnapshotRecord,
    SecurityStore,
    new_id,
    utc_now,
)

logger = logging.getLogger(__name__)

_CARD_REGEX = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_CARD_CANDIDATE_RE = re.compile(r"\d[\d \-]{10,17}\d")
_SEP_RE = re.compile(r"[ \-]")

LOCATION_LABELS: dict[str, str] = {
    "cards.CARD_NO": "Cards",
    "transactions.ref_no": "Transaction References",
    "transactions.narration": "Transaction Narrations",
    "support_tickets.ticket_text": "Support Tickets (Text)",
    "support_tickets.notes": "Support Tickets (Notes)",
    "accounts.extra_info": "Account Extra Info",
    "loan_applications.remarks": "Loan Remarks",
    "kyc_records.kyc_meta": "KYC Metadata",
}

_SKIP_SQL_TYPES = frozenset({
    "integer", "int", "bigint", "smallint", "numeric", "decimal",
    "double precision", "real", "float", "boolean", "bool",
    "date", "timestamp", "timestamp without time zone",
    "timestamp with time zone", "datetime",
})


@dataclass
class ExposureView:
    """Role-scoped view returned to CLI / API consumers."""

    snapshot_id: str
    ts: str
    database_id: str
    unique_cards_count: int
    total_occurrences: int
    multi_location_cards_count: int
    location_counts: dict[str, int]
    location_labels: dict[str, str]
    protection_status: dict[str, Any]
    cards: list[dict[str, Any]]
    overall_protection: str


def extract_valid_cards(text: str) -> list[str]:
    """Return normalized digit strings for Luhn-valid card numbers in *text*."""
    if not text or not any(ch.isdigit() for ch in text):
        return []
    matches = _CARD_REGEX.findall(text)
    if not matches:
        return []
    valid: list[str] = []
    for cand in matches:
        digits = _SEP_RE.sub("", cand)
        if digits.isdigit() and luhn_check(digits):
            valid.append(digits)
    return valid


def human_location_label(loc_key: str) -> str:
    return LOCATION_LABELS.get(loc_key, loc_key)


class ExposureMapService:
    """Scans, correlates, verifies, and serves card exposure data."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        store: SecurityStore,
        *,
        adapter_factory: Callable[[AuthSession, str], AbstractAdapter] | None = None,
        protection_verifier: Callable[[str, list[str]], dict[str, Any]] | None = None,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._store = store
        self._adapter_factory = adapter_factory
        self._protection_verifier = protection_verifier

    def scan_exposure(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        batch_size: int = 1000,
    ) -> ExposureSnapshotRecord:
        """Scan DB sources for Luhn-valid cards, correlate by HMAC, and verify views."""
        require_roles(session, {"Admin"}, store=self._store, resource=f"exposure_scan:{db_backend}")
        db = db_backend.lower()
        hmac_key = (self._settings.get("hmac_key") or "").strip()
        if not hmac_key:
            raise ValueError("MASKING_HMAC_KEY is required to build Exposure Map.")

        adapter = self._make_adapter(session, db)
        per_card_locs: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        loc_totals: dict[str, int] = defaultdict(int)

        try:
            for tbl in adapter.list_tables():
                for col_info in adapter.list_columns(tbl):
                    dt_lower = col_info.data_type.lower()
                    if dt_lower in _SKIP_SQL_TYPES:
                        continue
                    loc_key = f"{tbl}.{col_info.column}"
                    is_json = dt_lower in ("json", "jsonb")
                    for batch in adapter.stream_column_values(
                        tbl, col_info.column, batch_size=batch_size, sample_size=0
                    ):
                        for raw_val in batch:
                            if raw_val is None:
                                continue
                            strings = _extract_json_strings(str(raw_val)) if is_json else [str(raw_val)]
                            for s in strings:
                                for card_digits in extract_valid_cards(s):
                                    digest = compute_hmac_token(card_digits, hmac_key)
                                    per_card_locs[digest][loc_key] += 1
                                    loc_totals[loc_key] += 1
        finally:
            adapter.close()

        detected_locations = sorted(loc_totals.keys())
        protection = self._verify_protection(db, detected_locations)

        # Overall status across all detected card locations
        overall_loc_status = _aggregate_protection_status(
            [protection.get(loc, {}).get("status", "UNKNOWN") for loc in detected_locations]
        )

        card_records: list[ExposureCardRecord] = []
        multi_loc_count = 0
        for digest, locs in per_card_locs.items():
            loc_dict = dict(sorted(locs.items()))
            if len(loc_dict) > 1:
                multi_loc_count += 1
            card_status = _aggregate_protection_status(
                [protection.get(loc, {}).get("status", "UNKNOWN") for loc in loc_dict]
            )
            card_records.append(
                ExposureCardRecord(
                    card_hmac=digest,
                    locations=loc_dict,
                    total_occurrences=sum(loc_dict.values()),
                    protection_status=card_status,
                )
            )
        card_records.sort(key=lambda c: (-c.total_occurrences, -len(c.locations), c.card_hmac))

        snap = ExposureSnapshotRecord(
            snapshot_id=new_id("EXP"),
            ts=utc_now(),
            database_id=db,
            triggered_by=session.username,
            unique_cards_count=len(card_records),
            total_occurrences=sum(loc_totals.values()),
            multi_location_cards_count=multi_loc_count,
            location_counts=dict(sorted(loc_totals.items())),
            protection_status={
                "overall": overall_loc_status,
                "locations": protection,
            },
            cards=card_records,
        )
        self._store.save_exposure_snapshot(snap)
        self._audit(
            session,
            event_type="EXPOSURE_SCAN_COMPLETED",
            severity="INFO" if overall_loc_status == "MASKED" else "HIGH",
            database_id=db,
            resource=db,
            outcome="SUCCESS",
            details={
                "snapshot_id": snap.snapshot_id,
                "unique_cards": snap.unique_cards_count,
                "total_occurrences": snap.total_occurrences,
                "overall_protection": overall_loc_status,
            },
        )
        return snap

    def get_exposure_view(
        self,
        session: AuthSession,
        db_backend: str | None = None,
        *,
        card_query: str | None = None,
        top_n: int = 20,
    ) -> ExposureView | None:
        """Return role-scoped Exposure Map summary (Admin, Analyst, Auditor only)."""
        require_roles(
            session, {"Admin", "Analyst", "Auditor"},
            store=self._store, resource="exposure_map_view",
        )
        target_db = (db_backend or session.db_backend).lower()
        snap = self._store.get_latest_exposure_snapshot(database_id=target_db)
        if snap is None:
            return None

        cards = snap.cards
        if card_query:
            q = card_query.strip().lower().replace("hmac:", "").strip()
            if "..." in q:
                prefix, suffix = q.split("...", 1)
                cards = [
                    c for c in cards
                    if c.card_hmac.startswith(prefix.strip()) and c.card_hmac.endswith(suffix.strip())
                ]
            else:
                cards = [
                    c for c in cards
                    if c.card_hmac.startswith(q) or c.card_hmac.endswith(q)
                ]

        limited_cards = cards[: max(1, min(top_n, 100))]
        formatted_cards: list[dict[str, Any]] = []
        for c in limited_cards:
            entry: dict[str, Any] = {
                "card_identifier": mask_hmac_display(c.card_hmac),
                "total_occurrences": c.total_occurrences,
                "protection_status": c.protection_status,
                "locations": {
                    human_location_label(k): v for k, v in c.locations.items()
                },
            }
            if session.role == "Admin":
                entry["card_hmac"] = c.card_hmac
                entry["raw_locations"] = c.locations
            formatted_cards.append(entry)

        prot_payload = dict(snap.protection_status)
        if session.role == "Analyst":
            # Analyst receives verified aggregate protection status without internal admin metadata
            prot_payload = {"overall": snap.protection_status.get("overall", "UNKNOWN")}

        return ExposureView(
            snapshot_id=snap.snapshot_id,
            ts=snap.ts.isoformat(),
            database_id=snap.database_id,
            unique_cards_count=snap.unique_cards_count,
            total_occurrences=snap.total_occurrences,
            multi_location_cards_count=snap.multi_location_cards_count,
            location_counts=snap.location_counts,
            location_labels={k: human_location_label(k) for k in snap.location_counts},
            protection_status=prot_payload,
            cards=formatted_cards,
            overall_protection=snap.protection_status.get("overall", "UNKNOWN"),
        )

    def list_snapshot_history(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]:
        require_roles(
            session, {"Admin", "Auditor"},
            store=self._store, resource="exposure_history",
        )
        return self._store.list_exposure_snapshots(database_id=db_backend, limit=limit)

    # ── Live protection verification ──────────────────────────────────────────

    def _verify_protection(self, db_backend: str, locations: list[str]) -> dict[str, Any]:
        if self._protection_verifier is not None:
            return self._protection_verifier(db_backend, locations)
        return self._verify_live_views(db_backend, locations)

    def _verify_live_views(self, db_backend: str, locations: list[str]) -> dict[str, Any]:
        """Verify effective masking on live restricted-role views (never assumed)."""
        if not locations:
            return {}

        roster = load_user_roster()
        restricted_roles = [
            rc for rc in self._policy.get("roles", []) if rc["name"] != "Admin"
        ]
        if not restricted_roles:
            return {loc: {"status": "UNKNOWN", "reason": "No restricted roles defined"} for loc in locations}

        results: dict[str, dict[str, Any]] = {
            loc: {"status": "MASKED", "roles": {}} for loc in locations
        }
        active_bg_map = self._active_break_glass_by_col()

        for rc in restricted_roles:
            rname = rc["name"]
            schema = rc["db_schema"]
            user_row = next((u for u in roster if u["role"] == rname), None)
            if user_row is None:
                for loc in locations:
                    results[loc]["roles"][rname] = "UNKNOWN (no provisioned user)"
                    results[loc]["status"] = "UNKNOWN"
                continue
            pw = get_role_password(self._settings, rname)
            try:
                conn = self._open_restricted_conn(db_backend, user_row["username"], pw, schema)
            except Exception as exc:
                for loc in locations:
                    results[loc]["roles"][rname] = f"UNKNOWN ({exc})"
                    if results[loc]["status"] != "UNMASKED":
                        results[loc]["status"] = "UNKNOWN"
                continue

            try:
                for loc in locations:
                    tbl, col = loc.split(".", 1)
                    verdict = self._check_single_location_for_role(
                        conn, db_backend, schema, tbl, col
                    )
                    results[loc]["roles"][rname] = verdict
                    if verdict.startswith("UNMASKED"):
                        results[loc]["status"] = "UNMASKED"
                    elif verdict.startswith("UNKNOWN") and results[loc]["status"] != "UNMASKED":
                        results[loc]["status"] = "UNKNOWN"
            finally:
                conn.close()

        for loc in locations:
            bg_cnt = active_bg_map.get(loc, 0)
            results[loc]["active_break_glass_grants"] = bg_cnt
        return results

    def _check_single_location_for_role(
        self, conn, db_backend: str, schema: str, tbl: str, col: str
    ) -> str:
        # 1. Raw table MUST be denied
        raw_ref = f'public."{tbl}"' if db_backend == "postgres" else f"saffron_bank.`{tbl}`"
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT 1 FROM {raw_ref} LIMIT 1")
                cur.fetchone()
            return "UNMASKED (raw table accessible)"
        except Exception:
            if db_backend == "postgres":
                conn.rollback()

        # 2. Effective view MUST exist and return ZERO Luhn-valid raw cards
        view_ref = (
            f'"{schema}"."{tbl}"' if db_backend == "postgres"
            else f"`{schema}`.`{tbl}`"
        )
        col_ref = f'"{col}"::text' if db_backend == "postgres" else f"`{col}`"
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {col_ref} FROM {view_ref} WHERE {col_ref} IS NOT NULL")
                while True:
                    rows = cur.fetchmany(2000)
                    if not rows:
                        break
                    for (val,) in rows:
                        if val is None:
                            continue
                        if extract_valid_cards(str(val)):
                            return "UNMASKED (raw Luhn-valid card detected in view)"
            return "MASKED"
        except Exception as exc:
            if db_backend == "postgres":
                conn.rollback()
            return f"UNKNOWN ({exc})"

    def _active_break_glass_by_col(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        try:
            for g in self._store.list_break_glass_grants(status="ACTIVE", limit=200):
                counts[f"{g.table_name}.{g.column_name}"] += 1
        except Exception:
            pass
        return counts

    def _open_restricted_conn(self, db_backend: str, user: str, password: str, schema: str):
        if db_backend == "postgres":
            conn = psycopg2.connect(
                host=self._settings["pg_host"],
                port=self._settings["pg_port"],
                dbname=self._settings["pg_db"],
                user=user,
                password=password,
                options=f"-c search_path={schema} -c default_transaction_read_only=on",
                connect_timeout=5,
            )
            conn.autocommit = False
            return conn
        conn = pymysql.connect(
            host=self._settings["mysql_host"],
            port=self._settings["mysql_port"],
            database=schema,
            user=user,
            password=password,
            charset="utf8mb4",
            autocommit=True,
            connect_timeout=5,
        )
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
        return conn

    def _make_adapter(self, session: AuthSession, db_backend: str) -> AbstractAdapter:
        if self._adapter_factory is not None:
            return self._adapter_factory(session, db_backend)
        if db_backend == "postgres":
            use_user = (
                self._settings["pg_user"] if session.auth_source == "bootstrap_admin"
                else session.username
            )
            use_pw = (
                self._settings["pg_password"] if session.auth_source == "bootstrap_admin"
                else session._password
            )
            return PostgresAdapter(
                host=self._settings["pg_host"],
                port=self._settings["pg_port"],
                dbname=self._settings["pg_db"],
                user=use_user,
                password=use_pw,
            )
        use_user = "root" if session.auth_source == "bootstrap_admin" else session.username
        use_pw = (
            self._settings["mysql_root_password"] if session.auth_source == "bootstrap_admin"
            else session._password
        )
        return MySQLAdapter(
            host=self._settings["mysql_host"],
            port=self._settings["mysql_port"],
            db=self._settings["mysql_db"],
            user=use_user,
            password=use_pw,
        )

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
            logger.debug("Exposure audit skipped: %s", exc)


def _aggregate_protection_status(statuses: list[str]) -> str:
    if not statuses:
        return "UNKNOWN"
    if any(s == "UNMASKED" for s in statuses):
        return "UNMASKED"
    if any(s == "UNKNOWN" for s in statuses):
        return "UNKNOWN"
    if all(s == "MASKED" for s in statuses):
        return "MASKED"
    return "UNKNOWN"
