"""Audit: count residual sensitive values visible through each role's views.

Scans every row by default (`--sample N` limits rows per column) using the
Phase 1 Python detectors — column-name-independent value detection with the
Luhn gate, overlap suppression, free-text/JSON handling and the in-memory
person-name set — so a rare hit (1 phone in 100k rows) is caught exactly the
way the scanner catches it.

Only values the policy says a role must NOT see are counted as residual:
types resolved to PARTIAL/HASH/REDACT for that role, plus every REVIEW
column (masked for all non-Admin roles).  Types the policy reveals to the
role (Support seeing account numbers, for instance) are not residual.

Output is counts per role, column and type.  Raw values are never printed.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import psycopg2
import pymysql
import yaml

from ..detectors.freetext import FreeTextScanner, _extract_json_strings
from ..detectors.regex_detector import RegexDetector
from .apply import _load_catalog
from .generators.base import CatalogEntry
from .policy import PolicyResolver

logger = logging.getLogger(__name__)

_NAME_SOURCE_COLUMNS: list[tuple[str, str]] = [
    ("customers", "cust_nm"),
    ("customers", "pita_nm"),
    ("cards", "NAME_ON_CARD"),
    ("accounts", "nominee_nm"),
]

_MASK_ACTIONS = {"PARTIAL", "HASH", "REDACT", "REDACT_ALL", "MASK_IN_PLACE"}


def _load_rules() -> dict[str, Any]:
    rules_path = Path(__file__).parent.parent.parent / "rules.yaml"
    return yaml.safe_load(rules_path.read_text(encoding="utf-8"))


def _masked_type_map(
    resolver: PolicyResolver, role: str, entries: list[CatalogEntry]
) -> dict[tuple[str, str], set[str]]:
    """For each column, the PII types this role must not see raw."""
    out: dict[tuple[str, str], set[str]] = {}
    for e in entries:
        key = (e.table, e.column)
        if role == "Admin":
            continue
        if e.tag == "REVIEW":
            # whole column must be a placeholder for non-Admin roles
            out[key] = {"__REVIEW__"}
            continue
        masked: set[str] = set()
        for t in e.pii_types:
            action = resolver.resolve(role, e.tag, [t], e.content_kind)
            if action.action in _MASK_ACTIONS:
                masked.add(t)
        if masked:
            out[key] = masked
    return out


def _audit_role(
    role: str,
    schema: str,
    entries: list[CatalogEntry],
    resolver: PolicyResolver,
    masked_map: dict[tuple[str, str], set[str]],
    rules: dict[str, Any],
    name_set: frozenset[str],
    stream_column,           # callable(table, column, sample) -> Iterator[list[str|None]]
    sample: int,
) -> dict[str, dict[str, int]]:
    """Count residual values per column/type for one role schema."""
    regex_det = RegexDetector(rules)
    ft = FreeTextScanner(rules, name_set)
    tables: dict[str, list[CatalogEntry]] = {}
    for e in entries:
        tables.setdefault(e.table, []).append(e)

    findings: dict[str, dict[str, int]] = {}
    for table, cols in tables.items():
        for entry in cols:
            key = (table, entry.column)
            if key not in masked_map:
                continue
            expected = masked_map[key]

            values = list(stream_column(table, entry.column, sample))
            # stream yields batches (lists); flatten to individual values.
            flat: list[str] = [
                v for batch in values for v in batch if v is not None
            ]
            non_null = flat
            if not non_null:
                continue

            counts: dict[str, int] = {}

            def _bump(label: str) -> None:
                counts[label] = counts.get(label, 0) + 1

            if expected == {"__REVIEW__"}:
                def _masked_ok(s: str) -> bool:
                    s = s.strip()
                    if s == "":
                        return True      # MySQL may store '' where PG has NULL
                    if s.startswith("[") and s.endswith("]"):
                        return True      # any role's placeholder literal
                    return False
                for v in non_null:
                    if not _masked_ok(str(v)):
                        _bump("REVIEW_NOT_MASKED")
            else:
                content_kind = entry.content_kind
                leafs: list[str] = []
                if content_kind == "json":
                    for v in non_null:
                        leafs.extend(_extract_json_strings(str(v)))
                else:
                    leafs = [str(v) for v in non_null]

                # HASH columns: verify token format only (no regex).
                all_hash = (
                    content_kind == "value"
                    and expected
                    and all(
                        resolver.resolve(
                            role, entry.tag, [t], entry.content_kind
                        ).action == "HASH"
                        for t in expected
                    )
                )
                if all_hash:
                    _hex64 = lambda v: (
                        len(v) == 64 and all(c in "0123456789abcdef" for c in v)
                    )
                    bad = sum(1 for v in leafs if not _hex64(str(v)))
                    if bad:
                        _bump("HASH_NOT_TOKEN")
                    continue

                # Free-text / JSON MASK_IN_PLACE columns: use the mask-aware
                # residual judge which knows XXXX@handle is not a real UPI.
                if content_kind in ("free_text", "json"):
                    from ..masking.freetext_mask import (
                        residual_types_in as _residual,
                    )
                    for v in leafs:
                        for t in _residual(v):
                            if t in expected:
                                _bump(t)
                    # Name-set pass
                    if "PERSON_NAME" in expected:
                        n_hit, _n_total = ft.count_name_hits(leafs)
                        if n_hit:
                            _bump("PERSON_NAME")
                else:
                    # Structured columns with partial masking or redact.
                    hits = regex_det.scan_batches(
                        iter([leafs]), "value", entry.column
                    )
                    for h in hits:
                        if h.pii_type in expected:
                            _bump(h.pii_type)
                    # Partial-name columns: check raw name still present
                    if "PERSON_NAME" in expected and (
                        table, entry.column
                    ) in {(t, c) for t, c in _NAME_SOURCE_COLUMNS}:
                        lower_names = set(name_set)
                        raw_left = sum(
                            1 for v in non_null
                            if str(v).strip().lower() in lower_names
                        )
                        if raw_left:
                            _bump("PERSON_NAME")
            if counts:
                findings[f"{table}.{entry.column}"] = counts
    return findings


def _pg_stream(conn, schema: str):
    def stream(table: str, column: str, sample: int) -> Iterator[list[str | None]]:
        limit = f"LIMIT {sample}" if sample > 0 else ""
        cur_name = f"audit_{table}_{column}".replace("-", "_")
        # Named cursors require an explicit transaction.
        conn.autocommit = False
        cur = conn.cursor(name=cur_name)
        try:
            cur.execute(
                f'SELECT "{column}"::text FROM "{schema}"."{table}" {limit}'
            )
            while True:
                rows = cur.fetchmany(2000)
                if not rows:
                    break
                yield [r[0] for r in rows]
        finally:
            cur.close()
            conn.commit()
            conn.autocommit = True
    return stream


def _mysql_stream(conn, schema: str):
    def stream(table: str, column: str, sample: int) -> Iterator[list[str | None]]:
        limit = f"LIMIT {sample}" if sample > 0 else ""
        cur = conn.cursor(pymysql.cursors.SSCursor)
        try:
            cur.execute(
                f"SELECT `{column}` FROM `{schema}`.`{table}` {limit}"
            )
            while True:
                rows = cur.fetchmany(2000)
                if not rows:
                    break
                yield [
                    (str(r[0]) if r[0] is not None and not isinstance(r[0], (bytes, bytearray))
                     else (r[0].decode("utf-8", "replace") if isinstance(r[0], (bytes, bytearray)) else None))
                    for r in rows
                ]
        finally:
            cur.close()
    return stream


def _load_name_set_pg(conn) -> frozenset[str]:
    names: set[str] = set()
    for table, column in _NAME_SOURCE_COLUMNS:
        try:
            with conn.cursor() as cur:
                cur.execute(f'SELECT "{column}"::text FROM public."{table}"')
                for (v,) in cur.fetchall():
                    if v and len(v.strip()) > 1:
                        names.add(v.strip().lower())
        except Exception as exc:  # pragma: no cover - column may be absent
            if not getattr(conn, "autocommit", True):
                conn.rollback()
            logger.debug("name source skipped %s.%s: %s", table, column, exc)
    return frozenset(names)


def _load_name_set_mysql(conn) -> frozenset[str]:
    names: set[str] = set()
    for table, column in _NAME_SOURCE_COLUMNS:
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT `{column}` FROM saffron_bank.`{table}`")
                for (v,) in cur.fetchall():
                    if v and len(str(v).strip()) > 1:
                        names.add(str(v).strip().lower())
        except Exception as exc:  # pragma: no cover
            logger.debug("name source skipped %s.%s: %s", table, column, exc)
    return frozenset(names)


@dataclass
class AuditSummary:
    """Structured residual-PII audit summary across restricted roles."""

    database: str
    sample: int
    roles_audited: list[str]
    findings_by_role: dict[str, dict[str, dict[str, int]]] = field(default_factory=dict)
    total_residual: int = 0
    passed: bool = True
    duration_seconds: float = 0.0


def _report(role: str, schema: str, findings: dict[str, dict[str, int]], scanned_note: str) -> None:
    total = sum(sum(v.values()) for v in findings.values())
    print(f"\n  [{role}] schema/db={schema}  residual values={total}  ({scanned_note})")
    if findings:
        for col_key, counts in sorted(findings.items()):
            detail = "  ".join(f"{t}:{n}" for t, n in counts.items())
            print(f"    {col_key:<45} {detail}")
    else:
        print(f"    ✓ no residual values")


def audit_postgres(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
    sample: int = 0,
) -> AuditSummary:
    t0 = time.perf_counter()
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    rules = _load_rules()

    conn = psycopg2.connect(
        host=settings["pg_host"], port=settings["pg_port"],
        dbname=settings["pg_db"], user=settings["pg_user"],
        password=settings["pg_password"],
    )
    conn.autocommit = True
    roles_audited: list[str] = []
    findings_by_role: dict[str, dict[str, dict[str, int]]] = {}
    total_residual = 0
    try:
        name_set = _load_name_set_pg(conn)

        print("\n  PostgreSQL residual-PII audit (Phase 1 detectors)")
        print("  " + "─" * 60)
        for role_cfg in policy.get("roles", []):
            role = role_cfg["name"]
            schema = role_cfg["db_schema"]
            if role == "Admin":
                print(f"\n  [{role}] sees raw data by policy — skipped.")
                continue
            roles_audited.append(role)
            masked_map = _masked_type_map(resolver, role, catalog)
            stream = _pg_stream(conn, schema)
            findings = _audit_role(
                role, schema, catalog, resolver, masked_map, rules, name_set, stream, sample
            )
            findings_by_role[role] = findings
            total_residual += sum(sum(v.values()) for v in findings.values())
            _report(role, schema, findings,
                    "all rows" if sample <= 0 else f"sample ≤{sample} rows/column")
    finally:
        conn.close()

    return AuditSummary(
        database="postgres",
        sample=sample,
        roles_audited=roles_audited,
        findings_by_role=findings_by_role,
        total_residual=total_residual,
        passed=(total_residual == 0),
        duration_seconds=round(time.perf_counter() - t0, 3),
    )


def audit_mysql(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
    sample: int = 0,
) -> AuditSummary:
    t0 = time.perf_counter()
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    rules = _load_rules()

    conn = pymysql.connect(
        host=settings["mysql_host"], port=settings["mysql_port"],
        database=settings["mysql_db"],
        user="root", password=settings["mysql_root_password"],
        charset="utf8mb4", autocommit=True,
        cursorclass=pymysql.cursors.SSCursor,
    )
    roles_audited: list[str] = []
    findings_by_role: dict[str, dict[str, dict[str, int]]] = {}
    total_residual = 0
    try:
        name_set = _load_name_set_mysql(conn)

        print("\n  MySQL residual-PII audit (Phase 1 detectors)")
        print("  " + "─" * 60)
        for role_cfg in policy.get("roles", []):
            role = role_cfg["name"]
            schema = role_cfg["db_schema"]
            if role == "Admin":
                print(f"\n  [{role}] sees raw data by policy — skipped.")
                continue
            roles_audited.append(role)
            masked_map = _masked_type_map(resolver, role, catalog)
            stream = _mysql_stream(conn, schema)
            findings = _audit_role(
                role, schema, catalog, resolver, masked_map, rules, name_set, stream, sample
            )
            findings_by_role[role] = findings
            total_residual += sum(sum(v.values()) for v in findings.values())
            _report(role, schema, findings,
                    "all rows" if sample <= 0 else f"sample ≤{sample} rows/column")
    finally:
        conn.close()

    return AuditSummary(
        database="mysql",
        sample=sample,
        roles_audited=roles_audited,
        findings_by_role=findings_by_role,
        total_residual=total_residual,
        passed=(total_residual == 0),
        duration_seconds=round(time.perf_counter() - t0, 3),
    )
