"""Apply masking: generate SQL and execute against the live database.

Idempotent (CREATE OR REPLACE / IF NOT EXISTS everywhere).  Verifies raw
table checksums before and after.  Secrets (HMAC key, passwords) are never
printed or logged — including dry-run output and failure warnings.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import psycopg2
import pymysql
import yaml

from .freetext_mask import validate_patterns
from .generators.base import CatalogEntry
from .generators.mysql import MySQLSQLGenerator
from .generators.postgres import PostgresSQLGenerator
from .policy import PolicyResolver

logger = logging.getLogger(__name__)

# Name-source columns used to build the in-memory name set
_NAME_SOURCE_COLUMNS: list[tuple[str, str]] = [
    ("customers", "cust_nm"),
    ("customers", "pita_nm"),
    ("cards", "NAME_ON_CARD"),
    ("accounts", "nominee_nm"),
]
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _load_name_set_pg(conn) -> frozenset[str]:
    names: set[str] = set()
    for tbl, col in _NAME_SOURCE_COLUMNS:
        try:
            with conn.cursor() as cur:
                cur.execute(f'SELECT "{col}"::text FROM public."{tbl}"')
                for (v,) in cur.fetchall():
                    if v and len(v.strip()) > 1:
                        names.add(v.strip().lower())
        except Exception as exc:
            logger.debug("name source skip %s.%s: %s", tbl, col, exc)
    return frozenset(names)


def _load_name_set_mysql(conn) -> frozenset[str]:
    names: set[str] = set()
    for tbl, col in _NAME_SOURCE_COLUMNS:
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT `{col}` FROM saffron_bank.`{tbl}`")
                for (v,) in cur.fetchall():
                    if v and len(str(v).strip()) > 1:
                        names.add(str(v).strip().lower())
        except Exception as exc:
            logger.debug("name source skip %s.%s: %s", tbl, col, exc)
    return frozenset(names)


def _build_word_index(name_set: frozenset[str]) -> dict[str, list[str]]:
    from collections import defaultdict
    idx: dict[str, list[str]] = defaultdict(list)
    for name in name_set:
        for word in _WORD_RE.findall(name):
            if len(word) > 3:
                idx[word].append(name)
    return dict(idx)


def _has_known_name(text: str, word_index: dict[str, list[str]]) -> bool:
    text_lower = text.lower()
    for word in set(_WORD_RE.findall(text_lower)):
        if word in word_index:
            for name in word_index[word]:
                if name in text_lower:
                    return True
    return False


def _load_catalog(catalog_path: Path) -> list[CatalogEntry]:
    rows = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    return [
        CatalogEntry(
            table=r["table"],
            column=r["column"],
            data_type=r["data_type"],
            tag=r["tag"],
            pii_types=r.get("pii_types") or [],
            content_kind=r.get("content_kind", "value"),
        )
        for r in (rows or [])
    ]


def _secrets(settings: dict[str, Any]) -> list[str]:
    """Every secret that must never appear in output, logs, or dry-run text."""
    candidates = [
        settings.get("hmac_key", ""),
        settings.get("pg_password", ""),
        settings.get("mysql_password", ""),
        settings.get("mysql_root_password", ""),
        settings.get("role_admin_password", ""),
        settings.get("role_support_password", ""),
        settings.get("role_analyst_password", ""),
    ]
    return [s for s in candidates if s and len(s) >= 6]


def redact_secrets(text: str, secrets: list[str]) -> str:
    """Replace every secret substring with ***REDACTED***."""
    for s in secrets:
        text = text.replace(s, "***REDACTED***")
    return text


def _pg_checksum(conn, tables: list[str]) -> dict[str, str]:
    checksums: dict[str, str] = {}
    for table in tables:
        with conn.cursor() as cur:
            cur.execute(
                f'SELECT md5(string_agg(t::text, \',\' ORDER BY t::text)) '
                f'FROM (SELECT row_to_json(r)::text t FROM public."{table}" r) sub'
            )
            row = cur.fetchone()
            checksums[table] = row[0] if row else ""
    return checksums


def _mysql_checksum(conn, tables: list[str]) -> dict[str, str]:
    checksums: dict[str, str] = {}
    for table in tables:
        with conn.cursor() as cur:
            cur.execute(f"CHECKSUM TABLE saffron_bank.`{table}`")
            row = cur.fetchone()
            checksums[table] = str(row[1]) if row else ""
    return checksums


def _execute_pg(conn, stmts: list[str], dry_run: bool, secrets: list[str]) -> None:
    for stmt in stmts:
        stmt = stmt.strip()
        if not stmt:
            continue
        if dry_run:
            print(f"  [DRY-RUN PG] {redact_secrets(stmt, secrets)[:160]}")
            continue
        try:
            with conn.cursor() as cur:
                cur.execute(stmt)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            logger.warning(
                "PG statement failed (continuing): %s — %s",
                redact_secrets(stmt[:120], secrets), exc,
            )


def _execute_mysql(conn, stmts: list[str], dry_run: bool, secrets: list[str]) -> None:
    for stmt in stmts:
        stmt = stmt.strip()
        if not stmt:
            continue
        if dry_run:
            print(f"  [DRY-RUN MY] {redact_secrets(stmt, secrets)[:160]}")
            continue
        try:
            with conn.cursor() as cur:
                cur.execute(stmt)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            # 1141 = "There is no such grant": the desired (revoked) state
            # already holds.  Idempotent teardown, not a failure.
            if getattr(exc, "args", ()) and isinstance(exc.args[0], int) \
                    and exc.args[0] == 1141:
                logger.debug("grant already absent: %s", stmt[:60])
                continue
            logger.warning(
                "MySQL statement failed (continuing): %s — %s",
                redact_secrets(stmt[:120], secrets), exc,
            )


def _crosscheck_patterns(rules_path: Path) -> None:
    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    problems = validate_patterns(rules)
    if problems:
        raise RuntimeError(
            "SQL-vs-Python pattern cross-check failed:\n  " + "\n  ".join(problems)
        )


def _populate_name_flags_pg(conn_params: dict, catalog: list[CatalogEntry],
                             name_set: frozenset[str]) -> None:
    """Populate _masking.name_flags for free-text columns with PERSON_NAME.

    Uses a dedicated connection with autocommit=True to avoid transaction
    state conflicts with the main apply connection.
    """
    import psycopg2 as _pg
    word_index = _build_word_index(name_set)
    targets = [
        e for e in catalog
        if e.content_kind == "free_text" and "PERSON_NAME" in e.pii_types
    ]
    if not targets:
        return

    from .generators.postgres import _PK_MAP, _q
    inserted = 0
    conn2 = _pg.connect(**conn_params)
    conn2.autocommit = False
    try:
        with conn2.cursor() as cur:
            for entry in targets:
                pk = _PK_MAP.get(entry.table)
                if pk is None:
                    continue
                logger.info("  name flags: %s.%s …", entry.table, entry.column)
                cur.execute(
                    f'SELECT {_q(pk)}::text, {_q(entry.column)}::text '
                    f'FROM public.{_q(entry.table)}'
                )
                rows = cur.fetchall()
                vals = [
                    (entry.table, str(pk_val), entry.column,
                     _has_known_name(str(col_val), word_index) if col_val else False)
                    for pk_val, col_val in rows
                ]
                cur.executemany(
                    "INSERT INTO _masking.name_flags (tbl, pk, col, has_name) "
                    "VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (tbl, pk, col) DO UPDATE "
                    "SET has_name = EXCLUDED.has_name",
                    vals,
                )
                inserted += len(vals)
        conn2.commit()
    finally:
        conn2.close()
    logger.info("  name flags: %d rows written", inserted)


def _populate_name_flags_mysql(conn, catalog: list[CatalogEntry],
                                name_set: frozenset[str]) -> None:
    """MySQL equivalent of _populate_name_flags_pg."""
    word_index = _build_word_index(name_set)
    targets = [
        e for e in catalog
        if e.content_kind == "free_text" and "PERSON_NAME" in e.pii_types
    ]
    if not targets:
        return

    from .generators.mysql import _PK_MAP, _bq
    inserted = 0

    # Ensure the table exists in saffron_masking
    with conn.cursor() as cur:
        cur.execute(
            "CREATE TABLE IF NOT EXISTS saffron_masking.name_flags ("
            "tbl VARCHAR(64) NOT NULL, pk VARCHAR(64) NOT NULL, "
            "col VARCHAR(64) NOT NULL, has_name TINYINT(1) NOT NULL DEFAULT 0, "
            "PRIMARY KEY (tbl, pk, col)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        )
        # MySQL: CREATE INDEX IF NOT EXISTS not supported; use IF NOT EXISTS check
        cur.execute(
            "SELECT COUNT(*) FROM information_schema.STATISTICS "
            "WHERE TABLE_SCHEMA='saffron_masking' AND TABLE_NAME='name_flags' "
            "AND INDEX_NAME='ix_nf_lookup'"
        )
        if cur.fetchone()[0] == 0:
            cur.execute(
                "CREATE INDEX ix_nf_lookup "
                "ON saffron_masking.name_flags (tbl, col, pk)"
            )
        cur.execute("DELETE FROM saffron_masking.name_flags")
    conn.commit()

    with conn.cursor() as cur:
        for entry in targets:
            pk = _PK_MAP.get(entry.table)
            if pk is None:
                continue
            cur.execute(
                f"SELECT `{pk}`, `{entry.column}` "
                f"FROM saffron_bank.`{entry.table}`"
            )
            rows = cur.fetchall()
            vals = [
                (entry.table, str(pk_val), entry.column,
                 1 if _has_known_name(str(col_val), word_index) else 0)
                for pk_val, col_val in rows if col_val is not None
            ]
            cur.executemany(
                "INSERT INTO saffron_masking.name_flags "
                "(tbl, pk, col, has_name) VALUES (%s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE has_name = VALUES(has_name)",
                vals,
            )
            inserted += len(vals)
    conn.commit()
    logger.info("  name flags (mysql): %d rows written", inserted)


def apply_postgres(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
    dry_run: bool = False,
) -> None:
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    _crosscheck_patterns(Path(__file__).parent.parent.parent / "rules.yaml")

    gen = PostgresSQLGenerator(
        db_name=settings["pg_db"], catalog=catalog, policy=resolver,
        hmac_key=settings["hmac_key"], settings=settings,
    )
    secrets = _secrets(settings)

    conn = psycopg2.connect(
        host=settings["pg_host"], port=settings["pg_port"],
        dbname=settings["pg_db"], user=settings["pg_user"],
        password=settings["pg_password"],
    )
    conn.autocommit = False
    tables = list({e.table for e in catalog})

    print("  Computing pre-apply checksums …")
    pre = _pg_checksum(conn, tables)

    stmts = gen.all_setup_statements()
    print(f"  Executing {len(stmts)} statements (dry_run={dry_run}) …")
    _execute_pg(conn, stmts, dry_run, secrets)

    if not dry_run:
        # Populate name flags (requires Python name set + DB connection)
        print("  Computing per-row name flags …")
        name_set = _load_name_set_pg(conn)
        conn_params = dict(
            host=settings["pg_host"], port=settings["pg_port"],
            dbname=settings["pg_db"], user=settings["pg_user"],
            password=settings["pg_password"],
        )
        _populate_name_flags_pg(conn_params, catalog, name_set)

        # Create token-refresh triggers (run after populate_tokens)
        trigger_stmts = gen.create_triggers()
        _execute_pg(conn, trigger_stmts, dry_run=False, secrets=secrets)

        print("  Verifying raw table checksums unchanged …")
        post = _pg_checksum(conn, tables)
        for t in tables:
            if pre.get(t) != post.get(t):
                raise RuntimeError(
                    f"Checksum mismatch on table {t!r} after apply! "
                    "Raw data may have been modified."
                )
        print("  ✓ All raw table checksums match.")
    conn.close()


def apply_mysql(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
    dry_run: bool = False,
) -> None:
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    _crosscheck_patterns(Path(__file__).parent.parent.parent / "rules.yaml")

    gen = MySQLSQLGenerator(
        db_name=settings["mysql_db"], catalog=catalog, policy=resolver,
        hmac_key=settings["hmac_key"], settings=settings,
    )
    secrets = _secrets(settings)

    conn = pymysql.connect(
        host=settings["mysql_host"], port=settings["mysql_port"],
        database=settings["mysql_db"],
        user="root", password=settings["mysql_root_password"],
        charset="utf8mb4", autocommit=False,
    )
    tables = list({e.table for e in catalog})

    print("  Computing pre-apply checksums …")
    pre = _mysql_checksum(conn, tables)

    stmts = gen.all_setup_statements()
    print(f"  Executing {len(stmts)} statements (dry_run={dry_run}) …")
    _execute_mysql(conn, stmts, dry_run, secrets)

    if not dry_run:
        # Populate name flags
        print("  Computing per-row name flags …")
        name_set = _load_name_set_mysql(conn)
        _populate_name_flags_mysql(conn, catalog, name_set)

        print("  Verifying raw table checksums unchanged …")
        post = _mysql_checksum(conn, tables)
        for t in tables:
            if pre.get(t) != post.get(t):
                raise RuntimeError(f"Checksum mismatch on table {t!r} after apply!")
        print("  ✓ All raw table checksums match.")
    conn.close()
