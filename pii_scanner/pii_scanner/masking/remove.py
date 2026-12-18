"""Remove masking: drop all views, roles, users, key store (idempotent)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import psycopg2
import pymysql

from .apply import (
    _execute_mysql,
    _execute_pg,
    _load_catalog,
    _secrets,
)
from .generators.mysql import MySQLSQLGenerator
from .generators.postgres import PostgresSQLGenerator
from .policy import PolicyResolver

logger = logging.getLogger(__name__)


def remove_postgres(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
) -> None:
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    gen = PostgresSQLGenerator(
        db_name=settings["pg_db"],
        catalog=catalog,
        policy=resolver,
        hmac_key=settings.get("hmac_key", ""),
        settings=settings,
    )
    stmts = gen.teardown()
    # Also drop name_flags
    stmts.append("DROP TABLE IF EXISTS _masking.name_flags CASCADE")
    conn = psycopg2.connect(
        host=settings["pg_host"], port=settings["pg_port"],
        dbname=settings["pg_db"], user=settings["pg_user"],
        password=settings["pg_password"],
    )
    conn.autocommit = False
    print(f"  Removing PostgreSQL masking ({len(stmts)} statements) …")
    _execute_pg(conn, stmts, dry_run=False, secrets=_secrets(settings), fail_on_error=False)
    conn.close()
    print("  ✓ PostgreSQL masking removed.")


def remove_mysql(
    settings: dict[str, Any],
    policy: dict[str, Any],
    catalog_path: Path,
) -> None:
    catalog = _load_catalog(catalog_path)
    resolver = PolicyResolver(policy)
    gen = MySQLSQLGenerator(
        db_name=settings["mysql_db"],
        catalog=catalog,
        policy=resolver,
        hmac_key=settings.get("hmac_key", ""),
        settings=settings,
    )
    stmts = gen.teardown()
    # Ensure name_flags and masking db are dropped
    stmts = (["DROP TABLE IF EXISTS saffron_masking.name_flags"] + stmts)
    conn = pymysql.connect(
        host=settings["mysql_host"], port=settings["mysql_port"],
        database=settings["mysql_db"],
        user="root", password=settings["mysql_root_password"],
        charset="utf8mb4", autocommit=False,
    )
    print(f"  Removing MySQL masking ({len(stmts)} statements) …")
    _execute_mysql(conn, stmts, dry_run=False, secrets=_secrets(settings), fail_on_error=False)
    conn.close()
    print("  ✓ MySQL masking removed.")
