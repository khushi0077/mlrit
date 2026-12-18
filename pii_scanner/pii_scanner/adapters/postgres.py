"""PostgreSQL adapter (read-only).

Connects via psycopg2.  Quoted identifiers are used throughout so that
the mixed-case column names in the ``cards`` table (e.g. ``CARD_REF``)
are handled correctly on PostgreSQL.
"""

from __future__ import annotations

import logging
from typing import Iterator

import psycopg2
import psycopg2.extras

from .base import AbstractAdapter, ColumnInfo

logger = logging.getLogger(__name__)


class PostgresAdapter(AbstractAdapter):
    """Read-only adapter for PostgreSQL."""

    def __init__(
        self,
        host: str,
        port: int,
        dbname: str,
        user: str,
        password: str,
    ) -> None:
        logger.info("Connecting to PostgreSQL %s:%s/%s as %s", host, port, dbname, user)
        self._conn = psycopg2.connect(
            host=host,
            port=port,
            dbname=dbname,
            user=user,
            password=password,
            options="-c default_transaction_read_only=on",  # enforce read-only
        )
        self._conn.autocommit = True

    # ── schema discovery ────────────────────────────────────────────────────

    def list_tables(self) -> list[str]:
        """Return all base table names in the public schema."""
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_type = 'BASE TABLE'
                ORDER BY table_name
                """
            )
            return [row[0] for row in cur.fetchall()]

    def list_columns(self, table: str) -> list[ColumnInfo]:
        """Return ordered column metadata for *table*."""
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT column_name, data_type, is_nullable
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = %s
                ORDER BY ordinal_position
                """,
                (table,),
            )
            return [
                ColumnInfo(
                    table=table,
                    column=row[0],
                    data_type=row[1],
                    is_nullable=(row[2] == "YES"),
                )
                for row in cur.fetchall()
            ]

    # ── data streaming ──────────────────────────────────────────────────────

    def stream_column_values(
        self,
        table: str,
        column: str,
        batch_size: int = 500,
        sample_size: int = 0,
    ) -> Iterator[list[str | None]]:
        """Stream non-NULL values for one column in batches.

        Uses a server-side cursor so large tables do not load into RAM.
        Values are cast to TEXT inside PostgreSQL; we never store them
        beyond the current batch.
        """
        # Use double-quotes for both table and column to handle UPPER-CASE names.
        limit_clause = f"LIMIT {sample_size}" if sample_size > 0 else ""
        query = (
            f'SELECT "{column}"::text FROM "{table}" {limit_clause}'
        )
        cursor_name = f"pii_scan_{table}_{column}".replace("-", "_")
        # Named (server-side) cursors require an open transaction; temporarily
        # disable autocommit for the duration of this streaming query.
        self._conn.autocommit = False
        try:
            with self._conn.cursor(name=cursor_name) as cur:
                cur.execute(query)
                while True:
                    rows = cur.fetchmany(batch_size)
                    if not rows:
                        break
                    yield [row[0] for row in rows]  # row[0] is str | None
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        finally:
            self._conn.autocommit = True

    # ── convenience ─────────────────────────────────────────────────────────

    def row_count(self, table: str) -> int:
        with self._conn.cursor() as cur:
            cur.execute(f'SELECT COUNT(*) FROM "{table}"')
            return cur.fetchone()[0]  # type: ignore[index]

    def close(self) -> None:
        self._conn.close()
        logger.debug("PostgreSQL connection closed")
