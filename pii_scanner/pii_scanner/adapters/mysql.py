"""MySQL adapter (read-only).

Connects via PyMySQL.  Backtick quoting handles reserved words and mixed
case column names.  The connection is opened with read-only transaction
semantics to ensure no writes occur.
"""

from __future__ import annotations

import logging
from typing import Iterator

import pymysql
import pymysql.cursors

from .base import AbstractAdapter, ColumnInfo

logger = logging.getLogger(__name__)


class MySQLAdapter(AbstractAdapter):
    """Read-only adapter for MySQL."""

    def __init__(
        self,
        host: str,
        port: int,
        db: str,
        user: str,
        password: str,
    ) -> None:
        logger.info("Connecting to MySQL %s:%s/%s as %s", host, port, db, user)
        self._conn = pymysql.connect(
            host=host,
            port=port,
            database=db,
            user=user,
            password=password,
            charset="utf8mb4",
            use_unicode=True,
            autocommit=True,
        )
        # Enforce read-only at the session level
        with self._conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")

    # ── schema discovery ────────────────────────────────────────────────────

    def list_tables(self) -> list[str]:
        """Return all base table names in the current database."""
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT TABLE_NAME
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_TYPE = 'BASE TABLE'
                ORDER BY TABLE_NAME
                """
            )
            return [row[0] for row in cur.fetchall()]

    def list_columns(self, table: str) -> list[ColumnInfo]:
        """Return ordered column metadata for *table*."""
        with self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION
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
        """Stream values for one column in batches using a buffered cursor.

        MySQL does not support server-side named cursors via PyMySQL, so we
        use LIMIT/OFFSET pagination to avoid loading an entire large column
        into memory at once.
        """
        limit_clause = f"LIMIT {sample_size}" if sample_size > 0 else ""
        # Backtick-quote identifiers
        query = f"SELECT `{column}` FROM `{table}` {limit_clause}"

        offset = 0
        with self._conn.cursor() as cur:
            while True:
                paginated = f"{query} LIMIT {batch_size} OFFSET {offset}"
                cur.execute(paginated)
                rows = cur.fetchall()
                if not rows:
                    break
                # Cast every value to str (or leave None)
                yield [
                    str(row[0]) if row[0] is not None else None
                    for row in rows
                ]
                offset += batch_size
                if sample_size > 0 and offset >= sample_size:
                    break

    # ── convenience ─────────────────────────────────────────────────────────

    def row_count(self, table: str) -> int:
        with self._conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM `{table}`")
            return cur.fetchone()[0]  # type: ignore[index]

    def close(self) -> None:
        self._conn.close()
        logger.debug("MySQL connection closed")
