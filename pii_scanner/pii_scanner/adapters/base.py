"""Abstract adapter interface.

Every database backend must implement AbstractAdapter.  The scanner core
only depends on this interface; adding a new backend means writing a new
subclass and registering it in cli.py – no changes to the scanner.
"""

from __future__ import annotations

import abc
from typing import Generator, Iterator


class ColumnInfo:
    """Metadata for one column."""

    __slots__ = ("table", "column", "data_type", "is_nullable")

    def __init__(
        self,
        table: str,
        column: str,
        data_type: str,
        is_nullable: bool,
    ) -> None:
        self.table = table
        self.column = column
        self.data_type = data_type
        self.is_nullable = is_nullable

    def __repr__(self) -> str:  # pragma: no cover
        return f"ColumnInfo({self.table!r}, {self.column!r}, {self.data_type!r})"


class AbstractAdapter(abc.ABC):
    """Read-only database adapter interface.

    Implementations MUST NOT issue any DML or DDL statements.
    """

    # ── schema discovery ────────────────────────────────────────────────────

    @abc.abstractmethod
    def list_tables(self) -> list[str]:
        """Return all user-visible table names in the connected database."""

    @abc.abstractmethod
    def list_columns(self, table: str) -> list[ColumnInfo]:
        """Return column metadata for *table* in definition order."""

    # ── data streaming ──────────────────────────────────────────────────────

    @abc.abstractmethod
    def stream_column_values(
        self,
        table: str,
        column: str,
        batch_size: int = 500,
        sample_size: int = 0,
    ) -> Iterator[list[str | None]]:
        """Yield batches of raw string values for one column.

        Args:
            table:       Table name.
            column:      Column name.
            batch_size:  Number of rows per yielded batch.
            sample_size: If > 0, limit total rows scanned to this count.
                         0 means scan every row.

        Yields:
            Lists of values cast to ``str`` (or ``None`` for SQL NULL).
            Values are NEVER logged or written to any file.
        """

    # ── convenience ─────────────────────────────────────────────────────────

    def row_count(self, table: str) -> int:
        """Return the total number of rows in *table*."""
        raise NotImplementedError

    @abc.abstractmethod
    def close(self) -> None:
        """Close the database connection."""

    # Context-manager support
    def __enter__(self) -> "AbstractAdapter":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
