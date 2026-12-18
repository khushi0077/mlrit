"""Abstract SQL generator interface.

Each backend subclass implements one method per masking format and returns
a SQL expression string.  The scanner orchestrator calls generate_all() to
get a list of DDL/DML statements that can be executed verbatim.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Any

from ..policy import MaskingAction, PolicyResolver

PK_MAP: dict[str, str] = {
    "accounts":                "account_no",
    "branches":                "branch_code",
    "cards":                   "CARD_REF",
    "customers":               "customer_id",
    "international_customers": "customer_id",
    "kyc_records":             "kyc_id",
    "loan_applications":       "app_id",
    "support_tickets":         "ticket_id",
    "transactions":            "txn_id",
}


@dataclass
class CatalogEntry:
    """Minimal view of one row from catalog.yaml."""
    table: str
    column: str
    data_type: str
    tag: str
    pii_types: list[str]
    content_kind: str   # value | free_text | json


class AbstractSQLGenerator(abc.ABC):
    """Base class for per-backend SQL generators."""

    def __init__(
        self,
        db_name: str,
        catalog: list[CatalogEntry],
        policy: PolicyResolver,
        hmac_key: str,
        settings: dict[str, Any],
    ) -> None:
        self._db_name = db_name
        self._catalog = catalog
        self._policy = policy
        self._hmac_key = hmac_key
        self._settings = settings
        # Index catalog by (table, column) for fast lookup
        self._cat_index: dict[tuple[str, str], CatalogEntry] = {
            (e.table, e.column): e for e in catalog
        }
        # Group by table
        self._tables: dict[str, list[CatalogEntry]] = {}
        for e in catalog:
            self._tables.setdefault(e.table, []).append(e)

    # ── Abstract interface ───────────────────────────────────────────────────

    @abc.abstractmethod
    def setup_key_store(self) -> list[str]:
        """Return SQL statements to create key store and hash function."""

    @abc.abstractmethod
    def setup_roles(self) -> list[str]:
        """Return SQL to create DB roles and login users."""

    @abc.abstractmethod
    def setup_schemas(self) -> list[str]:
        """Return SQL to create per-role schema / database."""

    @abc.abstractmethod
    def generate_views(self, role: str) -> list[str]:
        """Return CREATE (OR REPLACE) VIEW statements for one role."""

    @abc.abstractmethod
    def grant_permissions(self, role: str) -> list[str]:
        """Return GRANT/REVOKE statements for one role."""

    @abc.abstractmethod
    def revoke_raw_access(self) -> list[str]:
        """Return statements that deny restricted roles access to raw tables."""

    @abc.abstractmethod
    def teardown(self) -> list[str]:
        """Return DROP statements to remove everything apply created."""

    def populate_tokens(self) -> list[str]:
        """Return SQL to fill the token pre-compute table (runs after key is set)."""
        return []  # default: no-op; PostgreSQL overrides this

    def create_triggers(self) -> list[str]:
        """Return SQL to create token-refresh triggers (PostgreSQL only)."""
        return []

    # ── Shared helpers ───────────────────────────────────────────────────────

    def all_setup_statements(self) -> list[str]:
        """Return all setup SQL in correct execution order.

        Phase 1: key-store DDL + set_key + fallback fns + roles + schemas
                 + revokes + views + grants + triggers.
        Phase 2: token population (requires the key to already be set).
        """
        stmts: list[str] = []
        stmts += self.setup_key_store()
        stmts += self.setup_roles()
        stmts += self.setup_schemas()
        stmts += self.revoke_raw_access()
        for role in self._policy.role_names():
            stmts += self.generate_views(role)
            stmts += self.grant_permissions(role)
        stmts += self.create_triggers()
        # Token population runs last so the HMAC key is set when these execute.
        stmts += self.populate_tokens()
        return stmts
