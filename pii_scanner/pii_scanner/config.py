"""Configuration loader.

Reads .env for database credentials and loads rules.yaml for detection
rules.  Both are exposed as module-level singletons after the first call
to ``load()``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

# Resolved once; callers import ``settings`` and ``rules``.
settings: dict[str, Any] = {}
rules: dict[str, Any] = {}

_RULES_PATH = Path(__file__).parent.parent / "rules.yaml"
_POLICY_PATH = Path(__file__).parent.parent / "policy.yaml"


def load(env_path: Path | None = None) -> None:
    """Load .env and rules.yaml.  Safe to call multiple times."""
    global settings, rules

    # --- .env ---------------------------------------------------------------
    if env_path:
        load_dotenv(env_path, override=True)
    else:
        load_dotenv(override=False)  # pick up .env from cwd or parents

    settings = {
        # PostgreSQL
        "pg_host":     os.getenv("PG_HOST", "127.0.0.1"),
        "pg_port":     int(os.getenv("PG_PORT", "55432")),
        "pg_db":       os.getenv("PG_DB", "saffron_bank"),
        "pg_user":     os.getenv("PG_USER", "saffron"),
        "pg_password": os.getenv("PG_PASSWORD", "saffron_local_only"),
        # MySQL
        "mysql_host":     os.getenv("MYSQL_HOST", "127.0.0.1"),
        "mysql_port":     int(os.getenv("MYSQL_PORT", "53306")),
        "mysql_db":       os.getenv("MYSQL_DB", "saffron_bank"),
        "mysql_user":     os.getenv("MYSQL_USER", "saffron"),
        "mysql_password": os.getenv("MYSQL_PASSWORD", "saffron_local_only"),
        "mysql_root_password": os.getenv("MYSQL_ROOT_PASSWORD", "root_local_only"),
        # Scan behaviour
        "batch_size":   int(os.getenv("SCAN_BATCH_SIZE", "500")),
        "sample_size":  int(os.getenv("SCAN_SAMPLE_SIZE", "0")),
        # Phase 2 masking
        "hmac_key":             os.getenv("MASKING_HMAC_KEY", ""),
        "role_admin_password":  os.getenv("ROLE_ADMIN_PASSWORD", "admin_demo_pass"),
        "role_support_password":os.getenv("ROLE_SUPPORT_PASSWORD", "support_demo_pass"),
        "role_analyst_password":os.getenv("ROLE_ANALYST_PASSWORD", "analyst_demo_pass"),
    }

    # --- rules.yaml ---------------------------------------------------------
    with open(_RULES_PATH, encoding="utf-8") as fh:
        rules = yaml.safe_load(fh)

    # --- policy.yaml --------------------------------------------------------
    if _POLICY_PATH.exists():
        import pii_scanner.config as _self  # avoid circular at module level
        with open(_POLICY_PATH, encoding="utf-8") as fh:
            _self.policy = yaml.safe_load(fh)

# module-level policy singleton (populated by load())
policy: dict[str, Any] = {}
