"""Configuration loader.

Reads .env for database credentials and loads rules.yaml for detection
rules.  Both are exposed as module-level singletons after the first call
to ``load()``.
"""

from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

# Resolved once; callers import ``settings`` and ``rules``.
settings: dict[str, Any] = {}
rules: dict[str, Any] = {}

_PROJECT_ROOT = Path(__file__).parent.parent
_RULES_PATH = _PROJECT_ROOT / "rules.yaml"
_POLICY_PATH = _PROJECT_ROOT / "policy.yaml"
_PRIMARY_USERS_CSV = _PROJECT_ROOT.parent / "B1_Smart_Data_Masking_PII" / "data" / "users.csv"
_EXTRA_USERS_CSV = _PROJECT_ROOT / "users_extra.csv"


def load(env_path: Path | None = None) -> None:
    """Load .env, rules.yaml, and policy.yaml. Safe to call multiple times."""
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
        # Phase 2 masking & per-role demo passwords
        "hmac_key":              os.getenv("MASKING_HMAC_KEY", ""),
        "role_admin_password":   os.getenv("ROLE_ADMIN_PASSWORD", "admin_demo_pass"),
        "role_support_password": os.getenv("ROLE_SUPPORT_PASSWORD", "support_demo_pass"),
        "role_analyst_password": os.getenv("ROLE_ANALYST_PASSWORD", "analyst_demo_pass"),
        "role_auditor_password": os.getenv("ROLE_AUDITOR_PASSWORD", "auditor_demo_pass"),
        # Phase 3 isolated AI security alert engine
        "ai_provider":        os.getenv("AI_PROVIDER", "none").strip().lower() or "none",
        "ai_api_base_url":    os.getenv("AI_API_BASE_URL", "").strip(),
        "ai_api_key":         os.getenv("AI_API_KEY", "").strip(),
        "ai_model":           os.getenv("AI_MODEL", "").strip(),
        "ai_timeout_seconds": float(os.getenv("AI_TIMEOUT_SECONDS", "15")),
    }

    # --- rules.yaml ---------------------------------------------------------
    with open(_RULES_PATH, encoding="utf-8") as fh:
        rules = yaml.safe_load(fh)

    # --- policy.yaml --------------------------------------------------------
    if _POLICY_PATH.exists():
        import pii_scanner.config as _self  # avoid circular at module level
        with open(_POLICY_PATH, encoding="utf-8") as fh:
            _self.policy = yaml.safe_load(fh)


def get_role_password(settings_dict: dict[str, Any], role_name: str) -> str:
    """Resolve the environment/settings password for any policy-defined role."""
    key = f"role_{role_name.lower()}_password"
    if settings_dict.get(key):
        return str(settings_dict[key])
    env_key = f"ROLE_{role_name.upper()}_PASSWORD"
    env_val = os.getenv(env_key, "")
    if env_val:
        return env_val
    return f"{role_name.lower()}_demo_pass"


def load_user_roster(
    primary_csv: Path | None = None,
    extra_csv: Path | None = None,
) -> list[dict[str, str]]:
    """Load users from B1 data pack CSV merged with supplemental CLI users.

    No plaintext passwords are stored in CSV; credentials come from .env / DB.
    """
    users_by_name: dict[str, dict[str, str]] = {}
    for path in (primary_csv or _PRIMARY_USERS_CSV, extra_csv or _EXTRA_USERS_CSV):
        if not path.exists():
            continue
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                uname = (row.get("username") or "").strip()
                if not uname:
                    continue
                users_by_name[uname] = {
                    "username": uname,
                    "display_name": (row.get("display_name") or uname).strip(),
                    "role": (row.get("role") or "").strip(),
                    "email": (row.get("email") or "").strip(),
                }
    return list(users_by_name.values())


def get_ai_config(settings_dict: dict[str, Any]) -> dict[str, Any]:
    """Extract ONLY isolated AI configuration (zero DB credentials or HMAC keys)."""
    return {
        "provider": settings_dict.get("ai_provider", "none"),
        "base_url": settings_dict.get("ai_api_base_url", ""),
        "api_key": settings_dict.get("ai_api_key", ""),
        "model": settings_dict.get("ai_model", ""),
        "timeout_seconds": float(settings_dict.get("ai_timeout_seconds", 15.0)),
    }


def save_policy(policy_dict: dict[str, Any], policy_path: Path | None = None) -> None:
    """Persist policy.yaml atomically and refresh the module-level singleton."""
    import pii_scanner.config as _self
    target = policy_path or _POLICY_PATH
    tmp = target.with_suffix(".yaml.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        yaml.safe_dump(policy_dict, fh, default_flow_style=False, sort_keys=False, allow_unicode=True)
    tmp.replace(target)
    _self.policy = policy_dict


# module-level policy singleton (populated by load())
policy: dict[str, Any] = {}
