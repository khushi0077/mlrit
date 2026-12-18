"""CLI entrypoint.

Usage:
    saffron                                      (interactive role-based CLI)
    scan console                                 (interactive role-based CLI)
    scan scan --db postgres|mysql
    scan apply --db postgres|mysql [--dry-run]
    scan remove --db postgres|mysql
    scan audit --db postgres|mysql
    scan evaluate --catalog catalog.yaml --truth ground_truth.yaml
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click

from . import config
from .adapters.mysql import MySQLAdapter
from .adapters.postgres import PostgresAdapter
from .evaluate import run_evaluate
from .scanner import run_scan

# ── logging setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


@click.group(invoke_without_command=True)
@click.option("--env", default=None, help="Path to .env file (default: auto-discover).")
@click.pass_context
def cli(ctx: click.Context, env: str | None) -> None:
    """BFSI-01 Saffron Bank Smart Data Masking CLI."""
    ctx.ensure_object(dict)
    env_path = Path(env) if env else None
    config.load(env_path)
    ctx.obj["settings"] = config.settings
    ctx.obj["rules"] = config.rules
    if ctx.invoked_subcommand is None:
        _launch_console(config.settings, config.policy, config.rules)


def _launch_console(
    settings: dict,
    policy: dict,
    rules: dict,
    *,
    db: str | None = None,
) -> None:
    from .ui.app import SaffronCLIApp
    app = SaffronCLIApp(settings, policy, rules)
    raise SystemExit(app.run(initial_db=db))


@cli.command("console")
@click.option(
    "--db",
    default=None,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
    help="Pre-select target database backend.",
)
@click.pass_context
def console_subcmd(ctx: click.Context, db: str | None) -> None:
    """Launch the authenticated role-based interactive Rich CLI."""
    _launch_console(ctx.obj["settings"], config.policy, ctx.obj["rules"], db=db)


@click.command()
@click.option("--env", default=None, help="Path to .env file (default: auto-discover).")
@click.option(
    "--db",
    default=None,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
    help="Pre-select target database backend.",
)
def console_cmd(env: str | None, db: str | None) -> None:
    """Saffron Bank Smart Data Masking interactive role-based CLI."""
    env_path = Path(env) if env else None
    config.load(env_path)
    _launch_console(config.settings, config.policy, config.rules, db=db)


@cli.command("scan")
@click.option(
    "--db",
    required=True,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
    help="Database backend to scan.",
)
@click.option(
    "--out",
    default=None,
    help="Output path for catalog.yaml (default: catalog_<db>.yaml in cwd).",
)
@click.option(
    "--batch-size",
    default=None,
    type=int,
    help="Rows per streaming batch (overrides SCAN_BATCH_SIZE in .env).",
)
@click.option(
    "--sample-size",
    default=None,
    type=int,
    help="Max rows per column (0 = all rows, overrides SCAN_SAMPLE_SIZE in .env).",
)
@click.pass_context
def scan_cmd(
    ctx: click.Context,
    db: str,
    out: str | None,
    batch_size: int | None,
    sample_size: int | None,
) -> None:
    """Scan a database and produce catalog.yaml."""
    s = ctx.obj["settings"]
    rules = ctx.obj["rules"]

    effective_batch = batch_size if batch_size is not None else s["batch_size"]
    effective_sample = sample_size if sample_size is not None else s["sample_size"]
    out_path = Path(out) if out else Path(f"catalog_{db}.yaml")

    db_lower = db.lower()
    if db_lower == "postgres":
        adapter = PostgresAdapter(
            host=s["pg_host"],
            port=s["pg_port"],
            dbname=s["pg_db"],
            user=s["pg_user"],
            password=s["pg_password"],
        )
    else:
        adapter = MySQLAdapter(
            host=s["mysql_host"],
            port=s["mysql_port"],
            db=s["mysql_db"],
            user=s["mysql_user"],
            password=s["mysql_password"],
        )

    print(f"\nScanning {db_lower} …")
    with adapter:
        # Print row counts for all tables as a sanity check
        tables = adapter.list_tables()
        print(f"  Found {len(tables)} tables:")
        for t in tables:
            cnt = adapter.row_count(t)
            print(f"    {t:<30}  {cnt:>7} rows")
        print()

        run_scan(
            adapter=adapter,
            db_label=db_lower,
            rules=rules,
            batch_size=effective_batch,
            sample_size=effective_sample,
            out_path=out_path,
        )

    print(f"\nDone.  Catalog → {out_path}\n")


@cli.command("apply")
@click.option(
    "--db",
    required=True,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
)
@click.option("--dry-run", is_flag=True, default=False,
              help="Print SQL without executing.")
@click.option("--catalog", default=None,
              help="Path to catalog.yaml (default: catalog_<db>.yaml).")
@click.pass_context
def apply_cmd(ctx: click.Context, db: str, dry_run: bool, catalog: str | None) -> None:
    """Generate and apply role-based masking views."""
    from .masking.apply import apply_postgres, apply_mysql
    s = ctx.obj["settings"]
    p = config.policy
    if not p:
        click.echo("policy.yaml not loaded. Check config.", err=True)
        raise SystemExit(1)
    if not s.get("hmac_key"):
        click.echo(
            "MASKING_HMAC_KEY is not set in .env. "
            "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\"",
            err=True,
        )
        raise SystemExit(1)
    cat_path = Path(catalog) if catalog else Path(f"catalog_{db.lower()}.yaml")
    print(f"\nApplying masking on {db.lower()} (dry_run={dry_run}) …")
    if db.lower() == "postgres":
        apply_postgres(s, p, cat_path, dry_run=dry_run)
    else:
        apply_mysql(s, p, cat_path, dry_run=dry_run)
    if not dry_run:
        from .security_store import MySQLSecurityStore, PostgresSecurityStore
        from .masking.apply import _execute_mysql, _execute_pg, _secrets
        roles = p.get("roles", [])
        users = config.load_user_roster()
        secrets = _secrets(s)
        if db.lower() == "postgres":
            import psycopg2 as _pg
            conn = _pg.connect(
                host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"],
                user=s["pg_user"], password=s["pg_password"],
            )
            try:
                _execute_pg(conn, PostgresSecurityStore.bootstrap_statements(roles, users), False, secrets, fail_on_error=True)
            finally:
                conn.close()
        else:
            import pymysql as _my
            conn = _my.connect(
                host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"],
                user="root", password=s["mysql_root_password"], charset="utf8mb4",
            )
            try:
                _execute_mysql(conn, MySQLSecurityStore.bootstrap_statements(roles, users), False, secrets, fail_on_error=True)
            finally:
                conn.close()
        print(f"\nDone.  Masking applied on {db.lower()}.\n")


@cli.command("remove")
@click.option(
    "--db",
    required=True,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
)
@click.option("--catalog", default=None)
@click.pass_context
def remove_cmd(ctx: click.Context, db: str, catalog: str | None) -> None:
    """Remove all masking views, roles and key store."""
    from .masking.remove import remove_postgres, remove_mysql
    s = ctx.obj["settings"]
    p = config.policy
    cat_path = Path(catalog) if catalog else Path(f"catalog_{db.lower()}.yaml")
    print(f"\nRemoving masking from {db.lower()} …")
    if db.lower() == "postgres":
        remove_postgres(s, p, cat_path)
    else:
        remove_mysql(s, p, cat_path)


@cli.command("audit")
@click.option(
    "--db",
    required=True,
    type=click.Choice(["postgres", "mysql"], case_sensitive=False),
)
@click.option("--catalog", default=None)
@click.option("--sample", default=0, show_default=True,
              help="Rows sampled per column (0 = every row, the default).")
@click.pass_context
def audit_cmd(ctx: click.Context, db: str, catalog: str | None, sample: int) -> None:
    """Count residual PII visible through restricted role views."""
    from .masking.audit import audit_postgres, audit_mysql
    s = ctx.obj["settings"]
    p = config.policy
    cat_path = Path(catalog) if catalog else Path(f"catalog_{db.lower()}.yaml")
    if db.lower() == "postgres":
        audit_postgres(s, p, cat_path, sample=sample)
    else:
        audit_mysql(s, p, cat_path, sample=sample)


@cli.command("evaluate")
@click.option(
    "--catalog",
    default="catalog_postgres.yaml",
    show_default=True,
    help="Path to catalog.yaml produced by scan.",
)
@click.option(
    "--truth",
    default="ground_truth.yaml",
    show_default=True,
    help="Path to hand-labelled ground_truth.yaml.",
)
@click.pass_context
def evaluate_cmd(
    ctx: click.Context,
    catalog: str,
    truth: str,
) -> None:
    """Compare catalog.yaml against ground_truth.yaml and report metrics."""
    run_evaluate(Path(catalog), Path(truth))


if __name__ == "__main__":
    cli()
