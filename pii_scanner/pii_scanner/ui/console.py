"""Shared Rich UI helpers, badges, tables, and safe prompt wrappers."""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from rich.console import Console
from rich.markup import escape as _escape_markup
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from ..security_store import (
    AuditEventRecord,
    BreakGlassGrantRecord,
    BreakGlassRequestRecord,
    SecurityAlertRecord,
)
from ..services.break_glass_service import BreakGlassService
from ..services.exposure_service import ExposureView, human_location_label
from ..services.query_service import QueryResult


def style_badge(value: str) -> Text:
    """Return a styled Rich Text badge for common security/status labels."""
    val = (value or "").upper()
    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold red",
        "MEDIUM": "bold yellow",
        "LOW": "cyan",
        "PII_HIGH": "bold red",
        "FINANCIAL_CONFIDENTIAL": "bold yellow",
        "REVIEW": "bold magenta",
        "NON_SENSITIVE": "green",
        "MASKED": "bold green",
        "UNMASKED": "bold white on red",
        "UNKNOWN": "bold yellow",
        "ACTIVE": "bold green",
        "APPROVED": "green",
        "PENDING": "yellow",
        "REJECTED": "red",
        "REVOKED": "bold red",
        "EXPIRED": "dim",
        "OPEN": "bold red",
        "ACKNOWLEDGED": "yellow",
        "RESOLVED": "green",
        "SUCCESS": "green",
        "DENIED": "bold red",
        "ERROR": "bold red",
        "FAILED": "bold white on red",
    }
    return Text(value, style=styles.get(val, "white"))


class UIRenderer:
    """Handles all Rich terminal rendering and prompts (injectable Console)."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def banner(self, subtitle: str = "Smart Data Masking & Security Operations") -> None:
        self.console.print(
            Panel.fit(
                f"[bold gold1]SAFFRON BANK LTD.[/bold gold1]  |  {subtitle}",
                border_style="cyan",
            )
        )

    def info(self, msg: str) -> None:
        self.console.print(f"[cyan]{msg}[/cyan]")

    def success(self, msg: str) -> None:
        self.console.print(f"[bold green]✓ {msg}[/bold green]")

    def warning(self, msg: str) -> None:
        self.console.print(f"[bold yellow]! {msg}[/bold yellow]")

    def error(self, msg: str) -> None:
        self.console.print(Panel(f"[bold red]{_escape_markup(str(msg))}[/bold red]", title="Error", border_style="red"))

    def ask_text(self, label: str, *, default: str | None = None, password: bool = False) -> str:
        if default is not None:
            return Prompt.ask(label, default=default, password=password, console=self.console)
        return Prompt.ask(label, password=password, console=self.console)

    def ask_confirm(self, label: str, *, default: bool = False) -> bool:
        return Confirm.ask(label, default=default, console=self.console)

    def print_menu(self, title: str, options: Sequence[tuple[str, str]], *, back: bool = False) -> str:
        tbl = Table(show_header=False, box=None, padding=(0, 2))
        tbl.add_column("Key", style="bold cyan", width=4)
        tbl.add_column("Action")
        for key, desc in options:
            tbl.add_row(f"[{key}]", desc)
        if back:
            tbl.add_row("[B]", "Back")
        tbl.add_row("[0]", "Logout / Exit" if not back else "Exit Session")
        self.console.print(Panel(tbl, title=title, border_style="blue"))
        return Prompt.ask("Select option", console=self.console).strip()

    def render_kv_panel(self, title: str, pairs: Sequence[tuple[str, Any]], border_style: str = "cyan") -> None:
        tbl = Table(show_header=False, box=None, padding=(0, 2))
        tbl.add_column("Field", style="bold")
        tbl.add_column("Value")
        for k, v in pairs:
            cell = v if isinstance(v, Text) else str(v)
            tbl.add_row(k, cell)
        self.console.print(Panel(tbl, title=title, border_style=border_style))

    def render_query_result(
        self, title: str, result: QueryResult
    ) -> None:
        bg_set = set(result.active_break_glass_columns or [])
        if result.rows and len(result.rows) <= 3 and len(result.columns) > 8:
            for idx, row in enumerate(result.rows, 1):
                suffix = f" #{idx}" if len(result.rows) > 1 else ""
                tbl = Table(title=f"{title}{suffix} ({result.duration_ms:.1f} ms)")
                tbl.add_column("Field", style="bold cyan", no_wrap=True)
                tbl.add_column("Value", overflow="fold")
                for col, val in zip(result.columns, row):
                    header = f"{col} [BG]" if col in bg_set else col
                    val_cell = "[dim]NULL[/dim]" if val is None else _escape_markup(str(val))
                    if col in bg_set and val is not None:
                        val_cell = f"[bold yellow]{val_cell}[/bold yellow]"
                    tbl.add_row(header, val_cell)
                self.console.print(tbl)
        else:
            tbl = Table(title=f"{title} ({len(result.rows)} rows, {result.duration_ms:.1f} ms)")
            for col in result.columns:
                header = f"{col} [BG]" if col in bg_set else col
                style = "bold yellow" if col in bg_set else None
                tbl.add_column(header, style=style, overflow="fold")
            for row in result.rows:
                tbl.add_row(*[("[dim]NULL[/dim]" if v is None else _escape_markup(str(v))) for v in row])
            self.console.print(tbl)
        if result.active_break_glass_columns:
            self.warning(
                "Active Break-Glass reveal on column(s): "
                + ", ".join(result.active_break_glass_columns)
            )
        if result.truncated:
            self.info("Results truncated to display limit.")

    def render_exposure_view(self, view: ExposureView, *, is_admin: bool) -> None:
        self.render_kv_panel(
            f"EXPOSURE MAP ({view.database_id.upper()})",
            [
                ("Snapshot ID", view.snapshot_id),
                ("Captured At", view.ts),
                ("Unique Valid Cards", f"{view.unique_cards_count:,}"),
                ("Multi-Location Cards", f"{view.multi_location_cards_count:,}"),
                ("Total Occurrences (All Locations)", f"{view.total_occurrences:,}"),
                ("Verified Protection Status", style_badge(view.overall_protection)),
            ],
            border_style="green" if view.overall_protection == "MASKED" else "red",
        )

        # Aggregate Location Table
        loc_tbl = Table(title="Aggregate Card Exposure by Location")
        loc_tbl.add_column("Location", style="bold")
        loc_tbl.add_column("Table.Column")
        loc_tbl.add_column("Occurrences", justify="right")
        loc_tbl.add_column("Protection")
        loc_prot = view.protection_status.get("locations", {})
        for loc_key, count in sorted(view.location_counts.items(), key=lambda kv: -kv[1]):
            st = loc_prot.get(loc_key, {}).get("status", view.overall_protection)
            loc_tbl.add_row(human_location_label(loc_key), loc_key, f"{count:,}", style_badge(st))
        self.console.print(loc_tbl)

        # Per-Card Drill-Down Table (zero plaintext card digits)
        if view.cards:
            card_tbl = Table(title=f"Individual Card Exposure (Top {len(view.cards)} by Occurrences)")
            card_tbl.add_column("Card Identifier", style="cyan")
            card_tbl.add_column("Detected Locations")
            card_tbl.add_column("Total", justify="right")
            card_tbl.add_column("Status")
            for c in view.cards:
                locs_txt = ", ".join(f"{k}: {v:,}" for k, v in c["locations"].items())
                card_tbl.add_row(
                    c["card_identifier"],
                    locs_txt,
                    f"{c['total_occurrences']:,}",
                    style_badge(c["protection_status"]),
                )
            self.console.print(card_tbl)

    def render_break_glass_requests(self, reqs: Iterable[BreakGlassRequestRecord]) -> None:
        tbl = Table(title="Break-Glass Requests")
        tbl.add_column("Request ID", style="cyan")
        tbl.add_column("Requester")
        tbl.add_column("Target Field")
        tbl.add_column("Status")
        tbl.add_column("Requested At")
        tbl.add_column("Justification", overflow="fold")
        for r in reqs:
            tbl.add_row(
                r.request_id,
                r.requesting_user,
                f"{r.database_id}:{r.table_name}.{r.column_name}",
                style_badge(r.status),
                r.requested_at.strftime("%Y-%m-%d %H:%M UTC"),
                r.justification,
            )
        self.console.print(tbl)

    def render_break_glass_grants(self, grants: Iterable[BreakGlassGrantRecord]) -> None:
        tbl = Table(title="Break-Glass Grants")
        tbl.add_column("Grant ID", style="cyan")
        tbl.add_column("User")
        tbl.add_column("Approved By")
        tbl.add_column("Target Field")
        tbl.add_column("Status")
        tbl.add_column("Remaining", justify="right")
        tbl.add_column("Expires (UTC)")
        for g in grants:
            tbl.add_row(
                g.grant_id,
                g.requesting_user,
                g.approving_admin,
                f"{g.database_id}:{g.table_name}.{g.column_name}",
                style_badge(g.grant_status),
                BreakGlassService.format_remaining(g),
                g.expires_at.strftime("%Y-%m-%d %H:%M:%S"),
            )
        self.console.print(tbl)

    def render_alerts(self, alerts: Iterable[SecurityAlertRecord]) -> None:
        tbl = Table(title="Security Alerts")
        tbl.add_column("Alert ID", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Status")
        tbl.add_column("Source")
        tbl.add_column("Resource")
        tbl.add_column("Title", overflow="fold")
        for a in alerts:
            tbl.add_row(
                a.alert_id,
                style_badge(a.severity),
                style_badge(a.status),
                a.source,
                a.resource,
                a.title,
            )
        self.console.print(tbl)

    def render_audit_events(self, events: Iterable[AuditEventRecord]) -> None:
        tbl = Table(title="Audit Log")
        tbl.add_column("Timestamp (UTC)")
        tbl.add_column("Actor")
        tbl.add_column("Role")
        tbl.add_column("Event Type")
        tbl.add_column("Severity")
        tbl.add_column("Outcome")
        tbl.add_column("Resource")
        for e in events:
            tbl.add_row(
                e.ts.strftime("%Y-%m-%d %H:%M:%S"),
                e.actor,
                e.actor_role,
                e.event_type,
                style_badge(e.severity),
                style_badge(e.outcome),
                e.resource,
            )
        self.console.print(tbl)
