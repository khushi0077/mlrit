"""Role-based interactive Saffron Bank Rich CLI application.

Pure presentation and navigation layer: delegates every business action,
permission check, query, break-glass workflow, exposure map operation, and
security alert operation to the backend service layer.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from rich.table import Table

from ..alerts.service import SecurityAlertService
from ..auth import AuthService, AuthSession, AuthenticationError, AuthorizationError
from ..security_store import SecurityStore
from ..services.admin_service import AdminService
from ..services.break_glass_service import BreakGlassError, BreakGlassService
from ..services.exposure_service import ExposureMapService
from ..services.query_service import QueryService, SQLValidationError
from .console import UIRenderer, style_badge


class SaffronCLIApp:
    """Interactive role-aware CLI loop."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        rules: dict[str, Any],
        *,
        renderer: UIRenderer | None = None,
        auth_service: AuthService | None = None,
        offline_store: SecurityStore | None = None,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._rules = rules
        self.ui = renderer or UIRenderer()
        self._auth = auth_service or AuthService(settings, policy, offline_store=offline_store)

    def run(self, initial_db: str | None = None) -> int:
        self.ui.banner()
        session = self._login_loop(initial_db)
        if session is None:
            return 0

        store = self._auth.get_store(session)
        try:
            if session.role == "Admin":
                self._admin_loop(session, store)
            elif session.role == "Analyst":
                self._analyst_loop(session, store)
            elif session.role == "Support":
                self._support_loop(session, store)
            elif session.role == "Auditor":
                self._auditor_loop(session, store)
            else:
                self.ui.error(f"Unsupported role: {session.role}")
                return 1
        except (KeyboardInterrupt, EOFError):
            self.ui.info("\nSession terminated.")
        finally:
            self._auth.invalidate_session(session)
        return 0

    def _login_loop(self, initial_db: str | None) -> AuthSession | None:
        for _attempt in range(5):
            db = (initial_db or self.ui.ask_text("Target database [postgres/mysql]", default="postgres")).strip().lower()
            username = self.ui.ask_text("Username (or 'exit' to quit)").strip()
            if username.lower() in ("exit", "quit", "0"):
                return None
            password = self.ui.ask_text("Password", password=True)
            try:
                session = self._auth.authenticate(username, password, db)
                self.ui.success(
                    f"Authenticated as {session.display_name} | Role: {session.role} | "
                    f"Backend: {session.db_backend} ({session.auth_source})"
                )
                return session
            except AuthenticationError as exc:
                self.ui.error(str(exc))
                initial_db = None
        self.ui.error("Maximum authentication attempts reached.")
        return None

    # ── ADMIN WORKFLOW ────────────────────────────────────────────────────────

    def _admin_loop(self, session: AuthSession, store: SecurityStore) -> None:
        admin_svc = AdminService(self._settings, self._policy, self._rules, store)
        bg_svc = BreakGlassService(self._settings, self._policy, store)
        exp_svc = ExposureMapService(self._settings, self._policy, store)
        alert_svc = SecurityAlertService(self._settings, self._rules, store)
        active_db = session.db_backend

        while True:
            self._render_admin_dashboard(session, active_db, admin_svc, bg_svc, alert_svc)
            choice = self.ui.print_menu(
                f"Admin Control Center ({active_db.upper()})",
                [
                    ("1", "System Dashboard & DB Connection Status"),
                    ("2", "Select Database Backend (postgres / mysql)"),
                    ("3", "PII Scanner & Sensitive-Column Inventory"),
                    ("4", "Masking Policy, Apply & Integrity Verification"),
                    ("5", "Break-Glass Governance (Pending / Active / Revoke)"),
                    ("6", "Card Exposure Map"),
                    ("7", "AI Security Alert Center"),
                    ("8", "Audit Logs & Security Incidents"),
                ],
            )
            try:
                if choice == "0":
                    self.ui.info("Logged out.")
                    return
                if choice == "1":
                    self._render_db_statuses(session, admin_svc)
                elif choice == "2":
                    nxt = self.ui.ask_text("Select database [postgres/mysql]", default=active_db).strip().lower()
                    if nxt in ("postgres", "mysql"):
                        active_db = nxt
                        self.ui.success(f"Active database set to {active_db}.")
                    else:
                        self.ui.error("Invalid backend. Choose postgres or mysql.")
                elif choice == "3":
                    self._admin_scanner_submenu(session, active_db, admin_svc)
                elif choice == "4":
                    self._admin_masking_submenu(session, active_db, admin_svc)
                elif choice == "5":
                    self._admin_break_glass_submenu(session, bg_svc)
                elif choice == "6":
                    self._admin_exposure_submenu(session, active_db, exp_svc)
                elif choice == "7":
                    self._admin_alerts_submenu(session, active_db, alert_svc)
                elif choice == "8":
                    ev_filter = self.ui.ask_text("Filter event type (blank for all)", default="").strip() or None
                    events = admin_svc.list_audit_logs(session, event_type=ev_filter, limit=50)
                    self.ui.render_audit_events(events)
                else:
                    self.ui.warning("Invalid option.")
            except (AuthorizationError, BreakGlassError, ValueError, FileNotFoundError, RuntimeError) as exc:
                self.ui.error(str(exc))
            except Exception as exc:
                self.ui.error(f"Operation failed: {exc}")

    def _render_db_statuses(self, session: AuthSession, admin_svc: AdminService) -> None:
        for backend in ("postgres", "mysql"):
            status = admin_svc.check_db_status(session, backend)
            self.ui.render_kv_panel(
                f"DB Status — {backend.upper()}",
                [
                    ("Connected", status["connected"]),
                    ("Masking Applied", status["masking_applied"]),
                    ("Base Tables", status["tables_count"]),
                    ("Role Views", status["views_count"]),
                    ("Error", status["error"] or "None"),
                ],
            )

    def _render_admin_dashboard(
        self,
        session: AuthSession,
        active_db: str,
        admin_svc: AdminService,
        bg_svc: BreakGlassService,
        alert_svc: SecurityAlertService,
    ) -> None:
        try:
            pending = len(bg_svc.list_requests(session, status="PENDING"))
            active_grants = len(bg_svc.list_grants(session, status="ACTIVE"))
            open_alerts = alert_svc.list_alerts(session, status="OPEN")
            crit_high = sum(1 for a in open_alerts if a.severity in ("CRITICAL", "HIGH"))
            scans = admin_svc.get_scan_history(session, active_db, limit=1)
            last_scan = f"{scans[0].scan_id} ({scans[0].column_count} cols)" if scans else "None recorded"
        except Exception:
            pending = active_grants = crit_high = 0
            open_alerts = []
            last_scan = "Unavailable"
        self.ui.render_kv_panel(
            f"Admin Dashboard — {session.display_name}",
            [
                ("Active DB", active_db.upper()),
                ("Latest Scan", last_scan),
                ("Pending Break-Glass Requests", pending),
                ("Active Break-Glass Grants", active_grants),
                ("Open Alerts (CRITICAL/HIGH)", f"{len(open_alerts)} ({crit_high} critical/high)"),
            ],
        )

    def _admin_scanner_submenu(
        self, session: AuthSession, db: str, admin_svc: AdminService
    ) -> None:
        while True:
            sub = self.ui.print_menu(
                f"PII Scanner ({db.upper()})",
                [
                    ("1", "Execute PII Scan"),
                    ("2", "View Scan History & Classification Summaries"),
                    ("3", "Browse Sensitive-Column Inventory"),
                ],
                back=True,
            )
            if sub in ("B", "b"):
                return
            if sub == "0":
                raise KeyboardInterrupt
            if sub == "1":
                sample = int(self.ui.ask_text("Sample size per column (0 = full scan)", default="0"))
                if self.ui.ask_confirm(f"Run PII scan on {db}?", default=True):
                    with self.ui.console.status(f"Scanning {db}…"):
                        rec = admin_svc.run_pii_scan(session, db, sample_size=sample)
                    self.ui.success(f"Scan {rec.scan_id} complete: {rec.table_count} tables, {rec.column_count} columns.")
                    self.ui.render_kv_panel("Classification Summary", list(rec.tag_counts.items()))
            elif sub == "2":
                hist = admin_svc.get_scan_history(session, db, limit=10)
                tbl = Table(title="Scan History")
                tbl.add_column("Scan ID", style="cyan")
                tbl.add_column("Timestamp")
                tbl.add_column("By")
                tbl.add_column("Columns")
                tbl.add_column("Tag Summary")
                for h in hist:
                    tbl.add_row(
                        h.scan_id, h.ts.strftime("%Y-%m-%d %H:%M UTC"), h.triggered_by,
                        str(h.column_count), str(h.tag_counts),
                    )
                self.ui.console.print(tbl)
            elif sub == "3":
                tag_f = self.ui.ask_text(
                    "Filter tag [PII_HIGH/FINANCIAL_CONFIDENTIAL/REVIEW/NON_SENSITIVE or blank]",
                    default="",
                ).strip() or None
                cols = admin_svc.get_sensitive_inventory(session, db, tag_filter=tag_f)
                tbl = Table(title=f"Column Inventory ({len(cols)} columns)")
                tbl.add_column("Table")
                tbl.add_column("Column")
                tbl.add_column("Type")
                tbl.add_column("Tag")
                tbl.add_column("PII Types")
                for c in cols[:60]:
                    tbl.add_row(
                        c["table"], c["column"], c["data_type"],
                        style_badge(c["tag"]), ", ".join(c.get("pii_types") or []),
                    )
                self.ui.console.print(tbl)

    def _admin_masking_submenu(
        self, session: AuthSession, db: str, admin_svc: AdminService
    ) -> None:
        while True:
            sub = self.ui.print_menu(
                f"Masking Policy & Enforcement ({db.upper()})",
                [
                    ("1", "Inspect Role & Permission Matrix"),
                    ("2", "Inspect Masking Policy Rules"),
                    ("3", "Update Policy Rule (policy.yaml)"),
                    ("4", "Apply Masking Views & Roles"),
                    ("5", "Verify Masking Integrity (Residual PII Audit)"),
                    ("6", "Remove Masking (Destructive — Requires Confirmation)"),
                ],
                back=True,
            )
            if sub in ("B", "b"):
                return
            if sub == "0":
                raise KeyboardInterrupt
            if sub == "1":
                perms = admin_svc.inspect_role_permissions(session, db)
                tbl = Table(title="Roles & Permissions")
                tbl.add_column("Role", style="bold")
                tbl.add_column("DB Role / Schema")
                tbl.add_column("Users")
                tbl.add_column("CARD")
                tbl.add_column("PHONE")
                tbl.add_column("FREE_TEXT")
                for p in perms:
                    tbl.add_row(
                        p["role"], f"{p['db_role']} / {p['db_schema']}",
                        ", ".join(p["users"]) or "(none)",
                        p["sample_card_action"], p["sample_phone_action"], p["sample_freetext_action"],
                    )
                self.ui.console.print(tbl)
            elif sub == "2":
                pol = admin_svc.get_policy_overview(session)
                tbl = Table(title="Policy Rules (pii_type_rules)")
                tbl.add_column("PII Type")
                tbl.add_column("Support")
                tbl.add_column("Analyst")
                for ptype, rules_map in sorted(pol["pii_type_rules"].items()):
                    sup = rules_map.get("Support", {})
                    ana = rules_map.get("Analyst", {})
                    tbl.add_row(
                        ptype,
                        f"{sup.get('action', '-')}" + (f" ({sup.get('format')})" if sup.get("format") else ""),
                        f"{ana.get('action', '-')}",
                    )
                self.ui.console.print(tbl)
            elif sub == "3":
                ptype = self.ui.ask_text("PII Type (e.g. PHONE, EMAIL)").strip().upper()
                role_name = self.ui.ask_text("Target Role (Support / Analyst / Auditor)").strip()
                action = self.ui.ask_text("Action (REVEAL / PARTIAL / HASH / REDACT)").strip().upper()
                fmt = self.ui.ask_text("Format (only if PARTIAL, else blank)", default="").strip() or None
                redact_as = self.ui.ask_text("Redact literal (only if REDACT, else blank)", default="").strip() or None
                if self.ui.ask_confirm(f"Update policy for {ptype}.{role_name} -> {action}?"):
                    res = admin_svc.update_pii_type_policy(
                        session, pii_type=ptype, role_name=role_name,
                        action=action, format_name=fmt, redact_as=redact_as,
                    )
                    self.ui.success(f"Updated policy.yaml: {res}. Re-run 'Apply' to enforce in DB.")
            elif sub == "4":
                dry = self.ui.ask_confirm("Dry-run only?", default=False)
                if dry or self.ui.ask_confirm(f"Apply masking views and verify checksums on {db}?", default=True):
                    with self.ui.console.status(f"Applying masking on {db}…"):
                        summary = admin_svc.apply_masking(session, db, dry_run=dry)
                    self.ui.success(
                        f"Apply finished ({summary.statements_executed}/{summary.statements_total} stmts, "
                        f"checksums_verified={summary.checksums_verified})."
                    )
                    if not dry and session.auth_source == "bootstrap_admin":
                        self.ui.info("DB roles provisioned; log out and re-authenticate to switch to live DB role session.")
            elif sub == "5":
                sample = int(self.ui.ask_text("Audit sample rows/column (0 = full table)", default="0"))
                with self.ui.console.status(f"Running residual-PII audit on {db}…"):
                    summary = admin_svc.verify_integrity(session, db, sample=sample)
                if summary.passed:
                    self.ui.success(f"Integrity verification PASSED: residual={summary.total_residual}")
                else:
                    self.ui.error(f"Integrity verification FAILED: residual={summary.total_residual}")
            elif sub == "6":
                if self.ui.ask_confirm(f"CONFIRM DESTRUCTIVE ACTION: Remove all masking views/roles from {db}?", default=False):
                    admin_svc.remove_masking(session, db)
                    self.ui.success(f"Masking removed from {db}.")

    def _admin_break_glass_submenu(self, session: AuthSession, bg_svc: BreakGlassService) -> None:
        while True:
            sub = self.ui.print_menu(
                "Break-Glass Governance",
                [
                    ("1", "Review Pending Requests (Approve / Reject)"),
                    ("2", "Inspect Active Grants & Revoke"),
                    ("3", "Inspect Expired & Historical Grants"),
                ],
                back=True,
            )
            if sub in ("B", "b"):
                return
            if sub == "0":
                raise KeyboardInterrupt
            if sub == "1":
                reqs = bg_svc.list_requests(session, status="PENDING")
                self.ui.render_break_glass_requests(reqs)
                if not reqs:
                    continue
                req_id = self.ui.ask_text("Enter Request ID to decide (blank to skip)", default="").strip()
                if not req_id:
                    continue
                decision = self.ui.ask_text("Decision [approve/reject]").strip().lower()
                if decision == "approve":
                    mins = int(self.ui.ask_text("Permitted duration in minutes (1-240)", default="15"))
                    note = self.ui.ask_text("Approval note (optional)", default="")
                    if self.ui.ask_confirm(f"Approve {req_id} for {mins} minute(s)?", default=True):
                        _, grant = bg_svc.approve_request(session, req_id, mins, note=note)
                        self.ui.success(f"Approved! Grant ID: {grant.grant_id} (expires {grant.expires_at.isoformat()})")
                elif decision == "reject":
                    reason = self.ui.ask_text("Rejection reason", default="Denied by administrator")
                    if self.ui.ask_confirm(f"Reject {req_id}?", default=True):
                        bg_svc.reject_request(session, req_id, reason=reason)
                        self.ui.success(f"Request {req_id} rejected.")
            elif sub == "2":
                grants = bg_svc.list_grants(session, status="ACTIVE")
                self.ui.render_break_glass_grants(grants)
                if grants:
                    gid = self.ui.ask_text("Enter Grant ID to revoke immediately (blank to skip)", default="").strip()
                    if gid and self.ui.ask_confirm(f"Immediately revoke grant {gid}?", default=True):
                        bg_svc.revoke_grant(session, gid)
                        self.ui.success(f"Grant {gid} revoked immediately.")
            elif sub == "3":
                grants = bg_svc.list_grants(session)
                self.ui.render_break_glass_grants(grants)

    def _admin_exposure_submenu(
        self, session: AuthSession, db: str, exp_svc: ExposureMapService
    ) -> None:
        while True:
            sub = self.ui.print_menu(
                f"Exposure Map ({db.upper()})",
                [
                    ("1", "Run Live Card Exposure Scan & Protection Verification"),
                    ("2", "View Latest Exposure Map Summary"),
                    ("3", "Search Individual Card by HMAC Identifier"),
                ],
                back=True,
            )
            if sub in ("B", "b"):
                return
            if sub == "0":
                raise KeyboardInterrupt
            if sub == "1":
                with self.ui.console.status(f"Scanning & verifying card exposure on {db}…"):
                    snap = exp_svc.scan_exposure(session, db)
                self.ui.success(f"Exposure snapshot {snap.snapshot_id} captured ({snap.total_occurrences:,} occurrences).")
                view = exp_svc.get_exposure_view(session, db)
                if view:
                    self.ui.render_exposure_view(view, is_admin=True)
            elif sub == "2":
                view = exp_svc.get_exposure_view(session, db)
                if view is None:
                    self.ui.warning("No exposure snapshot yet. Run option [1] first.")
                else:
                    self.ui.render_exposure_view(view, is_admin=True)
            elif sub == "3":
                q = self.ui.ask_text("Enter HMAC prefix or 'HMAC: xxxx...yyyy'").strip()
                view = exp_svc.get_exposure_view(session, db, card_query=q)
                if view is None or not view.cards:
                    self.ui.warning("No matching card identifier found.")
                else:
                    self.ui.render_exposure_view(view, is_admin=True)

    def _admin_alerts_submenu(
        self, session: AuthSession, db: str, alert_svc: SecurityAlertService
    ) -> None:
        while True:
            sub = self.ui.print_menu(
                f"AI Security Alert Center ({db.upper()})",
                [
                    ("1", "Run Security Analysis Engine"),
                    ("2", "View Critical & High Alerts"),
                    ("3", "View All Alerts & History"),
                    ("4", "Inspect / Acknowledge / Resolve Alert"),
                ],
                back=True,
            )
            if sub in ("B", "b"):
                return
            if sub == "0":
                raise KeyboardInterrupt
            if sub == "1":
                alerts, ai_res = alert_svc.run_analysis(session, db)
                self.ui.info(f"Analysis status: {ai_res.status} — {ai_res.summary}")
                self.ui.render_alerts(alerts)
            elif sub == "2":
                alerts = [
                    a for a in alert_svc.list_alerts(session)
                    if a.severity in ("CRITICAL", "HIGH")
                ]
                self.ui.render_alerts(alerts)
            elif sub == "3":
                self.ui.render_alerts(alert_svc.list_alerts(session))
            elif sub == "4":
                aid = self.ui.ask_text("Enter Alert ID").strip()
                alert = alert_svc.get_alert_detail(session, aid)
                self.ui.render_kv_panel(
                    f"Alert {alert.alert_id}",
                    [
                        ("Severity", style_badge(alert.severity)),
                        ("Status", style_badge(alert.status)),
                        ("Title", alert.title),
                        ("Resource", alert.resource),
                        ("Evidence", str(alert.evidence)),
                        ("Explanation", alert.explanation),
                        ("Recommendation", alert.recommendation),
                    ],
                )
                act = self.ui.ask_text("Action [ack/resolve/skip]", default="skip").strip().lower()
                if act == "ack" and self.ui.ask_confirm(f"Acknowledge {aid}?"):
                    alert_svc.acknowledge_alert(session, aid)
                    self.ui.success("Alert acknowledged.")
                elif act == "resolve":
                    note = self.ui.ask_text("Resolution note (min 5 chars)")
                    if self.ui.ask_confirm(f"Resolve {aid}?"):
                        alert_svc.resolve_alert(session, aid, note)
                        self.ui.success("Alert resolved.")

    # ── ANALYST WORKFLOW ──────────────────────────────────────────────────────

    def _analyst_loop(self, session: AuthSession, store: SecurityStore) -> None:
        q_svc = QueryService(self._settings, self._policy, store)
        exp_svc = ExposureMapService(self._settings, self._policy, store)

        while True:
            views = q_svc.list_permitted_views(session)
            own_events = q_svc.get_own_audit_trail(session, limit=10)
            self.ui.render_kv_panel(
                f"Analyst Dashboard — {session.display_name}",
                [
                    ("Database / Schema", f"{session.db_backend.upper()} / {session.db_schema}"),
                    ("Permitted Masked Views", len(views)),
                    ("Recent Own Actions", len(own_events)),
                ],
            )
            choice = self.ui.print_menu(
                "Analyst Workspace (Masked Analytics)",
                [
                    ("1", "List Permitted Masked Tables & Views"),
                    ("2", "Execute Masked SQL Query (SELECT / WITH)"),
                    ("3", "View Permitted Card Exposure Map"),
                    ("4", "View My Audit Trail"),
                ],
            )
            try:
                if choice == "0":
                    return
                if choice == "1":
                    tbl = Table(title=f"Permitted Views in {session.db_schema}")
                    tbl.add_column("Table")
                    tbl.add_column("Columns")
                    tbl.add_column("Masking Breakdown")
                    for v in views:
                        cnts = Counter(c["effective_action"] for c in v["columns"])
                        tbl.add_row(v["table"], str(len(v["columns"])), str(dict(cnts)))
                    self.ui.console.print(tbl)
                elif choice == "2":
                    sql = self.ui.ask_text("SQL (SELECT/WITH)")
                    limit = int(self.ui.ask_text("Max rows preview", default="25"))
                    res = q_svc.execute_analyst_sql(session, sql, max_rows=limit)
                    self.ui.render_query_result("Analyst Masked Query Result", res)
                elif choice == "3":
                    view = exp_svc.get_exposure_view(session)
                    if view is None:
                        self.ui.warning("Exposure Map has not been generated by Admin yet.")
                    else:
                        self.ui.render_exposure_view(view, is_admin=False)
                elif choice == "4":
                    self.ui.render_audit_events(q_svc.get_own_audit_trail(session, limit=50))
                else:
                    self.ui.warning("Invalid option.")
            except (AuthorizationError, SQLValidationError, ValueError) as exc:
                self.ui.error(str(exc))
            except Exception as exc:
                self.ui.error(f"Query failed: {exc}")

    # ── SUPPORT WORKFLOW ──────────────────────────────────────────────────────

    def _support_loop(self, session: AuthSession, store: SecurityStore) -> None:
        q_svc = QueryService(self._settings, self._policy, store)
        bg_svc = BreakGlassService(self._settings, self._policy, store)

        while True:
            grants = bg_svc.list_grants(session, status="ACTIVE")
            reqs = bg_svc.list_requests(session)
            self.ui.render_kv_panel(
                f"Support Dashboard — {session.display_name}",
                [
                    ("Database / Schema", f"{session.db_backend.upper()} / {session.db_schema}"),
                    ("Active Break-Glass Grants", len(grants)),
                    ("Total Break-Glass Requests", len(reqs)),
                ],
            )
            if grants:
                self.ui.render_break_glass_grants(grants)

            choice = self.ui.print_menu(
                "Support Operations Console",
                [
                    ("1", "Lookup Customer Record (Masked + Active Break-Glass)"),
                    ("2", "Browse Permitted Support Views"),
                    ("3", "Request Break-Glass Access (Single Sensitive Field)"),
                    ("4", "View My Break-Glass Request History & Remaining Duration"),
                ],
            )
            try:
                if choice == "0":
                    return
                if choice == "1":
                    cid = self.ui.ask_text("Customer ID (e.g. CIF-...)").strip()
                    results = q_svc.lookup_support_customer(session, cid)
                    for tbl_name, qres in results.items():
                        self.ui.render_query_result(f"Support View: {tbl_name}", qres)
                elif choice == "2":
                    views = q_svc.list_permitted_views(session)
                    self.ui.info("Available tables: " + ", ".join(v["table"] for v in views))
                    tbl_name = self.ui.ask_text("Table name").strip()
                    limit = int(self.ui.ask_text("Rows to preview", default="10"))
                    qres = q_svc.browse_support_table(session, tbl_name, limit=limit)
                    self.ui.render_query_result(f"Support View: {tbl_name}", qres)
                elif choice == "3":
                    db = self.ui.ask_text("Database [postgres/mysql]", default=session.db_backend).strip().lower()
                    eligible = bg_svc.list_eligible_fields(session, db)
                    self.ui.info("Approved tables: " + ", ".join(eligible.keys()))
                    tbl_name = self.ui.ask_text("Select approved table").strip()
                    if tbl_name not in eligible:
                        self.ui.error(f"Invalid table: {tbl_name}")
                        continue
                    cols_list = eligible[tbl_name]
                    col_tbl = Table(title=f"Sensitive Fields in {tbl_name}")
                    col_tbl.add_column("Column")
                    col_tbl.add_column("Tag")
                    col_tbl.add_column("Current Masking")
                    for c in cols_list:
                        col_tbl.add_row(c["column"], style_badge(c["tag"]), c["effective_action"])
                    self.ui.console.print(col_tbl)
                    col_name = self.ui.ask_text("Select ONE sensitive column").strip()
                    just = self.ui.ask_text("Mandatory business justification (min 10 chars)")
                    if self.ui.ask_confirm(f"Submit Break-Glass request for {tbl_name}.{col_name}?", default=True):
                        rec = bg_svc.submit_request(session, db, tbl_name, col_name, just)
                        self.ui.success(f"Submitted! Request ID: {rec.request_id} (Status: {rec.status})")
                elif choice == "4":
                    self.ui.render_break_glass_requests(bg_svc.list_requests(session))
                    self.ui.render_break_glass_grants(bg_svc.list_grants(session))
                else:
                    self.ui.warning("Invalid option.")
            except (AuthorizationError, BreakGlassError, ValueError) as exc:
                self.ui.error(str(exc))
            except Exception as exc:
                self.ui.error(f"Support operation failed: {exc}")

    # ── AUDITOR WORKFLOW (Strictly Read-Only) ─────────────────────────────────

    def _auditor_loop(self, session: AuthSession, store: SecurityStore) -> None:
        admin_svc = AdminService(self._settings, self._policy, self._rules, store)
        bg_svc = BreakGlassService(self._settings, self._policy, store)
        exp_svc = ExposureMapService(self._settings, self._policy, store)
        alert_svc = SecurityAlertService(self._settings, self._rules, store)

        while True:
            scans = admin_svc.get_scan_history(session, limit=1)
            mask_runs = admin_svc.get_masking_history(session, limit=1)
            alerts = alert_svc.list_alerts(session)
            grants = bg_svc.list_grants(session, status="ACTIVE")
            self.ui.render_kv_panel(
                f"Auditor Oversight Dashboard (Read-Only) — {session.display_name}",
                [
                    ("Database / Schema", f"{session.db_backend.upper()} / {session.db_schema}"),
                    ("Latest Scan", scans[0].scan_id if scans else "None"),
                    ("Latest Masking Integrity", f"{mask_runs[0].operation}: residual={mask_runs[0].residual_count}" if mask_runs else "None"),
                    ("Active Break-Glass Grants", len(grants)),
                    ("Security Alerts Total", len(alerts)),
                ],
            )
            choice = self.ui.print_menu(
                "Auditor Compliance Portal (Read-Only)",
                [
                    ("1", "Scan History & Classification Summaries"),
                    ("2", "Masking Application & Integrity Verification History"),
                    ("3", "Break-Glass Request & Grant History"),
                    ("4", "Exposure Map Summaries"),
                    ("5", "AI Security Alert History"),
                ],
            )
            try:
                if choice == "0":
                    return
                if choice == "1":
                    hist = admin_svc.get_scan_history(session, limit=20)
                    tbl = Table(title="Scan History (Read-Only)")
                    tbl.add_column("Scan ID", style="cyan")
                    tbl.add_column("DB")
                    tbl.add_column("Timestamp")
                    tbl.add_column("Columns")
                    tbl.add_column("Classification Summary")
                    for h in hist:
                        tbl.add_row(h.scan_id, h.database_id, h.ts.strftime("%Y-%m-%d %H:%M UTC"), str(h.column_count), str(h.tag_counts))
                    self.ui.console.print(tbl)
                elif choice == "2":
                    runs = admin_svc.get_masking_history(session, limit=20)
                    tbl = Table(title="Masking & Integrity Verification History")
                    tbl.add_column("Run ID", style="cyan")
                    tbl.add_column("DB")
                    tbl.add_column("Op")
                    tbl.add_column("Actor")
                    tbl.add_column("Checksum OK")
                    tbl.add_column("Residual")
                    tbl.add_column("Status")
                    for r in runs:
                        tbl.add_row(
                            r.run_id, r.database_id, r.operation, r.actor,
                            str(r.checksum_verified), str(r.residual_count), style_badge(r.status),
                        )
                    self.ui.console.print(tbl)
                elif choice == "3":
                    self.ui.render_break_glass_requests(bg_svc.list_requests(session))
                    self.ui.render_break_glass_grants(bg_svc.list_grants(session))
                elif choice == "4":
                    view = exp_svc.get_exposure_view(session)
                    if view is None:
                        self.ui.warning("No exposure snapshots recorded yet.")
                    else:
                        self.ui.render_exposure_view(view, is_admin=False)
                elif choice == "5":
                    self.ui.render_alerts(alert_svc.list_alerts(session))
                else:
                    self.ui.warning("Invalid option.")
            except AuthorizationError as exc:
                self.ui.error(str(exc))
            except Exception as exc:
                self.ui.error(f"Read failed: {exc}")
