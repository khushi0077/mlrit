"""Restrained, role-based Streamlit views backed strictly by `WebController`."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd
import streamlit as st

from ..auth import AuthSession, AuthenticationError, AuthorizationError
from ..services.break_glass_service import BreakGlassError, BreakGlassService
from ..services.exposure_service import ExposureView
from ..services.query_service import QueryResult, SQLValidationError
from .controller import (
    ADMIN_TARGET_DB_KEY,
    ALLOWED_MASKING_ACTIONS,
    NAV_PAGE_KEY,
    WebController,
    human_location_label,
    sanitize_message,
)
from .theme import (
    build_action_breakdown_chart,
    build_classification_chart,
    build_exposure_location_chart,
    render_danger_marker,
    render_db_health_cards,
    render_empty_state,
    render_login_hero,
    render_section_header,
    render_sidebar_brand,
    render_status_strip,
    render_workspace_bar,
)


def _df_rows(
    columns: list[str],
    rows: list[tuple[Any, ...]] | list[list[Any]],
    *,
    bg_cols: list[str] | None = None,
) -> pd.DataFrame:
    bg_set = set(bg_cols or [])
    headers = [f"{c} [BG]" if c in bg_set else c for c in columns]
    normalized = [
        ["NULL" if val is None else str(val) for val in row]
        for row in rows
    ]
    return pd.DataFrame(normalized, columns=headers)


def _render_query_result(title: str, result: QueryResult, *, key_prefix: str = "qr") -> None:
    bg_set = set(result.active_break_glass_columns or [])
    with st.container(border=True):
        render_status_strip(
            [
                ("Rows", str(len(result.rows))),
                ("Columns", str(len(result.columns))),
                ("Latency", f"{result.duration_ms:.1f} ms"),
                ("Break-Glass Reveals", str(len(bg_set))),
            ],
            badge="TRUNCATED" if result.truncated else "COMPLETE",
            badge_tone="warning" if result.truncated else "emerald",
        )
        if result.rows and len(result.rows) <= 3 and len(result.columns) > 8:
            st.caption(f"{title} — {len(result.rows)} row(s), {result.duration_ms:.1f} ms")
            for idx, row in enumerate(result.rows, 1):
                label = f"{title} #{idx}" if len(result.rows) > 1 else title
                with st.expander(label, expanded=(idx == 1)):
                    kv_rows = [
                        (
                            f"{col} [BG]" if col in bg_set else col,
                            "NULL" if val is None else str(val),
                        )
                        for col, val in zip(result.columns, row)
                    ]
                    st.dataframe(
                        pd.DataFrame(kv_rows, columns=["Field", "Value"]),
                        width="stretch",
                        hide_index=True,
                    )
        else:
            st.caption(f"{title} ({len(result.rows)} rows, {result.duration_ms:.1f} ms)")
            st.dataframe(
                _df_rows(result.columns, result.rows, bg_cols=result.active_break_glass_columns),
                width="stretch",
                hide_index=True,
            )
        if result.active_break_glass_columns:
            st.warning(
                "Active Break-Glass reveal on column(s): "
                + ", ".join(result.active_break_glass_columns)
            )
        if result.truncated:
            st.info("Results truncated to display limit.")


def _render_exposure_view(view: ExposureView, *, is_admin: bool) -> None:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric(
        "Unique Valid Cards",
        f"{view.unique_cards_count:,}",
        delta="HMAC-correlated",
        delta_arrow="off",
        delta_color="off",
        border=True,
    )
    c2.metric(
        "Multi-Location Cards",
        f"{view.multi_location_cards_count:,}",
        delta="Cross-table spread",
        delta_arrow="off",
        delta_color="off",
        border=True,
    )
    c3.metric(
        "Total Occurrences",
        f"{view.total_occurrences:,}",
        delta=f"{len(view.location_counts)} location(s)",
        delta_arrow="off",
        delta_color="off",
        border=True,
    )
    is_masked = view.overall_protection == "MASKED"
    c4.metric(
        "Protection Status",
        view.overall_protection,
        delta="Verified on role views" if is_masked else "Review protection status",
        delta_arrow="off",
        delta_color="normal" if is_masked else "inverse",
        border=True,
    )

    st.caption(
        f"Snapshot `{view.snapshot_id}` | Backend `{view.database_id.upper()}` | Captured `{view.ts}`"
    )
    if view.overall_protection == "MASKED":
        st.success("Verified Protection Status: MASKED across detected card locations.")
    elif view.overall_protection == "UNMASKED":
        st.error("Verified Protection Status: UNMASKED — immediate admin review required.")
    else:
        st.warning(f"Verified Protection Status: {view.overall_protection}")

    loc_prot = view.protection_status.get("locations", {})
    loc_rows = []
    for loc_key, count in sorted(view.location_counts.items(), key=lambda kv: -kv[1]):
        loc_meta = loc_prot.get(loc_key, {})
        st_val = loc_meta.get("status", view.overall_protection) if is_admin else view.overall_protection
        row_data: dict[str, Any] = {
            "Location": human_location_label(loc_key),
            "Table.Column": loc_key,
            "Occurrences": count,
            "Protection": st_val,
        }
        if is_admin and isinstance(loc_meta.get("roles"), dict):
            row_data["Role Verification"] = ", ".join(
                f"{r}: {v}" for r, v in sorted(loc_meta["roles"].items())
            )
        loc_rows.append(row_data)

    if loc_rows:
        with st.container(border=True):
            render_section_header(
                "Aggregate Card Exposure by Location",
                "Verified Luhn-valid card occurrences correlated across database locations.",
                badge_text=f"{len(loc_rows)} LOCATIONS",
                badge_tone="teal",
            )
            loc_df = pd.DataFrame(loc_rows)
            st.dataframe(
                loc_df,
                width="stretch",
                hide_index=True,
                column_config={"Occurrences": st.column_config.NumberColumn(format="%d")},
            )
            st.altair_chart(build_exposure_location_chart(loc_df), width="stretch")

    if view.cards:
        with st.container(border=True):
            render_section_header(
                f"Individual Card Exposure (Top {len(view.cards)} by Occurrences)",
                "HMAC-SHA256 keyed identifiers only; zero raw card numbers exposed.",
                badge_text="HMAC ONLY",
                badge_tone="emerald",
            )
            card_rows = [
                {
                    "Card Identifier": c["card_identifier"],
                    "Detected Locations": ", ".join(
                        f"{k}: {v:,}" for k, v in c["locations"].items()
                    ),
                    "Total": c["total_occurrences"],
                    "Status": c["protection_status"],
                }
                for c in view.cards
            ]
            st.dataframe(
                pd.DataFrame(card_rows),
                width="stretch",
                hide_index=True,
                column_config={"Total": st.column_config.NumberColumn(format="%d")},
            )


def _render_break_glass_requests_table(reqs: list[Any]) -> None:
    if not reqs:
        render_empty_state(
            "No Break-Glass Requests",
            "No temporary single-field access requests match this filter.",
        )
        return
    rows = [
        {
            "Request ID": r.request_id,
            "Requester": r.requesting_user,
            "Target Field": f"{r.database_id}:{r.table_name}.{r.column_name}",
            "Status": r.status,
            "Requested At (UTC)": r.requested_at.strftime("%Y-%m-%d %H:%M"),
            "Justification": r.justification,
            "Decided By": r.decided_by or "-",
            "Decision Note": r.decision_note or "-",
        }
        for r in reqs
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _render_break_glass_grants_table(grants: list[Any]) -> None:
    if not grants:
        render_empty_state(
            "No Break-Glass Grants",
            "All masked fields currently enforce default role masking without temporary overrides.",
        )
        return
    rows = [
        {
            "Grant ID": g.grant_id,
            "User": g.requesting_user,
            "Approved By": g.approving_admin,
            "Target Field": f"{g.database_id}:{g.table_name}.{g.column_name}",
            "Status": g.grant_status,
            "Remaining": BreakGlassService.format_remaining(g),
            "Expires (UTC)": g.expires_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Revoked By": g.revoked_by or "-",
        }
        for g in grants
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _render_alerts_table(alerts: list[Any]) -> None:
    if not alerts:
        render_empty_state(
            "No Security Alerts Matched",
            "No deterministic or AI-correlated alerts match the selected severity and status filters.",
        )
        return
    rows = [
        {
            "Alert ID": a.alert_id,
            "Severity": a.severity,
            "Status": a.status,
            "Source": a.source,
            "Database": a.database_id,
            "Resource": a.resource,
            "Title": a.title,
            "Updated (UTC)": a.updated_at.strftime("%Y-%m-%d %H:%M"),
        }
        for a in alerts
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _render_audit_table(events: list[Any]) -> None:
    if not events:
        render_empty_state(
            "No Audit Events Matched",
            "Adjust the event type filter or run an operational workflow to view recent audit entries.",
        )
        return
    rows = [
        {
            "Timestamp (UTC)": e.ts.strftime("%Y-%m-%d %H:%M:%S"),
            "Actor": e.actor,
            "Role": e.actor_role,
            "Event Type": e.event_type,
            "Severity": e.severity,
            "Outcome": e.outcome,
            "Database": e.database_id,
            "Resource": e.resource,
        }
        for e in events
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _safe_exec(ctrl: WebController, fn) -> Any:
    settings = ctrl.runtime.settings
    try:
        return fn()
    except (
        AuthenticationError,
        AuthorizationError,
        BreakGlassError,
        SQLValidationError,
        PermissionError,
        ValueError,
        FileNotFoundError,
        KeyError,
        RuntimeError,
    ) as exc:
        st.error(sanitize_message(exc, settings))
    except Exception as exc:
        st.error(f"Operation failed: {sanitize_message(exc, settings)}")
    return None


# ── Login & Navigation Shell ──────────────────────────────────────────────────

def render_login(ctrl: WebController) -> None:
    _, col_center, _ = st.columns([0.9, 1.5, 0.9])
    with col_center:
        render_login_hero()
        st.info(
            "Authenticate with your database-backed Saffron account. Role permissions "
            "are derived exclusively from database role membership and policy.yaml."
        )

        if st.session_state.get("saffron_login_error"):
            st.error(str(st.session_state["saffron_login_error"]))

        with st.form("saffron_login_form", clear_on_submit=False):
            db_backend = st.selectbox(
                "Target Database Backend",
                options=["postgres", "mysql"],
                index=0,
                key="saffron_login_db",
            )
            username = st.text_input("Username", key="saffron_login_user")
            password = st.text_input("Password", type="password", key="saffron_login_pw")
            submitted = st.form_submit_button("Sign In", type="primary", width="stretch")

    if submitted:
        # Immediately strip raw password from client session_state
        st.session_state.pop("saffron_login_pw", None)
        try:
            ctrl.login(username, password, db_backend, st.session_state)
            st.session_state.pop("saffron_login_user", None)
            st.rerun()
        except AuthenticationError as exc:
            st.session_state["saffron_login_error"] = sanitize_message(
                exc, ctrl.runtime.settings
            )
            st.rerun()
        except Exception as exc:
            st.session_state["saffron_login_error"] = sanitize_message(
                exc, ctrl.runtime.settings
            )
            st.rerun()


def render_sidebar(ctrl: WebController, session: AuthSession) -> str:
    render_sidebar_brand(session.role)
    with st.sidebar.container(border=True):
        st.markdown(f"**User:** {session.display_name}")
        st.markdown(f"**Username:** `{session.username}`")
        st.markdown(f"**Role:** `{session.role}`")
        st.markdown(f"**Schema:** `{session.db_schema}`")
        st.markdown(f"**Backend:** `{session.db_backend.upper()}`")

    pages = list(ctrl.permitted_pages(session))
    current_pref = st.session_state.get(NAV_PAGE_KEY, pages[0])
    default_idx = pages.index(current_pref) if current_pref in pages else 0

    def _on_nav_change() -> None:
        st.session_state[NAV_PAGE_KEY] = st.session_state["saffron_nav_radio"]

    chosen = st.sidebar.radio(
        "Workspace Navigation",
        options=pages,
        index=default_idx,
        key="saffron_nav_radio",
        on_change=_on_nav_change,
    )
    if NAV_PAGE_KEY not in st.session_state:
        st.session_state[NAV_PAGE_KEY] = chosen

    st.sidebar.divider()
    if st.sidebar.button("Logout", key="saffron_logout_btn", width="stretch"):
        ctrl.logout(st.session_state)
        st.rerun()

    # Enforce backend page authorization before returning active page
    requested = st.session_state.get(NAV_PAGE_KEY, chosen)
    return ctrl.resolve_active_page(session, requested)


# ── ADMIN PAGES ───────────────────────────────────────────────────────────────

def _admin_target_db(session: AuthSession) -> str:
    val = str(st.session_state.get(ADMIN_TARGET_DB_KEY, session.db_backend)).lower()
    return val if val in ("postgres", "mysql") else session.db_backend


def _render_alert_summary_metrics(
    alerts: list[Any], *, open_delta: str, crit_delta: str
) -> None:
    if not alerts:
        return
    a1, a2, a3, a4 = st.columns(4)
    open_cnt = sum(1 for a in alerts if a.status == "OPEN")
    crit_cnt = sum(1 for a in alerts if a.severity in ("CRITICAL", "HIGH"))
    res_cnt = sum(1 for a in alerts if a.status == "RESOLVED")
    a1.metric("Total Alerts" if open_delta == "Read-only status" else "Matching Alerts", len(alerts), delta="All recorded" if open_delta == "Read-only status" else "Current filter", delta_arrow="off", delta_color="off", border=True)
    a2.metric("Open", open_cnt, delta=open_delta if open_cnt else "None open", delta_arrow="off", delta_color="off", border=True)
    a3.metric("Critical / High", crit_cnt, delta=crit_delta if crit_cnt else "None", delta_arrow="off", delta_color="inverse" if crit_cnt else "off", border=True)
    a4.metric("Resolved", res_cnt, delta="Closed incidents", delta_arrow="off", delta_color="off", border=True)


def _render_exposure_snapshots_expander(
    ctrl: WebController, session: AuthSession, db_backend: str | None = None, *, include_actor: bool = False
) -> None:
    snaps = _safe_exec(ctrl, lambda: ctrl.list_exposure_snapshots(session, db_backend, limit=10)) or []
    if not snaps:
        return
    with st.expander("Exposure Snapshot History"):
        rows = []
        for s in snaps:
            row = {
                "Snapshot ID": s.snapshot_id,
                "Timestamp (UTC)": s.ts.strftime("%Y-%m-%d %H:%M"),
            }
            if include_actor:
                row["By"] = s.triggered_by
            row.update({
                "Unique Cards": s.unique_cards_count,
                "Occurrences": s.total_occurrences,
                "Overall Protection": s.protection_status.get("overall", "UNKNOWN"),
            })
            rows.append(row)
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def _render_admin_dashboard(ctrl: WebController, session: AuthSession, active_db: str) -> str:
    col_sel, col_info = st.columns([1, 2])
    with col_sel:
        new_db = st.selectbox(
            "Target Database Backend for Admin Actions",
            options=["postgres", "mysql"],
            index=0 if active_db == "postgres" else 1,
            key="admin_backend_selector",
        )
        if new_db != active_db:
            st.session_state[ADMIN_TARGET_DB_KEY] = new_db
            active_db = new_db
    with col_info:
        st.info(
            f"Oversight audit/Break-Glass store is bound to your authenticated session DB (`{session.db_backend.upper()}`). "
            "To approve Break-Glass requests submitted on the other database, log in selecting that backend."
        )

    metrics = _safe_exec(ctrl, lambda: ctrl.get_admin_dashboard_metrics(session, active_db))
    if metrics:
        m1, m2, m3 = st.columns(3)
        m1.metric("Active Target DB", metrics["active_db"].upper(), delta="Operational scope", delta_arrow="off", delta_color="off", border=True)
        m2.metric("Pending Break-Glass", metrics["pending_bg"], delta="Needs Admin review" if metrics["pending_bg"] else "Queue clear", delta_arrow="off", delta_color="off", border=True)
        m3.metric("Active Grants", metrics["active_grants"], delta="Time-bounded access" if metrics["active_grants"] else "None active", delta_arrow="off", delta_color="off", border=True)
        m4, m5 = st.columns(2)
        m4.metric("Latest Scan", metrics["last_scan"], delta=f"Engine: {active_db.upper()}", delta_arrow="off", delta_color="off", border=True)
        m5.metric("Open Alerts (CRIT/HIGH)", f"{metrics['open_alerts']} ({metrics['crit_high_alerts']})", delta=f"{metrics['crit_high_alerts']} critical / high", delta_arrow="off", delta_color="inverse" if metrics["crit_high_alerts"] else "off", border=True)

    render_section_header(
        "Database Connection & Masking Status",
        "Live verification of database availability, base table counts, and role masking schemas.",
        badge_text="LIVE TELEMETRY",
        badge_tone="emerald",
    )
    statuses = _safe_exec(ctrl, lambda: ctrl.check_both_db_statuses(session))
    if statuses:
        render_db_health_cards(statuses, sanitize_message, ctrl.runtime.settings)
        with st.expander("Tabular Database Status Details"):
            st.dataframe(
                pd.DataFrame([
                    {
                        "Database": s["database"].upper(),
                        "Connected": s["connected"],
                        "Masking Applied": s["masking_applied"],
                        "Base Tables": s["tables_count"],
                        "Role Views": s["views_count"],
                        "Error": sanitize_message(s["error"], ctrl.runtime.settings) if s["error"] else "None",
                    }
                    for s in statuses
                ]),
                width="stretch",
                hide_index=True,
            )
    return active_db


def _render_admin_scanner(ctrl: WebController, session: AuthSession, active_db: str) -> None:
    st.caption(f"Target backend: `{active_db.upper()}`")
    tab_run, tab_hist, tab_inv = st.tabs(["Execute PII Scan", "Scan History", "Sensitive-Column Inventory"])
    with tab_run:
        sample_size = st.number_input("Sample size per column (0 = full scan)", min_value=0, max_value=1000000, value=0, step=100)
        confirm_scan = st.checkbox(f"Confirm PII scan execution on {active_db.upper()}")
        if st.button("Run PII Scan", type="primary", disabled=not confirm_scan):
            with st.spinner(f"Scanning {active_db}…"):
                rec = _safe_exec(ctrl, lambda: ctrl.run_pii_scan(session, active_db, sample_size=int(sample_size)))
            if rec:
                st.session_state["saffron_admin_scan_rec"] = rec
        rec = st.session_state.get("saffron_admin_scan_rec")
        if rec:
            st.success(f"Scan `{rec.scan_id}` complete: {rec.table_count} tables, {rec.column_count} columns.")
            with st.container(border=True):
                col_t, col_c = st.columns([1, 1.2])
                with col_t:
                    st.dataframe(pd.DataFrame(list(rec.tag_counts.items()), columns=["Tag", "Columns"]), width="stretch", hide_index=True)
                with col_c:
                    cls_chart = build_classification_chart(rec.tag_counts)
                    if cls_chart is not None:
                        st.altair_chart(cls_chart, width="stretch")

    with tab_hist:
        hist = _safe_exec(ctrl, lambda: ctrl.get_scan_history(session, active_db, limit=20))
        if hist is None:
            return
        if not hist:
            render_empty_state("No Scans Recorded Yet", "Execute a PII scan in the adjacent tab to capture schema classification history.")
            return
        latest_chart = build_classification_chart(hist[0].tag_counts)
        if latest_chart is not None:
            with st.container(border=True):
                render_section_header(
                    f"Latest Classification Distribution ({hist[0].scan_id})",
                    f"{hist[0].table_count} tables / {hist[0].column_count} columns on {hist[0].database_id.upper()}",
                    badge_text="FAIL-CLOSED",
                    badge_tone="teal",
                )
                st.altair_chart(latest_chart, width="stretch")
        st.dataframe(
            pd.DataFrame([
                {
                    "Scan ID": h.scan_id,
                    "Timestamp (UTC)": h.ts.strftime("%Y-%m-%d %H:%M"),
                    "Database": h.database_id,
                    "Triggered By": h.triggered_by,
                    "Tables": h.table_count,
                    "Columns": h.column_count,
                    "Classification Summary": str(h.tag_counts),
                }
                for h in hist
            ]),
            width="stretch",
            hide_index=True,
        )

    with tab_inv:
        tag_choice = st.selectbox("Filter Classification Tag", options=["ALL", "PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW", "NON_SENSITIVE"])
        tag_filter = None if tag_choice == "ALL" else tag_choice
        inv = _safe_exec(ctrl, lambda: ctrl.get_sensitive_inventory(session, active_db, tag_filter=tag_filter))
        if inv is not None:
            st.caption(f"Showing {len(inv)} columns")
            if inv:
                st.dataframe(
                    pd.DataFrame([
                        {
                            "Table": c["table"],
                            "Column": c["column"],
                            "Data Type": c["data_type"],
                            "Tag": c["tag"],
                            "PII Types": ", ".join(c.get("pii_types") or []),
                            "Content Kind": c.get("content_kind", "value"),
                        }
                        for c in inv
                    ]),
                    width="stretch",
                    hide_index=True,
                )


def _render_admin_masking(ctrl: WebController, session: AuthSession, active_db: str) -> None:
    st.caption(f"Target backend: `{active_db.upper()}`")
    tab_roles, tab_rules, tab_edit, tab_apply, tab_audit, tab_remove = st.tabs([
        "Roles & Permissions", "Policy Rules", "Update Policy",
        "Apply Masking", "Verify Integrity & History", "Remove Masking",
    ])
    with tab_roles:
        perms = _safe_exec(ctrl, lambda: ctrl.inspect_role_permissions(session, active_db))
        if perms:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Role": p["role"],
                        "DB Role / Schema": f"{p['db_role']} / {p['db_schema']}",
                        "Provisioned Users": ", ".join(p["users"]) or "(none)",
                        "Default Action": p["default_action"],
                        "CARD": p["sample_card_action"],
                        "PHONE": p["sample_phone_action"],
                        "FREE_TEXT": p["sample_freetext_action"],
                    }
                    for p in perms
                ]),
                width="stretch",
                hide_index=True,
            )

    with tab_rules:
        pol = _safe_exec(ctrl, lambda: ctrl.get_policy_overview(session))
        if pol:
            role_names = [r["name"] for r in pol.get("roles", []) if r["name"] != "Admin"]
            rows = []
            for ptype, rmap in sorted(pol.get("pii_type_rules", {}).items()):
                entry = {"PII Type": ptype}
                for rn in role_names:
                    cfg = rmap.get(rn, {})
                    act = cfg.get("action", "-")
                    entry[rn] = f"{act} ({cfg['format']})" if cfg.get("format") else act
                rows.append(entry)
            st.subheader("pii_type_rules")
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
            with st.expander("Tag Defaults, Free-Text & JSON Policies"):
                st.json({
                    "tag_defaults": pol.get("tag_defaults", {}),
                    "freetext_policy": pol.get("freetext_policy", {}),
                    "json_policy": pol.get("json_policy", {}),
                })

    with tab_edit:
        pol = _safe_exec(ctrl, lambda: ctrl.get_policy_overview(session)) or {}
        role_opts = [r["name"] for r in pol.get("roles", []) if r["name"] != "Admin"] or ["Support", "Analyst", "Auditor"]
        with st.form("update_policy_form"):
            ptype = st.text_input("PII Type (e.g. PHONE, EMAIL)").strip().upper()
            role_name = st.selectbox("Target Role", options=role_opts)
            action = st.selectbox("Masking Action", options=sorted(ALLOWED_MASKING_ACTIONS))
            fmt_name = st.text_input("Format (required only if PARTIAL, e.g. partial_phone)").strip() or None
            redact_as = st.text_input("Redact literal (optional if REDACT / REDACT_ALL)").strip() or None
            confirm_pol = st.checkbox("Confirm writing policy update to policy.yaml")
            submit_pol = st.form_submit_button("Update Policy Rule")
        if submit_pol:
            if not confirm_pol:
                st.warning("Confirmation checkbox is required before modifying policy.yaml.")
            else:
                res = _safe_exec(
                    ctrl,
                    lambda: ctrl.update_pii_type_policy(
                        session, pii_type=ptype, role_name=role_name,
                        action=action, format_name=fmt_name, redact_as=redact_as,
                    ),
                )
                if res:
                    st.success(f"Updated policy.yaml for {ptype}.{role_name}: {res}. Re-run 'Apply Masking' to enforce in DB.")

    with tab_apply:
        dry_run = st.checkbox("Dry-run only (preview redacted SQL without executing)", value=True)
        confirm_live = st.checkbox(f"Confirm applying masking views, roles, and checksum verification on {active_db.upper()}")
        if st.button("Execute Masking Apply", type="primary"):
            if not dry_run and not confirm_live:
                st.warning("Please confirm live masking apply before executing DDL.")
            else:
                with st.spinner(f"Running masking apply on {active_db}…"):
                    out = _safe_exec(ctrl, lambda: ctrl.apply_masking(session, active_db, dry_run=dry_run))
                if out:
                    st.session_state["saffron_admin_apply_res"] = out
        apply_res = st.session_state.get("saffron_admin_apply_res")
        if apply_res:
            summary, preview = apply_res
            st.success(
                f"Apply completed: {summary.statements_executed}/{summary.statements_total} statements, "
                f"checksums_verified={summary.checksums_verified}, duration={summary.duration_seconds:.2f}s."
            )
            if not summary.dry_run and session.auth_source == "bootstrap_admin":
                st.info("DB roles provisioned; log out and re-authenticate to use live DB role credentials.")
            if preview:
                with st.expander("Redacted SQL Dry-Run Preview"):
                    st.code(preview, language="sql")

    with tab_audit:
        sample = st.number_input("Sample rows per column (0 = full table audit)", min_value=0, max_value=100000, value=0, step=100)
        if st.button("Verify Masking Integrity"):
            with st.spinner(f"Auditing restricted role views on {active_db}…"):
                audit_sum = _safe_exec(ctrl, lambda: ctrl.verify_integrity(session, active_db, sample=int(sample)))
            if audit_sum:
                st.session_state["saffron_admin_audit_res"] = audit_sum
        audit_sum = st.session_state.get("saffron_admin_audit_res")
        if audit_sum:
            if audit_sum.passed:
                st.success(f"Integrity Verification PASSED — residual={audit_sum.total_residual} across {audit_sum.roles_audited}.")
            else:
                st.error(f"Integrity Verification FAILED — residual={audit_sum.total_residual}.")
                st.json(audit_sum.findings_by_role)
        st.subheader("Masking & Audit Run History")
        mhist = _safe_exec(ctrl, lambda: ctrl.get_masking_history(session, active_db, limit=20))
        if mhist:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Run ID": r.run_id, "Timestamp (UTC)": r.ts.strftime("%Y-%m-%d %H:%M"),
                        "Database": r.database_id, "Operation": r.operation, "Actor": r.actor,
                        "Checksums OK": r.checksum_verified, "Residual Count": r.residual_count, "Status": r.status,
                    }
                    for r in mhist
                ]),
                width="stretch",
                hide_index=True,
            )

    with tab_remove:
        st.error("Destructive operation: drops generated masking views, roles, and key store objects.")
        confirm_rm_chk = st.checkbox(f"I understand this removes masking enforcement on {active_db.upper()}")
        confirm_rm_txt = st.text_input(f"Type 'REMOVE {active_db.upper()}' to confirm").strip()
        render_danger_marker()
        if st.button("Remove Masking", type="secondary"):
            if not confirm_rm_chk or confirm_rm_txt != f"REMOVE {active_db.upper()}":
                st.warning("Explicit checkbox and confirmation phrase are both required.")
            else:
                with st.spinner(f"Removing masking objects from {active_db}…"):
                    ok = _safe_exec(ctrl, lambda: (ctrl.remove_masking(session, active_db), True)[-1])
                if ok:
                    st.success(f"Masking removed from {active_db}.")


def _render_admin_break_glass(ctrl: WebController, session: AuthSession) -> None:
    tab_pend, tab_active, tab_hist = st.tabs(["Pending Requests", "Active Grants & Revoke", "All Requests & Grant History"])
    with tab_pend:
        pending = _safe_exec(ctrl, lambda: ctrl.list_break_glass_requests(session, status="PENDING"))
        if pending is not None:
            _render_break_glass_requests_table(pending)
            if pending:
                with st.form("bg_decision_form"):
                    req_id = st.selectbox("Select Pending Request", options=[r.request_id for r in pending])
                    decision = st.radio("Decision", options=["approve", "reject"], horizontal=True)
                    mins = st.number_input("Permitted duration (minutes, 1-240)", min_value=1, max_value=240, value=15)
                    note = st.text_input("Decision Note / Rejection Reason", value="")
                    confirm_dec = st.checkbox("Confirm Break-Glass decision")
                    submit_dec = st.form_submit_button("Submit Decision", type="primary")
                if submit_dec:
                    if not confirm_dec:
                        st.warning("Please confirm your Break-Glass decision.")
                    elif decision == "approve":
                        res = _safe_exec(ctrl, lambda: ctrl.approve_break_glass_request(session, req_id, int(mins), note=note))
                        if res:
                            st.success(f"Approved! Grant ID: {res[1].grant_id} (expires {res[1].expires_at.isoformat()})")
                    else:
                        rej = _safe_exec(ctrl, lambda: ctrl.reject_break_glass_request(session, req_id, reason=note or "Denied by administrator"))
                        if rej:
                            st.success(f"Request `{rej.request_id}` rejected.")

    with tab_active:
        active_grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session, status="ACTIVE"))
        if active_grants is not None:
            _render_break_glass_grants_table(active_grants)
            if active_grants:
                with st.form("bg_revoke_form"):
                    gid = st.selectbox("Select Grant to Revoke Immediately", options=[g.grant_id for g in active_grants])
                    confirm_rev = st.checkbox(f"Confirm immediate revocation of {gid}")
                    render_danger_marker()
                    submit_rev = st.form_submit_button("Revoke Grant Now")
                if submit_rev:
                    if not confirm_rev:
                        st.warning("Please confirm revocation.")
                    else:
                        rev = _safe_exec(ctrl, lambda: ctrl.revoke_break_glass_grant(session, gid))
                        if rev:
                            st.success(f"Grant `{rev.grant_id}` revoked immediately.")

    with tab_hist:
        all_reqs = _safe_exec(ctrl, lambda: ctrl.list_break_glass_requests(session))
        all_grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session))
        st.subheader("Request History")
        if all_reqs is not None:
            _render_break_glass_requests_table(all_reqs)
        st.subheader("Grant History")
        if all_grants is not None:
            _render_break_glass_grants_table(all_grants)


def _render_admin_exposure(ctrl: WebController, session: AuthSession, active_db: str) -> None:
    st.caption(f"Target backend: `{active_db.upper()}`")
    col_btn, col_search = st.columns([1, 2])
    with col_btn:
        if st.button("Run Live Card Exposure Scan", type="primary"):
            with st.spinner(f"Scanning & verifying card exposure on {active_db}…"):
                snap = _safe_exec(ctrl, lambda: ctrl.scan_exposure(session, active_db))
            if snap:
                st.session_state["saffron_admin_exposure_snap"] = snap
    with col_search:
        card_query = st.text_input("Search HMAC Identifier (prefix or 'HMAC: xxxx...yyyy')", value="").strip() or None

    snap = st.session_state.get("saffron_admin_exposure_snap")
    if snap:
        st.success(f"Exposure snapshot `{snap.snapshot_id}` captured ({snap.total_occurrences:,} occurrences).")

    view = _safe_exec(ctrl, lambda: ctrl.get_exposure_view(session, active_db, card_query=card_query))
    if view is None:
        st.warning("No exposure snapshot recorded yet or no matching HMAC card found.")
    else:
        _render_exposure_view(view, is_admin=True)
    _render_exposure_snapshots_expander(ctrl, session, active_db, include_actor=True)


def _render_admin_alerts(ctrl: WebController, session: AuthSession, active_db: str) -> None:
    st.caption(f"Target backend: `{active_db.upper()}`")
    if st.button("Run Security Analysis Engine", type="primary"):
        with st.spinner(f"Analyzing security events on {active_db}…"):
            res = _safe_exec(ctrl, lambda: ctrl.run_security_analysis(session, active_db))
        if res:
            st.session_state["saffron_admin_alerts_res"] = res

    last_run = st.session_state.get("saffron_admin_alerts_res")
    if last_run:
        st.info(f"Analysis status: `{last_run[1].status}` — {last_run[1].summary}")

    f_sev = st.selectbox("Filter Severity", options=["ALL", "CRITICAL/HIGH", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    f_stat = st.selectbox("Filter Status", options=["ALL", "OPEN", "ACKNOWLEDGED", "RESOLVED"])
    sev_arg = f_sev if f_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else None
    stat_arg = None if f_stat == "ALL" else f_stat
    alerts = _safe_exec(ctrl, lambda: ctrl.list_alerts(session, severity=sev_arg, status=stat_arg))
    if alerts is None:
        return
    if f_sev == "CRITICAL/HIGH":
        alerts = [a for a in alerts if a.severity in ("CRITICAL", "HIGH")]
    _render_alert_summary_metrics(alerts, open_delta="Requires triage", crit_delta="Priority events")
    _render_alerts_table(alerts)
    if alerts:
        with st.container(border=True):
            st.subheader("Inspect / Acknowledge / Resolve Alert")
            aid = st.selectbox("Select Alert ID", options=[a.alert_id for a in alerts])
            detail = _safe_exec(ctrl, lambda: ctrl.get_alert_detail(session, aid))
            if detail:
                st.markdown(f"**Title:** {detail.title}")
                st.markdown(f"**Severity:** `{detail.severity}` | **Status:** `{detail.status}` | **Resource:** `{detail.resource}`")
                st.markdown(f"**Explanation:** {detail.explanation}")
                st.markdown(f"**Recommendation:** {detail.recommendation}")
                st.json(detail.evidence)
                c_ack, c_res = st.columns(2)
                with c_ack:
                    confirm_ack = st.checkbox("Confirm Acknowledge", key=f"ack_chk_{aid}")
                    if st.button("Acknowledge Alert", disabled=not confirm_ack):
                        upd = _safe_exec(ctrl, lambda: ctrl.acknowledge_alert(session, aid))
                        if upd:
                            st.success(f"Alert `{upd.alert_id}` acknowledged.")
                with c_res:
                    note = st.text_input("Resolution note (min 5 chars)", key=f"res_note_{aid}")
                    confirm_res = st.checkbox("Confirm Resolve", key=f"res_chk_{aid}")
                    if st.button("Resolve Alert", disabled=not confirm_res):
                        upd = _safe_exec(ctrl, lambda: ctrl.resolve_alert(session, aid, note))
                        if upd:
                            st.success(f"Alert `{upd.alert_id}` resolved.")


def _render_admin_audit_logs(ctrl: WebController, session: AuthSession) -> None:
    ev_filter = st.text_input("Filter Event Type (leave blank for all)", value="").strip() or None
    limit = st.number_input("Max audit events", min_value=10, max_value=500, value=100, step=10)
    events = _safe_exec(ctrl, lambda: ctrl.list_audit_logs(session, event_type=ev_filter, limit=int(limit)))
    if events is None:
        return
    render_status_strip(
        [("Events Returned", str(len(events))), ("Filter", ev_filter or "All Event Types")],
        badge="SECURITY AUDIT LOG",
        badge_tone="teal",
    )
    _render_audit_table(events)
    with st.expander("Inspect Event Details"):
        for e in events[:25]:
            st.markdown(f"- `{e.event_id}` `{e.event_type}` ({e.actor}): `{e.details}`")


def render_admin_pages(ctrl: WebController, session: AuthSession, page: str) -> None:
    active_db = _admin_target_db(session)
    render_workspace_bar(session.role, active_db, session.db_schema)
    st.header(f"Admin Control Center — {page}")
    if session.auth_source == "bootstrap_admin":
        st.warning(
            "Connected in bootstrap Admin mode (DB masking roles not yet provisioned). "
            "Apply masking and then log out / sign back in as DB role admin."
        )

    if page == "Dashboard & DB Status":
        _render_admin_dashboard(ctrl, session, active_db)
    elif page == "PII Scanner & Inventory":
        _render_admin_scanner(ctrl, session, active_db)
    elif page == "Masking Policy & Enforcement":
        _render_admin_masking(ctrl, session, active_db)
    elif page == "Break-Glass Governance":
        _render_admin_break_glass(ctrl, session)
    elif page == "Card Exposure Map":
        _render_admin_exposure(ctrl, session, active_db)
    elif page == "AI Security Alert Center":
        _render_admin_alerts(ctrl, session, active_db)
    elif page == "Audit Logs & Security Incidents":
        _render_admin_audit_logs(ctrl, session)


# ── ANALYST PAGES ─────────────────────────────────────────────────────────────

def render_analyst_pages(ctrl: WebController, session: AuthSession, page: str) -> None:
    render_workspace_bar(session.role, session.db_backend, session.db_schema)
    st.header(f"Analyst Workspace — {page}")
    views = _safe_exec(ctrl, lambda: ctrl.list_permitted_views(session)) or []
    own_events = _safe_exec(ctrl, lambda: ctrl.get_own_audit_trail(session, limit=50)) or []

    if page == "Analyst Dashboard":
        c1, c2, c3 = st.columns(3)
        c1.metric(
            "Active Schema",
            session.db_schema,
            delta=f"{session.db_backend.upper()} · Scoped read-only",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        c2.metric(
            "Permitted Masked Views",
            len(views),
            delta="Policy-enforced views",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        c3.metric(
            "Recent Own Actions",
            len(own_events),
            delta="Audited activity",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        if views:
            col_tbl, col_viz = st.columns([1.3, 1.0])
            with col_tbl:
                with st.container(border=True):
                    render_section_header(
                        "Masked Table Summary",
                        "Effective masking coverage across role_analyst views.",
                        badge_text=f"{len(views)} TABLES",
                        badge_tone="teal",
                    )
                    summary_rows = [
                        {
                            "Table": v["table"],
                            "Columns": len(v["columns"]),
                            "Masking Breakdown": str(dict(Counter(c["effective_action"] for c in v["columns"]))),
                        }
                        for v in views
                    ]
                    st.dataframe(pd.DataFrame(summary_rows), width="stretch", hide_index=True)
            with col_viz:
                with st.container(border=True):
                    render_section_header(
                        "Column Masking Profile",
                        "Breakdown of Analyst policy actions across view columns.",
                        badge_text="POLICY LIVE",
                        badge_tone="emerald",
                    )
                    act_chart = build_action_breakdown_chart(views)
                    if act_chart is not None:
                        st.altair_chart(act_chart, width="stretch")

    elif page == "Permitted Masked Views":
        if not views:
            render_empty_state(
                "No Permitted Views Available",
                "An Admin must scan the database and generate a catalog before masked views can be inspected.",
            )
        else:
            for v in views:
                cnts = dict(Counter(c["effective_action"] for c in v["columns"]))
                with st.expander(f"{v['table']} ({len(v['columns'])} columns) — {cnts}"):
                    st.dataframe(pd.DataFrame(v["columns"]), width="stretch", hide_index=True)

    elif page == "Masked SQL Query":
        render_section_header(
            "Guarded SQL Query Console",
            "Execute analytical SELECT / WITH queries against masked role views only.",
            badge_text="SQLGUARD + READ-ONLY",
            badge_tone="teal",
        )
        st.info(
            "Only read-only `SELECT` / `WITH` queries against your masked role schema (`role_analyst`) "
            "are allowed. Mutations, stacked statements, comments, and direct raw-schema references are blocked and audited."
        )
        with st.form("analyst_sql_form"):
            sql_text = st.text_area(
                "SQL Query (SELECT / WITH)",
                value="",
                height=180,
                placeholder="SELECT customer_id, acct_type FROM accounts LIMIT 25",
                key="analyst_sql_input",
            )
            max_rows = st.number_input("Max rows preview (1-500)", min_value=1, max_value=500, value=25, step=5)
            run_sql = st.form_submit_button("Execute Masked Query", type="primary")
        if run_sql:
            try:
                with st.spinner("Validating query via SQLGuard and executing on masked schema…"):
                    res = ctrl.execute_analyst_sql(session, sql_text, max_rows=int(max_rows))
                st.session_state["saffron_analyst_sql_res"] = res
                st.session_state.pop("saffron_analyst_sql_err", None)
            except Exception as exc:
                st.session_state.pop("saffron_analyst_sql_res", None)
                st.session_state["saffron_analyst_sql_err"] = sanitize_message(
                    exc, ctrl.runtime.settings
                )

        if st.session_state.get("saffron_analyst_sql_err"):
            st.error(st.session_state["saffron_analyst_sql_err"])
        sql_res = st.session_state.get("saffron_analyst_sql_res")
        if sql_res:
            _render_query_result("Analyst Masked Query Result", sql_res)

    elif page == "Card Exposure Map":
        exp_view = _safe_exec(ctrl, lambda: ctrl.get_exposure_view(session))
        if exp_view is None:
            st.warning("Exposure Map has not been generated by Admin yet.")
        else:
            _render_exposure_view(exp_view, is_admin=False)

    elif page == "My Audit Trail":
        _render_audit_table(own_events)


# ── SUPPORT PAGES ─────────────────────────────────────────────────────────────

def render_support_pages(ctrl: WebController, session: AuthSession, page: str) -> None:
    render_workspace_bar(session.role, session.db_backend, session.db_schema)
    st.header(f"Support Operations — {page}")
    active_grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session, status="ACTIVE")) or []
    all_reqs = _safe_exec(ctrl, lambda: ctrl.list_break_glass_requests(session)) or []

    if page == "Support Dashboard":
        c1, c2, c3 = st.columns(3)
        c1.metric(
            "Active Schema",
            session.db_schema,
            delta=f"{session.db_backend.upper()} · Masked Support views",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        c2.metric(
            "Active Break-Glass Grants",
            len(active_grants),
            delta="Single-field temporary reveal" if active_grants else "Default masking active",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        c3.metric(
            "Total Requests",
            len(all_reqs),
            delta="Submitted by your account",
            delta_arrow="off",
            delta_color="off",
            border=True,
        )
        with st.container(border=True):
            render_section_header(
                "Active Break-Glass Grants",
                "Temporary Admin-approved field reveals currently enforced at the database view layer.",
                badge_text=f"{len(active_grants)} ACTIVE" if active_grants else "MASKED BY DEFAULT",
                badge_tone="gold" if active_grants else "emerald",
            )
            _render_break_glass_grants_table(active_grants)

    elif page == "Customer Case Lookup":
        render_section_header(
            "Customer Case Lookup",
            "Inspect masked customer profile, accounts, cards, and support tickets with active Break-Glass reveals highlighted.",
            badge_text="MASKED SUPPORT VIEW",
            badge_tone="emerald",
        )
        with st.form("support_lookup_form"):
            cid = st.text_input("Customer ID (e.g. CIF-...)", key="support_cid_input")
            lookup_btn = st.form_submit_button("Lookup Customer Record", type="primary")
        if lookup_btn:
            with st.spinner("Querying masked customer case views…"):
                res = _safe_exec(ctrl, lambda: ctrl.lookup_support_customer(session, cid))
            if res is not None:
                st.session_state["saffron_support_lookup_res"] = res
                st.session_state["saffron_support_lookup_cid"] = cid.strip()

        results = st.session_state.get("saffron_support_lookup_res")
        if results:
            case_cid = st.session_state.get("saffron_support_lookup_cid", "")
            bg_fields = [
                f"{tbl}.{col}"
                for tbl, qr in results.items()
                for col in (qr.active_break_glass_columns or [])
            ]
            render_status_strip(
                [
                    ("Customer ID", case_cid),
                    ("Tables Checked", str(len(results))),
                    ("Active Break-Glass Fields", ", ".join(bg_fields) if bg_fields else "None (fully masked)"),
                ],
                badge="BREAK-GLASS ACTIVE" if bg_fields else "MASKING ENFORCED",
                badge_tone="gold" if bg_fields else "emerald",
            )
            for tbl_name, qres in results.items():
                _render_query_result(f"Support View: {tbl_name}", qres, key_prefix=tbl_name)

    elif page == "Browse Support Views":
        views = _safe_exec(ctrl, lambda: ctrl.list_permitted_views(session)) or []
        tbl_names = [v["table"] for v in views] or [
            "accounts", "branches", "cards", "customers", "international_customers",
            "kyc_records", "loan_applications", "support_tickets", "transactions",
        ]
        with st.form("support_browse_form"):
            tbl_name = st.selectbox("Permitted Table", options=tbl_names)
            limit = st.number_input("Rows to preview (1-100)", min_value=1, max_value=100, value=10, step=5)
            browse_btn = st.form_submit_button("Preview Support View", type="primary")
        if browse_btn:
            qres = _safe_exec(ctrl, lambda: ctrl.browse_support_table(session, tbl_name, limit=int(limit)))
            if qres is not None:
                st.session_state["saffron_support_browse_res"] = (tbl_name, qres)

        browse_out = st.session_state.get("saffron_support_browse_res")
        if browse_out:
            tname, qres = browse_out
            _render_query_result(f"Support View: {tname}", qres, key_prefix=f"browse_{tname}")

    elif page == "Request Break-Glass Access":
        st.info(
            "Request temporary, Admin-approved access to ONE masked sensitive column. "
            "Wildcards, unrestricted raw tables, and self-approval are strictly disabled."
        )
        db_choice = st.selectbox(
            "Target Database",
            options=["postgres", "mysql"],
            index=0 if session.db_backend == "postgres" else 1,
            key="support_bg_db",
        )
        eligible = _safe_exec(ctrl, lambda: ctrl.list_eligible_break_glass_fields(session, db_choice))
        if eligible is not None and not eligible:
            st.warning("No eligible masked fields found for Break-Glass access.")
        elif eligible:
            tbl_name = st.selectbox("Approved Table", options=list(eligible.keys()), key="support_bg_tbl")
            cols_list = eligible.get(tbl_name, [])
            st.dataframe(pd.DataFrame(cols_list), width="stretch", hide_index=True)
            with st.form("support_bg_submit_form"):
                col_name = st.selectbox(
                    "Select ONE Sensitive Column",
                    options=[c["column"] for c in cols_list],
                    key="support_bg_col",
                )
                justification = st.text_area(
                    "Mandatory Business Justification (10-1000 characters)",
                    key="support_bg_just",
                )
                confirm_bg = st.checkbox(f"Confirm Break-Glass request for {tbl_name}.{col_name}")
                submit_bg = st.form_submit_button("Submit Break-Glass Request", type="primary")
            if submit_bg:
                if not confirm_bg:
                    st.warning("Please confirm your Break-Glass submission.")
                else:
                    rec = _safe_exec(
                        ctrl,
                        lambda: ctrl.submit_break_glass_request(
                            session, db_choice, tbl_name, col_name, justification
                        ),
                    )
                    if rec:
                        st.session_state["saffron_support_bg_msg"] = (
                            f"Submitted! Request ID: {rec.request_id} (Status: {rec.status})"
                        )
        if st.session_state.get("saffron_support_bg_msg"):
            st.success(st.session_state["saffron_support_bg_msg"])

    elif page == "My Break-Glass Requests & Grants":
        with st.container(border=True):
            st.subheader("My Break-Glass Requests")
            _render_break_glass_requests_table(all_reqs)
        with st.container(border=True):
            st.subheader("My Grants & Remaining Duration")
            all_grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session)) or []
            _render_break_glass_grants_table(all_grants)


# ── AUDITOR PAGES (Strictly Read-Only) ────────────────────────────────────────

def _render_auditor_dashboard(ctrl: WebController, session: AuthSession) -> None:
    scans = _safe_exec(ctrl, lambda: ctrl.get_scan_history(session, limit=1)) or []
    mask_runs = _safe_exec(ctrl, lambda: ctrl.get_masking_history(session, limit=1)) or []
    alerts = _safe_exec(ctrl, lambda: ctrl.list_alerts(session)) or []
    grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session, status="ACTIVE")) or []

    c1, c2, c3 = st.columns(3)
    c1.metric("Active Schema", session.db_schema, delta=f"{session.db_backend.upper()} · Read-only", delta_arrow="off", delta_color="off", border=True)
    c2.metric("Active BG Grants", len(grants), delta="Oversight tracked", delta_arrow="off", delta_color="off", border=True)
    crit_alerts = sum(1 for a in alerts if a.severity in ("CRITICAL", "HIGH") and a.status == "OPEN")
    c3.metric("Total Security Alerts", len(alerts), delta=f"{crit_alerts} open critical/high", delta_arrow="off", delta_color="inverse" if crit_alerts else "off", border=True)
    c4, c5 = st.columns(2)
    c4.metric("Latest Scan", scans[0].scan_id if scans else "None", delta=f"{scans[0].column_count} columns" if scans else "No scans recorded", delta_arrow="off", delta_color="off", border=True)
    c5.metric(
        "Latest Integrity",
        f"{mask_runs[0].operation} (res={mask_runs[0].residual_count})" if mask_runs else "None",
        delta="Zero residual PII" if (mask_runs and mask_runs[0].residual_count == 0) else "Check history",
        delta_arrow="off",
        delta_color="normal" if (mask_runs and mask_runs[0].residual_count == 0) else "off",
        border=True,
    )

    render_section_header(
        "Database & Masking Status Overview",
        "Read-only compliance verification across configured PostgreSQL and MySQL engines.",
        badge_text="READ-ONLY OVERSIGHT",
        badge_tone="neutral",
    )
    statuses = _safe_exec(ctrl, lambda: ctrl.check_both_db_statuses(session))
    if statuses:
        render_db_health_cards(statuses, sanitize_message, ctrl.runtime.settings)
        with st.expander("Tabular Database Status Overview"):
            st.dataframe(
                pd.DataFrame([
                    {
                        "Database": s["database"].upper(),
                        "Connected": s["connected"],
                        "Masking Applied": s["masking_applied"],
                        "Base Tables": s["tables_count"],
                        "Role Views": s["views_count"],
                    }
                    for s in statuses
                ]),
                width="stretch",
                hide_index=True,
            )


def _render_auditor_compliance_history(ctrl: WebController, session: AuthSession) -> None:
    tab_s, tab_m, tab_v, tab_p = st.tabs([
        "Scan History", "Masking & Residual PII Integrity", "Permitted Auditor Views", "Roles & Policy Overview"
    ])
    with tab_s:
        hist = _safe_exec(ctrl, lambda: ctrl.get_scan_history(session, limit=20)) or []
        if not hist:
            render_empty_state("No Scan History", "No completed PII scans have been recorded in this security store.")
        else:
            cls_chart = build_classification_chart(hist[0].tag_counts)
            if cls_chart is not None:
                with st.container(border=True):
                    render_section_header(
                        f"Latest Classification Summary ({hist[0].scan_id})",
                        f"Captured {hist[0].ts.strftime('%Y-%m-%d %H:%M UTC')} on {hist[0].database_id.upper()}",
                        badge_text=f"{hist[0].column_count} COLS",
                        badge_tone="teal",
                    )
                    st.altair_chart(cls_chart, width="stretch")
            st.dataframe(
                pd.DataFrame([
                    {
                        "Scan ID": h.scan_id,
                        "DB": h.database_id,
                        "Timestamp (UTC)": h.ts.strftime("%Y-%m-%d %H:%M"),
                        "Columns": h.column_count,
                        "Classification Summary": str(h.tag_counts),
                    }
                    for h in hist
                ]),
                width="stretch",
                hide_index=True,
            )
    with tab_m:
        runs = _safe_exec(ctrl, lambda: ctrl.get_masking_history(session, limit=20)) or []
        if not runs:
            render_empty_state("No Masking History", "No masking apply, audit, or remove runs have been recorded yet.")
        else:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Run ID": r.run_id, "DB": r.database_id, "Op": r.operation, "Actor": r.actor,
                        "Checksum OK": r.checksum_verified, "Residual": r.residual_count, "Status": r.status,
                    }
                    for r in runs
                ]),
                width="stretch",
                hide_index=True,
            )
    with tab_v:
        views = _safe_exec(ctrl, lambda: ctrl.list_permitted_views(session)) or []
        act_chart = build_action_breakdown_chart(views)
        if act_chart is not None:
            with st.container(border=True):
                render_section_header(
                    "Auditor View Policy Coverage",
                    "Distribution of masking actions enforced on role_auditor views.",
                    badge_text=f"{len(views)} VIEWS",
                    badge_tone="neutral",
                )
                st.altair_chart(act_chart, width="stretch")
        for v in views:
            cnts = dict(Counter(c["effective_action"] for c in v["columns"]))
            with st.expander(f"{v['table']} ({len(v['columns'])} cols) — {cnts}"):
                st.dataframe(pd.DataFrame(v["columns"]), width="stretch", hide_index=True)
    with tab_p:
        perms = _safe_exec(ctrl, lambda: ctrl.inspect_role_permissions(session, session.db_backend)) or []
        if perms:
            st.dataframe(pd.DataFrame(perms), width="stretch", hide_index=True)
        pol = _safe_exec(ctrl, lambda: ctrl.get_policy_overview(session))
        if pol:
            with st.expander("Policy Rules Overview"):
                st.json(pol.get("pii_type_rules", {}))


def _render_auditor_alerts_and_logs(ctrl: WebController, session: AuthSession) -> None:
    tab_a, tab_l = st.tabs(["Security Alert History", "System & Role Audit Logs"])
    with tab_a:
        alerts = _safe_exec(ctrl, lambda: ctrl.list_alerts(session)) or []
        _render_alert_summary_metrics(alerts, open_delta="Read-only status", crit_delta="Elevated severity")
        _render_alerts_table(alerts)
        if alerts:
            with st.container(border=True):
                render_section_header(
                    "Inspect Alert Evidence",
                    "Read-only alert explanation, recommendation, and sanitised evidence payload.",
                    badge_text="READ-ONLY",
                    badge_tone="neutral",
                )
                aid = st.selectbox("Inspect Alert Detail (Read-Only)", options=[a.alert_id for a in alerts])
                detail = _safe_exec(ctrl, lambda: ctrl.get_alert_detail(session, aid))
                if detail:
                    st.markdown(f"**Explanation:** {detail.explanation}")
                    st.markdown(f"**Recommendation:** {detail.recommendation}")
                    st.json(detail.evidence)
    with tab_l:
        ev_filter = st.text_input("Filter Event Type (blank for all)", value="").strip() or None
        events = _safe_exec(ctrl, lambda: ctrl.list_audit_logs(session, event_type=ev_filter, limit=100)) or []
        render_status_strip(
            [("Events Displayed", str(len(events))), ("Filter", ev_filter or "All Event Types")],
            badge="READ-ONLY AUDIT LOG",
            badge_tone="neutral",
        )
        _render_audit_table(events)


def render_auditor_pages(ctrl: WebController, session: AuthSession, page: str) -> None:
    render_workspace_bar(session.role, session.db_backend, session.db_schema)
    st.header(f"Auditor Compliance Portal (Read-Only) — {page}")
    st.info("Auditor role is strictly read-only. No policy, Break-Glass, scan, or database mutations are permitted.")

    if page == "Oversight Dashboard":
        _render_auditor_dashboard(ctrl, session)
    elif page == "Scan & Compliance History":
        _render_auditor_compliance_history(ctrl, session)
    elif page == "Break-Glass History":
        reqs = _safe_exec(ctrl, lambda: ctrl.list_break_glass_requests(session)) or []
        grants = _safe_exec(ctrl, lambda: ctrl.list_break_glass_grants(session)) or []
        st.subheader("Break-Glass Request History")
        _render_break_glass_requests_table(reqs)
        st.subheader("Break-Glass Grant History")
        _render_break_glass_grants_table(grants)
    elif page == "Card Exposure Summary":
        view = _safe_exec(ctrl, lambda: ctrl.get_exposure_view(session))
        if view is None:
            st.warning("No exposure snapshots recorded yet.")
        else:
            _render_exposure_view(view, is_admin=False)
        _render_exposure_snapshots_expander(ctrl, session, include_actor=False)
    elif page == "Alerts & Audit Logs":
        _render_auditor_alerts_and_logs(ctrl, session)
