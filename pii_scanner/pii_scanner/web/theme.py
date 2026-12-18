"""UI-only styling, escaped dynamic cards, and bright-theme chart builders."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Callable

import altair as alt
import pandas as pd
import streamlit as st

_STYLES_PATH = Path(__file__).resolve().parent / "styles.css"

_ROLE_UI_META: dict[str, tuple[str, str]] = {
    "Admin": ("sb-role-admin", "PRIVILEGED OPS · GOVERNANCE & MASKING"),
    "Analyst": ("sb-role-analyst", "MASKED ANALYTICS · GUARDED SQL WORKSPACE"),
    "Support": ("sb-role-support", "CONTROLLED ACCESS · CASE & BREAK-GLASS OPS"),
    "Auditor": ("sb-role-auditor", "READ-ONLY OVERSIGHT · COMPLIANCE PORTAL"),
}


def apply_theme_styles() -> None:
    """Inject static, domain-scoped CSS for the bright banking security theme."""
    if _STYLES_PATH.exists():
        st.html(_STYLES_PATH)


def render_danger_marker() -> None:
    """Emit an inert HTML marker immediately preceding a destructive action button."""
    st.html('<span class="sb-danger-marker" aria-hidden="true"></span>')


def render_login_hero() -> None:
    """Render clean enterprise banking gateway header above the login card."""
    st.html(
        """
        <div class="sb-login-hero">
          <div class="sb-login-top">
            <div class="sb-crest sb-login-crest" aria-hidden="true">SB</div>
            <div>
              <div class="sb-login-eyebrow">SAFFRON BANK LTD. · SECURITY GATEWAY</div>
              <div class="sb-login-heading">Smart Data Masking &amp; SecOps</div>
            </div>
          </div>
          <div class="sb-login-desc">
            Role-isolated database masking, field-level Break-Glass governance,
            and cryptographic card exposure analytics on localhost.
          </div>
          <div class="sb-login-pills">
            <span class="sb-chip sb-chip-blue">DB ROLE AUTH</span>
            <span class="sb-chip sb-chip-emerald">SQLGUARD</span>
            <span class="sb-chip sb-chip-gold">BREAK-GLASS</span>
            <span class="sb-chip sb-chip-teal">HMAC-SHA256</span>
          </div>
        </div>
        """
    )


def render_sidebar_brand(role: str) -> None:
    """Render Saffron Bank executive brand card and escaped role pill in sidebar."""
    role_cls, _ = _ROLE_UI_META.get(role, ("sb-role-auditor", "AUTHENTICATED SESSION"))
    safe_role = html.escape(role)
    st.sidebar.html(
        f"""
        <div class="sb-brand-card">
          <div class="sb-brand-top">
            <div class="sb-brand-lockup">
              <span class="sb-crest" aria-hidden="true">SB</span>
              <span class="sb-brand-title">SAFFRON BANK</span>
            </div>
          </div>
          <div class="sb-brand-sub">Smart Data Masking &amp; SecOps</div>
          <div class="sb-brand-pills">
            <span class="sb-role-pill {role_cls}">{safe_role} CONSOLE</span>
            <span class="sb-brand-tag">BFSI-01</span>
          </div>
        </div>
        """
    )


def render_workspace_bar(role: str, backend: str, schema: str) -> None:
    """Render escaped role-aware workspace status strip above page content."""
    role_cls, kicker = _ROLE_UI_META.get(role, ("sb-role-auditor", "SECURITY WORKSPACE"))
    safe_kicker = html.escape(kicker)
    safe_backend = html.escape(backend.upper())
    safe_schema = html.escape(schema)
    st.html(
        f"""
        <div class="sb-workspace-bar {role_cls}">
          <span class="sb-ws-kicker">{safe_kicker}</span>
          <span class="sb-ws-meta">ENGINE: {safe_backend} &nbsp;|&nbsp; SCHEMA: {safe_schema}</span>
        </div>
        """
    )


def render_section_header(
    title: str,
    subtitle: str,
    *,
    badge_text: str | None = None,
    badge_tone: str = "blue",
) -> None:
    """Render an escaped section header with subtle divider and semantic status chip."""
    tone_map = {
        "blue": "sb-chip-blue",
        "emerald": "sb-chip-emerald",
        "teal": "sb-chip-teal",
        "gold": "sb-chip-gold",
        "danger": "sb-chip-danger",
        "warning": "sb-chip-warning",
        "neutral": "",
    }
    chip_html = ""
    if badge_text:
        cls = tone_map.get(badge_tone, "")
        chip_html = f'<span class="sb-chip {cls}">{html.escape(badge_text)}</span>'
    st.html(
        f"""
        <div class="sb-section-hdr">
          <div>
            <div class="sb-section-title">{html.escape(title)}</div>
            <div class="sb-section-sub">{html.escape(subtitle)}</div>
          </div>
          {chip_html}
        </div>
        """
    )


def render_db_health_cards(
    statuses: list[dict[str, Any]],
    sanitize_fn: Callable[[Any, dict[str, Any]], str],
    settings: dict[str, Any],
) -> None:
    """Render crisp white DB engine health cards from `check_both_db_statuses`."""
    cards_html: list[str] = ['<div class="sb-db-grid">']
    for s in statuses:
        db_label = html.escape(str(s.get("database", "unknown")).upper())
        connected = bool(s.get("connected"))
        masking = bool(s.get("masking_applied"))
        tables_cnt = int(s.get("tables_count", 0))
        views_cnt = int(s.get("views_count", 0))
        err_raw = s.get("error")

        card_cls = "sb-db-card" if connected else "sb-db-card sb-db-card-offline"
        dot_cls = "sb-dot-online" if connected else "sb-dot-offline"
        conn_label = "ONLINE" if connected else "OFFLINE"
        mask_badge_cls = "sb-chip-emerald" if masking else "sb-chip-warning"
        mask_label = "MASKING ACTIVE" if masking else "UNAPPLIED"

        err_html = ""
        if err_raw:
            safe_err = html.escape(sanitize_fn(err_raw, settings))
            err_html = f'<div class="sb-db-err">{safe_err}</div>'

        cards_html.append(
            f"""
            <div class="{card_cls}">
              <div class="sb-db-top">
                <span class="sb-db-title">{db_label}</span>
                <span class="sb-chip {mask_badge_cls}">{mask_label}</span>
              </div>
              <div style="margin-top:0.55rem;">
                <span class="sb-status-inline">
                  <span class="sb-dot {dot_cls}"></span>{conn_label}
                </span>
              </div>
              <div class="sb-db-metrics">
                <div>
                  <div class="sb-db-kv-label">Base Tables</div>
                  <div class="sb-db-kv-val">{tables_cnt}</div>
                </div>
                <div>
                  <div class="sb-db-kv-label">Role Views</div>
                  <div class="sb-db-kv-val">{views_cnt}</div>
                </div>
                <div>
                  <div class="sb-db-kv-label">Enforcement</div>
                  <div class="sb-db-kv-val">{"Enforced" if masking else "Pending"}</div>
                </div>
              </div>
              {err_html}
            </div>
            """
        )
    cards_html.append("</div>")
    st.html("".join(cards_html))


def render_empty_state(title: str, description: str) -> None:
    """Render an escaped clean empty-state panel."""
    st.html(
        f"""
        <div class="sb-empty-card">
          <div class="sb-empty-title">{html.escape(title)}</div>
          <div class="sb-empty-desc">{html.escape(description)}</div>
        </div>
        """
    )


def render_status_strip(
    items: list[tuple[str, str]],
    *,
    badge: str | None = None,
    badge_tone: str = "teal",
) -> None:
    """Render a clean horizontal metadata strip strictly from escaped labels."""
    tone_cls = {
        "blue": "sb-chip-blue",
        "emerald": "sb-chip-emerald",
        "teal": "sb-chip-teal",
        "gold": "sb-chip-gold",
        "warning": "sb-chip-warning",
        "danger": "sb-chip-danger",
    }.get(badge_tone, "sb-chip-teal")
    pairs_html = "".join(
        f'<span>{html.escape(k)}: <span class="sb-strip-strong">{html.escape(v)}</span></span>'
        for k, v in items
    )
    badge_html = f'<span class="sb-chip {tone_cls}">{html.escape(badge)}</span>' if badge else ""
    st.html(
        f"""
        <div class="sb-strip">
          <div class="sb-strip-items">{pairs_html}</div>
          {badge_html}
        </div>
        """
    )


def _style_light_chart(chart: alt.Chart) -> alt.Chart:
    """Apply uniform bright white banking surface and large readable axis typography."""
    return (
        chart.properties(background="#FFFFFF", padding={"left": 12, "right": 26, "top": 14, "bottom": 14})
        .configure_view(stroke=None, fill="#FFFFFF")
        .configure_axis(
            labelColor="#172B4D",
            titleColor="#52647A",
            labelFontSize=13,
            titleFontSize=14,
            titleFontWeight=600,
            gridColor="#E2E8F0",
            domainColor="#CBD5E1",
            tickColor="#CBD5E1",
        )
        .configure_axisY(labelLimit=280, labelPadding=10)
        .configure_legend(
            labelColor="#172B4D",
            titleColor="#172B4D",
            labelFontSize=13,
            titleFontSize=13,
        )
    )


def build_classification_chart(tag_counts: dict[str, int]) -> alt.Chart | None:
    """Build a crisp light-theme Altair bar chart from real PII tag counts."""
    ordered = ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW", "NON_SENSITIVE"]
    rows = [
        {"Tag": tag, "Columns": int(tag_counts.get(tag, 0))}
        for tag in ordered
        if tag in tag_counts and int(tag_counts.get(tag, 0)) > 0
    ]
    for tag, val in sorted(tag_counts.items()):
        if tag not in ordered and int(val) > 0:
            rows.append({"Tag": tag, "Columns": int(val)})
    if not rows:
        return None
    df = pd.DataFrame(rows)
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=6, height=28)
        .encode(
            x=alt.X("Columns:Q", title="Columns Classified"),
            y=alt.Y("Tag:N", sort="-x", title=None),
            color=alt.Color(
                "Tag:N",
                scale=alt.Scale(
                    domain=["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW", "NON_SENSITIVE"],
                    range=["#DC2626", "#C58B25", "#D97706", "#059669"],
                ),
                legend=None,
            ),
            tooltip=["Tag:N", "Columns:Q"],
        )
        .properties(height=max(160, len(rows) * 48))
    )
    return _style_light_chart(chart)


def build_exposure_location_chart(loc_df: pd.DataFrame) -> alt.Chart:
    """Build a crisp light-theme Altair chart from real Exposure Map location counts."""
    chart = (
        alt.Chart(loc_df)
        .mark_bar(cornerRadiusEnd=6, height=28)
        .encode(
            x=alt.X("Occurrences:Q", title="Detected Card Occurrences"),
            y=alt.Y("Location:N", sort="-x", title=None),
            color=alt.Color(
                "Protection:N",
                scale=alt.Scale(
                    domain=["MASKED", "UNKNOWN", "UNMASKED"],
                    range=["#059669", "#D97706", "#DC2626"],
                ),
                legend=alt.Legend(title="Status"),
            ),
            tooltip=["Location:N", "Table.Column:N", "Occurrences:Q", "Protection:N"],
        )
        .properties(height=max(175, len(loc_df) * 48))
    )
    return _style_light_chart(chart)


def build_action_breakdown_chart(views: list[dict[str, Any]]) -> alt.Chart | None:
    """Build a crisp light-theme Altair bar chart of real masking actions across views."""
    counts: dict[str, int] = {}
    for v in views:
        for c in v.get("columns", []):
            act = str(c.get("effective_action", "UNKNOWN"))
            counts[act] = counts.get(act, 0) + 1
    if not counts:
        return None
    df = pd.DataFrame(
        [{"Action": k, "Columns": v} for k, v in sorted(counts.items(), key=lambda kv: -kv[1])]
    )
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=6, height=26)
        .encode(
            x=alt.X("Columns:Q", title="View Columns"),
            y=alt.Y("Action:N", sort="-x", title=None),
            color=alt.Color(
                "Action:N",
                scale=alt.Scale(
                    domain=["HASH", "REDACT", "REDACT_ALL", "PARTIAL", "MASK_IN_PLACE", "REVEAL"],
                    range=["#0D9488", "#D97706", "#DC2626", "#2563EB", "#C58B25", "#059669"],
                ),
                legend=None,
            ),
            tooltip=["Action:N", "Columns:Q"],
        )
        .properties(height=max(150, len(df) * 44))
    )
    return _style_light_chart(chart)
