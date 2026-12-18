"""Lightweight Streamlit entrypoint for Saffron Bank Smart Data Masking.

Startup:
    streamlit run pii_scanner/webapp.py
Default bind (configured in .streamlit/config.toml):
    http://127.0.0.1:8501
"""

from __future__ import annotations

import sys
from pathlib import Path

# Support launching via `streamlit run pii_scanner/webapp.py` cleanly even if cwd varies
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import streamlit as st

from pii_scanner.auth import AuthorizationError
from pii_scanner.web import controller as web_ctrl
from pii_scanner.web.controller import (
    NAV_PAGE_KEY,
    ROLE_PAGES,
    WebController,
    WebRuntime,
    sanitize_message,
)
from pii_scanner.web.theme import apply_theme_styles
from pii_scanner.web.views import (
    render_admin_pages,
    render_analyst_pages,
    render_auditor_pages,
    render_login,
    render_sidebar,
    render_support_pages,
)


@st.cache_resource
def get_shared_runtime() -> WebRuntime:
    """Create one shared process-wide config/auth/session-registry runtime."""
    return web_ctrl.build_web_runtime()


def render_app(runtime: WebRuntime | None = None) -> None:
    st.set_page_config(
        page_title="Saffron Bank — Smart Data Masking",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_theme_styles()

    rt = runtime or get_shared_runtime()
    ctrl = WebController(rt)
    session = ctrl.current_session(st.session_state)

    if session is None:
        render_login(ctrl)
        return

    try:
        active_page = render_sidebar(ctrl, session)
    except AuthorizationError as exc:
        st.error(sanitize_message(exc, rt.settings))
        default_page = ROLE_PAGES.get(session.role, ("",))[0]
        if default_page and st.button("Return to Permitted Dashboard", key="return_permitted_dash"):
            st.session_state[NAV_PAGE_KEY] = default_page
            st.rerun()
        return

    if session.role == "Admin":
        render_admin_pages(ctrl, session, active_page)
    elif session.role == "Analyst":
        render_analyst_pages(ctrl, session, active_page)
    elif session.role == "Support":
        render_support_pages(ctrl, session, active_page)
    elif session.role == "Auditor":
        render_auditor_pages(ctrl, session, active_page)
    else:
        st.error(f"Unsupported role: {session.role}")


def main() -> None:
    render_app()


if __name__ == "__main__":
    main()
