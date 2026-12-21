"""Shared page chrome: a plain title row like the dark console mockups."""

import streamlit as st


def page_header(title: str, subtitle: str, icon: str | None = None, badge: str | None = None) -> None:
    """Page title with an optional small badge, and a muted subtitle.

    ``icon`` is accepted for compatibility with existing pages; the console
    style shows titles without icons.
    """
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.title(title, anchor=False, width="content")
        if badge:
            st.badge(badge, color="yellow")
    st.caption(subtitle)


_DARK = {"teal": "#2dd4bf", "red": "#f87171", "orange": "#fbbf24", "green": "#34d399",
         "violet": "#a78bfa", "blue": "#60a5fa", "gray": "#9aa3ad", "grid": "#2a313b"}
_LIGHT = {"teal": "#0f766e", "red": "#dc2626", "orange": "#ca8a04", "green": "#16a34a",
          "violet": "#7c3aed", "blue": "#2563eb", "gray": "#6b7280", "grid": "#e2e6ea"}


def palette() -> dict[str, str]:
    """Chart colours for the current light or dark appearance (matches config.toml)."""
    return _LIGHT if st.context.theme.type == "light" else _DARK
