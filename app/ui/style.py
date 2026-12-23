"""Shared page chrome: title row, colours, and the glowing card look of the console mockups."""

import re

import streamlit as st


def page_header(title: str, subtitle: str, icon: str | None = None, badge: str | None = None,
                actions: bool = False):
    """The page's blue banner (the same look on every page): title, subtitle and an optional badge.

    ``icon`` defaults to the page's own menu icon. With ``actions=True`` it returns a
    container on the banner's right for the page's buttons.
    """
    key = "ph_" + re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    if badge:
        subtitle += f" :green-badge[{badge}]"
    page_icon = icon if icon and icon.startswith(":material/") else st.session_state.get("_page_icon")
    if not (page_icon or "").startswith(":material/"):
        page_icon = ":material/shield:"
    return hero_banner(key, title, subtitle, icon=page_icon, actions=actions)


_DARK = {"teal": "#14b8a6", "red": "#f43f5e", "orange": "#facc15", "green": "#34d399",
         "violet": "#8b5cf6", "blue": "#3b82f6", "amber": "#fb923c", "gray": "#94a3b8",
         "grid": "#1e2a46", "accent": "#2563eb"}
_LIGHT = {"teal": "#0d9488", "red": "#dc2626", "orange": "#ca8a04", "green": "#16a34a",
          "violet": "#7c3aed", "blue": "#2563eb", "amber": "#ea580c", "gray": "#6b7280",
          "grid": "#e2e6ea", "accent": "#1d4ed8"}


def palette() -> dict[str, str]:
    """Chart colours for the current light or dark appearance (matches config.toml)."""
    return _LIGHT if st.context.theme.type == "light" else _DARK


def card_style(key: str, color: str) -> None:
    """A soft glow in one colour on a keyed bordered container (the mockup look).

    Targets only the ``st-key-<key>`` class of our own container, as the
    styling was asked for explicitly.
    """
    dark = st.context.theme.type != "light"
    strength = "2e" if dark else "1a"
    st.html(f"""<style>
    .st-key-{key} {{
        background: radial-gradient(120% 90% at 100% 100%, {color}{strength} 0%, transparent 60%),
                    linear-gradient(160deg, {color}0f 0%, transparent 45%);
        border-color: {color}33 !important;
    }}
    </style>""")


def icon_tile(key: str, icon: str, color: str, size: str = "1.4rem") -> None:
    """A rounded, tinted square holding one Material icon.

    The style sits inside the tile, so it adds no extra item to a horizontal row.
    """
    box = f"calc({size} * 1.9)"
    with st.container(key=key, width="content", gap=None):
        st.html(f"""<style>
        .st-key-{key} {{
            background: {color}26; border-radius: 12px; width: {box}; height: {box} !important;
            min-width: {box}; flex: 0 0 auto; align-items: center; justify-content: center;
        }}
        .st-key-{key} {{ position: relative; }}
        .st-key-{key} > :has(style) {{ position: absolute; width: 0; height: 0; overflow: hidden; }}
        .st-key-{key} > * {{ width: auto !important; }}
        .st-key-{key} p {{ font-size: {size}; line-height: 1; margin: 0; color: {color}; text-align: center; }}
        </style>""")
        st.markdown(icon)


def no_wrap_row(key: str):
    """A horizontal row that keeps its items on one line (an icon beside its text)."""
    st.html(f"<style>.st-key-{key} {{ flex-wrap: nowrap !important; }}</style>")
    return st.container(horizontal=True, vertical_alignment="center", gap="small", key=key)


def _wave_lines() -> str:
    """Soft flowing lines for the right side of a page banner, as a CSS background image."""
    from urllib.parse import quote

    lines = "".join(
        f'<path d="M0 {170 - i * 9} C 180 {30 + i * 12}, 330 {200 - i * 7}, 600 {20 + i * 14}" fill="none" '
        f'stroke="#3b82f6" stroke-opacity="{0.08 + i * 0.045:.2f}" stroke-width="1.6"/>'
        for i in range(9)
    )
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 180" preserveAspectRatio="none">{lines}</svg>'
    return "data:image/svg+xml," + quote(svg)


def hero_banner(key: str, title: str, subtitle: str, *, art: str | None = None, icon: str | None = None,
                art_width: int = 130, actions: bool = False):
    """A wide glowing page banner: art on the left, title and subtitle, wave lines on the right.

    ``art`` is an SVG drawing (app.ui.art); ``icon`` a Material icon shown in a glowing circle.
    With ``actions=True`` it returns a container on the banner's right for the page's buttons.
    """
    blue = palette()["accent"]
    st.html(f"""<style>
    .st-key-{key} {{
        background: url("{_wave_lines()}") right center / 42% 100% no-repeat,
                    linear-gradient(100deg, {blue}38 0%, {blue}10 55%, {blue}24 100%);
        border: 1px solid {blue}55; border-radius: 18px; padding: 0.9rem 1.6rem;
        box-shadow: 0 8px 36px {blue}1f;
    }}
    .st-key-{key} h1 {{ font-size: 2.1rem; padding: 0 0 0.35rem 0; line-height: 1.2; }}
    .st-key-{key}_circle {{ border-radius: 50% !important; box-shadow: 0 0 34px {blue}aa;
        background: radial-gradient(circle at 40% 35%, #3b82f6, #1d4ed8) !important; }}
    .st-key-{key}_circle p {{ color: #ffffff !important; }}
    </style>""")
    with st.container(key=key, horizontal=True, vertical_alignment="center", gap="medium"):
        if art:
            st.image(art, width=art_width, alt=f"{title} illustration")
        elif icon:
            with st.container(width=96, horizontal_alignment="center"):
                icon_tile(f"{key}_circle", icon, blue, size="2.4rem")
        with st.container(gap="small", width="stretch"):
            st.title(title, anchor=False)
            st.markdown(subtitle)
        if actions:
            return st.container(horizontal=True, width="content", vertical_alignment="center", gap="small")
    return None


def pill_tabs(key: str) -> None:
    """Style the st.tabs with this key as pill buttons; the open tab is filled blue."""
    blue = palette()["accent"]
    st.html(f"""<style>
    .st-key-{key} [role="tablist"] {{ gap: 0.4rem; border: none !important; box-shadow: none !important;
        flex-wrap: wrap; row-gap: 0.45rem; overflow: visible !important; }}
    .st-key-{key} [role="tablist"]::before, .st-key-{key} [role="tablist"]::after,
    .st-key-{key} [role="tab"]::before, .st-key-{key} [role="tab"]::after {{ display: none !important; }}
    .st-key-{key} [role="tab"] {{ border-radius: 12px; padding: .45rem 1.2rem; height: auto;
        border: 1px solid {palette()["grid"]} !important; box-shadow: none !important; }}
    .st-key-{key} [role="tab"] p {{ font-size: 1rem; font-weight: 600; }}
    .st-key-{key} [role="tab"][aria-selected="true"] {{ background: {blue}; border-color: {blue} !important;
        box-shadow: 0 4px 18px {blue}55 !important; }}
    .st-key-{key} [role="tab"][aria-selected="true"] p,
    .st-key-{key} [role="tab"][aria-selected="true"] span {{ color: #ffffff !important; }}
    </style>""")


def gradient_button(key: str, start: str = "#2563eb", end: str = "#3b82f6") -> None:
    """A rounded gradient look for the button with this key."""
    st.html(f"""<style>
    .st-key-{key} button {{ background: linear-gradient(90deg, {start}, {end}) !important; border: none !important;
        border-radius: 999px; min-height: 2.9rem; font-weight: 600; color: #ffffff !important; }}
    .st-key-{key} button p, .st-key-{key} button span {{ color: #ffffff !important; }}
    </style>""")
