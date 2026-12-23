"""Small illustrations for page banners and cards, drawn as SVG (no image files).

Transparent backgrounds, so they suit the light and dark themes alike.
Shown with st.image, which renders SVG (st.html strips SVG drawings).
"""

import streamlit as st

_SHIELD_DEFS = """
    <linearGradient id="sb" x1="0" y1="0" x2="0.4" y2="1">
      <stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient>
    <linearGradient id="sr" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#e0ecff"/><stop offset="1" stop-color="#93c5fd"/></linearGradient>
    <radialGradient id="sd" cx="0.35" cy="0.35" r="0.7">
      <stop offset="0" stop-color="#93c5fd"/><stop offset="1" stop-color="#2563eb"/></radialGradient>
    <filter id="sg" x="-40%" y="-40%" width="180%" height="180%">
      <feDropShadow dx="0" dy="6" stdDeviation="9" flood-color="#3b82f6" flood-opacity="0.55"/></filter>"""

_ENVELOPE_DEFS = """
    <linearGradient id="ew" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#dbe4f3"/></linearGradient>
    <filter id="eg" x="-40%" y="-40%" width="180%" height="180%">
      <feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#3b82f6" flood-opacity="0.45"/></filter>"""


def _alert(x: float, y: float, r: float) -> str:
    """A red circle with a white exclamation mark."""
    return (f'<circle cx="{x}" cy="{y}" r="{r}" fill="#ef4444"/>'
            f'<rect x="{x - r * 0.12}" y="{y - r * 0.55}" width="{r * 0.24}" height="{r * 0.65}" rx="{r * 0.1}" fill="#fff"/>'
            f'<circle cx="{x}" cy="{y + r * 0.42}" r="{r * 0.14}" fill="#fff"/>')


def _envelope(x: float, y: float, w: float, h: float) -> str:
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{w * 0.08}" fill="url(#ew)"/>'
            f'<path d="M{x + w * 0.05} {y + h * 0.08} L{x + w / 2} {y + h * 0.58} L{x + w * 0.95} {y + h * 0.08}" '
            f'fill="none" stroke="#94a3b8" stroke-width="{w * 0.03}" stroke-linejoin="round"/>')


SHIELD_ORBIT = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 160">
  <defs>{_SHIELD_DEFS}</defs>
  <g transform="translate(110 82) scale(0.5) translate(-221 -147)">
    <path d="M 70 190 A 158 58 -18 0 1 372 92" fill="none" stroke="#3b82f6" stroke-opacity="0.5" stroke-width="3"/>
    <g filter="url(#sg)">
      <path d="M220 22 L312 56 Q 320 59 320 68 L320 138 C 320 206 278 249 220 272 C 162 249 120 206 120 138
               L120 68 Q 120 59 128 56 Z" fill="url(#sr)"/>
      <path d="M220 39 L299 68 L299 138 C 299 194 265 232 220 251 C 175 232 141 194 141 138 L141 68 Z" fill="url(#sb)"/>
      <path d="M220 39 L299 68 L299 101 C 259 86 201 88 141 113 L141 68 Z" fill="#fff" fill-opacity="0.13"/>
    </g>
    <path d="M179 148 L209 178 L265 118" fill="none" stroke="#fff" stroke-width="21" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M 372 92 A 158 58 -18 0 1 70 190" fill="none" stroke="#3b82f6" stroke-opacity="0.75" stroke-width="3.2"/>
    <circle cx="370" cy="91" r="12" fill="url(#sd)"/><circle cx="98" cy="108" r="9" fill="url(#sd)"/>
    <circle cx="106" cy="214" r="11" fill="url(#sd)"/><circle cx="340" cy="180" r="8" fill="url(#sd)"/>
  </g>
</svg>"""

PHISH_HOOK = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 160">
  <defs>{_ENVELOPE_DEFS}</defs>
  <g filter="url(#eg)">{_envelope(38, 62, 124, 82)}</g>
  <path d="M112 4 V74 a15 15 0 0 1 -30 0 v-9" fill="none" stroke="#3b82f6" stroke-width="6" stroke-linecap="round"/>
  <path d="M82 65 l-7 9 M82 65 l7 8" stroke="#3b82f6" stroke-width="5" stroke-linecap="round"/>
  {_alert(158, 132, 20)}
</svg>"""

LAPTOP_HOOK = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 250">
  <defs>{_ENVELOPE_DEFS}
    <linearGradient id="ls" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1d4ed8" stop-opacity="0.35"/><stop offset="1" stop-color="#1d4ed8" stop-opacity="0.12"/></linearGradient>
  </defs>
  <g fill="#3b82f6" fill-opacity="0.22">
    <rect x="8" y="105" width="58" height="7" rx="3.5"/><rect x="24" y="125" width="44" height="7" rx="3.5"/>
    <rect x="14" y="145" width="52" height="7" rx="3.5"/><rect x="294" y="105" width="58" height="7" rx="3.5"/>
    <rect x="292" y="125" width="44" height="7" rx="3.5"/><rect x="294" y="145" width="52" height="7" rx="3.5"/>
  </g>
  <rect x="80" y="66" width="200" height="132" rx="12" fill="url(#ls)" stroke="#3b82f6" stroke-width="6"/>
  <path d="M44 206 H316 L302 222 H58 Z" fill="#3b82f6"/>
  <rect x="160" y="206" width="40" height="5" rx="2.5" fill="#1d4ed8"/>
  <g filter="url(#eg)">{_envelope(126, 106, 108, 70)}</g>
  <circle cx="186" cy="18" r="4" fill="#60a5fa"/>
  <path d="M186 22 V112 a13 13 0 0 1 -26 0 v-8" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round"/>
  <path d="M160 104 l-6 8 M160 104 l6 7" stroke="#60a5fa" stroke-width="4" stroke-linecap="round"/>
  {_alert(232, 120, 17)}
</svg>"""

MAIL_ALERT = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 72 72">
  <defs>{_ENVELOPE_DEFS}
    <linearGradient id="mc" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient></defs>
  <circle cx="34" cy="34" r="32" fill="url(#mc)"/>
  {_envelope(17, 22, 34, 24)}
  {_alert(55, 53, 11)}
</svg>"""


def show(svg: str, width: int, alt: str) -> None:
    st.image(svg, width=width, alt=alt)


def _tick(x: float, y: float, r: float) -> str:
    """A green circle with a white tick."""
    return (f'<circle cx="{x}" cy="{y}" r="{r}" fill="#10b981"/>'
            f'<path d="M{x - r * 0.45} {y} l{r * 0.3} {r * 0.32} l{r * 0.6} -{r * 0.62}" fill="none" stroke="#fff" '
            f'stroke-width="{r * 0.22}" stroke-linecap="round" stroke-linejoin="round"/>')


MAIL_OK = MAIL_ALERT.replace(_alert(55, 53, 11), _tick(55, 53, 11))

REPORTS = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 150">
  <defs>
    <linearGradient id="rp" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#dbeafe"/><stop offset="1" stop-color="#93c5fd"/></linearGradient>
    <linearGradient id="rs" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient>
    <filter id="rg" x="-40%" y="-40%" width="180%" height="180%">
      <feDropShadow dx="0" dy="6" stdDeviation="9" flood-color="#3b82f6" flood-opacity="0.55"/></filter>
  </defs>
  <rect x="40" y="22" width="78" height="100" rx="9" fill="#2563eb" fill-opacity="0.45" transform="rotate(-10 79 72)"/>
  <g filter="url(#rg)">
    <rect x="58" y="16" width="80" height="104" rx="9" fill="url(#rp)"/>
    <rect x="70" y="30" width="40" height="6" rx="3" fill="#fff"/>
    <rect x="70" y="42" width="54" height="5" rx="2.5" fill="#fff" fill-opacity="0.8"/>
    <rect x="72" y="80" width="10" height="24" rx="2" fill="#2563eb"/>
    <rect x="88" y="68" width="10" height="36" rx="2" fill="#2563eb"/>
    <rect x="104" y="88" width="10" height="16" rx="2" fill="#2563eb"/>
  </g>
  <g filter="url(#rg)" transform="translate(112 68)">
    <path d="M26 0 L52 9 V30 C52 48 40 60 26 66 C12 60 0 48 0 30 V9 Z" fill="#bfdbfe"/>
    <path d="M26 6 L46 13 V30 C46 44 37 54 26 59 C15 54 6 44 6 30 V13 Z" fill="url(#rs)"/>
    <path d="M16 32 L23 39 L37 24" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
  </g>
</svg>"""
