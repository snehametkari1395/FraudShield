"""The sign-in page artwork: a glowing blue shield with an orbit, drawn as one SVG image.

Drawn in code (no image files) to match the design mockup. One image carries both colour
sets and follows the computer's light/dark setting itself: on a first visit Streamlit can
report the wrong theme to Python, which used to show the light picture on a dark page.
Shown with st.image, which renders SVG (st.html strips SVG drawings).
"""

import streamlit as st

# Icons drawn in a 24x24 box: lock, shield with tick, lightning bolt.
LOCK = ('<path class="ico" d="M7 10V7a5 5 0 0 1 10 0v3h1a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8'
        'a2 2 0 0 1 2-2h1zm2 0h6V7a3 3 0 0 0-6 0v3zm3 4a1.6 1.6 0 0 0-1 2.9V19h2v-2.1A1.6 1.6 0 0 0 12 14z"/>')
SHIELD = ('<path class="ico-line" fill="none" stroke-width="2" stroke-linejoin="round" '
          'd="M12 2.5 4.5 5.5v6c0 4.7 3.2 8.6 7.5 10 4.3-1.4 7.5-5.3 7.5-10v-6z"/>'
          '<path class="ico-line" fill="none" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" '
          'd="m8.5 12 2.5 2.5 4.5-5"/>')
BOLT = '<path class="ico" d="M13.5 2 5 13.5h6L9.5 22 19 10h-6.2z"/>'
FEATURES = ((LOCK, "Secure", "Access"), (SHIELD, "Trusted", "Platform"), (BOLT, "Enterprise", "Ready"))


# Light colours first; the dark ones take over when the computer is in dark mode.
# Edges fade into the page colour (white, or the dark theme's navy #0a1122).
COLOURS = """<style>
  .top { stop-color: #eef4ff; } .bottom { stop-color: #f7faff; }
  .glow { stop-color: #bfdbfe; } .glow0 { stop-opacity: 0.9; }
  .wave { fill: #ffffff; fill-opacity: 0.7; }
  .txt { fill: #1f2a44; } .div { stroke: #9fb3d9; stroke-opacity: 0.6; }
  .ico { fill: #1d4ed8; } .ico-line { stroke: #1d4ed8; }
  @media (prefers-color-scheme: dark) {
    .top { stop-color: #111d3d; } .bottom { stop-color: #0a1122; }
    .glow { stop-color: #1d4ed8; } .glow0 { stop-opacity: 0.55; }
    .wave { fill: #0a1122; fill-opacity: 0.7; }
    .txt { fill: #e7ecf5; } .div { stroke: #ffffff; stroke-opacity: 0.18; }
    .ico { fill: #3b82f6; } .ico-line { stroke: #3b82f6; }
  }
</style>"""


def _svg() -> str:
    items = []
    for index, (path, first, second) in enumerate(FEATURES):
        x = 110 + index * 110
        items.append(
            f'<g transform="translate({x - 15} 318) scale(1.25)">{path}</g>'
            f'<text x="{x}" y="372" text-anchor="middle" class="txt" font-size="17" font-weight="600">{first}</text>'
            f'<text x="{x}" y="394" text-anchor="middle" class="txt" font-size="17" font-weight="600">{second}</text>'
        )
        if index:
            items.append(f'<line x1="{x - 55}" y1="318" x2="{x - 55}" y2="400" class="div" stroke-width="1.5"/>')

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 440 430"
     font-family="Inter, 'Segoe UI', Arial, sans-serif">
  {COLOURS}
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0.6" y2="1">
      <stop offset="0" class="top"/><stop offset="1" class="bottom"/>
    </linearGradient>
    <radialGradient id="halo" cx="0.5" cy="0.36" r="0.55">
      <stop offset="0" class="glow glow0"/>
      <stop offset="1" class="glow" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="body" x1="0" y1="0" x2="0.4" y2="1">
      <stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/>
    </linearGradient>
    <linearGradient id="rim" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#e0ecff"/><stop offset="1" stop-color="#93c5fd"/>
    </linearGradient>
    <radialGradient id="dot" cx="0.35" cy="0.35" r="0.7">
      <stop offset="0" stop-color="#93c5fd"/><stop offset="1" stop-color="#2563eb"/>
    </radialGradient>
    <radialGradient id="floor" cx="0.5" cy="0.5" r="0.5">
      <stop offset="0" stop-color="#3b82f6" stop-opacity="0.45"/><stop offset="1" stop-color="#3b82f6" stop-opacity="0"/>
    </radialGradient>
    <filter id="lift" x="-30%" y="-30%" width="160%" height="170%">
      <feDropShadow dx="0" dy="12" stdDeviation="12" flood-color="#1d4ed8" flood-opacity="0.35"/>
    </filter>
    <clipPath id="card"><rect width="440" height="430" rx="28"/></clipPath>
  </defs>
  <g clip-path="url(#card)">
    <rect width="440" height="430" fill="url(#bg)"/>
    <rect width="440" height="430" fill="url(#halo)"/>
    <path d="M0 255 C 95 205, 170 330, 270 272 S 440 228, 440 228 L440 430 L0 430 Z"
          class="wave"/>
    <path d="M250 0 C 310 55, 350 35, 440 95 L440 0 Z" class="wave"/>
  </g>

  <ellipse cx="220" cy="282" rx="110" ry="14" fill="url(#floor)"/>
  <!-- back half of the orbit, behind the shield -->
  <path d="M 70 190 A 158 58 -18 0 1 372 92" fill="none" stroke="#3b82f6" stroke-opacity="0.45" stroke-width="2"/>
  <!-- shield: light rim, blue body, soft shine -->
  <g filter="url(#lift)">
    <path d="M220 22 L312 56 Q 320 59 320 68 L320 138 C 320 206 278 249 220 272 C 162 249 120 206 120 138
             L120 68 Q 120 59 128 56 Z" fill="url(#rim)"/>
    <path d="M220 39 L299 68 L299 138 C 299 194 265 232 220 251 C 175 232 141 194 141 138 L141 68 Z"
          fill="url(#body)"/>
    <path d="M220 39 L299 68 L299 101 C 259 86 201 88 141 113 L141 68 Z" fill="#ffffff" fill-opacity="0.13"/>
  </g>
  <path d="M179 148 L209 178 L265 118" fill="none" stroke="#ffffff" stroke-width="21"
        stroke-linecap="round" stroke-linejoin="round"/>
  <!-- front half of the orbit, over the shield -->
  <path d="M 372 92 A 158 58 -18 0 1 70 190" fill="none" stroke="#3b82f6" stroke-opacity="0.65" stroke-width="2.2"/>
  <circle cx="370" cy="91" r="11" fill="url(#dot)"/>
  <circle cx="98" cy="108" r="8" fill="url(#dot)"/>
  <circle cx="106" cy="214" r="10" fill="url(#dot)"/>
  <circle cx="340" cy="180" r="7.5" fill="url(#dot)"/>

  {"".join(items)}
</svg>"""


def login_art() -> None:
    st.image(
        _svg(),
        width=500,
        alt="A blue shield with a check mark, circled by an orbit: secure access, trusted platform, enterprise ready.",
    )
